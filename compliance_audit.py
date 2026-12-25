#!/usr/bin/env python3
"""MergeGuard AI Module 4 - compliance audit-trail report for GitHub repos.

Problem: compliance-conscious teams (fintech, healthtech, B2B SaaS) must
prove WHO changed WHAT, WHEN, and whether it was reviewed - especially now
that AI agents write code. GitHub shows this history, but turning it into
an audit-ready evidence pack is manual, slow, and easy to get wrong.

This tool runs 100% locally on a cloned repo (or plain folder) and builds:
  * an audit trail from git history: commits, authors, dates, merge vs
    direct commits, AI co-author trailers, sensitive-path changes,
    unsigned commits, vague commit messages, stale/no-change evidence
  * a repo-control matrix: SECURITY.md, CODEOWNERS, PR template,
    AGENTS.md, LICENSE, CHANGELOG, CONTRIBUTING, CI workflows, Dependabot
  * findings with severity + fix, mapped (guidance only) to SOC 2 CC and
    ISO 27001 Annex A control families
  * exportable evidence: --md report.md, --json, --csv trail.csv

Static, offline, zero dependencies (git CLI used read-only if present).
Code and history never leave your machine. Secret values are redacted.

Honest limit: this is an evidence/reporting aid, NOT SOC 2, ISO 27001,
HIPAA or any compliance certification, and not a penetration test.
Branch protection, required reviews and access logs live in GitHub
Settings / audit log, not in the repo - the report lists exactly what to
verify there. An auditor decides compliance, not this tool.

Usage:
  python3 compliance_audit.py <path> [--json] [--md report.md]
                                     [--csv trail.csv]
  python3 compliance_audit.py <path> --days 90      # audit period
  python3 compliance_audit.py <path> --max-commits 500
  python3 compliance_audit.py <path> --fail-on high # CI threshold
Exit code: 0 clean / below threshold, 1 findings at/above threshold,
2 usage error, path not found, or no files (never false-clean).
Version: 0.1.0
"""
import argparse
import csv
import io
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone

VERSION = "0.1.0"
SKIP = {"node_modules", ".git", "venv", ".venv", "__pycache__", "dist",
        "build", ".next", "vendor", "target"}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SEV_WEIGHT = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3}

# Repo controls: (relative paths any-of, label, severity if missing,
#                 SOC2 guidance, ISO guidance, fix)
CONTROLS = [
    (("SECURITY.md", ".github/SECURITY.md"), "Security policy (SECURITY.md)",
     "High", "CC6.1 / CC7.2", "A.5.24 / A.8.8",
     "Add SECURITY.md: how to report a vulnerability, response time, supported versions."),
    ((".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"),
     "Code owners (CODEOWNERS)", "High", "CC8.1", "A.8.32",
     "Add CODEOWNERS so sensitive paths require a named human reviewer."),
    ((".github/pull_request_template.md", ".github/PULL_REQUEST_TEMPLATE.md",
      "pull_request_template.md"), "PR template (change record)",
     "Medium", "CC8.1", "A.8.32",
     "Add a PR template: what/why, risk, test evidence, AI-disclosure checkbox."),
    (("AGENTS.md", "CLAUDE.md", ".github/muse-instructions.md"),
     "AI-agent instructions (AGENTS.md)", "Medium", "CC8.1", "A.8.32",
     "Add AGENTS.md with boundaries: no secrets, tests required, human review, no deploy."),
    (("LICENSE", "LICENSE.md", "LICENSE.txt"), "License file",
     "Low", "CC6.1", "A.5.32",
     "Add a LICENSE file so usage rights are unambiguous."),
    (("CHANGELOG.md", "CHANGELOG", "HISTORY.md"), "Changelog",
     "Low", "CC8.1", "A.8.32",
     "Keep CHANGELOG.md: every release, date, and what changed."),
    (("CONTRIBUTING.md", ".github/CONTRIBUTING.md"), "Contributing guide",
     "Low", "CC1.4", "A.6.2",
     "Add CONTRIBUTING.md: branch, review and commit-message rules."),
    ((".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json",
      ".renovaterc.json"), "Dependency updates (Dependabot/Renovate)",
     "Medium", "CC7.1", "A.8.8",
     "Enable Dependabot or Renovate so dependency fixes arrive as reviewable PRs."),
]

SENSITIVE_RE = re.compile(
    r"(?i)(^|/)(auth|payment|billing|infra|terraform|deploy|migrations?|"
    r"secrets?)(/|$)|(^|/)\.github/workflows/|\.env($|\.)")
AI_TRAILER_RE = re.compile(
    r"(?i)co-authored-by:.*(copilot|claude|chatgpt|codex|cursor|aider|"
    r"devin|gemini|gpt|ai\b)|generated (by|with).*(ai|copilot|claude|gpt)|"
    r"\[ai\]|ai-generated")
BOT_RE = re.compile(r"(?i)(\[bot\]|dependabot|renovate|github-actions)")
VAGUE_RE = re.compile(
    r"(?i)^\s*(fix|update|changes?|wip|stuff|misc|test|asdf|temp|final|"
    r"done|ok|commit|initial commit)\.?\s*$")
SECRET_FILE_RE = re.compile(
    r"(?i)(^|/)(\.env($|\.(?!example|sample|template))|id_rsa|id_ed25519|"
    r".*\.(pem|key|p12|pfx))$")
TOKEN_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                      r"sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")


def redact(text):
    return TOKEN_RE.sub("***REDACTED***", text or "")


def grade(score):
    return ("A" if score >= 90 else "B" if score >= 75 else
            "C" if score >= 60 else "D" if score >= 40 else "F")


def walk_files(root):
    ignore = []
    try:
        with open(os.path.join(root, ".mergeguardignore"),
                  encoding="utf-8") as fh:
            ignore = [ln.strip().rstrip("/") for ln in fh
                      if ln.strip() and not ln.startswith("#")]
    except OSError:
        pass
    out = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP and
                   os.path.relpath(os.path.join(dirpath, d), root)
                   .replace(os.sep, "/") not in ignore]
        for name in files:
            full = os.path.join(dirpath, name)
            out.append(os.path.relpath(full, root).replace(os.sep, "/"))
    return sorted(out)


def git(root, args):
    """Read-only git; returns stdout or None. Never raises."""
    try:
        p = subprocess.run(["git", "-C", root] + args,
                           capture_output=True, text=True, timeout=60)
        return p.stdout if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def parse_history(root, days, max_commits):
    """Return (commits, note). commits: list of dicts, newest first."""
    if not os.path.isdir(os.path.join(root, ".git")):
        # worktree/submodule: .git may be a file
        if not os.path.exists(os.path.join(root, ".git")):
            return [], "no git history (plain folder) - control checks only"
    fmt = "%H%x1f%an%x1f%ae%x1f%aI%x1f%P%x1f%G?%x1f%s%x1f%b%x1e"
    args = ["log", "--date=iso-strict",
            f"--max-count={max_commits}", f"--pretty=format:{fmt}"]
    if days:
        args.append(f"--since={days}.days.ago")
    raw = git(root, args)
    if raw is None:
        return [], "git log unavailable - control checks only"
    commits = []
    for rec in raw.split("\x1e"):
        rec = rec.strip("\n")
        if not rec.strip():
            continue
        parts = rec.split("\x1f")
        while len(parts) < 8:
            parts.append("")
        sha, name, email, date, parents, sig, subject, body = parts[:8]
        files_raw = git(root, ["show", "--pretty=format:", "--name-only",
                               sha]) or ""
        files = [f.strip() for f in files_raw.splitlines() if f.strip()]
        commits.append({
            "sha": sha[:12], "author": name.strip(),
            "email": email.strip(), "date": date.strip(),
            "merge": len(parents.split()) > 1,
            "signed": sig.strip() in ("G", "U", "X", "Y"),
            "subject": redact(subject.strip()),
            "ai_assisted": bool(AI_TRAILER_RE.search(subject + "\n" + body)),
            "bot": bool(BOT_RE.search(name + " " + email)),
            "files": files,
            "sensitive_files": [f for f in files if SENSITIVE_RE.search(f)],
        })
    return commits, f"{len(commits)} commits in audit period"


def audit(root, days=0, max_commits=500):
    files = walk_files(root)
    findings = []

    def add(sev, title, where, fix, soc2="", iso=""):
        findings.append({"severity": sev, "title": title, "where": where,
                         "fix": fix, "soc2": soc2, "iso27001": iso})

    # --- repo controls -------------------------------------------------
    controls = []
    fileset = set(files)
    for paths, label, sev, soc2, iso, fix in CONTROLS:
        present = next((p for p in paths if p in fileset), None)
        controls.append({"control": label, "present": bool(present),
                         "evidence": present or "-", "soc2": soc2,
                         "iso27001": iso})
        if not present:
            add(sev, f"Missing control: {label}", root, fix, soc2, iso)

    workflows = [f for f in files
                 if f.startswith(".github/workflows/")
                 and f.endswith((".yml", ".yaml"))]
    controls.append({"control": "CI workflows (.github/workflows)",
                     "present": bool(workflows),
                     "evidence": ", ".join(workflows[:3]) or "-",
                     "soc2": "CC7.2 / CC8.1", "iso27001": "A.8.32"})
    if not workflows:
        add("Medium", "No CI workflow - changes merge without automated checks",
            root, "Add a CI workflow running tests + MergeGuard scanners on "
                  "every pull request.", "CC7.2 / CC8.1", "A.8.32")

    # --- committed secret files ---------------------------------------
    for f in files:
        if SECRET_FILE_RE.search(f):
            add("Critical", "Secret/credential file committed in repo", f,
                "Remove it, rotate the credential immediately, add it to "
                ".gitignore, and purge it from history if it was ever pushed.",
                "CC6.1", "A.8.24")

    # --- git history / audit trail ------------------------------------
    commits, note = parse_history(root, days, max_commits)
    stats = {"commits": len(commits), "authors": 0, "merge_commits": 0,
             "direct_commits": 0, "ai_assisted": 0, "bot": 0,
             "unsigned": 0, "vague_messages": 0, "sensitive_changes": 0,
             "period_days": days or None, "note": note}
    if commits:
        authors = Counter(c["email"] or c["author"] for c in commits)
        stats.update({
            "authors": len(authors),
            "merge_commits": sum(c["merge"] for c in commits),
            "direct_commits": sum(not c["merge"] and not c["bot"]
                                  for c in commits),
            "ai_assisted": sum(c["ai_assisted"] for c in commits),
            "bot": sum(c["bot"] for c in commits),
            "unsigned": sum(not c["signed"] for c in commits),
            "vague_messages": sum(bool(VAGUE_RE.match(c["subject"]))
                                  for c in commits),
            "sensitive_changes": sum(bool(c["sensitive_files"])
                                     for c in commits),
        })
        sensitive = [c for c in commits if c["sensitive_files"]]
        if sensitive:
            add("High",
                f"{len(sensitive)} commit(s) touched sensitive paths "
                "(auth/payment/infra/workflows/.env)",
                "; ".join(f"{c['sha']} {c['date'][:10]} "
                          f"{', '.join(c['sensitive_files'][:2])}"
                          for c in sensitive[:5]),
                "Confirm each sensitive change had a reviewed PR and a "
                "CODEOWNERS approval; keep the PR link as evidence.",
                "CC8.1", "A.8.32")
        if stats["ai_assisted"]:
            add("Medium",
                f"{stats['ai_assisted']} AI-assisted commit(s) in trail",
                "co-author trailers / AI markers in commit messages",
                "Good that AI use is disclosed - keep the trailer rule in "
                "AGENTS.md and require human review on every AI PR.",
                "CC8.1", "A.8.32")
        if stats["vague_messages"]:
            add("Medium",
                f"{stats['vague_messages']} vague commit message(s) "
                "(e.g. 'fix', 'update', 'wip')",
                "commit subjects in audit period",
                "Require what+why commit messages (or PR titles) - vague "
                "messages break the audit trail.",
                "CC8.1", "A.8.32")
        if stats["unsigned"] == len(commits):
            add("Low", "No signed commits in audit period",
                f"{len(commits)} commits checked",
                "Consider requiring signed commits (SSH/GPG) for stronger "
                "author evidence; optional for most teams.",
                "CC6.1", "A.8.24")
        solo = [a for a, n in authors.items() if n == len(commits)]
        if solo and len(commits) >= 5:
            add("Medium",
                "Single author for every commit - no separation of duties "
                "evidence", solo[0],
                "Have a second person review/merge PRs; self-merged history "
                "is weak audit evidence.", "CC8.1", "A.5.3")

    findings.sort(key=lambda f: SEV_ORDER[f["severity"]])
    score = max(0, 100 - sum(SEV_WEIGHT[f["severity"]] for f in findings))
    return {"tool": "MergeGuard AI Module 4 - compliance audit",
            "version": VERSION, "path": root,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "score": score, "grade": grade(score), "files": len(files),
            "controls": controls, "stats": stats, "findings": findings,
            "trail": commits,
            "verify_in_github_settings": [
                "Branch protection / rulesets: required PR + approvals",
                "Require review from Code Owners; dismiss stale approvals",
                "Block force-push and branch deletion on main",
                "Organization audit log retention (who changed settings)",
                "2FA enforced for all members; least-privilege teams"],
            "honest_limit": "Evidence aid only - not SOC 2 / ISO 27001 / "
                            "HIPAA certification, not a pentest. Control "
                            "mapping is guidance; an auditor decides."}


def render_text(r):
    lines = [f"MergeGuard Compliance Audit - Score {r['score']}/100 "
             f"(Grade {r['grade']})  Files: {r['files']}  "
             f"Findings: {len(r['findings'])}",
             f"Audit trail: {r['stats']['note']} | authors "
             f"{r['stats']['authors']} | merges {r['stats']['merge_commits']}"
             f" | AI-assisted {r['stats']['ai_assisted']} | sensitive "
             f"{r['stats']['sensitive_changes']}", "", "Controls:"]
    for c in r["controls"]:
        lines.append(f"  [{'x' if c['present'] else ' '}] {c['control']} "
                     f"({c['evidence']})")
    lines.append("")
    for f in r["findings"]:
        lines.append(f"[{f['severity']}] {f['title']}")
        lines.append(f"  Where: {f['where']}")
        lines.append(f"  Fix: {f['fix']}")
    if not r["findings"]:
        lines.append("No findings. Keep the evidence pack with --md/--csv.")
    lines.append("")
    lines.append("Verify in GitHub Settings (not visible in repo):")
    lines += [f"  - {v}" for v in r["verify_in_github_settings"]]
    lines.append(r["honest_limit"])
    return "\n".join(lines)


def render_md(r):
    out = [f"# Compliance Audit-Trail Report - Score {r['score']}/100 "
           f"(Grade {r['grade']})", "",
           f"Generated: {r['generated_at']} | Path: `{r['path']}` | "
           f"Files: {r['files']} | {r['stats']['note']}", "",
           "## Audit-trail summary", "",
           "| Metric | Value |", "|---|---|"]
    for k in ("commits", "authors", "merge_commits", "direct_commits",
              "ai_assisted", "bot", "unsigned", "vague_messages",
              "sensitive_changes"):
        out.append(f"| {k.replace('_', ' ')} | {r['stats'][k]} |")
    out += ["", "## Control matrix (mapping = guidance only)", "",
            "| Control | Present | Evidence | SOC 2 | ISO 27001 |",
            "|---|---|---|---|---|"]
    for c in r["controls"]:
        out.append(f"| {c['control']} | {'yes' if c['present'] else 'NO'} "
                   f"| {c['evidence']} | {c['soc2']} | {c['iso27001']} |")
    out += ["", "## Findings", ""]
    if r["findings"]:
        for f in r["findings"]:
            out += [f"### [{f['severity']}] {f['title']}", "",
                    f"- Where: {f['where']}", f"- Fix: {f['fix']}",
                    f"- Mapping: SOC 2 {f['soc2'] or '-'} | "
                    f"ISO 27001 {f['iso27001'] or '-'}", ""]
    else:
        out.append("No findings.")
    if r["trail"]:
        out += ["", "## Change trail (newest first)", "",
                "| Date | Commit | Author | Merge | AI | Signed | Subject |",
                "|---|---|---|---|---|---|---|"]
        for c in r["trail"]:
            subj = c["subject"].replace("|", "\\|")[:80]
            out.append(f"| {c['date'][:10]} | {c['sha']} | {c['author']} "
                       f"| {'yes' if c['merge'] else 'no'} "
                       f"| {'yes' if c['ai_assisted'] else 'no'} "
                       f"| {'yes' if c['signed'] else 'no'} | {subj} |")
    out += ["", "## Verify in GitHub Settings (not in repo)", ""]
    out += [f"- [ ] {v}" for v in r["verify_in_github_settings"]]
    out += ["", f"> {r['honest_limit']}", "",
            "Want a human-reviewed evidence pack? $49 Private Audit: "
            "https://ansari945758-debug.github.io/mergeguard-ai/order.html"]
    return "\n".join(out) + "\n"


def render_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["date", "commit", "author", "email", "merge", "ai_assisted",
                "bot", "signed", "sensitive_files", "files_changed",
                "subject"])
    for c in r["trail"]:
        w.writerow([c["date"], c["sha"], c["author"], c["email"],
                    c["merge"], c["ai_assisted"], c["bot"], c["signed"],
                    ";".join(c["sensitive_files"]), len(c["files"]),
                    c["subject"]])
    return buf.getvalue()


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="MergeGuard compliance audit-trail report (local, free)")
    ap.add_argument("path", help="repo/folder to audit")
    ap.add_argument("--json", action="store_true", help="JSON report")
    ap.add_argument("--md", metavar="FILE", help="write Markdown evidence")
    ap.add_argument("--csv", metavar="FILE", help="write change-trail CSV")
    ap.add_argument("--days", type=int, default=0,
                    help="audit period in days (0 = all history)")
    ap.add_argument("--max-commits", type=int, default=500)
    ap.add_argument("--fail-on", default="high",
                    choices=["critical", "high", "medium", "low"],
                    help="exit 1 at/above this severity (default high)")
    a = ap.parse_args(argv)
    if a.days < 0 or a.max_commits < 1:
        print("ERROR: --days must be >= 0 and --max-commits >= 1",
              file=sys.stderr)
        return 2
    if not os.path.exists(a.path):
        print(f"ERROR: path not found: {a.path}", file=sys.stderr)
        return 2
    root = a.path if os.path.isdir(a.path) else os.path.dirname(
        os.path.abspath(a.path))
    if not walk_files(root):
        print(f"ERROR: no files found at {a.path} - nothing to audit "
              "(refusing false-clean 100/100)", file=sys.stderr)
        return 2
    r = audit(root, days=a.days, max_commits=a.max_commits)
    for target, content in ((a.md, render_md(r)), (a.csv, render_csv(r))):
        if target:
            try:
                with open(target, "w", encoding="utf-8") as fh:
                    fh.write(content)
            except OSError as e:
                print(f"ERROR: cannot write {target}: {e}", file=sys.stderr)
                return 2
    print(json.dumps(r, indent=2) if a.json else render_text(r))
    threshold = SEV_ORDER[a.fail_on.capitalize()]
    return 1 if any(SEV_ORDER[f["severity"]] <= threshold
                    for f in r["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
