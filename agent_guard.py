#!/usr/bin/env python3
"""MergeGuard AI Module 3 - AI-agent governance gatekeeper for GitHub repos.

Problem: AI coding agents (Copilot, Cursor, Claude Code, Codex, Aider,
Dependabot/Renovate bots) now open and merge PRs faster than humans review
them. Managers have no visibility or control over what agents may touch,
approve, or auto-merge.

This tool audits the governance controls that ARE visible in a repo:
agent instruction files and their boundaries, CODEOWNERS coverage of
sensitive paths, PR template AI-disclosure, auto-merge / bot-approval
workflows, MCP server configs, dangerous agent flags (auto-approve,
skip-permissions), secrets in agent files, and .gitignore hygiene.
It prints an agent inventory + control matrix so a team can see, in one
minute, which agents are configured and which guardrails are missing.

Static, offline, zero dependencies. Code never leaves your machine.
Honest limit: branch-protection / ruleset settings live in GitHub, not in
the repo, so this tool cannot verify them - it checks everything that is
in the repo and tells you what to verify in GitHub Settings. It is NOT a
penetration test, SOC 2, or compliance certification.

Usage:
  python3 agent_guard.py <path> [--json] [--md report.md]
  python3 agent_guard.py <path> --fail-on medium   # CI threshold
  python3 agent_guard.py <path> --init             # write starter policy
                                                   # + AGENTS.md/PR template
                                                   # (never overwrites)
Exit code: 0 clean / below threshold, 1 findings at/above threshold,
2 usage error, path not found, or no scannable files (never false-clean).
Version: 0.1.0
"""
import argparse
import fnmatch
import json
import os
import re
import sys

SKIP = {"node_modules", ".git", "venv", ".venv", "__pycache__", "dist",
        "build", ".next", "vendor", "target"}

# Agent instruction / config files -> agent name
AGENT_FILES = {
    "AGENTS.md": "Codex / AGENTS.md agents",
    "CLAUDE.md": "Claude Code",
    ".cursorrules": "Cursor",
    ".github/muse-instructions.md": "GitHub Copilot",
    ".aider.conf.yml": "Aider",
    ".continue/config.json": "Continue",
    ".muserules": "Cline",
    ".windsurfrules": "Windsurf",
    ".github/dependabot.yml": "Dependabot",
    "renovate.json": "Renovate",
    ".renovaterc.json": "Renovate",
}
MCP_FILES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json",
             "mcp.json", ".continue/mcp.json")
INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md", ".cursorrules",
                     ".github/muse-instructions.md", ".muserules",
                     ".windsurfrules")
SENSITIVE_PATHS = (".github/workflows/", ".github/", "auth", "payment",
                   "billing", "infra", "terraform", "deploy", ".env",
                   "secrets", "migrations")

SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|auth)\b(\s*[:=]\s*)([^\s'\",}]+)")
TOKEN_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                      r"sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
DANGER_FLAGS = [
    (r"dangerously[-_]skip[-_]permissions", "CRITICAL",
     "Agent runs with permissions skipped"),
    (r"--allow-all\b|allow_all\s*[:=]\s*true", "Critical",
     "Agent allowed to run everything without asking"),
    (r"auto[-_]?approve\w*\s*[:=]\s*true|alwaysAllow|autoApprove",
     "High", "Agent auto-approves its own actions/commands"),
    (r"sandbox\w*\s*[:=]\s*(false|off|none|disabled)", "High",
     "Agent sandbox disabled"),
    (r"yolo\s*[:=]\s*true|--yolo\b", "High", "Agent YOLO mode on"),
]
BOUNDARY_CHECKS = [
    ("secret", r"(?i)secret|credential|api key|\.env",
     "no-secrets boundary"),
    ("test", r"(?i)\btest(s|ing)?\b", "run-tests requirement"),
    ("review", r"(?i)human review|pull request|\bPR\b|do not merge|never merge",
     "human-review / no-self-merge rule"),
    ("deploy", r"(?i)deploy|production|release",
     "no-deploy / production boundary"),
]


def redact(text):
    text = SECRET_RE.sub(r"\1\2***REDACTED***", str(text))
    return TOKEN_RE.sub("***REDACTED***", text)


def finding(rule, severity, title, file, line, code, fix):
    return {"rule": rule, "severity": severity, "title": title,
            "file": file, "line": line,
            "code": redact(str(code).strip())[:160], "fix": fix}


def read_text(fp):
    try:
        with open(fp, encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


def collect(root):
    """Return {relative_path: absolute_path} for governance-relevant files."""
    found = {}
    if os.path.isfile(root):
        found[os.path.basename(root)] = root
        return found
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in files:
            fp = os.path.join(dirpath, name)
            rel = os.path.relpath(fp, root).replace(os.sep, "/")
            found[rel] = fp
    return found


def load_ignore(root):
    pats = []
    fp = os.path.join(root, ".mergeguardignore")
    if os.path.isfile(fp):
        for line in read_text(fp).splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                pats.append(line)
    return pats


def ignored(rel, pats):
    return any(fnmatch.fnmatch(rel, p) or rel.startswith(p.rstrip("/") + "/")
               for p in pats)


def scan(root):
    if not os.path.exists(root):
        return None
    files = collect(root)
    base = root if os.path.isdir(root) else os.path.dirname(root) or "."
    pats = load_ignore(base)
    files = {r: f for r, f in files.items() if not ignored(r, pats)}
    if not files:
        return {"error": "no scannable files", "files": 0, "findings": []}

    findings = []
    agents = sorted({name for rel, name in AGENT_FILES.items()
                     if rel in files})
    controls = {}

    # 1. Agent instructions present + boundaries
    instr = [r for r in INSTRUCTION_FILES if r in files]
    controls["agent_instructions"] = bool(instr)
    if not instr:
        findings.append(finding(
            "NO_AGENT_INSTRUCTIONS", "High",
            "No agent instruction file (AGENTS.md / CLAUDE.md / "
            ".cursorrules / muse-instructions.md)",
            "(repo)", 1, "agents have no written boundaries",
            "Add AGENTS.md: what agents may touch, no secrets, run tests, "
            "never merge/deploy without human review. "
            "Run: python3 agent_guard.py . --init"))
    else:
        text_all = "\n".join(read_text(files[r]) for r in instr)
        for key, pat, label in BOUNDARY_CHECKS:
            ok = bool(re.search(pat, text_all))
            controls["boundary_" + key] = ok
            if not ok:
                findings.append(finding(
                    "MISSING_BOUNDARY_" + key.upper(), "Medium",
                    "Agent instructions missing: %s" % label,
                    instr[0], 1, "no %s mentioned" % label,
                    "Add an explicit %s rule to %s." % (label, instr[0])))

    # 2. Secrets / danger flags inside agent + MCP config files
    watch = [r for r in files if r in AGENT_FILES or r in MCP_FILES
             or r.startswith(".cursor/") or r.startswith(".continue/")]
    for rel in watch:
        for i, line in enumerate(read_text(files[rel]).splitlines(), 1):
            if TOKEN_RE.search(line) or (
                    SECRET_RE.search(line)
                    and "REDACTED" not in line
                    and "${" not in line and "env" not in line.lower()):
                findings.append(finding(
                    "SECRET_IN_AGENT_FILE", "Critical",
                    "Possible secret value in agent config/instructions",
                    rel, i, line,
                    "Remove it, rotate the secret, reference env vars only."))
            for pat, sev, title in DANGER_FLAGS:
                if re.search(pat, line, re.I):
                    findings.append(finding(
                        "DANGEROUS_AGENT_FLAG", sev.title(), title,
                        rel, i, line,
                        "Turn it off; require human approval for commands, "
                        "file writes outside the workspace, and network."))

    # 3. MCP servers: unpinned npx / broad filesystem / shell access
    mcp = [r for r in MCP_FILES if r in files]
    controls["mcp_config"] = bool(mcp)
    for rel in mcp:
        text = read_text(files[rel])
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r'"npx"', line) and "-y" in text:
                findings.append(finding(
                    "MCP_UNPINNED_SERVER", "High",
                    "MCP server auto-installed via npx -y (unpinned code "
                    "runs with your credentials)", rel, i, line,
                    "Pin an exact server version; review its source; "
                    "prefer allow-listed servers only."))
                break
        if re.search(r"server-filesystem|filesystem", text) and \
                re.search(r'"/"|"~"|"\."|"\*"', text):
            findings.append(finding(
                "MCP_BROAD_FILESYSTEM", "High",
                "MCP filesystem server granted broad path access",
                rel, 1, "filesystem server with root/home/wildcard path",
                "Scope it to the project folder only."))
        if re.search(r"shell|terminal|exec", text, re.I):
            findings.append(finding(
                "MCP_SHELL_ACCESS", "Medium",
                "MCP config grants shell/terminal access to an agent",
                rel, 1, "shell/terminal MCP server present",
                "Keep shell MCP off by default; enable per-task with "
                "human approval."))

    # 4. CODEOWNERS coverage of sensitive paths
    co_rel = next((r for r in (".github/CODEOWNERS", "CODEOWNERS",
                                "docs/CODEOWNERS") if r in files), None)
    controls["codeowners"] = bool(co_rel)
    if not co_rel:
        findings.append(finding(
            "NO_CODEOWNERS", "High",
            "No CODEOWNERS - agent PRs can touch workflows/auth/payment "
            "with no required owner review",
            "(repo)", 1, "CODEOWNERS missing",
            "Add .github/CODEOWNERS covering .github/workflows/, auth, "
            "payment, infra; enable 'Require review from Code Owners' "
            "in branch protection."))
    else:
        co = read_text(files[co_rel])
        covered = [p for p in SENSITIVE_PATHS if p.rstrip("/") in co]
        controls["codeowners_sensitive_covered"] = covered
        if ".github" not in co:
            findings.append(finding(
                "CODEOWNERS_WORKFLOWS_UNCOVERED", "High",
                "CODEOWNERS does not cover .github/workflows - an agent "
                "could change CI/permissions unreviewed",
                co_rel, 1, "no .github entry in CODEOWNERS",
                "Add: .github/workflows/ @your-team  (and auth/payment/"
                "infra paths)."))

    # 5. PR template with AI disclosure + test plan
    pr_rel = next((r for r in files
                   if "pull_request_template" in r.lower()), None)
    controls["pr_template"] = bool(pr_rel)
    if not pr_rel:
        findings.append(finding(
            "NO_PR_TEMPLATE", "Medium",
            "No PR template - no AI-disclosure or test-plan gate for "
            "agent PRs", "(repo)", 1, "pull_request_template missing",
            "Add .github/pull_request_template.md with AI-generated "
            "checkbox, test plan, and risk section. --init creates one."))
    else:
        pr = read_text(files[pr_rel]).lower()
        if not re.search(r"ai[- ]?(generated|assisted|agent)|copilot|cursor|claude|codex", pr):
            findings.append(finding(
                "PR_TEMPLATE_NO_AI_DISCLOSURE", "Medium",
                "PR template has no AI-generated disclosure checkbox",
                pr_rel, 1, "no AI disclosure in PR template",
                "Add: '- [ ] AI-generated/assisted code - human reviewed' "
                "so reviewers know what to scrutinise."))
        if "test" not in pr:
            findings.append(finding(
                "PR_TEMPLATE_NO_TEST_PLAN", "Low",
                "PR template has no test-plan section", pr_rel, 1,
                "no test section", "Add a Test plan checklist."))

    # 6. Workflows: auto-merge / bot self-approval
    wf = [r for r in files if r.startswith(".github/workflows/")
          and r.endswith((".yml", ".yaml"))]
    controls["workflows"] = len(wf)
    for rel in wf:
        text = read_text(files[rel])
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"pr merge.*--auto|enablePullRequestAutoMerge|"
                         r"uses:.*auto-?merge|auto-merge-action",
                         line, re.I):
                sev = "Critical" if re.search(
                    r"dependabot|renovate|bot|agent|copilot", text, re.I) \
                    else "High"
                findings.append(finding(
                    "AUTO_MERGE_ENABLED", sev,
                    "Workflow auto-merges PRs (agent/bot code can land "
                    "without human review)", rel, i, line,
                    "Require human approval + CODEOWNERS review before "
                    "merge; auto-merge only after both, never for "
                    "workflows/auth/payment paths."))
            if re.search(r"gh pr review.*--approve|createReview.*APPROVE|"
                         r"approve.*pull.?request", line, re.I) and \
                    re.search(r"bot|agent|github-actions", text, re.I):
                findings.append(finding(
                    "BOT_SELF_APPROVAL", "Critical",
                    "Bot/agent approves PRs - approval gate is fake",
                    rel, i, line,
                    "Remove bot approval; approvals must come from a "
                    "human who did not author the change."))

    # 7. Dependabot/Renovate auto-merge posture is covered above;
    #    flag dependabot with no grouping/review hints as info-level only.
    # 8. .gitignore hygiene for secrets
    gi = read_text(files[".gitignore"]) if ".gitignore" in files else ""
    controls["gitignore_env"] = ".env" in gi
    if ".env" not in gi:
        findings.append(finding(
            "GITIGNORE_NO_ENV", "High",
            ".gitignore does not cover .env - an agent can commit secrets",
            ".gitignore", 1, ".env not ignored",
            "Add .env, .env.*, *.pem, credentials* to .gitignore "
            "(keep .env.example)."))

    # 9. SECURITY.md
    controls["security_md"] = any(r.lower().endswith("security.md")
                                  for r in files)
    if not controls["security_md"]:
        findings.append(finding(
            "NO_SECURITY_MD", "Low",
            "No SECURITY.md - no reporting/escalation path when an agent "
            "leaks or breaks something", "(repo)", 1, "SECURITY.md missing",
            "Add SECURITY.md with a private reporting contact."))

    sev_w = {"Critical": 25, "High": 12, "Medium": 5, "Low": 2}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 60 else "D" if score >= 40 else "F")
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9),
                                 f["file"], f["line"]))
    return {"tool": "MergeGuard AI - Agent Governance Gatekeeper",
            "version": "0.1.0", "score": score, "grade": grade,
            "files": len(files), "agents_detected": agents,
            "controls": controls, "findings": findings,
            "verify_in_github_settings": [
                "Branch protection / ruleset on main: require PR + "
                "1 human approval + Code Owners review",
                "Dismiss stale approvals when new commits are pushed "
                "(agent pushes after approval)",
                "Restrict who can push / bypass rulesets - no bot bypass",
                "Copilot/agent seat + content-exclusion settings"]}


STARTER_AGENTS = """# AGENTS.md - rules for AI coding agents in this repo

- Scope: only change files the task requires. Ask before touching
  .github/workflows/, auth, payment, infra, or migrations.
- Secrets: never read, print, or commit secrets, credentials, API keys,
  or .env files. Use environment variable names only.
- Tests: run the test suite before opening a PR; paste results in the PR.
- Review: never merge your own PR and never approve a PR. A human
  reviews and merges every change.
- Deploy: never deploy, release, or change production settings.
- Disclosure: mark AI-generated code in the PR template checkbox.
"""

STARTER_PR = """## What changed

## AI disclosure
- [ ] AI-generated / AI-assisted code (Copilot/Cursor/Claude/Codex/other)
- [ ] A human reviewed every line of the AI output

## Test plan
- [ ] Tests run locally / in CI - results:
- [ ] Risky areas touched (workflows/auth/payment/infra): none / listed

## Risk & rollback
"""

STARTER_POLICY = """# .mergeguard/agent-policy.yml - AI-agent governance policy (starter)
# Enforce in CI: python3 agent_guard.py . --fail-on medium
agents:
  allowed: [copilot, cursor, claude-code, codex, dependabot]
  human_review_required: true
  self_merge: never
  self_approve: never
  deploy: never
protected_paths: [.github/workflows/, auth/, payment/, infra/]
mcp:
  allow_listed_servers_only: true
  shell_access: approval-required
secrets: env-vars-only-never-commit
"""


def init(root):
    made, skipped = [], []
    targets = {"AGENTS.md": STARTER_AGENTS,
               ".github/pull_request_template.md": STARTER_PR,
               ".mergeguard/agent-policy.yml": STARTER_POLICY}
    for rel, content in targets.items():
        fp = os.path.join(root, rel)
        if os.path.exists(fp):
            skipped.append(rel)
            continue
        os.makedirs(os.path.dirname(fp) or root, exist_ok=True)
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(content)
        made.append(rel)
    return made, skipped


def render_md(r):
    lines = ["# MergeGuard AI - Agent Governance Report", "",
             "**Score %d/100 (Grade %s)** - Files: %d - Findings: %d"
             % (r["score"], r["grade"], r["files"], len(r["findings"])),
             "", "Agents detected: %s"
             % (", ".join(r["agents_detected"]) or "none configured"), ""]
    for f in r["findings"]:
        lines += ["## [%s] %s" % (f["severity"], f["title"]),
                  "- Where: `%s:%d`" % (f["file"], f["line"]),
                  "- Evidence: `%s`" % f["code"],
                  "- Fix: %s" % f["fix"], ""]
    lines += ["## Verify in GitHub Settings (not visible in repo)", ""]
    lines += ["- [ ] " + s for s in r["verify_in_github_settings"]]
    lines += ["", "_Static pattern check only. Not a penetration test or "
              "compliance certification. Keep this report private._"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--md", metavar="FILE")
    ap.add_argument("--fail-on", default="high",
                    choices=["critical", "high", "medium", "low"])
    ap.add_argument("--init", action="store_true",
                    help="write starter AGENTS.md, PR template, policy")
    args = ap.parse_args(argv)

    if args.init:
        if not os.path.isdir(args.path):
            print("ERROR: --init needs an existing folder: %s" % args.path)
            return 2
        made, skipped = init(args.path)
        for m in made:
            print("created: %s" % m)
        for s in skipped:
            print("kept existing (not overwritten): %s" % s)

    r = scan(args.path)
    if r is None:
        print("ERROR: path not found: %s" % args.path)
        return 2
    if r.get("error"):
        print("ERROR: no scannable files at %s - wrong path? "
              "Refusing to report a false-clean 100/100." % args.path)
        return 2
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(render_md(r))
    if args.json:
        print(json.dumps(r, indent=2))
    else:
        print("MergeGuard Agent Governance - Score %d/100 (Grade %s)  "
              "Files: %d  Findings: %d"
              % (r["score"], r["grade"], r["files"], len(r["findings"])))
        print("Agents detected: %s"
              % (", ".join(r["agents_detected"]) or "none configured"))
        for f in r["findings"]:
            print("[%s] %s  %s:%d" % (f["severity"], f["title"],
                                      f["file"], f["line"]))
            print("  Fix: %s" % f["fix"])
        print("Verify in GitHub Settings: branch protection, Code Owners "
              "review, dismiss stale approvals, no bot bypass.")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sev = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    bad = any(sev.get(f["severity"], 9) <= order[args.fail_on]
              for f in r["findings"])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
