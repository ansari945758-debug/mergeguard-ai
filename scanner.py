"""MergeGuard AI scanner: hard-coded secret detection (MG001).

Usage:
  python3 scanner.py [path ...] [--json]       # scan files/folders
  python3 scanner.py --diff [RANGE] [--json]   # scan ADDED lines of a git diff
  python3 scanner.py --staged [--json]         # scan staged added lines
  python3 scanner.py --diff-file patch.diff    # scan unified-diff file ('-'=stdin)
PR gate: python3 scanner.py --diff origin/main...HEAD
  Only lines the PR adds are scanned; removed/context lines are ignored,
  so deleting a secret never fails the build.
Exit 1 on critical/high findings, 0 when clean, 2 on usage/git error.
Suppress a reviewed line with: # mergeguard:ignore
"""
import argparse, json, os, re, subprocess, sys

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".pyc"}
PLACEHOLDERS = ("example", "changeme", "your-", "your_", "xxxx",
                "placeholder", "test-key", "dummy", "redacted")
KEY_PATTERNS = [
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b")),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b")),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]
ASSIGN = re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key)"
                    r"\s*[:=]\s*['\"]([^'\"]{8,})['\"]")
OTHER_RULES = [
    ("MG002", "critical", "eval/exec on dynamic input", re.compile(r"\b(?:eval|exec)\s*\(")),
    ("MG004", "high", "TLS verification disabled", re.compile(r"verify\s*=\s*False")),
    ("MG005", "high", "shell=True command execution", re.compile(r"shell\s*=\s*True")),
]

def scan_line(line):
    if "mergeguard:ignore" in line or "mergeguard-ignore" in line:
        return []
    for label, pattern in KEY_PATTERNS:
        if pattern.search(line):
            return [("MG001", "critical", "Hard-coded secret: " + label +
                     ". Move it to an environment variable and rotate it.")]
    match = ASSIGN.search(line)
    hits = []
    if match and not any(p in match.group(1).lower() for p in PLACEHOLDERS):
        hits.append(("MG001", "critical", "Hard-coded secret assigned in source. "
                     "Move it to an environment variable and rotate it."))
    for rule, severity, label, pattern in OTHER_RULES:
        if pattern.search(line):
            hits.append((rule, severity, label))
    return hits

def iter_files(paths):
    for path in paths:
        if os.path.isfile(path):
            yield path
        elif os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in sorted(files):
                    if os.path.splitext(name)[1].lower() not in SKIP_EXT:
                        yield os.path.join(root, name)

def scan(paths):
    findings = []
    for path in iter_files(paths):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            for rule, severity, message in scan_line(line):
                findings.append({"rule": rule, "severity": severity, "file": path,
                                 "line": number, "message": message})
    return findings

# --- PR diff mode -----------------------------------------------------------
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

def scan_diff_text(diff_text):
    """Scan only ADDED (+) lines of a unified diff.

    Removed (-) and context lines are never scanned. Line numbers are
    new-file line numbers. Deleted files and binary diffs are skipped.
    Returns (findings, added_lines, files_changed).
    """
    findings, added, files = [], 0, set()
    current, new_line = None, None
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:].strip().split("\t")[0]
            if target == "/dev/null":
                current = None
            else:
                current = target[2:] if target.startswith(("a/", "b/")) else target
                files.add(current)
            new_line = None
            continue
        if raw.startswith(("--- ", "diff --git ", "index ", "Binary files",
                           "GIT binary patch", "rename ", "similarity ",
                           "new file", "deleted file", "old mode", "new mode")):
            continue
        m = _HUNK.match(raw)
        if m:
            new_line = int(m.group(1))
            continue
        if current is None or new_line is None:
            continue
        if raw.startswith("+"):
            added += 1
            if os.path.splitext(current)[1].lower() not in SKIP_EXT:
                for rule, severity, message in scan_line(raw[1:]):
                    findings.append({"rule": rule, "severity": severity,
                                     "file": current, "line": new_line,
                                     "message": message,
                                     "source": "diff-added-line"})
            new_line += 1
        elif raw.startswith("-") or raw.startswith("\\"):
            continue
        else:
            new_line += 1
    return findings, added, len(files)

def git_diff_text(range_spec=None, staged=False):
    cmd = ["git", "diff", "--unified=0", "--no-color"]
    if staged:
        cmd.append("--cached")
    elif range_spec:
        cmd.append(range_spec)
    else:
        cmd.append("HEAD")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("git diff failed: " +
                           (proc.stderr.strip() or "unknown error"))
    return proc.stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description="MergeGuard AI scanner")
    parser.add_argument("paths", nargs="*", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--diff", nargs="?", const="", default=None,
                        metavar="RANGE",
                        help="scan added lines of git diff (default vs HEAD; "
                             "PR: --diff origin/main...HEAD)")
    parser.add_argument("--staged", action="store_true",
                        help="scan added lines of staged changes")
    parser.add_argument("--diff-file", metavar="PATH",
                        help="scan added lines of unified-diff file ('-' stdin)")
    args = parser.parse_args(argv)
    modes = sum([args.diff is not None, bool(args.staged),
                 args.diff_file is not None])
    if modes > 1:
        parser.error("use only one of --diff, --staged, --diff-file")
    if modes and args.paths:
        parser.error("paths cannot be combined with diff mode")
    added = files_changed = None
    try:
        if args.diff_file:
            text = sys.stdin.read() if args.diff_file == "-" else open(
                args.diff_file, encoding="utf-8", errors="ignore").read()
            findings, added, files_changed = scan_diff_text(text)
        elif args.staged or args.diff is not None:
            findings, added, files_changed = scan_diff_text(
                git_diff_text(args.diff or None, staged=args.staged))
        else:
            findings = scan(args.paths or ["."])
    except (OSError, RuntimeError) as exc:
        print("MergeGuard ERROR: {}".format(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print("{file}:{line}: [{rule}] {severity}: {message}".format(**f))
        if added is not None:
            print("MergeGuard diff scan: {} added line(s) in {} file(s), "
                  "{} finding(s)".format(added, files_changed, len(findings)))
        else:
            print("MergeGuard: {} finding(s)".format(len(findings)))
    return 1 if any(f["severity"] in ("critical", "high")
                    for f in findings) else 0

if __name__ == "__main__":
    sys.exit(main())
