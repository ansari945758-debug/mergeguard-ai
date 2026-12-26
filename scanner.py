"""MergeGuard AI scanner: hard-coded secret detection (MG001).

Usage: python3 scanner.py [path ...] [--json]
Exit 1 on critical/high findings, 0 when clean.
Suppress a reviewed line with: # mergeguard:ignore
"""
import argparse, json, os, re, sys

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
]
ASSIGN = re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key)"
                    r"\s*[:=]\s*['\"]([^'\"]{8,})['\"]")
OTHER_RULES = [
    ("MG002", "critical", "eval/exec on dynamic input", re.compile(r"\b(?:eval|exec)\s*\(")),
    ("MG004", "high", "TLS verification disabled", re.compile(r"verify\s*=\s*False")),
    ("MG005", "high", "shell=True command execution", re.compile(r"shell\s*=\s*True")),
]

def scan_line(line):
    if "mergeguard:ignore" in line:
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

def main(argv=None):
    parser = argparse.ArgumentParser(description="MergeGuard AI scanner")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    findings = scan(args.paths)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print("{file}:{line}: [{rule}] {severity}: {message}".format(**f))
        print("MergeGuard: {} finding(s)".format(len(findings)))
    return 1 if any(f["severity"] in ("critical", "high") for f in findings) else 0

if __name__ == "__main__":
    sys.exit(main())
