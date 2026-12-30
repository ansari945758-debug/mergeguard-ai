"""MergeGuard diff-mode tests. Run: python3 test_scanner_diff.py
Fake secrets are built dynamically; no real-looking secret is stored.
"""
import os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner import scan, scan_diff_text, scan_line

FAKE = "sk-" + "A" * 32
FAKE_AWS = "AKIA" + "B" * 16
HERE = os.path.dirname(os.path.abspath(__file__))

def diff(body, path="app.py"):
    return ("diff --git a/{p} b/{p}\n--- a/{p}\n+++ b/{p}\n".format(p=path)
            + body)

def check(name, cond):
    print(("PASS" if cond else "FAIL"), name)
    assert cond, name

# 1. Added secret caught, correct new-file line number
f, added, files = scan_diff_text(diff(
    "@@ -1,2 +1,3 @@\n import os\n+key = \"{}\"\n print(1)\n".format(FAKE)))
check("added secret caught", len(f) == 1 and f[0]["rule"] == "MG001")
check("line number is new-file line 2", f[0]["line"] == 2 and f[0]["file"] == "app.py")
check("added/files counted", added == 1 and files == 1)

# 2. Removed secret ignored (deleting a secret must not fail)
f, added, _ = scan_diff_text(diff(
    "@@ -1,2 +1,1 @@\n-key = \"{}\"\n print(1)\n".format(FAKE)))
check("removed secret ignored", f == [] and added == 0)

# 3. Context-line secret ignored (pre-existing, not added by this PR)
f, _, _ = scan_diff_text(diff(
    "@@ -1,2 +1,2 @@\n key = \"{}\"\n-print(1)\n+print(2)\n".format(FAKE)))
check("context secret ignored", f == [])

# 4. Clean diff passes
f, added, _ = scan_diff_text(diff(
    "@@ -1 +1,2 @@\n print(1)\n+key = os.environ[\"API_KEY\"]\n"))
check("clean diff pass (env var)", f == [] and added == 1)

# 5. Empty diff = clean, zero added
check("empty diff", scan_diff_text("") == ([], 0, 0))

# 6. Deleted file ignored entirely
f, added, files = scan_diff_text(
    "diff --git a/old.py b/old.py\ndeleted file mode 100644\n"
    "--- a/old.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-key = \"{}\"\n".format(FAKE))
check("deleted file ignored", f == [] and added == 0)

# 7. New file + multi-hunk line numbers
f, added, _ = scan_diff_text(
    "diff --git a/new.py b/new.py\nnew file mode 100644\n"
    "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,2 @@\n+import os\n"
    "+aws = \"{}\"\n".format(FAKE_AWS)
    + diff("@@ -10,1 +10,2 @@\n x = 1\n+password = \"hunter2-hunter2\"\n", "b.py"))
check("new file + second file caught", len(f) == 2)
check("multi-hunk line numbers", f[0]["line"] == 2 and f[1]["line"] == 11)

# 8. Placeholder / ignore suppression on added lines
f, _, _ = scan_diff_text(diff(
    "@@ -1 +1,3 @@\n x=1\n+api_key = \"your-api-key-here\"\n"
    "+token = \"{}\";  # mergeguard:ignore\n".format(FAKE)))
check("placeholder + ignore suppressed", f == [])

# 9. Secret in non-code file (.env / yaml) added line caught
f, _, _ = scan_diff_text(diff("@@ -0,0 +1 @@\n+STRIPE={}\n".format(
    "sk_live_" + "C" * 24), ".env"))
check(".env added secret caught", len(f) == 1)

# 10. File-scan regression (existing behaviour unchanged)
check("scan_line env clean", scan_line('api_key = os.environ["K"]') == [])
check("scan_line secret", scan_line('password = "hunter2-hunter2"')[0][0] == "MG001")
with tempfile.TemporaryDirectory() as td:
    p = os.path.join(td, "a.py")
    open(p, "w").write('key = "{}"\nprint(1)\n'.format(FAKE))
    hits = scan([p])
    check("file scan regression", len(hits) == 1 and hits[0]["line"] == 1)

# 11. Real git repo: PR range, staged, removed-secret commit
def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)

with tempfile.TemporaryDirectory() as td:
    run(["git", "init", "-q", "-b", "main"], td)
    run(["git", "config", "user.email", "t@t.t"], td)
    run(["git", "config", "user.name", "t"], td)
    open(os.path.join(td, "app.py"), "w").write("print(1)\n")
    run(["git", "add", "."], td); run(["git", "commit", "-qm", "base"], td)
    run(["git", "checkout", "-qb", "feature"], td)
    open(os.path.join(td, "app.py"), "w").write(
        'print(1)\nkey = "{}"\n'.format(FAKE))
    run(["git", "add", "."], td)
    r = run([sys.executable, os.path.join(HERE, "scanner.py"), "--staged"], td)
    check("git --staged catches + exit 1", r.returncode == 1 and "MG001" in r.stdout)
    run(["git", "commit", "-qm", "add key"], td)
    r = run([sys.executable, os.path.join(HERE, "scanner.py"),
             "--diff", "main...HEAD"], td)
    check("git PR range catches + exit 1", r.returncode == 1 and "app.py:2" in r.stdout)
    # remove the secret: diff vs feature must be clean
    open(os.path.join(td, "app.py"), "w").write("print(1)\n")
    run(["git", "add", "."], td); run(["git", "commit", "-qm", "remove"], td)
    r = run([sys.executable, os.path.join(HERE, "scanner.py"),
             "--diff", "HEAD~1...HEAD"], td)
    check("secret-removal diff clean + exit 0", r.returncode == 0)
    # bad range = error exit 2, never false-clean
    r = run([sys.executable, os.path.join(HERE, "scanner.py"),
             "--diff", "nope...HEAD"], td)
    check("bad range exit 2", r.returncode == 2)

print("ALL PASS: MergeGuard diff mode")
