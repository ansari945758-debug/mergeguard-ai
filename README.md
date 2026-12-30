# MergeGuard AI

**Catch security flaws in AI-generated code before merge.**

MergeGuard AI is a free, local-first scanner for the mistakes AI coding assistants keep shipping: hard-coded secrets, unsafe `eval`, string-built SQL, weak crypto, disabled TLS verification, and more. Scan in the browser, run it locally, or gate every pull request in CI — no signup, no API key, and no code leaves your machine.

- **Live scanner:** https://ansari945758-debug.github.io/mergeguard-ai/
- **Download:** [`mergeguard-ai.zip`](mergeguard-ai.zip) in this repository
- **Private by design:** 100% local scanning, zero dependencies

## Why MergeGuard?

AI writes code that looks right and ships fast — and that is exactly how a committed API key, a SQL-injection sink, or `verify=False` reaches production. MergeGuard checks the patterns reviewers miss under time pressure, in seconds, before merge.

## What it catches

Six check families, 18+ patterns, across JavaScript, TypeScript, Python, Go, Java, Ruby, PHP, and more:

| Check | Examples |
| --- | --- |
| Secrets and credentials | Hard-coded API keys, passwords, private keys |
| Injection | SQL/command injection, unsafe `eval` |
| Crypto and TLS | Weak hashing, insecure random, disabled TLS verification |
| XSS and unsafe HTML | `innerHTML`, unsafe rendering |
| Auth and access | Weak or missing authentication checks |
| Risky defaults | Debug mode, permissive CORS, unsafe deserialization |

Findings are graded **critical / high / medium / low / info**, each with file, line, the offending snippet, why it matters, and a concrete fix.

## How to Use

### Option 1 — Scan in your browser (fastest, no install)

1. Open https://ansari945758-debug.github.io/mergeguard-ai/
2. Paste code, or upload up to 20 files / 5 MB (`.js .ts .jsx .tsx .py .go .java .rb .php .html .json .yaml .env` and more).
3. Click **Scan my code**.
4. Review findings by severity, apply the suggested fix, and re-scan until clean.

Nothing is uploaded — scanning runs entirely in your browser.

### Option 2 — Download the scanner zip and run locally

1. Download [`mergeguard-ai.zip`](mergeguard-ai.zip) from this repository.
2. Extract it:

   ```bash
   unzip mergeguard-ai.zip
   cd mergeguard-ai
   ```

3. Scan a file or a whole project (Python 3 standard library only — nothing to install):

   ```bash
   python3 scan.py path/to/your-project
   python3 scan.py src/app.py
   ```

4. Machine-readable output for tooling:

   ```bash
   python3 scan.py . --json
   python3 scan.py . --sarif > mergeguard.sarif
   ```

**Exit codes:** `0` = clean, `1` = findings at or above the threshold, `2` = usage error. Use `--strict` or `--fail-on info` to fail on lower severities.

### Option 3 — Gate pull requests with GitHub Actions

Add MergeGuard to CI so risky AI-generated code cannot merge unreviewed. A ready workflow lives in [`.github/workflows`](.github/workflows); the scanner step is:

```yaml
- name: MergeGuard scan
  run: python3 scan.py . --sarif > mergeguard.sarif
```

Upload the SARIF file to GitHub code scanning to see findings inline on the pull request.

## Adopting on an existing codebase

1. **Baseline known findings** so only new issues fail the build:

   ```bash
   python3 scan.py . --baseline
   ```

   This writes `.mergeguard-baseline.json`; commit it and future runs report only regressions.

2. **Suppress a false positive** on a single line:

   ```js
   const demo = "test-key"; // mergeguard-ignore: MG001
   ```

   ```python
   demo = "test-key"  # mergeguard-ignore: MG001
   ```

3. **Tighten gradually:** start with the default threshold, then move to `--strict` once the baseline is clean.

## Pricing

| Plan | Price | Includes |
| --- | --- | --- |
| Free scanner | $0 forever | Browser scan, local CLI, GitHub Action, SARIF |
| Private repo audit | $49 one-time | Full private-repo review with prioritized fixes |
| Paid v2 bundle | $29 one-time | Team rollout, CI gating, support |

### Free basic vs Paid v2

- **Free basic ($0 forever):** Browser scan, local CLI, GitHub Action, and SARIF reports — start catching security flaws in AI-generated code before merge at no cost.
- **Paid v2 ($29 one-time):** The full 4-module bundle — (1) core scanner (MG001-MG005), (2) HTML/SARIF/JSON reports, (3) agent_guard.py, and (4) compliance_audit.py, plus the website email lead form.

**Buy Paid v2 — choose any store:**

- [Buy on Gumroad — $29](https://ansariverse6.gumroad.com/l/mergeguard-ai)
- [Buy on Ballwool — $29](https://ballwool.com/products/571205/mergeguard-ai-ai-code-security-scanner-for-python)
   - [Buy on Payhip - $29](https://payhip.com/b/nGPY4)
  

## FAQ

**Does my code leave my machine?** No. The browser scanner and `scan.py` both run locally with no network calls and no dependencies.

**Which languages are supported?** JavaScript, TypeScript, Python, Go, Java, Ruby, PHP, HTML, JSON, YAML, `.env`, and more.

**Is this a replacement for a full security audit?** No — MergeGuard is a fast pre-merge safety net for common AI-generated flaws. For a deep review, see the private audit above.

## Contributing and feedback

Found a false positive or a pattern MergeGuard should catch? Open an issue in this repository with a minimal code sample.

---

*MergeGuard AI — scan before you merge.*


## Module 3 — Agent Guard (`agent_guard.py`)

Audits AI-agent configuration before it ships: MCP server configs, agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `GEMINI.md`), and agent workflows. It flags prompt-injection instructions, dangerous shell commands (`curl | sh`, `rm -rf /`, force-push, `chmod 777`), over-broad tool permissions, auto-approve / sandbox-off settings, unpinned MCP packages, plain-HTTP or unknown MCP endpoints, secrets in config, and missing guardrails. Zero dependencies, 100% local.

```bash
python3 agent_guard.py .                 # scan current folder
python3 agent_guard.py ./my-project --json
python3 agent_guard.py . --fail-on high  # CI gate: exit 1 on high+
```

Exit code is `1` when a finding at or above `--fail-on` (default: `critical`) is present, `0` otherwise — drop it straight into CI.

## Module 4 — Compliance Audit (`compliance_audit.py`)

Builds an auditor-ready evidence pack from a repo's git history — no SaaS, no upload. It produces an AI-change audit trail (AI-generated vs human commits, AI-touch ratio, review coverage, direct-to-main and unreviewed merges, force-push/rewrite signals, secrets committed in history, risky churn) plus a repository-control matrix (SECURITY.md, CODEOWNERS, CI workflows, dependency manifests, lockfiles, LICENSE) mapped to SOC 2 CC6/CC7/CC8, ISO 27001:2022 Annex A, and NIST SSDF. Zero dependencies, 100% local; reads git history only.

```bash
python3 compliance_audit.py .                       # text report
python3 compliance_audit.py . --json                # machine-readable
python3 compliance_audit.py . --md audit.md --csv audit.csv
python3 compliance_audit.py . --days 90 --max-commits 1000 --fail-on high
```

Exit code is `1` when a finding at or above `--fail-on` (default: `high`) is present, `0` otherwise.
Support: ai10xbusiness@gmail.com


## Get Full Version

[![Get Full Version](https://img.shields.io/badge/Get%20Full%20Version-Ballwool-brightgreen?style=for-the-badge)](https://ballwool.com/products/571205?1p=1PAFB0C9)


## PR diff scan (only what the PR adds)

`scanner.py` can scan **only the added lines** of a pull-request diff.
Removed and context lines are ignored, so deleting a secret never fails
the build and pre-existing issues in untouched lines do not block the PR:

```bash
python3 scanner.py --diff origin/main...HEAD   # PR gate (fetch base first)
python3 scanner.py --staged                    # staged changes
python3 scanner.py --diff                      # working tree vs HEAD
python3 scanner.py --diff-file patch.diff      # saved unified diff ('-' = stdin)
python3 scanner.py --diff origin/main...HEAD --json
```

Findings carry the new-file line number. Exit `1` on critical/high added
lines, `0` clean, `2` on git/usage error (never a false-clean). Untracked
files are not in a git diff — `git add` them or scan the folder.
Pattern check only: a clean diff is not a guarantee; review manually and
rotate any exposed secret immediately.

GitHub Actions PR gate:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- name: MergeGuard diff scan
  run: python3 scanner.py --diff origin/${{ github.base_ref }}...HEAD
```
