# AI Vuln Scanner

[![CI](https://github.com/VulnDreamer/ai-vuln-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/VulnDreamer/ai-vuln-scanner/actions/workflows/ci.yml)

## Try it in 10 seconds

```bash
git clone https://github.com/VulnDreamer/ai-vuln-scanner.git
cd ai-vuln-scanner
python scanner.py examples/vulnerable_example.py   # 10 findings, 9 High
python scanner.py examples/clean_example.py        # 0 findings
python scanner.py examples/taint_example.py        # 4 findings (taint-only flows)
```

A small Python CLI code vulnerability scanner. Give it a Python file or
directory and it reports likely vulnerabilities with a line number,
severity, explanation, and a suggested fix.

v4 combines heuristic / static rules with AST taint tracking
(source-to-sink data-flow analysis, see "AST taint tracking"
below): fast, explainable, and it needs **no API key** by default.
A local, no-network triage step cuts false positives, an optional
OpenAI-compatible LLM triage can be enabled (see "LLM triage"
below), and SARIF output, a severity filter, ignore files, and a
CI workflow are included (see below).

## What v4 detects

| Type | Severity | Example |
| --- | --- | --- |
| SQL Injection (CWE-89) | High | `cursor.execute(f"SELECT ... '{username}'")` |
| Cross-Site Scripting, XSS (CWE-79) | Medium | `return f"<h1>{name}</h1>"` without escaping |
| Command Injection (CWE-78) | High | `os.system(f"ping {host}")` |
| Path Traversal (CWE-22) | High | `open(user_path)` / `open(os.path.join("data", name))` |
| Server-Side Request Forgery, SSRF (CWE-918) | High | `requests.get(url)` with a user-controlled URL |
| Hardcoded Secret (CWE-798) | Medium/High | `API_KEY = "sk-live-..."` |
| Insecure Deserialization (CWE-502) | High | `pickle.loads(data)` / `yaml.load(data)` |
| Code Injection (CWE-94) | High | `eval(request.args.get("expr"))` (new in v4) |

Notes:

- Function parameters are treated as user-controlled input.
  That is intentionally conservative for a learning scanner; the
  triage step below reduces false positives.
- Safe patterns are not flagged: parameterised queries
  (`execute("... %s ...", (value,))`), `html.escape()` output,
  `subprocess.run([...], shell=False)`, `shlex.quote()`,
  `int()` / `float()` casts, `os.path.basename()`,
  `urllib.parse.quote()`, constant URLs, secrets from
  `os.environ`, `json.loads()`, and `yaml.safe_load()`.

## AST taint tracking

On by default for every `.py` file (`--ast` / `--taint`;
`--no-ast` / `--no-taint` restores v3 rules-only behaviour).
The taint analysis (`src/ai_vuln_scanner/taint.py`) tracks user
input from **sources** — function parameters, `input()`,
`sys.argv`, `os.environ` / `os.getenv()`, and `request.*`
attributes — through assignments, concatenation, f-strings,
`%` formatting, `.format()`, containers, and simple intra-file
helper-function returns, to **sinks**: SQL `execute` /
`executemany`, `os.system` / `subprocess` shell commands,
`open()` / `Path()` paths, `requests` / `urllib` URLs,
`eval` / `exec`, `pickle` / `yaml.load`, and HTML responses.

- Findings traced this way carry a `taint_path`, e.g.
  `param username -> query -> cursor.execute`, in the text, JSON
  and SARIF reports. A taint finding and a rule finding for the
  same type and line are merged into one, upgraded with the path.
- **Sanitisers** clear taint for the relevant sink:
  parameterised-query placeholders, `shlex.quote()` (command),
  `html.escape()` (XSS), `int()` / `float()` casts (all sinks),
  `os.path.basename()` (path), `urllib.parse.quote()` (SSRF).
  A sink the analysis proves sanitised — or whose variable was
  reassigned to a constant — also suppresses the matching
  flow-insensitive rule finding, so sanitised code stays clean
  even with `--no-llm`.
- **Guards** — allow-list membership/equality, `".." in x`
  checks, trusted-prefix `startswith(...)`, and
  `Path.resolve()` / `is_relative_to(...)` containment — clear
  taint on the branch where the check proves the value safe,
  including the early-exit form (`if bad: raise`). Dropping the
  corresponding rule finding remains local triage's job, so
  `--no-llm` still shows guarded code, as in v3.
- Files that do not parse fall back to a conservative line-based
  regex scan for obvious sink + interpolation combinations
  instead of being skipped (v3 skipped them; `--no-ast` keeps
  that behaviour).

`examples/taint_example.py` demonstrates the difference: 4
findings by default (helper-return SQL, `sys.argv` command,
`os.getenv` path, `request` eval), versus 2 with `--no-ast` —
both false positives on sanitised `int()` / `shlex.quote()` code,
while the four real flows are missed.

Limitations: intra-file only (no cross-module summaries),
may-analysis at branches and loops, and unknown function calls
propagate taint from their arguments.

## LLM triage

Default (no flag, no key needed): **local triage**. It re-reads the
source around a finding and drops it only when it can see an explicit
guard in the same function — e.g. `if ".." in filename: raise` for
Path Traversal, or an allow-list `startswith("https://...")` check for
SSRF. It also downgrades SSRF to Medium when only the URL path (not
the host) is user-controlled. Anything it cannot prove safe is kept,
and a changed finding carries a `triage_note` in the JSON report.

Optional LLM triage, stdlib only, no new dependencies:

```bash
export AI_VULN_SCANNER_LLM_API_KEY="..."   # or OPENAI_API_KEY
export AI_VULN_SCANNER_LLM_MODEL="gpt-4o-mini"          # optional
export AI_VULN_SCANNER_LLM_BASE_URL="https://api.openai.com/v1"  # optional
python scanner.py examples/ --llm
# or: AI_VULN_SCANNER_LLM=1 python scanner.py examples/
```

With `--llm` and no key set, the scanner falls back silently to
local triage and never fails the scan. `--no-llm` disables all
triage and shows raw heuristic findings (16 findings on `examples/`,
vs 14 with the default local triage, because the two guarded safe
cases in `clean_example.py` are then flagged).

Keys are read only from environment variables. Never commit a key;
there is no `.env` support and no key is written to any report.

## Install

Python 3.10+ only, no third-party dependencies.

```bash
git clone https://github.com/VulnDreamer/ai-vuln-scanner.git
cd ai-vuln-scanner
# no pip install needed
```

## Run

```bash
# Scan one file (text report)
python scanner.py examples/vulnerable_example.py

# Scan a directory, JSON output
python scanner.py examples/ --json

# Write the report to a file
python scanner.py examples/ --json --output report.json

# Enable LLM triage (optional, needs an API key in env)
python scanner.py examples/ --llm

# SARIF output for GitHub code scanning (see "SARIF output" below)
python scanner.py examples/ --format sarif --output results.sarif
# or: python scanner.py examples/ --sarif --output results.sarif

# Only High findings (also: --severity High)
python scanner.py examples/ --min-severity High

# Silence known findings with an ignore file
python scanner.py examples/ --ignore-file .ai-vuln-scanner-ignore

# v3 rules only, no AST taint tracking
python scanner.py examples/ --no-ast
```

Exit code is `1` when findings remain after filtering, `0` when
clean — so CI can fail the build on new findings.

## Example output

```
AI Vuln Scanner — report
Files scanned: 1  |  Findings: 10  (High: 9, Medium: 1, Low: 0)

[1] High — SQL Injection — examples/vulnerable_example.py:27
    SQL Injection (CWE-89)
    Why: A SQL query is built from user-controlled input instead of
    using a parameterised query. ... (taint: param username -> query
    -> cursor.execute)
    Fix: Use a parameterised query, e.g. cursor.execute(
    "SELECT * FROM users WHERE name = %s", (username,)) ...
    Taint: param username -> query -> cursor.execute
```

JSON output has the same fields under `findings[]`:
`file`, `line`, `column`, `type`, `severity`, `title`,
`explanation`, `fix`, `code`, plus a `summary`, a `triage_note`
when triage changed a finding, and a `taint_path` when the taint
analysis traced the flow. The summary also carries
`ignored_count` — how many findings an ignore file dropped.

## SARIF output

```bash
python scanner.py examples/ --format sarif --output results.sarif
```

This writes a SARIF 2.1.0 document (`$schema`
https://json.schemastore.org/sarif-2.1.0.json): one rule per
vulnerability type (`AI-VULN-001` … `AI-VULN-008`, with the CWE in
`properties.cwe`), and one result per finding with `ruleId`,
`level` (`High` → `error`, `Medium` → `warning`, `Low` → `note`),
a message (explanation + fix), and a location
(`artifactLocation.uri` relative to the working directory,
`region.startLine` / `startColumn`). It is the format GitHub code
scanning and other SARIF consumers expect, so it can be uploaded
directly — see "CI" below.

## Severity filter

```bash
python scanner.py examples/ --min-severity High    # only High findings
python scanner.py examples/ --min-severity Medium  # High + Medium
```

`--severity` is an alias for `--min-severity`. The summary counts
and the exit code follow the filtered results: exit `1` only when
findings at or above the threshold remain.

## Ignore file

To silence a known finding (a false positive you have reviewed, or
a deliberate exception), add a rule to an ignore file. One rule
per line, format `file:line:type`, any field may be `*`:

```
# .ai-vuln-scanner-ignore
examples/vulnerable_example.py:66:Hardcoded Secret
*:*:Hardcoded Secret
legacy.py:*:*
*:*:*Injection
```

`#` starts a comment, blank lines are ignored, and malformed
lines are skipped. The file field matches the scanned path, its
basename, or a path suffix. The type field supports `fnmatch`
wildcards (e.g. `*Injection`).

The scanner auto-loads `.ai-vuln-scanner-ignore` from the working
directory or the scanned directory when one exists (see
`.ai-vuln-scanner-ignore.example` for a template). Pass an explicit
file with `--ignore-file PATH`, or disable auto-loading with
`--no-ignore-file`. Ignored findings are dropped before the report
is built and counted in the summary as `ignored_count`.

## CI

`.github/workflows/ci.yml` runs on every push and pull request to
`main`, on Python 3.10 and 3.12. It runs the tests, scans the clean
example (which must pass), scans `examples/` into `results.sarif`,
uploads the SARIF as a build artifact, and uploads it to GitHub
code scanning with `github/codeql-action/upload-sarif@v4`.

The upload step needs the `security-events: write` permission,
which the workflow already requests. If the upload fails with a
permissions error, enable code scanning uploads in the repository
Settings: **Settings > Code security > Code scanning**.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Project layout

```
scanner.py                    # CLI entry point
skills/ai-vuln-scanner/
  SKILL.md                    # Agent Skill for AI assistants
.github/workflows/ci.yml      # tests + scan + SARIF upload on push/PR
.ai-vuln-scanner-ignore.example  # ignore-file template (copy to .ai-vuln-scanner-ignore)
src/ai_vuln_scanner/
  scanner.py                  # parse + scan files / directories, merge + triage
  rules.py                    # heuristic detectors (7 types)
  taint.py                    # v4 AST taint tracking (sources/sinks/sanitisers)
  report.py                   # text + JSON + SARIF report rendering
  filtering.py                # --min-severity and ignore-file support
  llm.py                      # LocalTriage (default), NullTriage, OpenAITriage
examples/
  vulnerable_example.py       # deliberately vulnerable (10 findings)
  clean_example.py            # safe patterns, should report nothing
  taint_example.py            # flows only taint tracking catches (4 findings)
tests/
  test_scanner.py             # unittest, stdlib only
```

## Version

- **v4 (0.4.0)** — AST taint tracking (`taint.py`, on by default,
  `--no-ast` for v3 behaviour): flow-sensitive source-to-sink
  analysis with sanitisers, guards, helper-function summaries,
  `taint_path` reporting, deduplication/suppression merging with
  the rules, a regex fallback for unparseable files, and a new
  Code Injection (CWE-94) type for `eval` / `exec` of user input.
  Example counts unchanged: vulnerable 10 (9 High), clean 0;
  `examples/` totals 14 with the new `taint_example.py`.
- **v3 (0.3.0)** — SARIF 2.1.0 output (`--format sarif` /
  `--sarif`), `--min-severity` / `--severity` filtering, ignore
  files (`.ai-vuln-scanner-ignore`, `--ignore-file`), and a CI
  workflow (Python 3.10 + 3.12, tests, SARIF artifact + code
  scanning upload).
- **v2 (0.2.0)** — LLM triage (local default, optional OpenAI-compatible),
  plus Path Traversal, SSRF, Hardcoded Secret and Insecure
  Deserialization rules. 10 findings on the vulnerable example
  (was 4 in v1), 0 on the clean example.
- **v1 (0.1.0)** — SQL Injection, XSS, Command Injection only.

## Use as an AI skill

AI assistants (Muse, Codex, and other Agent Skills–compatible
tools) can use this scanner directly via
[`skills/ai-vuln-scanner/SKILL.md`](skills/ai-vuln-scanner/SKILL.md).
Copy or symlink that folder into your agent's skills directory, or
point the agent at this repository. The skill covers when to scan,
the exact commands, exit codes and SARIF output, how to interpret
findings, and the safety boundaries (only scan code you own or are
authorised to test; findings are heuristic; redact secrets).

## Roadmap

- More languages and more rules (e.g. more SSRF / secret patterns)
- Cross-module taint tracking (summaries across files)
- GitHub Action and pre-commit hook so other repos can run it in CI

## Contributors

- KeyStone / Kidani (VulnDreamer) — project owner, direction and security review
- Muse — AI assistant, built v1 scanner, rules, reports, tests and skill

## License

MIT — see `LICENSE`. Only scan code you own or are authorised to test.
