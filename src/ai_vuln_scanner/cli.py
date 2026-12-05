"""Command-line interface (also the ``ai-vuln-scanner`` console script).

Usage:
    ai-vuln-scanner <path> [<path> ...] [--json] [--output FILE]
    python scanner.py examples/vulnerable_example.py
    python scanner.py examples/ --json
    python scanner.py file1.py file2.py        # multiple paths (v5,
                                               # e.g. from pre-commit)
    python scanner.py examples/ --llm
    python scanner.py examples/ --format sarif --output results.sarif
    python scanner.py examples/ --min-severity High
    python scanner.py examples/ --ignore-file .ai-vuln-scanner-ignore
    python scanner.py examples/ --no-ast   # v3 rules only, no taint tracking

Each <path> can be a single .py file or a directory (scanned
recursively); several paths may be given and are scanned together
into one report (the same file given twice is scanned once).
No API key is needed by default: heuristic/static rules plus
AST taint tracking (source-to-sink flow analysis with sanitisers,
see taint.py) and a local, no-network triage (see llm.py).
--no-ast (alias --no-taint) disables taint tracking and restores
v3 rules-only behaviour; --ast / --taint is the default.

LLM triage is opt-in: --llm or AI_VULN_SCANNER_LLM=1 enables the
OpenAI-compatible triage, which reads its key only from the
environment (AI_VULN_SCANNER_LLM_API_KEY or OPENAI_API_KEY) and
falls back to local triage when no key is set. --no-llm disables
all triage and shows raw heuristic findings.

SARIF output (--format sarif / --sarif) produces a SARIF 2.1.0
document for GitHub code scanning and other SARIF consumers.

Exit code: 0 when no findings remain after filtering, 1 when
findings remain, 2 on a usage error (bad severity, missing path).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .filtering import (
    load_default_ignore_rules,
    load_ignore_rules,
    normalise_severity,
)
from .llm import resolve_triage
from .report import build_report, render_json, render_sarif_text, render_text
from .scanner import scan_path_with_counts


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ai-vuln-scanner",
        description="AI code vulnerability scanner (v5, heuristic rules + AST taint tracking + local/LLM triage)"
    )
    parser.add_argument("paths", nargs="+", metavar="path",
                        help="Python file(s) or directory/directories to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--sarif", action="store_true",
                        help="Output SARIF 2.1.0 instead of text")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default=None,
                        help="Output format (overrides --json / --sarif)")
    parser.add_argument("--output", help="Write the report to FILE instead of stdout")
    parser.add_argument("--min-severity", "--severity", dest="min_severity",
                        default=None, metavar="LEVEL",
                        help="Only report findings at or above this severity "
                        "(High, Medium, or Low)")
    parser.add_argument("--ignore-file", default=None, metavar="FILE",
                        help="Ignore file to load (default: auto-load "
                        ".ai-vuln-scanner-ignore from the working directory "
                        "or the scanned directory, if present)")
    parser.add_argument("--no-ignore-file", action="store_true",
                        help="Do not auto-load a .ai-vuln-scanner-ignore file")
    parser.add_argument("--llm", action="store_true",
                        help="Enable OpenAI-compatible LLM triage (needs API key in env; falls back to local triage without one)")
    parser.add_argument("--no-llm", action="store_true",
                        help="Disable all triage, show raw heuristic findings")
    parser.add_argument("--ast", "--taint", dest="use_ast",
                        action="store_true", default=True,
                        help="Enable AST taint tracking (default)")
    parser.add_argument("--no-ast", "--no-taint", dest="use_ast",
                        action="store_false",
                        help="Disable AST taint tracking, v3 rules only")
    parser.add_argument("--version", action="version",
                        version=f"ai-vuln-scanner {__version__}")
    args = parser.parse_args(argv)

    try:
        min_severity = normalise_severity(args.min_severity)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    triage = resolve_triage(use_llm=args.llm, no_llm=args.no_llm)

    # Ignore rules: an explicit --ignore-file wins; otherwise auto-load
    # a .ai-vuln-scanner-ignore from the cwd / scanned directory,
    # unless --no-ignore-file was given. With several paths the
    # auto-load runs per path, so each tree's ignore file applies.
    if args.ignore_file:
        fixed_ignore_rules = load_ignore_rules(args.ignore_file)
    elif args.no_ignore_file:
        fixed_ignore_rules = []
    else:
        fixed_ignore_rules = None  # auto-load per path below

    results = []
    ignored_count = 0
    seen_files = set()
    try:
        for target in args.paths:
            ignore_rules = (
                fixed_ignore_rules
                if fixed_ignore_rules is not None
                else load_default_ignore_rules(target)
            )
            path_results, path_ignored = scan_path_with_counts(
                target, triage=triage,
                min_severity=min_severity, ignore_rules=ignore_rules,
                use_ast=args.use_ast,
            )
            ignored_count += path_ignored
            for file_path, findings in path_results:
                # The same file reached via two arguments (or a
                # directory plus a file inside it) is scanned once.
                if file_path in seen_files:
                    continue
                seen_files.add(file_path)
                results.append((file_path, findings))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = build_report(results, version=__version__, ignored_count=ignored_count)
    fmt = args.format or ("json" if args.json else "sarif" if args.sarif else "text")
    if fmt == "json":
        text = render_json(report)
    elif fmt == "sarif":
        text = render_sarif_text(report)
    else:
        text = render_text(report)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text, end="" if text.endswith("\n") else "\n")

    # Exit 1 when findings remain after filtering, so CI can fail
    # the build on new findings.
    return 1 if report["summary"]["total_findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
