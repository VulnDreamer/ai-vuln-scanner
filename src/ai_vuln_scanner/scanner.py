"""Scanner engine: parse Python files, run rules + taint + triage.

v4 runs two analyses and merges them:

* the v1-v3 heuristic rules (``rules.py``) -- name-based,
  flow-insensitive, conservative;
* the AST taint analysis (``taint.py``, on by default) --
  flow-sensitive source-to-sink tracking with sanitisers, guards,
  and intra-file helper summaries.

Merging: a rule finding and a taint finding for the same
(type, line) become one finding, upgraded with the taint path.
A rule finding whose sink the taint analysis proved sanitised
(e.g. ``int()`` cast, ``shlex.quote``) or reassigned clean is
dropped. Guard-cleared sinks are not dropped here -- that remains
local triage's job, so ``--no-llm`` keeps showing them.

Unparseable files fall back to a conservative line-based regex
scan (taint analysis on) instead of being skipped as in v3.
Pass ``use_ast=False`` (CLI ``--no-ast``) for v3 behaviour:
rules only, unparseable files skipped.
"""

from __future__ import annotations

import ast
from pathlib import Path

from .filtering import apply_filters
from .llm import LocalTriage
from .rules import run_all_rules
from .taint import analyze_project, analyze_taint, regex_fallback_findings


def _apply_triage(findings, triage, source):
    """Run triage over findings. ``None`` from triage drops a finding."""
    if triage is None:
        triage = LocalTriage()
    kept = []
    for finding in findings:
        try:
            result = triage.triage(finding, source)
        except Exception:
            result = finding
        if result is not None:
            kept.append(result)
    return kept


def _merge_findings(rule_findings, taint_findings, cleared):
    """Merge rule + taint findings, deduplicated by (type, line)."""
    by_key = {}
    for finding in rule_findings:
        if (finding.vuln_type, finding.line) in cleared:
            continue  # taint analysis proved this sink sanitised
        by_key[(finding.vuln_type, finding.line)] = finding
    for finding in taint_findings:
        key = (finding.vuln_type, finding.line)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = finding
        elif finding.taint_path and (
                not existing.taint_path
                or len(finding.taint_path) > len(existing.taint_path)):
            # Confirm/upgrade with the most complete taint path
            # (a cross-file path beats the callee-only param path).
            if existing.taint_path:
                existing.explanation = existing.explanation.replace(
                    f" (taint: {existing.taint_path})", "")
            existing.taint_path = finding.taint_path
            existing.explanation += f" (taint: {finding.taint_path})"
    return sorted(by_key.values(), key=lambda f: (f.line, f.vuln_type))


def scan_source(source, filename="<string>", triage=None, use_ast=True,
                taint_result=None):
    """Scan one Python source string. Returns a list of Finding objects.

    ``triage`` defaults to LocalTriage (no network, no key). Pass
    NullTriage for raw heuristic findings, or OpenAITriage for
    LLM-assisted triage (falls back to local when no key is set).

    ``use_ast`` (default True) enables the v4 AST taint analysis
    merged with the heuristic rules; False restores v3 rules-only
    behaviour. Unparseable source falls back to a regex scan when
    ``use_ast`` is on, and yields no findings when it is off.
    """
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        if not use_ast:
            return []
        return _apply_triage(regex_fallback_findings(source), triage, source)
    # rules._source_segment needs the original source.
    tree._source = source
    findings = run_all_rules(tree)
    if use_ast:
        if taint_result is not None:
            taint_findings, cleared = taint_result
        else:
            taint_findings, cleared = analyze_taint(tree, source)
        findings = _merge_findings(findings, taint_findings, cleared)
    return _apply_triage(findings, triage, source)


def scan_file(path, triage=None, use_ast=True):
    """Scan one file. Returns (path, findings)."""
    path = Path(path)
    source = path.read_text(encoding="utf-8")
    return str(path), scan_source(
        source, filename=str(path), triage=triage, use_ast=use_ast
    )


def scan_path(target, triage=None, min_severity=None, ignore_rules=None,
              use_ast=True):
    """Scan a file or a directory (recursively, *.py only).

    Returns a list of (path, findings) tuples. When ``min_severity``
    is given, only findings at or above that severity are kept;
    ``ignore_rules`` (a list of filtering.IgnoreRule) drops matching
    findings first. Pass ``ignore_rules=None`` to skip ignoring, or
    use ``filtering.load_default_ignore_rules(target)`` to pick up a
    ``.ai-vuln-scanner-ignore`` file automatically. ``use_ast=False``
    disables the v4 taint analysis (v3 rules only).
    """
    results, _ignored = scan_path_with_counts(
        target, triage=triage, min_severity=min_severity,
        ignore_rules=ignore_rules, use_ast=use_ast,
    )
    return results


def scan_path_with_counts(target, triage=None, min_severity=None,
                          ignore_rules=None, use_ast=True):
    """Like scan_path, but also returns how many findings were ignored.

    Returns ``(results, ignored_count)``.
    """
    target = Path(target)
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(target.rglob("*.py"))
    else:
        raise FileNotFoundError(f"not found: {target}")
    files = [
        f for f in files
        if ".venv" not in f.parts and "venv" not in f.parts
        and "__pycache__" not in f.parts
    ]

    sources = {}
    for f in files:
        try:
            sources[str(f)] = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

    # v7: scanning a directory runs cross-file taint analysis --
    # imports between files in the tree are followed via function
    # summaries, so flows crossing files are reported whole.
    project = None
    if use_ast and target.is_dir() and len(sources) > 1:
        project = analyze_project(sources, target)

    results = []
    for f in files:
        source = sources.get(str(f))
        if source is None:
            continue
        taint_result = project.get(str(f)) if project else None
        results.append((str(f), scan_source(
            source, filename=str(f), triage=triage, use_ast=use_ast,
            taint_result=taint_result,
        )))
    return apply_filters(
        results, min_severity=min_severity, ignore_rules=ignore_rules
    )
