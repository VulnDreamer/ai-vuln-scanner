"""Report rendering: human-readable text, JSON, and SARIF."""

from __future__ import annotations

import json
import re
from pathlib import Path

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
REPO_URL = "https://github.com/VulnDreamer/ai-vuln-scanner"

# One SARIF rule per vulnerability type the scanner knows about.
# IDs are stable across versions; a new rule type gets the next ID.
# (vuln_type, rule_id, short name, CWE, typical severity)
SARIF_RULES = [
    ("SQL Injection", "AI-VULN-001", "sql-injection", "CWE-89", "High"),
    ("Cross-Site Scripting (XSS)", "AI-VULN-002", "xss", "CWE-79", "Medium"),
    ("Command Injection", "AI-VULN-003", "command-injection", "CWE-78", "High"),
    ("Path Traversal", "AI-VULN-004", "path-traversal", "CWE-22", "High"),
    ("Server-Side Request Forgery (SSRF)", "AI-VULN-005", "ssrf", "CWE-918", "High"),
    ("Hardcoded Secret", "AI-VULN-006", "hardcoded-secret", "CWE-798", "Medium"),
    ("Insecure Deserialization", "AI-VULN-007", "insecure-deserialization", "CWE-502", "High"),
    ("Code Injection", "AI-VULN-008", "code-injection", "CWE-94", "High"),
    ("Insecure TLS Verification", "AI-VULN-009", "insecure-tls-verification", "CWE-295", "Medium"),
]

_RULE_BY_TYPE = {t: (rid, name, cwe) for t, rid, name, cwe, _sev in SARIF_RULES}

_SEVERITY_LEVEL = {"High": "error", "Medium": "warning", "Low": "note"}


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def build_report(results, tool_name="ai-vuln-scanner", version="0.6.0", ignored_count=0):
    """Build a report dict from scan results.

    ``results`` is a list of (path, findings) tuples. Findings already
    dropped by a severity filter or an ignore file are not in
    ``results``; pass how many the ignore step dropped as
    ``ignored_count`` so the summary stays honest.
    """
    findings = []
    for path, file_findings in results:
        for f in file_findings:
            d = f.to_dict()
            d["file"] = path
            findings.append(d)

    summary = {
        "files_scanned": len(results),
        "total_findings": len(findings),
        "ignored_count": ignored_count,
        "by_severity": {
            "High": sum(1 for f in findings if f["severity"] == "High"),
            "Medium": sum(1 for f in findings if f["severity"] == "Medium"),
            "Low": sum(1 for f in findings if f["severity"] == "Low"),
        },
        "by_type": {},
    }
    for f in findings:
        summary["by_type"][f["type"]] = summary["by_type"].get(f["type"], 0) + 1

    return {
        "tool": tool_name,
        "version": version,
        "summary": summary,
        "findings": findings,
    }


def render_text(report):
    lines = []
    lines.append("AI Vuln Scanner — report")
    s = report["summary"]
    lines.append(
        f"Files scanned: {s['files_scanned']}  |  "
        f"Findings: {s['total_findings']}  "
        f"(High: {s['by_severity']['High']}, "
        f"Medium: {s['by_severity']['Medium']}, "
        f"Low: {s['by_severity']['Low']})"
    )
    if s.get("ignored_count"):
        lines.append(f"Ignored findings: {s['ignored_count']}")
    lines.append("")
    if not report["findings"]:
        lines.append("No issues found.")
        return "\n".join(lines)

    for i, f in enumerate(report["findings"], start=1):
        lines.append(f"[{i}] {f['severity']} — {f['type']} — {f['file']}:{f['line']}")
        lines.append(f"    {f['title']}")
        lines.append(f"    Why: {f['explanation']}")
        lines.append(f"    Fix: {f['fix']}")
        if f.get("taint_path"):
            lines.append(f"    Taint: {f['taint_path']}")
        if f.get("triage_note"):
            lines.append(f"    Triage: {f['triage_note']}")
        if f.get("code"):
            lines.append(f"    Code: {f['code'].strip()}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(report):
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def _relative_uri(path):
    """Best-effort relative URI for a SARIF artifactLocation.

    SARIF consumers (GitHub code scanning included) expect paths
    relative to the repository root. Absolute paths are made relative
    to the current directory when possible, otherwise left as-is.
    """
    try:
        return str(Path(path).relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def _sarif_rule(vuln_type, rule_id, name, cwe, severity):
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": f"{vuln_type} ({cwe})"},
        "fullDescription": {"text": f"{vuln_type} ({cwe}) detected by ai-vuln-scanner."},
        "help": {
            "text": (
                f"{vuln_type} ({cwe}). See the finding's message and "
                "fix for an explanation and a suggested remediation."
            ),
        },
        "defaultConfiguration": {
            "level": _SEVERITY_LEVEL.get(severity, "warning"),
        },
        "properties": {"cwe": cwe, "vuln_type": vuln_type},
    }


def render_sarif(report):
    """Render a report dict as a SARIF 2.1.0 document (dict).

    Use ``json.dumps(render_sarif(report), indent=2)`` to write it.
    """
    version = report.get("version", "0.6.0")
    findings = report.get("findings", [])

    rules = [
        _sarif_rule(vuln_type, rule_id, name, cwe, severity)
        for vuln_type, rule_id, name, cwe, severity in SARIF_RULES
    ]

    results = []
    for f in findings:
        rule_id, _name, _cwe = _RULE_BY_TYPE.get(
            f["type"], ("AI-VULN-000", _slug(f["type"]), "")
        )
        message = f"{f['title']}: {f['explanation']} Fix: {f['fix']}"
        if f.get("taint_path"):
            message += f" Taint: {f['taint_path']}."
        if f.get("triage_note"):
            message += f" Triage: {f['triage_note']}"
        results.append({
            "ruleId": rule_id,
            "level": _SEVERITY_LEVEL.get(f["severity"], "warning"),
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _relative_uri(f["file"]),
                    },
                    "region": {
                        "startLine": max(1, int(f["line"])),
                        "startColumn": max(1, int(f.get("column", 0)) + 1),
                    },
                },
            }],
            "properties": {
                "severity": f["severity"],
                "vuln_type": f["type"],
                "title": f["title"],
                **({"taint_path": f["taint_path"]} if f.get("taint_path") else {}),
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ai-vuln-scanner",
                    "version": version,
                    "informationUri": REPO_URL,
                    "rules": rules,
                },
            },
            "results": results,
        }],
    }


def render_sarif_text(report):
    """Render a report dict as a SARIF 2.1.0 JSON string."""
    return json.dumps(render_sarif(report), indent=2, ensure_ascii=False) + "\n"
