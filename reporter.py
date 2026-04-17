import json
from datetime import datetime
from pathlib import Path
from rules.base_rule import Finding, Severity

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

SEVERITY_COLORS = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH:     "🟠",
    Severity.MEDIUM:   "🟡",
    Severity.LOW:      "🟢",
    Severity.INFO:     "⚪",
}


def _sort(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))


def to_markdown(findings: list[Finding], target: str, ai_summary: str = "") -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}

    lines = [
        f"# Compliance Audit Report",
        f"**Target:** `{target}`  ",
        f"**Date:** {now}  ",
        f"**Total findings:** {len(findings)}",
        "",
        "## Summary",
        f"| Severity | Count |",
        f"|---|---|",
    ]
    for sev in SEVERITY_ORDER:
        lines.append(f"| {SEVERITY_COLORS[sev]} {sev.value.capitalize()} | {counts[sev]} |")

    if ai_summary:
        lines += ["", "## AI Risk Assessment", ai_summary]

    lines += ["", "## Findings"]
    for f in _sort(findings):
        lines += [
            f"",
            f"### {SEVERITY_COLORS[f.severity]} [{f.severity.value.upper()}] {f.rule_id} — {f.title}",
            f"**Control:** {f.control_id}  ",
            f"**Evidence:** {f.evidence}  ",
            f"**Description:** {f.description}  ",
            f"**Recommendation:** {f.recommendation}",
        ]

    return "\n".join(lines)


def to_json(findings: list[Finding], target: str, ai_summary: str = "") -> str:
    return json.dumps({
        "target": target,
        "generated": datetime.now().isoformat(),
        "ai_summary": ai_summary,
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "control_id": f.control_id,
                "evidence": f.evidence,
                "description": f.description,
                "recommendation": f.recommendation,
            }
            for f in _sort(findings)
        ],
    }, indent=2)


def to_csv(findings: list[Finding]) -> str:
    rows = ["rule_id,title,severity,control_id,evidence,recommendation"]
    for f in _sort(findings):
        evidence = f.evidence.replace('"', '""')
        recommendation = f.recommendation.replace('"', '""')
        rows.append(f'"{f.rule_id}","{f.title}","{f.severity.value}","{f.control_id}","{evidence}","{recommendation}"')
    return "\n".join(rows)
