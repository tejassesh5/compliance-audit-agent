from datetime import datetime
from collections import Counter
from rules.base_rule import Finding, Severity

SEVERITY_COLORS = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH:     "#ea580c",
    Severity.MEDIUM:   "#d97706",
    Severity.LOW:      "#16a34a",
    Severity.INFO:     "#6b7280",
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def to_html(findings: list[Finding], target: str, ai_summary: str = "") -> str:
    counts = Counter(f.severity for f in findings)
    total = len(findings)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    bar_segments = "".join(
        f'<div style="flex:{counts.get(s,0)};background:{SEVERITY_COLORS[s]};min-width:0" '
        f'title="{s.value.upper()}: {counts.get(s,0)}"></div>'
        for s in SEVERITY_ORDER if counts.get(s, 0) > 0
    )

    rows = ""
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.index(x.severity)):
        color = SEVERITY_COLORS[f.severity]
        nist = ", ".join(f.nist_csf) if f.nist_csf else "—"
        iso = ", ".join(f.iso_27001) if f.iso_27001 else "—"
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{color}">{f.severity.value.upper()}</span></td>
          <td><code>{f.rule_id}</code></td>
          <td>{f.title}</td>
          <td>{f.evidence}</td>
          <td>{f.recommendation}</td>
          <td>{nist}</td>
          <td>{iso}</td>
        </tr>"""

    severity_legend = "".join(
        f'<span class="legend-item"><span class="dot" style="background:{SEVERITY_COLORS[s]}"></span>'
        f'{s.value.upper()}: <b>{counts.get(s,0)}</b></span>'
        for s in SEVERITY_ORDER
    )

    ai_block = f"""
    <div class="ai-box">
      <h3>AI Risk Assessment</h3>
      <p>{ai_summary.replace(chr(10), '<br>')}</p>
    </div>""" if ai_summary else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Compliance Audit Report — {target}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
          background: #0f172a; color: #e2e8f0; padding: 2rem; }}
  h1 {{ font-size: 1.6rem; margin-bottom: 0.25rem; }}
  .meta {{ color: #94a3b8; font-size: 0.85rem; margin-bottom: 2rem; }}
  .cards {{ display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }}
  .card {{ background: #1e293b; border-radius: 8px; padding: 1.25rem 1.5rem;
           min-width: 110px; text-align: center; }}
  .card .num {{ font-size: 2rem; font-weight: 700; }}
  .card .label {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; }}
  .bar {{ display: flex; height: 10px; border-radius: 5px; overflow: hidden;
          margin-bottom: 2rem; gap: 2px; }}
  .legend {{ display: flex; gap: 1.5rem; margin-bottom: 2rem; flex-wrap: wrap; }}
  .legend-item {{ display: flex; align-items: center; gap: 0.4rem; font-size: 0.85rem; }}
  .dot {{ width: 10px; height: 10px; border-radius: 50%; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th {{ background: #1e293b; padding: 0.75rem; text-align: left;
        color: #94a3b8; font-weight: 600; text-transform: uppercase;
        font-size: 0.75rem; letter-spacing: 0.05em; }}
  td {{ padding: 0.75rem; border-bottom: 1px solid #1e293b; vertical-align: top; }}
  tr:hover td {{ background: #1e293b; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.5rem; border-radius: 4px;
            font-size: 0.7rem; font-weight: 700; color: white; }}
  code {{ background: #0f172a; padding: 0.1rem 0.4rem; border-radius: 3px;
          font-size: 0.8rem; color: #7dd3fc; }}
  .ai-box {{ background: #1e293b; border-left: 3px solid #7c3aed;
             padding: 1rem 1.25rem; border-radius: 0 8px 8px 0; margin-bottom: 2rem; }}
  .ai-box h3 {{ color: #a78bfa; margin-bottom: 0.5rem; font-size: 0.9rem; }}
  h2 {{ font-size: 1rem; margin-bottom: 1rem; color: #94a3b8; text-transform: uppercase;
        letter-spacing: 0.05em; }}
</style>
</head>
<body>
<h1>Compliance Audit Report</h1>
<div class="meta">Target: <b>{target}</b> &nbsp;|&nbsp; Generated: {now} &nbsp;|&nbsp; Framework: CIS</div>

<div class="cards">
  <div class="card"><div class="num">{total}</div><div class="label">Total Findings</div></div>
  {"".join(f'<div class="card"><div class="num" style="color:{SEVERITY_COLORS[s]}">{counts.get(s,0)}</div><div class="label">{s.value}</div></div>' for s in SEVERITY_ORDER if counts.get(s,0) > 0)}
</div>

<div class="bar">{bar_segments}</div>
<div class="legend">{severity_legend}</div>

{ai_block}

<h2>Findings</h2>
<table>
  <thead>
    <tr>
      <th>Severity</th><th>Rule ID</th><th>Title</th>
      <th>Evidence</th><th>Recommendation</th>
      <th>NIST CSF</th><th>ISO 27001</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>
</body>
</html>"""
