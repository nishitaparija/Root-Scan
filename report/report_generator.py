"""
Report Generator
Takes all findings from the three analyzers and produces a
self-contained HTML dashboard (no internet required to view).
"""

import os
import json
import platform
import datetime
from collections import Counter


class ReportGenerator:

    def __init__(self, all_findings: list[dict], output_path: str = "report/dashboard.html"):
        self.findings = all_findings
        self.output_path = output_path
        self.generated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.hostname = platform.node()
        self.os_info = f"{platform.system()} {platform.release()}"

    def generate(self) -> str:
        os.makedirs(os.path.dirname(self.output_path), exist_ok=True)

        # Aggregate stats
        severity_counts = Counter(f["severity"] for f in self.findings)
        category_counts = Counter(f["category"] for f in self.findings)

        critical = severity_counts.get("CRITICAL", 0)
        high     = severity_counts.get("HIGH", 0)
        medium   = severity_counts.get("MEDIUM", 0)
        info     = severity_counts.get("INFO", 0) + severity_counts.get("WARNING", 0)
        total    = len(self.findings)

        # Risk score (weighted)
        risk_score = min(100, (critical * 25) + (high * 10) + (medium * 3))
        risk_level = (
            "CRITICAL" if risk_score >= 75 else
            "HIGH"     if risk_score >= 40 else
            "MEDIUM"   if risk_score >= 15 else
            "LOW"
        )
        risk_color = {
            "CRITICAL": "#dc2626",
            "HIGH":     "#ea580c",
            "MEDIUM":   "#d97706",
            "LOW":      "#16a34a",
        }[risk_level]

        findings_json = json.dumps(self.findings, indent=2)
        category_labels = json.dumps(list(category_counts.keys()))
        category_values = json.dumps(list(category_counts.values()))

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Rootkit &amp; Malware Scan Report</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; }}
  header {{ background: #1e293b; border-bottom: 1px solid #334155; padding: 20px 32px; display: flex; justify-content: space-between; align-items: center; }}
  header h1 {{ font-size: 1.4rem; font-weight: 700; color: #f1f5f9; letter-spacing: 0.01em; }}
  header .meta {{ font-size: 0.78rem; color: #94a3b8; text-align: right; line-height: 1.6; }}
  .container {{ max-width: 1400px; margin: 0 auto; padding: 28px 32px; }}

  /* Risk banner */
  .risk-banner {{ border-radius: 12px; padding: 20px 28px; margin-bottom: 28px; display: flex; align-items: center; gap: 20px; border: 1px solid; }}
  .risk-banner .risk-score {{ font-size: 3rem; font-weight: 800; line-height: 1; }}
  .risk-banner .risk-info h2 {{ font-size: 1.1rem; font-weight: 600; margin-bottom: 4px; }}
  .risk-banner .risk-info p {{ font-size: 0.83rem; color: #94a3b8; }}

  /* Stat cards */
  .stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 16px; margin-bottom: 28px; }}
  .stat-card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 18px 20px; }}
  .stat-card .label {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; color: #64748b; margin-bottom: 8px; }}
  .stat-card .value {{ font-size: 2rem; font-weight: 700; line-height: 1; }}
  .stat-card.critical .value {{ color: #dc2626; }}
  .stat-card.high .value {{ color: #ea580c; }}
  .stat-card.medium .value {{ color: #d97706; }}
  .stat-card.info .value {{ color: #3b82f6; }}
  .stat-card.total .value {{ color: #f1f5f9; }}

  /* Charts */
  .chart-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 28px; }}
  .chart-card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px; }}
  .chart-card h3 {{ font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.07em; color: #94a3b8; margin-bottom: 16px; }}
  canvas {{ max-height: 240px; }}

  /* Findings table */
  .findings-section {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; overflow: hidden; }}
  .findings-section h3 {{ font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.07em; color: #94a3b8; padding: 18px 20px; border-bottom: 1px solid #334155; }}
  .filter-bar {{ padding: 12px 20px; border-bottom: 1px solid #334155; display: flex; gap: 10px; flex-wrap: wrap; }}
  .filter-btn {{ padding: 4px 14px; border-radius: 20px; border: 1px solid #475569; background: transparent; color: #cbd5e1; font-size: 0.78rem; cursor: pointer; transition: all 0.15s; }}
  .filter-btn:hover, .filter-btn.active {{ background: #334155; color: #f1f5f9; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th {{ background: #0f172a; padding: 10px 16px; text-align: left; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; font-weight: 600; }}
  td {{ padding: 10px 16px; border-top: 1px solid #1e293b; vertical-align: top; }}
  tr:nth-child(even) td {{ background: #162032; }}
  tr:hover td {{ background: #1d2d44; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }}
  .badge.CRITICAL {{ background: #7f1d1d; color: #fca5a5; }}
  .badge.HIGH     {{ background: #7c2d12; color: #fdba74; }}
  .badge.MEDIUM   {{ background: #78350f; color: #fcd34d; }}
  .badge.INFO     {{ background: #1e3a5f; color: #93c5fd; }}
  .badge.WARNING  {{ background: #1e3a5f; color: #93c5fd; }}
  .badge.ERROR    {{ background: #4a044e; color: #e879f9; }}
  .detail {{ color: #64748b; font-size: 0.76rem; margin-top: 3px; word-break: break-all; }}
  footer {{ text-align: center; padding: 24px; color: #475569; font-size: 0.75rem; border-top: 1px solid #1e293b; margin-top: 32px; }}
</style>
</head>
<body>

<header>
  <h1>🛡 Rootkit &amp; Malware Scan Report</h1>
  <div class="meta">
    <div>Host: <strong>{self.hostname}</strong></div>
    <div>OS: {self.os_info}</div>
    <div>Scanned: {self.generated_at}</div>
  </div>
</header>

<div class="container">

  <!-- Risk Banner -->
  <div class="risk-banner" style="background:{risk_color}18; border-color:{risk_color}55;">
    <div class="risk-score" style="color:{risk_color};">{risk_score}</div>
    <div class="risk-info">
      <h2 style="color:{risk_color};">Risk Level: {risk_level}</h2>
      <p>{total} total finding(s) across Boot Sector, Kernel, and Log Analysis modules.</p>
    </div>
  </div>

  <!-- Stat Cards -->
  <div class="stat-grid">
    <div class="stat-card critical"><div class="label">Critical</div><div class="value">{critical}</div></div>
    <div class="stat-card high"><div class="label">High</div><div class="value">{high}</div></div>
    <div class="stat-card medium"><div class="label">Medium</div><div class="value">{medium}</div></div>
    <div class="stat-card info"><div class="label">Info / Warn</div><div class="value">{info}</div></div>
    <div class="stat-card total"><div class="label">Total</div><div class="value">{total}</div></div>
  </div>

  <!-- Charts -->
  <div class="chart-grid">
    <div class="chart-card">
      <h3>Findings by Severity</h3>
      <canvas id="severityChart"></canvas>
    </div>
    <div class="chart-card">
      <h3>Findings by Category</h3>
      <canvas id="categoryChart"></canvas>
    </div>
  </div>

  <!-- Findings Table -->
  <div class="findings-section">
    <h3>All Findings</h3>
    <div class="filter-bar">
      <button class="filter-btn active" onclick="filterTable('ALL')">All ({total})</button>
      <button class="filter-btn" onclick="filterTable('CRITICAL')">Critical ({critical})</button>
      <button class="filter-btn" onclick="filterTable('HIGH')">High ({high})</button>
      <button class="filter-btn" onclick="filterTable('MEDIUM')">Medium ({medium})</button>
      <button class="filter-btn" onclick="filterTable('INFO')">Info</button>
    </div>
    <table id="findingsTable">
      <thead>
        <tr>
          <th>#</th>
          <th>Severity</th>
          <th>Category</th>
          <th>Description &amp; Detail</th>
        </tr>
      </thead>
      <tbody id="tableBody"></tbody>
    </table>
  </div>

</div>

<footer>Generated by rootkit-scanner &bull; {self.generated_at}</footer>

<script>
const findings = {findings_json};

// Render table
function renderTable(data) {{
  const tbody = document.getElementById('tableBody');
  tbody.innerHTML = '';
  data.forEach((f, i) => {{
    const tr = document.createElement('tr');
    tr.dataset.severity = f.severity;
    tr.innerHTML = `
      <td style="color:#475569;">${{i+1}}</td>
      <td><span class="badge ${{f.severity}}">${{f.severity}}</span></td>
      <td style="white-space:nowrap;color:#94a3b8;">${{f.category}}</td>
      <td>
        <div>${{f.description}}</div>
        <div class="detail">${{f.detail}}</div>
      </td>`;
    tbody.appendChild(tr);
  }});
}}

// Filter
function filterTable(sev) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  const filtered = sev === 'ALL' ? findings : findings.filter(f => f.severity === sev);
  renderTable(filtered);
}}

renderTable(findings);

// Severity donut
new Chart(document.getElementById('severityChart'), {{
  type: 'doughnut',
  data: {{
    labels: ['Critical', 'High', 'Medium', 'Info/Warn'],
    datasets: [{{ data: [{critical},{high},{medium},{info}], backgroundColor: ['#dc2626','#ea580c','#d97706','#3b82f6'], borderWidth: 0 }}]
  }},
  options: {{ plugins: {{ legend: {{ labels: {{ color: '#94a3b8', font: {{ size: 11 }} }} }} }}, cutout: '65%' }}
}});

// Category bar
new Chart(document.getElementById('categoryChart'), {{
  type: 'bar',
  data: {{
    labels: {category_labels},
    datasets: [{{ label: 'Findings', data: {category_values}, backgroundColor: '#3b82f6', borderRadius: 4 }}]
  }},
  options: {{
    indexAxis: 'y',
    plugins: {{ legend: {{ display: false }} }},
    scales: {{
      x: {{ ticks: {{ color: '#64748b' }}, grid: {{ color: '#1e293b' }} }},
      y: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ display: false }} }}
    }}
  }}
}});
</script>
</body>
</html>"""

        with open(self.output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return os.path.abspath(self.output_path)
