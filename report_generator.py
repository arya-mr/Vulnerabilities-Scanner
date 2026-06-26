"""
=============================================================
  report_generator.py — HTML Vulnerability Report Generator
  Produces a professional dark-themed HTML report + PNG charts
=============================================================
"""

import os
import re
from datetime import datetime
from vuln_db import CRITICAL, HIGH, MEDIUM, LOW, INFO

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np


RISK_COLORS = {
    CRITICAL : '#FF1744',
    HIGH     : '#FF6D00',
    MEDIUM   : '#FFD600',
    LOW      : '#00C853',
    INFO     : '#2196F3',
}

RISK_BG = {
    CRITICAL : '#FF174422',
    HIGH     : '#FF6D0022',
    MEDIUM   : '#FFD60022',
    LOW      : '#00C85322',
    INFO     : '#2196F322',
}


# ============================================================
# PNG CHART
# ============================================================

def generate_chart(vulnerabilities, output_path):
    """Generate vulnerability risk breakdown chart."""
    counts = {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0}
    for v in vulnerabilities:
        counts[v['risk']] = counts.get(v['risk'], 0) + 1

    active = {k: v for k, v in counts.items() if v > 0}
    if not active:
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6), facecolor='#121212')
    fig.suptitle('Vulnerability Risk Breakdown', fontsize=14, fontweight='bold', color='white')

    # Pie chart
    labels = list(active.keys())
    sizes  = list(active.values())
    colors = [RISK_COLORS[l] for l in labels]
    wedge_props = {'edgecolor': '#121212', 'linewidth': 3}
    wedges, texts, autotexts = ax1.pie(
        sizes, labels=labels, colors=colors, autopct='%1.0f%%',
        startangle=90, wedgeprops=wedge_props, textprops={'color': 'white', 'fontsize': 11}
    )
    for at in autotexts:
        at.set_fontweight('bold')
        at.set_fontsize(12)
    ax1.set_facecolor('#1E1E1E')
    ax1.set_title('Risk Distribution', color='white', fontsize=12, fontweight='bold', pad=15)

    # Bar chart
    all_risks = [CRITICAL, HIGH, MEDIUM, LOW, INFO]
    all_counts = [counts[r] for r in all_risks]
    bar_colors = [RISK_COLORS[r] for r in all_risks]
    ax2.set_facecolor('#1E1E1E')
    bars = ax2.bar(all_risks, all_counts, color=bar_colors, alpha=0.9, edgecolor='#333', linewidth=1.2, width=0.5)
    ax2.set_ylabel('Count', color='white', fontsize=11)
    ax2.set_title('Vulnerabilities by Severity', color='white', fontsize=12, fontweight='bold')
    ax2.tick_params(colors='white')
    ax2.spines[:].set_color('#444')
    ax2.set_facecolor('#1E1E1E')
    for bar, count in zip(bars, all_counts):
        if count > 0:
            ax2.text(bar.get_x() + bar.get_width()/2., bar.get_height() + 0.05,
                     str(count), ha='center', va='bottom', color='white',
                     fontweight='bold', fontsize=12)
    ax2.set_ylim(0, max(all_counts) + 2 if max(all_counts) > 0 else 3)

    plt.tight_layout()
    plt.savefig(output_path, dpi=150, bbox_inches='tight', facecolor='#121212')
    plt.close()


# ============================================================
# HTML REPORT
# ============================================================

def generate_html_report(scan_result, output_path='vulnerability_report.html'):
    """Generate a professional dark-themed HTML vulnerability report."""

    target       = scan_result['target']
    scan_time    = scan_result['scan_time']
    open_ports   = scan_result['open_ports']
    vulnerabilities = scan_result['vulnerabilities']
    overall_risk = scan_result['overall_risk']
    risk_score   = scan_result['risk_score']

    counts = {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0}
    for v in vulnerabilities:
        counts[v.get('risk', INFO)] = counts.get(v.get('risk', INFO), 0) + 1

    risk_color  = RISK_COLORS.get(overall_risk, '#2196F3')

    # Build port rows
    port_rows = ""
    for p in open_ports:
        svc = p.get('service', 'Unknown')
        ver = f"{p.get('software','')} {p.get('version','')}".strip() or '—'
        banner = p.get('banner', '')[:80] or '—'
        port_rows += f"""
        <tr>
            <td><b>{p['port']}/tcp</b></td>
            <td><span class="badge badge-open">OPEN</span></td>
            <td>{svc}</td>
            <td>{ver}</td>
            <td style="color:#888;font-size:12px;max-width:300px;word-break:break-all">{banner}</td>
        </tr>"""

    # Build vuln rows
    vuln_rows = ""
    for i, v in enumerate(sorted(vulnerabilities, key=lambda x: {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4}.get(x.get('risk','INFO'),5)), 1):
        rc = RISK_COLORS.get(v['risk'], '#888')
        vuln_rows += f"""
        <tr>
            <td>{i}</td>
            <td><span class="risk-badge" style="background:{rc}22;color:{rc};border:1px solid {rc}">{v['risk']}</span></td>
            <td><b>{v.get('name','')}</b></td>
            <td><code style="color:#81D4FA">{v.get('cve','N/A')}</code></td>
            <td style="color:#AAA">{v.get('cvss','—')}</td>
            <td style="color:#CCC;font-size:13px">{v.get('description','')[:120]}...</td>
        </tr>"""

    # Build recommendation list
    rec_items = ""
    seen = set()
    for v in sorted(vulnerabilities, key=lambda x: {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4}.get(x.get('risk','INFO'),5)):
        rec = v.get('recommendation', '')
        if rec and rec not in seen:
            seen.add(rec)
            rc = RISK_COLORS.get(v['risk'], '#888')
            rec_items += f"""
            <div class="rec-item" style="border-left:4px solid {rc}">
                <div class="rec-risk" style="color:{rc}">[{v['risk']}] {v.get('name','')}</div>
                <div class="rec-text">{rec}</div>
            </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnerability Scan Report — {target}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0D1117; color: #E6EDF3; line-height: 1.6; }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 30px 20px; }}
  .header {{ background: linear-gradient(135deg, #161B22, #21262D); border: 1px solid #30363D; border-radius: 12px; padding: 30px; margin-bottom: 24px; }}
  .header h1 {{ font-size: 26px; color: #58A6FF; margin-bottom: 8px; }}
  .header p {{ color: #8B949E; font-size: 14px; }}
  .risk-banner {{ display: inline-block; background: {risk_color}22; border: 2px solid {risk_color}; color: {risk_color}; padding: 8px 20px; border-radius: 6px; font-size: 18px; font-weight: bold; margin-top: 12px; }}
  .stats-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 24px; }}
  .stat-card {{ background: #161B22; border: 1px solid #30363D; border-radius: 10px; padding: 18px; text-align: center; }}
  .stat-number {{ font-size: 32px; font-weight: bold; }}
  .stat-label {{ font-size: 12px; color: #8B949E; margin-top: 4px; text-transform: uppercase; letter-spacing: 1px; }}
  .section {{ background: #161B22; border: 1px solid #30363D; border-radius: 10px; padding: 24px; margin-bottom: 24px; }}
  .section h2 {{ font-size: 18px; color: #58A6FF; margin-bottom: 16px; border-bottom: 1px solid #30363D; padding-bottom: 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th {{ background: #21262D; color: #8B949E; padding: 10px 14px; text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }}
  td {{ padding: 12px 14px; border-bottom: 1px solid #21262D; vertical-align: top; }}
  tr:hover td {{ background: #1C2128; }}
  .badge {{ padding: 3px 10px; border-radius: 20px; font-size: 11px; font-weight: bold; }}
  .badge-open {{ background: #00C85322; color: #00C853; border: 1px solid #00C853; }}
  .risk-badge {{ padding: 4px 12px; border-radius: 4px; font-size: 12px; font-weight: bold; white-space: nowrap; }}
  .rec-item {{ background: #0D1117; border-radius: 6px; padding: 14px 16px; margin-bottom: 12px; }}
  .rec-risk {{ font-size: 12px; font-weight: bold; margin-bottom: 6px; }}
  .rec-text {{ color: #CCC; font-size: 14px; }}
  .chart-img {{ width: 100%; border-radius: 8px; }}
  code {{ background: #1C2128; padding: 2px 6px; border-radius: 4px; font-family: monospace; }}
  .footer {{ text-align: center; color: #8B949E; font-size: 13px; padding: 20px 0; border-top: 1px solid #30363D; margin-top: 24px; }}
  .score-bar {{ background: #21262D; border-radius: 20px; height: 12px; overflow: hidden; margin-top: 8px; }}
  .score-fill {{ background: {risk_color}; height: 100%; border-radius: 20px; width: {risk_score}%; }}
</style>
</head>
<body>
<div class="container">

  <!-- HEADER -->
  <div class="header">
    <h1>🔍 Vulnerability Scan Report</h1>
    <p><b>Target:</b> {target} &nbsp;|&nbsp; <b>Scan Time:</b> {scan_time} &nbsp;|&nbsp; <b>Tool:</b> VulnScanner v1.0</p>
    <p style="margin-top:8px"><b>Open Ports:</b> {len(open_ports)} &nbsp;|&nbsp; <b>Vulnerabilities Found:</b> {len(vulnerabilities)}</p>
    <div class="risk-banner">⚠ OVERALL RISK: {overall_risk} ({risk_score}/100)</div>
    <div class="score-bar" style="margin-top:14px;max-width:400px"><div class="score-fill"></div></div>
  </div>

  <!-- STATS -->
  <div class="stats-grid">
    <div class="stat-card"><div class="stat-number" style="color:{RISK_COLORS[CRITICAL]}">{counts[CRITICAL]}</div><div class="stat-label">Critical</div></div>
    <div class="stat-card"><div class="stat-number" style="color:{RISK_COLORS[HIGH]}">{counts[HIGH]}</div><div class="stat-label">High</div></div>
    <div class="stat-card"><div class="stat-number" style="color:{RISK_COLORS[MEDIUM]}">{counts[MEDIUM]}</div><div class="stat-label">Medium</div></div>
    <div class="stat-card"><div class="stat-number" style="color:{RISK_COLORS[LOW]}">{counts[LOW]}</div><div class="stat-label">Low</div></div>
    <div class="stat-card"><div class="stat-number" style="color:{RISK_COLORS[INFO]}">{counts[INFO]}</div><div class="stat-label">Info</div></div>
  </div>

  <!-- CHART -->
  <div class="section">
    <h2>📊 Risk Distribution Chart</h2>
    <img src="vuln_chart.png" class="chart-img" alt="Risk Chart">
  </div>

  <!-- OPEN PORTS -->
  <div class="section">
    <h2>🔓 Open Ports ({len(open_ports)} found)</h2>
    <table>
      <tr><th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Banner</th></tr>
      {port_rows}
    </table>
  </div>

  <!-- VULNERABILITIES -->
  <div class="section">
    <h2>🚨 Vulnerabilities Detected ({len(vulnerabilities)} total)</h2>
    <table>
      <tr><th>#</th><th>Risk</th><th>Vulnerability</th><th>CVE</th><th>CVSS</th><th>Description</th></tr>
      {vuln_rows}
    </table>
  </div>

  <!-- RECOMMENDATIONS -->
  <div class="section">
    <h2>✅ Remediation Recommendations</h2>
    {rec_items}
  </div>

  <div class="footer">
    Generated by VulnScanner | B.E. CSE Cybersecurity | Rajalakshmi Engineering College, Chennai<br>
    ⚠ This report is for educational and authorised testing purposes only.
  </div>

</div>
</body>
</html>"""

    with open(output_path, 'w') as f:
        f.write(html)

    return output_path


# ============================================================
# TEXT REPORT (console summary)
# ============================================================

def print_text_report(scan_result):
    target = scan_result['target']
    vulns  = scan_result['vulnerabilities']
    ports  = scan_result['open_ports']
    overall = scan_result['overall_risk']
    score   = scan_result['risk_score']

    print("\n" + "=" * 65)
    print(f"  VULNERABILITY SCAN REPORT")
    print(f"  Target: {target}  |  Time: {scan_result['scan_time']}")
    print("=" * 65)
    print(f"\n  Overall Risk  : {overall}  (Score: {score}/100)")
    print(f"  Open Ports    : {len(ports)}")
    print(f"  Vulnerabilities: {len(vulns)}")

    counts = {}
    for v in vulns:
        counts[v['risk']] = counts.get(v['risk'], 0) + 1
    for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        if counts.get(level, 0) > 0:
            print(f"    {level:<12}: {counts[level]}")

    print("\n" + "─" * 65)
    print("  VULNERABILITIES (sorted by severity):")
    print("─" * 65)

    for v in sorted(vulns, key=lambda x: {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4}.get(x.get('risk','INFO'),5)):
        print(f"\n  [{v['risk']:<8}] {v['name']}")
        print(f"  CVE      : {v.get('cve','N/A')}")
        print(f"  CVSS     : {v.get('cvss','—')}")
        print(f"  Detail   : {v.get('description','')[:100]}...")
        print(f"  Fix      : {v.get('recommendation','')[:100]}...")

    print("\n" + "=" * 65)
