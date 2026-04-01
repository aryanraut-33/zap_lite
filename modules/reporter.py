"""
ZAP-Lite — Module 3: Reporter (Report Generator)
==================================================
Maps to: OWASP ZAP's "Report Generation" feature.
Course Module: Module 2.1 — Programming Flaws / Secure Coding

Purpose
-------
Generate a self-contained HTML report from the scan findings.  Two versions
are provided:

  • **generate_vulnerable_report()** — writes dynamic data (including the
    response_snippet field) directly into the HTML *without* escaping.
    This intentionally creates a Stored XSS vulnerability: if a target
    server returns ``<script>alert('XSS')</script>`` in an error page,
    that script will execute when the report is opened.

  • **generate_secure_report()** — applies ``html.escape()`` to every
    piece of dynamic data before embedding it.  This is the *patched*
    version that prevents XSS.

Why both versions?
------------------
This demonstrates **Module 2.1 — Programming Flaws**: even security tools
themselves can contain vulnerabilities if developers fail to sanitise
output.  The side-by-side comparison lets the examiner see the difference
a single function call (``html.escape``) makes.
"""

import html
import os
from datetime import datetime

# Directory where generated reports are saved
REPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'reports')


def _ensure_report_dir():
    """Create the reports/ directory if it doesn't already exist."""
    os.makedirs(REPORT_DIR, exist_ok=True)


# ---------------------------------------------------------------------------
# Shared HTML template
# ---------------------------------------------------------------------------
# The template uses {placeholders} that get .format()-ed with dynamic data.
# In the VULNERABLE version, data is injected raw; in the SECURE version,
# data is html.escape()-d first.

_REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ZAP-Lite Scan Report — {report_title}</title>
<style>
  :root {{
    --bg: #0f172a; --surface: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #3b82f6;
    --red: #ef4444; --green: #22c55e; --yellow: #eab308;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
    background: var(--bg); color: var(--text); padding: 2rem;
    line-height: 1.6;
  }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  h1 {{ font-size: 1.8rem; margin-bottom: .5rem; }}
  .subtitle {{ color: var(--muted); margin-bottom: 2rem; font-size: .95rem; }}
  .meta-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 1rem; margin-bottom: 2rem;
  }}
  .meta-card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 1.2rem;
  }}
  .meta-card .label {{ color: var(--muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .05em; }}
  .meta-card .value {{ font-size: 1.5rem; font-weight: 700; margin-top: .3rem; }}
  .badge {{
    display: inline-block; padding: .15rem .6rem; border-radius: 6px;
    font-size: .75rem; font-weight: 600; text-transform: uppercase;
  }}
  .badge-red {{ background: rgba(239,68,68,.15); color: var(--red); }}
  .badge-green {{ background: rgba(34,197,94,.15); color: var(--green); }}
  .badge-yellow {{ background: rgba(234,179,8,.15); color: var(--yellow); }}
  .badge-mode {{ background: rgba(59,130,246,.15); color: var(--accent); margin-left: .5rem; }}
  table {{
    width: 100%; border-collapse: collapse; margin-bottom: 2rem;
    background: var(--surface); border-radius: 12px; overflow: hidden;
    border: 1px solid var(--border);
  }}
  th {{ background: #0f172a; text-align: left; padding: .8rem 1rem; font-size: .8rem;
       text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }}
  td {{ padding: .8rem 1rem; border-top: 1px solid var(--border); font-size: .9rem; }}
  tr:hover td {{ background: rgba(59,130,246,.04); }}
  details {{ margin-bottom: 1rem; }}
  summary {{
    cursor: pointer; padding: .6rem 1rem; background: var(--surface);
    border: 1px solid var(--border); border-radius: 8px; font-size: .85rem;
    color: var(--accent);
  }}
  pre {{
    background: #0a0e1a; padding: 1rem; border-radius: 8px; overflow-x: auto;
    font-size: .8rem; color: var(--muted); margin-top: .5rem;
    border: 1px solid var(--border); white-space: pre-wrap; word-break: break-all;
  }}
  .footer {{
    text-align: center; color: var(--muted); font-size: .8rem;
    margin-top: 3rem; padding-top: 1.5rem; border-top: 1px solid var(--border);
  }}
  .warning-banner {{
    background: rgba(239,68,68,.1); border: 1px solid var(--red);
    border-radius: 8px; padding: 1rem; margin-bottom: 2rem;
    color: var(--red); font-size: .9rem;
  }}
</style>
</head>
<body>
<div class="container">
  <h1>🛡️ ZAP-Lite Scan Report <span class="badge badge-mode">{mode_label}</span></h1>
  <p class="subtitle">Generated by ZAP-Lite — Educational DAST Scanner (OWASP ZAP Reimplementation)</p>

  {warning_banner}

  <div class="meta-grid">
    <div class="meta-card">
      <div class="label">Target URL</div>
      <div class="value" style="font-size:1rem; word-break:break-all;">{target_url}</div>
    </div>
    <div class="meta-card">
      <div class="label">Scan Date</div>
      <div class="value" style="font-size:1rem;">{scan_date}</div>
    </div>
    <div class="meta-card">
      <div class="label">Total Findings</div>
      <div class="value" style="color:{findings_color};">{total_findings}</div>
    </div>
    <div class="meta-card">
      <div class="label">Report Mode</div>
      <div class="value" style="font-size:1rem;">{mode_label}</div>
    </div>
  </div>

  {findings_section}

  <div class="footer">
    ZAP-Lite · Course Project · OWASP ZAP Reimplementation<br>
    This is an educational tool. Only scan targets you have explicit permission to test.
  </div>
</div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Helper: build the findings table + detail sections
# ---------------------------------------------------------------------------
def _build_findings_html(findings: list[dict], escape_fn) -> str:
    """Build the HTML for the findings table and expandable detail sections.

    *escape_fn* is either ``html.escape`` (secure) or a passthrough lambda
    (vulnerable).  This is the crux of the XSS demonstration.
    """
    if not findings:
        return '<p style="color:var(--green);">✅ No SQL Injection vulnerabilities detected.</p>'

    # --- Table ---
    rows = ''
    for i, f in enumerate(findings, 1):
        severity = escape_fn(f.get('severity', 'UNKNOWN'))
        rows += f"""<tr>
  <td>{i}</td>
  <td style="word-break:break-all;">{escape_fn(f.get('url', ''))}</td>
  <td><code>{escape_fn(f.get('parameter', ''))}</code></td>
  <td><code>{escape_fn(f.get('payload', ''))}</code></td>
  <td>{escape_fn(f.get('matched_signature', ''))}</td>
  <td><span class="badge badge-red">{severity}</span></td>
</tr>\n"""

    table = f"""<table>
<thead><tr>
  <th>#</th><th>URL</th><th>Parameter</th><th>Payload</th>
  <th>Matched Signature</th><th>Severity</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>"""

    # --- Expandable detail sections -----------------------------------------
    details = ''
    for i, f in enumerate(findings, 1):
        snippet = escape_fn(f.get('response_snippet', ''))
        details += f"""<details>
  <summary>Finding #{i} — {escape_fn(f.get('parameter', ''))} @ {escape_fn(f.get('url', ''))}</summary>
  <pre>{snippet}</pre>
</details>\n"""

    return table + '\n<h2 style="margin:1.5rem 0 1rem;">Raw Response Snippets</h2>\n' + details


# ============================================================================
# VERSION A — VULNERABLE REPORT
# ============================================================================
def generate_vulnerable_report(findings: list[dict], target_url: str) -> str:
    """Generate an HTML report **without** escaping dynamic content.

    # VULNERABLE: no output encoding — demonstrating unsafe reporter.
    #
    # If a target application returns HTML/JS in its error messages (e.g.
    # <script>alert('XSS')</script>), that code will execute when this
    # report is opened in a browser.  This is a classic Stored XSS via
    # an insecure report generator — the exact type of programming flaw
    # discussed in Course Module 2.1.
    """
    _ensure_report_dir()

    # Passthrough lambda — data goes straight into HTML, unescaped
    no_escape = lambda s: str(s)  # VULNERABLE: no output encoding

    findings_html = _build_findings_html(findings, no_escape)
    total = len(findings)

    report_html = _REPORT_TEMPLATE.format(
        report_title='Vulnerable Mode',
        mode_label='⚠️ VULNERABLE (No Escaping)',
        target_url=target_url,
        scan_date=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        total_findings=total,
        findings_color='var(--red)' if total else 'var(--green)',
        findings_section=findings_html,
        warning_banner=(
            '<div class="warning-banner">⚠️ <strong>VULNERABLE REPORT</strong> — '
            'This report was generated <em>without</em> output encoding. '
            'Any HTML/JavaScript in server responses will execute in your browser. '
            'This demonstrates how security tools can themselves be vulnerable to XSS '
            '(Course Module 2.1 — Programming Flaws).</div>'
        ),
    )

    # Save to file
    filepath = os.path.join(REPORT_DIR, 'report_vulnerable.html')
    with open(filepath, 'w', encoding='utf-8') as fh:
        fh.write(report_html)

    return report_html


# ============================================================================
# VERSION B — SECURE REPORT
# ============================================================================
def generate_secure_report(findings: list[dict], target_url: str) -> str:
    """Generate an HTML report **with** html.escape() on all dynamic content.

    # SECURE: all output HTML-escaped to prevent XSS.
    #
    # Even if a target server returns <script>alert('XSS')</script>, the
    # report will render it as harmless text: &lt;script&gt;alert(...)
    # This is the patched version that fixes the vulnerability shown in
    # generate_vulnerable_report().
    """
    _ensure_report_dir()

    findings_html = _build_findings_html(findings, html.escape)  # SECURE: escaped
    total = len(findings)

    report_html = _REPORT_TEMPLATE.format(
        report_title='Secure Mode',
        mode_label='✅ SECURE (HTML-Escaped)',
        target_url=html.escape(target_url),  # SECURE: escape the URL too
        scan_date=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        total_findings=total,
        findings_color='var(--red)' if total else 'var(--green)',
        findings_section=findings_html,
        warning_banner=(
            '<div style="background:rgba(34,197,94,.1); border:1px solid var(--green); '
            'border-radius:8px; padding:1rem; margin-bottom:2rem; color:var(--green); '
            'font-size:.9rem;">✅ <strong>SECURE REPORT</strong> — '
            'All dynamic content is HTML-escaped with <code>html.escape()</code>. '
            'XSS payloads in server responses are rendered as harmless text.</div>'
        ),
    )

    # Save to file
    filepath = os.path.join(REPORT_DIR, 'report_secure.html')
    with open(filepath, 'w', encoding='utf-8') as fh:
        fh.write(report_html)

    return report_html
