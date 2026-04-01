"""
ZAP-Lite — Flask Application (Main Entry Point)
=================================================
Maps to: The core orchestrator of OWASP ZAP that ties Spider, Active
Scanner, and Report Generation together through a unified interface.

This file:
  • Serves the single-page web UI (index.html)
  • Exposes REST API endpoints for scanning, reporting, and status polling
  • Manages global scan state so the frontend can show live progress
  • Wraps all handlers in try/except for clean error responses

Run with:
    python app.py
Then open http://localhost:5001 in a browser.
"""

import time
import logging
import traceback
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS

from modules.crawler import crawl
from modules.fuzzer import fuzz
from modules.reporter import generate_vulnerable_report, generate_secure_report

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
app = Flask(__name__)
CORS(app)  # Allow cross-origin requests (useful if UI is served separately)

# Configure logging so module-level logs are visible in the terminal
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S',
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Global scan state — polled by the frontend via /api/status
# ---------------------------------------------------------------------------
scan_state = {
    'status': 'idle',         # idle | scanning | complete | error
    'progress': '',           # human-readable progress message
    'current_url': '',        # URL currently being processed
    'last_results': None,     # full results dict from the most recent scan
    'logs': [],               # list of log lines for the terminal panel
}


def _update_state(**kwargs):
    """Convenience helper to update scan_state fields."""
    scan_state.update(kwargs)


def _log_callback(message: str):
    """Callback passed to crawler/fuzzer so their logs appear in the UI."""
    scan_state['logs'].append(message)
    scan_state['progress'] = message


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    """Serve the single-page UI."""
    return render_template('index.html')


@app.route('/api/status', methods=['GET'])
def api_status():
    """Return the current scan state for frontend polling.

    The frontend calls this every 2 seconds while a scan is in progress
    to update stat cards and the progress panel.
    """
    return jsonify({
        'status': scan_state['status'],
        'progress': scan_state['progress'],
        'current_url': scan_state['current_url'],
        'logs': scan_state['logs'],
        'last_results': scan_state['last_results'],
    })


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """Run a full scan (crawl → fuzz) against the supplied target URL.

    Expects JSON: {"target_url": "http://..."}
    Returns JSON with findings, crawled URL count, and scan duration.

    The scan runs synchronously — the request blocks until complete.
    Progress updates are written to scan_state so that if a second
    browser tab is polling /api/status, it can show live updates.
    """
    try:
        data = request.get_json(force=True)
        target_url = data.get('target_url', '').strip()

        if not target_url:
            return jsonify({'error': 'target_url is required'}), 400

        # Basic URL validation
        if not target_url.startswith(('http://', 'https://')):
            return jsonify({'error': 'target_url must start with http:// or https://'}), 400

        # Reset state for new scan
        _update_state(
            status='scanning',
            progress='Initialising scan...',
            current_url=target_url,
            logs=[],
            last_results=None,
        )
        start_time = time.time()

        # ---- Phase 1: Crawl ------------------------------------------------
        _log_callback(f'[Scan] Phase 1/2 — Crawling {target_url}')
        crawl_result = crawl(target_url, callback=_log_callback)
        crawled_urls = crawl_result['crawled_urls']
        injectable_points = crawl_result['injectable_points']

        _log_callback(f'[Scan] Crawl finished — {len(crawled_urls)} URL(s), '
                      f'{len(injectable_points)} injectable point(s)')

        # ---- Phase 2: Fuzz -------------------------------------------------
        _log_callback('[Scan] Phase 2/2 — Fuzzing injectable points')
        findings = fuzz(injectable_points, callback=_log_callback)

        elapsed = round(time.time() - start_time, 2)
        _log_callback(f'[Scan] Scan complete in {elapsed}s — '
                      f'{len(findings)} vulnerability(ies) detected')

        # Build the result payload
        results = {
            'status': 'complete',
            'target': target_url,
            'crawled_urls': len(crawled_urls),
            'injectable_points': len(injectable_points),
            'findings': findings,
            'scan_duration_seconds': elapsed,
            'logs': scan_state['logs'],
        }

        _update_state(
            status='complete',
            progress=f'Scan complete — {len(findings)} finding(s)',
            last_results=results,
        )

        return jsonify(results)

    except Exception as exc:
        logger.error(f'Scan failed: {exc}\n{traceback.format_exc()}')
        _update_state(status='error', progress=f'Error: {exc}')
        return jsonify({'error': str(exc)}), 500


@app.route('/api/report', methods=['POST'])
def api_report():
    """Generate an HTML report and return it as a JSON string.

    Expects JSON:
    {
        "findings": [...],
        "target_url": "http://...",
        "mode": "vulnerable" | "secure"
    }

    The frontend receives the HTML and opens it in a new tab.
    """
    try:
        data = request.get_json(force=True)
        findings = data.get('findings', [])
        target_url = data.get('target_url', 'Unknown')
        mode = data.get('mode', 'secure')

        if mode == 'vulnerable':
            # VULNERABLE: no output encoding — demonstrating unsafe reporter
            report_html = generate_vulnerable_report(findings, target_url)
        else:
            # SECURE: all output HTML-escaped to prevent XSS
            report_html = generate_secure_report(findings, target_url)

        return jsonify({'html': report_html, 'mode': mode})

    except Exception as exc:
        logger.error(f'Report generation failed: {exc}\n{traceback.format_exc()}')
        return jsonify({'error': str(exc)}), 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    # Suppress noisy InsecureRequestWarning from urllib3 (we use verify=False
    # in the crawler/fuzzer because vulnerable test apps often lack HTTPS).
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    print("\n" + "=" * 60)
    print("  ZAP-Lite — Educational DAST Scanner")
    print("  Reimplementation of OWASP ZAP's Active Scan Module")
    print("=" * 60)
    print("  Open http://localhost:5001 in your browser")
    print("=" * 60 + "\n")

    app.run(debug=True, host='0.0.0.0', port=5001)
