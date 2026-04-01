"""
ZAP-Lite — Module 2: Fuzzer (Active Scanner)
==============================================
Maps to: OWASP ZAP's "Active Scan" component.
Course Module: Module 3.1 — Web Vulnerabilities: SQL Injection

Purpose
-------
Take the list of injectable points discovered by the Crawler and test each
parameter with a set of SQL Injection payloads loaded from payloads/sqli.txt.
For every payload, the fuzzer:

  1. Replaces ONE parameter at a time with the payload (keeping others at
     their original values) — this isolates which parameter is vulnerable.
  2. Sends the request (GET or POST) with a 10-second timeout.
  3. Checks the response for known SQL error signatures, HTTP 500 status,
     or abnormally long response times (indicative of time-based blind SQLi).

How it relates to OWASP ZAP
----------------------------
ZAP's Active Scanner does exactly this, but with hundreds of scan rules
covering XSS, CSRF, path traversal, etc.  Our simplified version focuses
solely on SQL Injection to keep the project scope manageable while still
demonstrating the core concept of *payload injection + response analysis*.
"""

import os
import time
import logging
from urllib.parse import urlencode

import requests

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# SQL error signatures — if any of these appear in the response body
# (lowercased), the parameter is likely vulnerable to error-based SQLi.
# ---------------------------------------------------------------------------
ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "mysql_fetch",
    "sql syntax",
    "ora-01756",
    "pg_query()",
    "sqlite3.operationalerror",
    "microsoft ole db provider for sql server",
]

# Time-based blind SQLi threshold: if the server takes longer than this
# many seconds to respond, we suspect a SLEEP/WAITFOR payload succeeded.
TIME_THRESHOLD = 4.5

# Per-request timeout in seconds.
REQUEST_TIMEOUT = 30

# Browser-like User-Agent — must match what the crawler uses, otherwise
# targets that whitelist based on the initial crawl UA will reject fuzzer
# requests.
HEADERS = {
    'User-Agent': ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                   'AppleWebKit/537.36 (KHTML, like Gecko) '
                   'Chrome/120.0.0.0 Safari/537.36'),
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
}

# Keywords that identify time-based blind SQLi payloads.  Only timeouts
# from these payloads should be flagged — a timeout on a regular payload
# like ' just means the server is slow, not that SQLi was found.
TIME_BASED_KEYWORDS = ['sleep', 'waitfor', 'benchmark', 'delay', 'pg_sleep']


def _is_time_based_payload(payload: str) -> bool:
    """Return True if *payload* contains a time-based SQLi keyword.

    We only flag timeouts as blind SQLi if the payload is actually designed
    to cause a delay.  Without this check, a slow/unreachable server would
    produce false positives on every single payload.
    """
    payload_lower = payload.lower()
    return any(kw in payload_lower for kw in TIME_BASED_KEYWORDS)


# ---------------------------------------------------------------------------
# Helper: load payloads from the text file
# ---------------------------------------------------------------------------
def _load_payloads() -> list[str]:
    """Read payloads/sqli.txt and return a list of non-empty lines.

    The file lives alongside the project root, so we resolve the path
    relative to this module's location.
    """
    payloads_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        'payloads', 'sqli.txt'
    )
    with open(payloads_path, 'r', encoding='utf-8') as fh:
        # Strip whitespace; keep lines that aren't blank
        return [line.strip() for line in fh if line.strip()]


# ---------------------------------------------------------------------------
# Helper: check a single response for SQLi indicators
# ---------------------------------------------------------------------------
def _check_response(response: requests.Response, elapsed: float) -> dict | None:
    """Analyse *response* and return a detection dict or None.

    Detection heuristics (in priority order):
      1. **Error-based**: response body contains a known SQL error string.
      2. **Server error**: HTTP 500 suggests an unhandled exception (often
         caused by malformed SQL from our payload).
      3. **Time-based blind**: response took longer than TIME_THRESHOLD,
         suggesting a SLEEP/WAITFOR payload was executed by the DBMS.
    """
    body_lower = response.text.lower()

    # 1. Signature match — strongest signal
    for sig in ERROR_SIGNATURES:
        if sig in body_lower:
            return {
                'matched_signature': sig,
                'severity': 'HIGH',       # Error-based SQLi is high-confidence
                'detection_type': 'error-based',
            }

    # 2. HTTP 500 — moderate signal (could also be a generic server bug)
    if response.status_code == 500:
        return {
            'matched_signature': 'HTTP 500 Internal Server Error',
            'severity': 'HIGH',
            'detection_type': 'server-error',
        }

    # 3. Time-based blind — if the response was suspiciously slow
    if elapsed > TIME_THRESHOLD:
        return {
            'matched_signature': f'Response time {elapsed:.1f}s > {TIME_THRESHOLD}s (possible blind SQLi)',
            'severity': 'HIGH',
            'detection_type': 'time-based-blind',
        }

    return None  # No indicators found


# ---------------------------------------------------------------------------
# Public API: fuzz()
# ---------------------------------------------------------------------------
def fuzz(injectable_points: list[dict], callback=None) -> list[dict]:
    """Fuzz every injectable point with all SQLi payloads.

    Parameters
    ----------
    injectable_points : list[dict]
        Output from crawler.crawl()["injectable_points"].
    callback : callable, optional
        A function(message: str) called with progress updates.

    Returns
    -------
    list[dict]
        A list of finding dicts for each detected vulnerability.
    """
    def _log(msg: str):
        logger.info(msg)
        if callback:
            callback(msg)

    payloads = _load_payloads()
    findings: list[dict] = []

    # Deduplication set: (url_path, parameter) — if we already flagged this
    # combination, skip further payloads for it.  This avoids flooding the
    # report with 20 findings for the same vulnerable parameter.
    seen: set[tuple[str, str]] = set()

    total_points = len(injectable_points)
    _log(f"[Fuzzer] Starting fuzz — {total_points} injectable point(s), "
         f"{len(payloads)} payload(s) each")

    for pt_idx, point in enumerate(injectable_points, 1):
        url = point['url']
        method = point['method'].upper()
        params = point['params']

        _log(f"[Fuzzer] Point {pt_idx}/{total_points}: {method} {url}")

        # ----- Baseline reachability check ----------------------------------
        # Before fuzzing, send one request with the ORIGINAL parameters to
        # verify the target is reachable.  If this baseline times out, the
        # server is simply slow/down — we must NOT flag every subsequent
        # timeout as blind SQLi (that would be a false positive).
        baseline_ok = False
        try:
            _log(f"[Fuzzer]   Sending baseline request to verify reachability...")
            base_url = url.split('?')[0]
            if method == 'GET':
                baseline_resp = requests.get(
                    base_url, params=params, headers=HEADERS,
                    timeout=REQUEST_TIMEOUT, allow_redirects=True, verify=False,
                )
            else:
                baseline_resp = requests.post(
                    url, data=params, headers=HEADERS,
                    timeout=REQUEST_TIMEOUT, allow_redirects=True, verify=False,
                )
            baseline_ok = True
            _log(f"[Fuzzer]   ✓ Baseline OK (HTTP {baseline_resp.status_code}, "
                 f"{len(baseline_resp.text)} bytes)")
        except requests.RequestException as exc:
            _log(f"[Fuzzer]   ✗ Baseline FAILED — target unreachable: {exc}")
            _log(f"[Fuzzer]   ⚠ Skipping this point (cannot distinguish SQLi from network errors)")
            continue  # Skip this entire injectable point

        # Iterate over each parameter in this injectable point
        for param_name, original_value in params.items():

            # Skip if we already detected this (url, param) as vulnerable
            dedup_key = (url, param_name)
            if dedup_key in seen:
                continue

            for pay_idx, payload in enumerate(payloads, 1):
                # Skip already-found combos (may have been added mid-loop)
                if dedup_key in seen:
                    break

                _log(f"[Fuzzer]   Param '{param_name}' — payload {pay_idx}/{len(payloads)}")

                # Build the modified parameter dict: inject into ONE param,
                # keep the rest at their original values.
                injected_params = dict(params)         # shallow copy
                injected_params[param_name] = payload   # replace target param

                # ----- Send the request ------------------------------------
                try:
                    start = time.time()
                    if method == 'GET':
                        resp = requests.get(
                            base_url,
                            params=injected_params,
                            headers=HEADERS,
                            timeout=REQUEST_TIMEOUT,
                            allow_redirects=True,
                            verify=False,
                        )
                    else:
                        resp = requests.post(
                            url,
                            data=injected_params,
                            headers=HEADERS,
                            timeout=REQUEST_TIMEOUT,
                            allow_redirects=True,
                            verify=False,
                        )
                    elapsed = time.time() - start

                except requests.Timeout:
                    elapsed = REQUEST_TIMEOUT
                    # Only flag as blind SQLi if the payload is actually
                    # a time-based one (SLEEP, WAITFOR, etc.).  A timeout
                    # on a regular payload like ' just means the server
                    # is slow — NOT a vulnerability.
                    if _is_time_based_payload(payload):
                        _log(f"[Fuzzer]   ⏱ Timeout on time-based payload → possible blind SQLi")
                        findings.append({
                            'url': url,
                            'parameter': param_name,
                            'payload': payload,
                            'method': method,
                            'status_code': 0,
                            'matched_signature': f'Response timed out after {REQUEST_TIMEOUT}s on time-based payload (blind SQLi)',
                            'severity': 'HIGH',
                            'response_snippet': '[Request timed out — server likely executed SLEEP/WAITFOR]',
                        })
                        seen.add(dedup_key)
                    else:
                        _log(f"[Fuzzer]   ⏱ Timeout (not a time-based payload — skipping, not a vuln)")
                    continue

                except requests.RequestException as exc:
                    _log(f"[Fuzzer]   ✗ Request error: {exc}")
                    continue

                # ----- Analyse the response --------------------------------
                detection = _check_response(resp, elapsed)
                if detection:
                    finding = {
                        'url': resp.url,
                        'parameter': param_name,
                        'payload': payload,
                        'method': method,
                        'status_code': resp.status_code,
                        'matched_signature': detection['matched_signature'],
                        'severity': detection['severity'],
                        'response_snippet': resp.text[:300],  # first 300 chars
                    }
                    findings.append(finding)
                    seen.add(dedup_key)
                    _log(f"[Fuzzer]   🔴 VULNERABLE! {detection['detection_type']} "
                         f"on param '{param_name}'")

    _log(f"[Fuzzer] Fuzzing complete — {len(findings)} vulnerability(ies) found")
    return findings
