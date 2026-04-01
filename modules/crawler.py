"""
ZAP-Lite — Module 1: Crawler (Spider)
======================================
Maps to: OWASP ZAP's "Spider" component.
Course Module: Module 3.1 — Web Vulnerabilities (Reconnaissance Phase)

Purpose
-------
Visit a target URL, follow links up to 2 levels deep (staying on the same
domain), and extract every *injectable input point* — URL query parameters
and HTML <form> fields.  The output is a list of dicts that the Fuzzer
module can iterate over to inject payloads.

How it relates to OWASP ZAP
----------------------------
OWASP ZAP's Spider does exactly this: it crawls the target application,
builds a site-tree, and identifies all request/response pairs.  Our
simplified version focuses only on finding parameters that could be
injectable (GET query strings and POST form fields).
"""

import logging
from urllib.parse import urljoin, urlparse, parse_qs, urlencode

import requests
from bs4 import BeautifulSoup

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
# File extensions we skip — these are static assets, not injectable endpoints.
IGNORED_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.css', '.js', '.pdf',
                      '.svg', '.ico', '.woff', '.woff2', '.ttf', '.eot'}

# Maximum crawl depth from the seed URL.  Depth 0 = the seed itself.
MAX_DEPTH = 2

# Timeout (seconds) for each HTTP request the crawler makes.
REQUEST_TIMEOUT = 15

# Browser-like User-Agent — many sites block or throttle the default
# python-requests UA string.  Using a realistic one prevents false
# negatives caused by the target refusing our connections.
HEADERS = {
    'User-Agent': ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                   'AppleWebKit/537.36 (KHTML, like Gecko) '
                   'Chrome/120.0.0.0 Safari/537.36'),
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
}

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helper: check if a URL belongs to the same domain as the base
# ---------------------------------------------------------------------------
def _is_same_domain(url: str, base_domain: str) -> bool:
    """Return True if *url* shares the same network-location as *base_domain*.

    We compare netloc (host + port) so that http://target:8080/foo stays
    on-scope but http://external.com/bar does not.
    """
    return urlparse(url).netloc == base_domain


# ---------------------------------------------------------------------------
# Helper: decide whether a URL should be followed
# ---------------------------------------------------------------------------
def _should_follow(url: str, base_domain: str, visited: set) -> bool:
    """Return True if the crawler should visit *url*.

    We skip URLs that:
      • have already been visited (avoid infinite loops),
      • point to a different domain (stay in scope),
      • end with a static-asset extension (nothing to inject into).
    """
    if url in visited:
        return False
    if not _is_same_domain(url, base_domain):
        return False
    # Strip query string before checking extension
    path = urlparse(url).path.lower()
    if any(path.endswith(ext) for ext in IGNORED_EXTENSIONS):
        return False
    return True


# ---------------------------------------------------------------------------
# Helper: extract URL query parameters WITHOUT needing to fetch the page
# ---------------------------------------------------------------------------
def _extract_url_params(url: str) -> dict | None:
    """Extract GET query parameters directly from the URL string.

    This works even if the page fetch fails (timeout, connection error).
    If the URL has no query parameters, returns None.
    """
    parsed = urlparse(url)
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    if not query_params:
        return None
    flat_params = {k: v[0] if v else '' for k, v in query_params.items()}
    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    return {
        'url': f"{base_url}?{urlencode(flat_params)}",
        'method': 'GET',
        'params': flat_params,
    }


# ---------------------------------------------------------------------------
# Helper: extract injectable points from a fetched page's HTML
# ---------------------------------------------------------------------------
def _extract_injectable_points(url: str, html: str) -> list[dict]:
    """Parse *html* and return a list of injectable-point dicts.

    Two kinds of injectable points are extracted:

    1. **URL query parameters** — if the current URL has ?key=val, each
       key-value pair is a potential injection target (method = GET).

    2. **HTML forms** — each <form> on the page yields one entry whose
       params are the names of all <input>, <textarea>, and <select>
       elements inside it (method = the form's method attribute, default
       POST).
    """
    points: list[dict] = []
    soup = BeautifulSoup(html, 'html.parser')

    # NOTE: URL query params are now extracted separately by
    # _extract_url_params() BEFORE the fetch, so we only handle
    # HTML forms here.

    # --- 2. HTML <form> elements --------------------------------------------
    for form in soup.find_all('form'):
        # Resolve the form's action URL relative to the current page
        action = form.get('action', '')
        form_url = urljoin(url, action) if action else url
        method = (form.get('method', 'POST')).upper()

        params: dict[str, str] = {}
        # Collect <input> fields (skip buttons and submits without names)
        for inp in form.find_all(['input', 'textarea', 'select']):
            name = inp.get('name')
            if name:
                params[name] = inp.get('value', '')

        # Only add if there's at least one named field to inject into
        if params:
            points.append({
                'url': form_url,
                'method': method,
                'params': params,
            })

    return points


# ---------------------------------------------------------------------------
# Helper: extract all links from a page (for recursive crawling)
# ---------------------------------------------------------------------------
def _extract_links(url: str, html: str) -> list[str]:
    """Return a de-duplicated list of absolute URLs found in <a href> tags."""
    soup = BeautifulSoup(html, 'html.parser')
    links: set[str] = set()
    for anchor in soup.find_all('a', href=True):
        href = anchor['href']
        # Convert relative URLs to absolute
        absolute = urljoin(url, href)
        # Strip fragment (#section) — not useful for scanning
        absolute = absolute.split('#')[0]
        if absolute:
            links.add(absolute)
    return list(links)


# ---------------------------------------------------------------------------
# Public API: crawl()
# ---------------------------------------------------------------------------
def crawl(target_url: str, callback=None) -> dict:
    """Crawl *target_url* up to MAX_DEPTH levels and return injectable points.

    Parameters
    ----------
    target_url : str
        The seed URL to begin crawling from.
    callback : callable, optional
        A function(message: str) called with progress updates so the Flask
        app can relay status to the frontend.

    Returns
    -------
    dict
        {
            "crawled_urls": [list of visited URLs],
            "injectable_points": [list of injectable-point dicts]
        }
    """
    def _log(msg: str):
        logger.info(msg)
        if callback:
            callback(msg)

    base_domain = urlparse(target_url).netloc
    visited: set[str] = set()
    injectable_points: list[dict] = []

    # BFS queue: each item is (url, current_depth)
    queue: list[tuple[str, int]] = [(target_url, 0)]

    _log(f"[Crawler] Starting crawl on {target_url}")

    while queue:
        current_url, depth = queue.pop(0)

        # Skip if already visited or depth exceeded
        if current_url in visited:
            continue
        if depth > MAX_DEPTH:
            continue

        visited.add(current_url)
        _log(f"[Crawler] Visiting ({depth}/{MAX_DEPTH}): {current_url}")

        # ----- Extract URL query params even BEFORE fetching -----------------
        # The URL itself tells us about GET parameters (e.g. ?id=1).
        # We extract these first so that even if the fetch fails
        # (timeout, connection refused, etc.) we still have injectable
        # points to fuzz.  This is critical for reliability.
        url_points = _extract_url_params(current_url)
        if url_points:
            injectable_points.append(url_points)
            _log(f"[Crawler] Extracted {len(url_points['params'])} URL param(s) from {current_url}")

        # ----- Fetch the page ------------------------------------------------
        try:
            response = requests.get(current_url, timeout=REQUEST_TIMEOUT,
                                    headers=HEADERS,
                                    allow_redirects=True,
                                    # Some vulnerable apps need cookies;
                                    # a real scanner would handle sessions.
                                    verify=False)
        except requests.RequestException as exc:
            _log(f"[Crawler] Failed to fetch {current_url}: {exc}")
            continue

        html = response.text

        # ----- Extract injectable points from this page ----------------------
        page_points = _extract_injectable_points(current_url, html)
        injectable_points.extend(page_points)
        if page_points:
            _log(f"[Crawler] Found {len(page_points)} injectable point(s) on {current_url}")

        # ----- Extract links and enqueue if within depth limit ---------------
        if depth < MAX_DEPTH:
            links = _extract_links(current_url, html)
            for link in links:
                if _should_follow(link, base_domain, visited):
                    queue.append((link, depth + 1))

    _log(f"[Crawler] Crawl complete — visited {len(visited)} URL(s), "
         f"found {len(injectable_points)} injectable point(s)")

    return {
        'crawled_urls': list(visited),
        'injectable_points': injectable_points,
    }
