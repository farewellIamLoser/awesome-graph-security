#!/usr/bin/env python3
"""Check paper/arxiv/code/evidence URLs concurrently, without bypassing challenges.

Usage: python3 scripts/check_links.py data/KDD-2025.json [more files]
Python 3.9+, stdlib only. The validator checks provenance; this only checks reachability.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import http.client
import json
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import xml.etree.ElementTree as ET

from build import is_https_url


USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 "
    "AwesomeGraphSecurity-LinkChecker/1.0"
)
CHALLENGE_HOSTS = (
    "dl.acm.org", "openreview.net", "ojs.aaai.org", "dblp.org", "ieeexplore.ieee.org",
)
CHALLENGE_CODES = {403, 429, 503}
CHALLENGE_MARKERS = (
    "cf-chl-", "/cdn-cgi/challenge-platform", "cf-browser-verification",
    "cloudflare ray id", "checking your browser", "verifying your browser", "just a moment...",
    "anubis", "verify you are human", "verifying you are human",
    "making sure you're not a bot", "making sure you&#39;re not a bot",
)
ARXIV_ID_RE = re.compile(r"/(?:abs|pdf)/(\d{4}\.\d{4,5}(?:v[1-9]\d*)?)(?:\.pdf)?/?\Z")
ATOM = "{http://www.w3.org/2005/Atom}"


@dataclass
class Response:
    code: object
    final_url: str
    body: str = ""
    history: tuple = ()
    error: str = ""


@dataclass
class Result:
    url: str
    state: str
    code: str
    detail: str


class RecordingRedirects(HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.history = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.history.extend((req.full_url, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def request_url(url, method, timeout):
    redirects = RecordingRedirects()
    opener = build_opener(redirects)
    request = Request(url, method=method, headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/atom+xml,application/xml;q=0.9,*/*;q=0.8",
    })
    response = None
    try:
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as exc:
            response = exc  # Keep the error body, final URL and redirect history.
        code = response.getcode()
        body = ""
        content_type = response.headers.get("Content-Type", "").lower()
        if method != "HEAD" and "application/pdf" not in content_type:
            # Inspect only a bounded prefix. Do not download entire papers or solve challenges.
            body = response.read(65536).decode("utf-8", errors="replace")
        return Response(code, response.geturl(), body, tuple(redirects.history))
    except (URLError, OSError, ValueError, http.client.HTTPException) as exc:
        return Response(None, url, history=tuple(redirects.history), error=str(exc))
    finally:
        if response is not None:
            response.close()


def host_matches(host, expected):
    return host == expected or host.endswith("." + expected)


def classify(response, original_url):
    visited = [urlsplit(url) for url in (original_url, response.final_url) + response.history]
    hosts = [(parts.hostname or "").lower() for parts in visited]
    known_host = any(host_matches(host, expected) for host in hosts for expected in CHALLENGE_HOSTS)
    body = response.body.lower()
    marker = next((marker for marker in CHALLENGE_MARKERS if marker in body), None)
    # Match actual CAPTCHA words/widgets, not GitHub's shared "octocaptcha" feature flag.
    if not marker and re.search(r"\b(?:captcha|g-recaptcha|h-captcha|hcaptcha)\b", body):
        marker = "captcha"
    if not marker and any(re.search(r"/(?:challenge|captcha)(?:/|$)", parts.path.lower()) for parts in visited):
        marker = "challenge URL"
    if marker or (response.code in CHALLENGE_CODES and known_host):
        return "CHALLENGE", "challenge marker: " + marker if marker else "bot-protected host; not bypassed"
    if response.error:
        return "FAIL", response.error
    if response.code is not None and 200 <= response.code < 400:
        return "OK", "reachable"
    return "FAIL", "HTTP {}".format(response.code)


def api_contains_id(body, arxiv_id):
    """An HTTP 200 empty/error Atom feed is NOT proof that an identifier exists."""
    root = ET.fromstring(body)
    wanted = re.sub(r"v\d+$", "", arxiv_id)
    for entry in root.findall(ATOM + "entry"):
        entry_id = entry.findtext(ATOM + "id", default="").strip()
        match = ARXIV_ID_RE.fullmatch(urlsplit(entry_id).path)
        if match and re.sub(r"v\d+$", "", match.group(1)) == wanted:
            return True
    return False


def check_url(url, timeout=30):
    parts = urlsplit(url)
    arxiv = host_matches((parts.hostname or "").lower(), "arxiv.org")
    response = request_url(url, "HEAD" if arxiv else "GET", timeout)
    state, detail = classify(response, url)
    code = str(response.code) if response.code is not None else "—"
    if arxiv and state == "FAIL":
        match = ARXIV_ID_RE.fullmatch(parts.path)
        if match:
            api_url = "https://export.arxiv.org/api/query?id_list=" + match.group(1)
            api = request_url(api_url, "GET", timeout)
            api_state, api_detail = classify(api, api_url)
            api_code = str(api.code) if api.code is not None else "—"
            code += "/" + api_code
            if api_state == "OK":
                try:
                    exists = api_contains_id(api.body, match.group(1))
                except ET.ParseError:
                    exists = False
                if exists:
                    state, detail = "OK", "HEAD failed ({}); id confirmed by export.arxiv.org API".format(detail)
                else:
                    state, detail = "FAIL", "HEAD failed; API did not contain the requested arXiv id"
            else:
                state, detail = api_state, "HEAD failed; arXiv API: " + api_detail
    if response.final_url != url:
        detail += "; redirected to " + response.final_url
    return Result(url, state, code, " ".join(detail.split()))


def collect_urls(files):
    urls = {}  # Stable insertion order; check a shared paper/evidence URL only once.
    errors = []
    for path in files:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(record, dict) or not isinstance(record.get("papers"), list):
                raise ValueError("expected a conference object with a papers array")
            for index, paper in enumerate(record["papers"]):
                if not isinstance(paper, dict):
                    raise ValueError("papers[{}] must be an object".format(index))
                for field in ("paper", "arxiv", "code", "evidence"):
                    if field not in paper:
                        continue
                    url = paper[field]
                    if not is_https_url(url):
                        errors.append("{}: papers[{}].{} must be an https:// URL".format(path, index, field))
                    else:
                        urls.setdefault(url, []).append("{}[{}].{}".format(path.name, index, field))
        except (OSError, UnicodeError, ValueError) as exc:
            errors.append("{}: {}".format(path, exc))
    return urls, errors


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--workers", type=positive_int, default=8)
    parser.add_argument("--timeout", type=positive_int, default=30, help="per-request timeout in seconds (default: 30)")
    args = parser.parse_args(argv)
    urls, errors = collect_urls(args.files)
    for error in errors:
        print("FAIL: " + error, file=sys.stderr)
    print("{:<10} {:<9} {:>4}  {}".format("State", "HTTP", "Refs", "URL / details"))
    print("-" * 100)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda url: check_url(url, args.timeout), urls))
    for result in results:
        print("{:<10} {:<9} {:>4}  {}".format(result.state, result.code, len(urls[result.url]), result.url))
        print("    " + result.detail)
    counts = Counter(result.state for result in results)
    print("\n{} unique URLs: {} OK, {} CHALLENGE, {} FAIL; {} input errors.".format(
        len(urls), counts["OK"], counts["CHALLENGE"], counts["FAIL"], len(errors)))
    print("Challenges are reported only; no bypass is attempted.")
    return 1 if counts["FAIL"] or errors else 0


if __name__ == "__main__":
    sys.exit(main())
