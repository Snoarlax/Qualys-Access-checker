#!/usr/bin/env python3
import re
import sys
import csv
from pathlib import Path

CF_HEADER_PATTERNS = (
    r"^\s*server:\s*cloudflare\b",
    r"^\s*cf-ray:\s*[\w-]+",
    r"^\s*cf-cache-status:\s*",
    r"^\s*server-timing:\s*.*\bcf",
    r"^\s*cf-\w+:",  # any other cf-* header
)

CF_BODY_PATTERNS = (
    r"attention required!\s*\|\s*cloudflare",  # page title
    r"sorry,\s*you\s*have\s*been\s*blocked",   # block page headline
    r"cf-error-details",                       # block page DOM
    r"cf-error-overview",
    r"id=\"cookie-alert\".*enable[_\s]*cookies",  # common CF block snippet
)

OKTA_HOST_HINTS = (
    "okta.com",
    ".oktapreview.com",
    ".okta-emea.com",
)

def _extract_base_block(text):
    """
    Extract the Base URI, Response Code, and Response Header/Body blocks from Qualys output.
    Returns (base_uri, code (int or None), headers_text (str), body_text (str)).
    """
    # Normalize newlines for regex simplicity
    t = text.replace("\r\n", "\n")
    # Typical Qualys format:
    # Base URI: <url>\n
    # Response Code: <code>\n
    # Response Header:\n   <headers ...>\n
    # Response Body:\n   <body ...>
    base_re = re.compile(
        r"Base\s+URI:\s*(?P<uri>.+?)\s*\n"
        r"Response\s+Code:\s*(?P<code>\d{3})\s*\n"
        r"Response\s+Header:\s*(?P<headers>(?:.*?\n)*?)"
        r"(?:Response\s+Body:\s*(?P<body>(?:.*?))(?:\n(?=\S)|\Z)|\Z)",
        re.IGNORECASE | re.DOTALL,
    )
    m = base_re.search(t)
    if m:
        uri = m.group("uri").strip()
        code = int(m.group("code")) if m.group("code") else None
        headers = (m.group("headers") or "").strip()
        body = (m.group("body") or "").strip()
        return uri, code, headers, body

    # Fallback: look for "Target web application page <url> fetched. Status code:<code>"
    alt_re = re.compile(
        r"Target\s+web\s+application\s+page\s+(?P<uri>\S+)\s+fetched\.\s*Status\s+code:(?P<code>\d{3})",
        re.IGNORECASE,
    )
    m2 = alt_re.search(t)
    if m2:
        return m2.group("uri").strip(), int(m2.group("code")), "", ""
    return None, None, "", ""


def _has_cloudflare_fingerprint(headers_text, body_text, full_text_lower):
    """Return (bool, set_of_hits) indicating Cloudflare fingerprints."""
    hits = set()

    # Header indicators
    headers_lower = headers_text.lower()
    for pat in CF_HEADER_PATTERNS:
        if re.search(pat, headers_lower, flags=re.MULTILINE):
            hits.add(f"hdr:{pat}")

    # Body indicators (check both body and full text, as Qualys may quote snippets elsewhere)
    body_lower = (body_text or "").lower()
    for pat in CF_BODY_PATTERNS:
        if re.search(pat, body_lower) or re.search(pat, full_text_lower):
            hits.add(f"body:{pat}")

    return (len(hits) > 0), hits


def _is_okta_redirect(headers_text):
    """Return (bool, location_header) for Location → Okta."""
    # Try to find "location: ..." in response headers
    loc_match = re.search(r"^\s*location:\s*(.+)$", headers_text, flags=re.IGNORECASE | re.MULTILINE)
    if not loc_match:
        return False, None

    location_value = loc_match.group(1).strip()
    lower_loc = location_value.lower()
    if any(hint in lower_loc for hint in OKTA_HOST_HINTS):
        return True, location_value
    return False, location_value


def analyze_file(path):
    raw = Path(path).read_text(encoding="utf-8", errors="ignore")
    raw_lower = raw.lower()

    base_uri, code, headers, body = _extract_base_block(raw)
    reasons = []
    signals = []

    if not base_uri:
        # As a last resort, scan for Cloudflare anywhere
        cf_anywhere, cf_hits = _has_cloudflare_fingerprint("", "", raw_lower)
        verdict = "NOT WORKING" if cf_anywhere else "UNKNOWN"
        if cf_anywhere:
            reasons.append("Cloudflare block-page fingerprints found (global scan)")
            signals.extend(sorted(cf_hits))
        return {
            "file": str(path),
            "base_uri": "",
            "base_code": "",
            "verdict": verdict,
            "reason": "; ".join(reasons) if reasons else "Base URI not found",
            "signals": ", ".join(signals),
        }

    # Okta redirect?
    okta_redirect, loc_value = _is_okta_redirect(headers)
    if okta_redirect:
        reasons.append("Redirect to Okta (SSO)")
        if loc_value:
            signals.append(f"Location: {loc_value}")

    # Cloudflare detection
    cf, cf_hits = _has_cloudflare_fingerprint(headers, body, raw_lower)
    if cf:
        signals.extend(sorted(cf_hits))

    # Decide verdict with base-first logic
    verdict = "UNKNOWN"
    if code is not None:
        if 400 <= code < 500:
            verdict = "NOT WORKING"
            if cf:
                reasons.append(f"Cloudflare block-page (HTTP {code})")
            else:
                reasons.append(f"HTTP {code} at base URI")
        elif 500 <= code < 600:
            verdict = "NOT WORKING"
            reasons.append(f"Server error (HTTP {code}) at base URI")
        elif 300 <= code < 400:
            # Treat 3xx → Okta as working
            verdict = "WORKING" if okta_redirect else "WORKING"
            if okta_redirect:
                reasons.append(f"Base URI redirects to Okta (HTTP {code})")
            else:
                reasons.append(f"Redirect (HTTP {code})")
        else:
            # 2xx
            verdict = "WORKING"
            reasons.append(f"HTTP {code} at base URI")

    # If ambiguous (no code), rely on signals
    if verdict == "UNKNOWN":
        if cf:
            verdict = "NOT WORKING"
            reasons.append("Cloudflare fingerprints without explicit base status")
        elif okta_redirect:
            verdict = "WORKING"
            reasons.append("Okta redirect without explicit base status")

    return {
        "file": str(path),
        "base_uri": base_uri,
        "base_code": code if code is not None else "",
        "verdict": verdict,
        "reason": "; ".join(reasons) if reasons else "",
        "signals": ", ".join(signals),
    }


def main():
    import argparse
    p = argparse.ArgumentParser(description="Determine if Qualys could access the target URL (base-first, Cloudflare-aware, Okta-aware).")
    p.add_argument("inputs", nargs="+", help="One or more Qualys output files (.txt)")
    p.add_argument("--csv", help="Optional: write a CSV report to this path")
    args = p.parse_args()

    rows = []
    for f in args.inputs:
        r = analyze_file(f)
        print(f"[{r['verdict']}] {r['file']}")
        print(f"  Base URI  : {r['base_uri']}")
        print(f"  Base Code : {r['base_code']}")
        print(f"  Reason    : {r['reason']}")
        if r["signals"]:
            print(f"  Signals   : {r['signals']}")
        print()
        rows.append(r)

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as out:
            w = csv.DictWriter(out, fieldnames=["file", "base_uri", "base_code", "verdict", "reason", "signals"])
            w.writeheader()
            for r in rows:
                w.writerow(r)

if __name__ == "__main__":
    main()
