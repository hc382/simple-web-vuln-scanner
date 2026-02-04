#!/usr/bin/env python3
"""
Simple Web Vulnerability Scanner (Educational & Non-Destructive)

This script performs basic security checks:
1. Port reachability (80, 443)
2. Presence of common HTTP security headers
3. Basic reflected input indicator (non-exploitative)

Only scan systems you own or have explicit permission to test.
"""

import socket
import requests
import argparse
from urllib.parse import urlparse, urlencode, urlunparse, parse_qsl

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]


def check_port(host, port, timeout=2):
    try:
        socket.create_connection((host, port), timeout=timeout)
        return True
    except OSError:
        return False


def normalize_url(target):
    if "://" not in target:
        return "https://" + target
    return target


def check_headers(response):
    results = []
    headers = {h.lower(): v for h, v in response.headers.items()}

    for header in SECURITY_HEADERS:
        if header.lower() in headers:
            results.append(f"[OK]   {header} present")
        else:
            results.append(f"[WARN] {header} missing")

    return results


def reflection_test(url):
    marker = "MINI_SCAN_TEST"
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query))
    query["q"] = marker

    test_url = urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path or "/",
        parsed.params,
        urlencode(query),
        parsed.fragment
    ))

    try:
        r = requests.get(test_url, timeout=5)
        if marker in r.text:
            return "[WARN] Input reflection detected (possible XSS vector)"
        return "[OK]   No reflection detected"
    except requests.RequestException:
        return "[INFO] Reflection test failed"


def main():
    parser = argparse.ArgumentParser(description="Simple Web Vulnerability Scanner")
    parser.add_argument("target", help="Target domain or URL")
    args = parser.parse_args()

    url = normalize_url(args.target)
    host = urlparse(url).hostname

    print("=== Simple Web Vulnerability Scanner ===")
    print(f"Target: {url}\n")

    print("== Port Check ==")
    for port in [80, 443]:
        if check_port(host, port):
            print(f"[OK]   Port {port} reachable")
        else:
            print(f"[INFO] Port {port} not reachable")

    print("\n== HTTP Header Check ==")
    try:
        response = requests.get(url, timeout=5)
        for line in check_headers(response):
            print(line)
    except requests.RequestException:
        print("[ERROR] Failed to fetch HTTP response")
        return

    print("\n== Reflection Indicator Check ==")
    print(reflection_test(url))

    print("\nScan completed.")


if __name__ == "__main__":
    main()
