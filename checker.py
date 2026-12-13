#!/usr/bin/env python3
"""Check proxy subscription links (vless/vmess/trojan/ss) for basic validity.

Usage: python3 checker.py links.txt
       cat links.txt | python3 checker.py -
"""
import base64
import sys
from urllib.parse import urlparse, parse_qs

SCHEMES = {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic"}


def check(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    parsed = urlparse(line)
    scheme = parsed.scheme.lower()
    if scheme not in SCHEMES:
        return f"UNKNOWN scheme={scheme or '?'}"
    if scheme == "vmess":
        payload = line[len("vmess://"):]
        try:
            base64.b64decode(payload + "=" * (-len(payload) % 4))
            return "OK vmess (base64 payload decodes)"
        except Exception:
            return "BAD vmess (payload is not valid base64)"
    host = parsed.hostname or "?"
    port = parsed.port or "?"
    query = parse_qs(parsed.query)
    transport = query.get("type", ["tcp"])[0]
    security = query.get("security", ["none"])[0]
    return f"OK {scheme} host={host} port={port} type={transport} security={security}"


def main():
    source = sys.argv[1] if len(sys.argv) > 1 else "-"
    lines = sys.stdin if source == "-" else open(source, encoding="utf-8")
    ok = bad = 0
    for line in lines:
        result = check(line)
        if result is None:
            continue
        print(result)
        if result.startswith("OK"):
            ok += 1
        else:
            bad += 1
    print(f"total ok={ok} bad={bad}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
