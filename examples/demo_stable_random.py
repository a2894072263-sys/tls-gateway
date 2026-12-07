#!/usr/bin/env python3
"""Minimal demo: 100% stable randomized Chrome TLS/HTTP2 fingerprint."""

import time
import tls_gw as requests_
from tls_gw import random_fingerprint

URL = "https://zigzag.kr/catalog/products/171900742"
ECHO = "https://tls.browserleaks.com/json"
HEADERS = [
    (
        "user-agent",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    ),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("accept-language", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
]

passed, ja3s, ja4s, h2s = 0, set(), set(), set()

for i in range(1, 11):
    fp = random_fingerprint(
        base="chrome",
        enable_ech_grease=False,
        curves_list="X25519MLKEM768:X25519:P-256:P-384",
    )
    info = requests_.get(ECHO, custom_fp=fp, timeout=10).json()
    r = requests_.get(URL, custom_fp=fp, headers=HEADERS, replace_default_headers=True)

    ok = r.status_code == 200 and len(r.content) > 50000 and r.headers.get("server") == "istio-envoy"
    passed += int(ok)
    ja3 = info.get("ja3_hash", "-")
    ja4 = info.get("ja4", "-")
    h2 = info.get("akamai_hash", "-")
    ja3s.add(ja3)
    ja4s.add(ja4)
    h2s.add(h2)
    print(
        f"#{i:02d} {'PASS' if ok else 'FAIL'} | {r.status_code} {len(r.content):7d}B "
        f"{r.headers.get('server')} | JA4={ja4} | JA3={ja3} | H2={h2}"
    )
    time.sleep(0.25)

print(f"\n汇总: 通过={passed}/10 | 独立JA3={len(ja3s)} | 独立JA4={len(ja4s)} | 独立H2={len(h2s)}")
