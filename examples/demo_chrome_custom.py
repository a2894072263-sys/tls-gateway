#!/usr/bin/env python3
"""Chrome-only TLS ClientHello A/B test (comparing enable_ech_grease=True vs False)."""

from __future__ import annotations

import re
import time
import uuid

import tls_gw as requests_
from tls_gw import CustomFingerprint, CustomHttp2, CustomTls, random_fingerprint

PAGE_URL = "https://zigzag.kr/catalog/products/171900742"
API_URL = "https://api.zigzag.kr/api/2/graphql/GetCatalogProductDetailPageOption"
PEET_URL = "https://tls.peet.ws/api/all"

CHROME_PAGE_HEADERS = [
    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"),
    ("accept-language", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
]

CHROME_API_HEADERS = [
    ("content-type", "application/json"),
    ("accept", "*/*"),
    ("origin", "https://zigzag.kr"),
    ("referer", "https://zigzag.kr/"),
    ("sec-fetch-site", "same-site"),
    ("sec-fetch-mode", "cors"),
    ("sec-fetch-dest", "empty"),
    ("accept-language", "ko-KR,ko;q=0.9"),
    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"),
]

SMALL_QUERY = {
    "operationName": "IsLoggedIn",
    "variables": {},
    "query": "query IsLoggedIn { isLoggedIn }",
}


def get_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:50] if m else ""


def probe_ja4(fp: CustomFingerprint) -> dict[str, str]:
    for url in (PEET_URL, "https://tls.browserleaks.com/json"):
        try:
            d = requests_.get(url, custom_fp=fp, timeout=10).json()
            if "tls" in d:
                return {"ja4": str(d["tls"].get("ja4")), "ja3_hash": str(d["tls"].get("ja3_hash"))}
            return {"ja4": str(d.get("ja4", "N/A")), "ja3_hash": str(d.get("ja3_hash", "N/A"))}
        except Exception:
            continue
    return {"ja4": "timeout", "ja3_hash": "timeout"}


def main() -> None:
    print("=== 1. Chrome 定制对照：仅切换 enable_ech_grease (True vs False) ===")
    ab_cases = [
        (
            "chrome_macos_ech_ON",
            CustomFingerprint(
                base_profile="custom_chrome_pq_macos",
                tls=CustomTls(enable_ech_grease=True, permute_extensions=True),
            ),
        ),
        (
            "chrome_macos_ech_OFF",
            CustomFingerprint(
                base_profile="custom_chrome_pq_macos",
                tls=CustomTls(enable_ech_grease=False, permute_extensions=True),
            ),
        ),
        (
            "chrome_win_ech_OFF",
            CustomFingerprint(
                base_profile="custom_chrome_pq_windows",
                tls=CustomTls(enable_ech_grease=False, permute_extensions=True),
            ),
        ),
        (
            "chrome_ech_OFF_classic_curve",
            CustomFingerprint(
                base_profile="custom_chrome_pq_macos",
                tls=CustomTls(
                    curves_list="X25519:P-256:P-384",
                    enable_ech_grease=False,
                    alps_use_new_codepoint=False,
                    cert_compressors=["brotli", "zlib"],
                    permute_extensions=True,
                ),
                http2=CustomHttp2(initial_window_size=4194304),
            ),
        ),
    ]

    for label, fp in ab_cases:
        time.sleep(0.35)
        peet = probe_ja4(fp)
        r = requests_.get(
            PAGE_URL,
            custom_fp=fp,
            headers=CHROME_PAGE_HEADERS,
            replace_default_headers=True,
        )
        ok = r.status_code == 200 and len(r.content) > 50000 and r.headers.get("server") == "istio-envoy"
        print(
            f"  [{'PASS' if ok else 'FAIL'}] {label:28s} | ja4={peet['ja4']} | "
            f"status={r.status_code} | {len(r.content):7d}B | srv={r.headers.get('server')} | title={get_title(r.text)!r}"
        )

    print("\n=== 2. 仅 Chrome 随机魔改连续 5 次实测 (random_fingerprint(base='chrome', enable_ech_grease=False)) ===")
    passed = 0
    ja3_seen = set()
    ja4_seen = set()
    for i in range(5):
        time.sleep(0.35)
        fp = random_fingerprint(base="chrome", enable_ech_grease=False)
        peet = probe_ja4(fp)
        r = requests_.get(
            PAGE_URL,
            custom_fp=fp,
            headers=CHROME_PAGE_HEADERS,
            replace_default_headers=True,
        )
        ok = r.status_code == 200 and len(r.content) > 50000 and r.headers.get("server") == "istio-envoy"
        if ok:
            passed += 1
        ja3_seen.add(peet["ja3_hash"])
        ja4_seen.add(peet["ja4"])
        print(
            f"  run#{i+1} [{'PASS' if ok else 'FAIL'}] | ja4={peet['ja4']} | ja3={peet['ja3_hash']} | "
            f"status={r.status_code} | {len(r.content):7d}B | srv={r.headers.get('server')}"
        )
    print(f"  汇总: 主站通过={passed}/5, 独立 JA4={len(ja4_seen)}, 独立 JA3={len(ja3_seen)}")

    print("\n=== 3. 仅 Chrome 随机魔改连续 3 次测 GraphQL 接口 (带随机 ZIGZAGUUID) ===")
    api_ok = 0
    for i in range(3):
        time.sleep(0.35)
        fp = random_fingerprint(base="chrome", enable_ech_grease=False)
        r = requests_.post(
            "https://api.zigzag.kr/api/2/graphql/IsLoggedIn",
            custom_fp=fp,
            headers=CHROME_API_HEADERS,
            cookies={"ZIGZAGUUID": str(uuid.uuid4())},
            json=SMALL_QUERY,
            replace_default_headers=True,
        )
        ok = r.status_code == 200 and len(r.content) > 0 and r.headers.get("server") == "istio-envoy"
        if ok:
            api_ok += 1
        print(
            f"  api#{i+1} [{'PASS' if ok else 'FAIL'}] | status={r.status_code} | "
            f"{len(r.content):4d}B | srv={r.headers.get('server')} | body={r.text[:80]}"
        )
    print(f"  汇总: GraphQL 通过={api_ok}/3")


if __name__ == "__main__":
    main()
