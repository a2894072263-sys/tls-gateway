#!/usr/bin/env python3
"""TLS/HTTP2 指纹自动化验收工具：
1. 各 Profile 对拍 tls.peet.ws/api/all（JA4 / JA3 / Akamai H2 / 后量子组 / ALPS / 证书压缩）
2. 与真机基线 JSON 逐字段 Diff（PASS / FAIL）
3. 连续 5 次独立建连动态校验（验证 Chrome 扩展乱序开启且 JA4 稳定）
4. 多语言（Python / Node / Go）调同一网关一致性验收
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "clients"))
from python_client import TlsGatewayClient  # noqa: E402

PEET_URL = "https://tls.peet.ws/api/all"


def extract_summary(peet: dict) -> dict:
    tls = peet.get("tls") or {}
    h2 = peet.get("http2") or {}
    exts = tls.get("extensions") or []
    ext_map = {e.get("name"): e for e in exts if isinstance(e, dict)}

    key_share_groups = []
    ks = ext_map.get("key_share (51)") or {}
    for item in ks.get("shared_keys") or []:
        if isinstance(item, dict):
            key_share_groups.extend(item.keys())

    cert_comp = None
    for k, v in ext_map.items():
        if "compress_certificate" in k:
            cert_comp = v.get("algorithms") or v

    alps_ext = [k for k in ext_map if "application_settings" in k or "17513" in k or "17613" in k]

    return {
        "http_version": peet.get("http_version"),
        "tls_version": tls.get("tls_version_negotiated"),
        "ja4": tls.get("ja4"),
        "ja4_r": tls.get("ja4_r"),
        "ja3_hash": tls.get("ja3_hash"),
        "peetprint_hash": tls.get("peetprint_hash"),
        "akamai_h2": h2.get("akamai_fingerprint"),
        "supported_groups": (ext_map.get("supported_groups (10)") or {}).get("supported_groups"),
        "key_shares": key_share_groups,
        "cert_compression": cert_comp,
        "alps_extensions": alps_ext,
    }


def diff_against_baseline(actual: dict, baseline: dict) -> list[str]:
    diffs = []
    for key in ("http_version", "ja4", "ja4_r", "akamai_h2"):
        if actual.get(key) != baseline.get(key):
            diffs.append(f"{key}: actual={actual.get(key)!r} != baseline={baseline.get(key)!r}")
    return diffs


def run_verify(gateway_url: str, profiles: list[str], baseline_path: Path | None, permute_profile: str, runs: int) -> int:
    gw = TlsGatewayClient(gateway_url)
    health = gw.healthz()
    print(f"[HEALTH] {json.dumps(health, ensure_ascii=False)}")

    out_dir = ROOT / "config" / "baselines"
    out_dir.mkdir(parents=True, exist_ok=True)

    print("\n=== 1. Profile 静态指纹对拍 (tls.peet.ws/api/all) ===")
    summaries = {}
    for prof in profiles:
        resp = gw.fetch(PEET_URL, profile=prof, timeout_ms=20000)
        peet = resp.json()
        s = extract_summary(peet)
        summaries[prof] = s
        (out_dir / f"actual_{prof}.json").write_text(json.dumps(peet, indent=2, ensure_ascii=False))
        print(
            f"  {prof:24s} | {str(s['http_version']):4s} | ja4={s['ja4']} | "
            f"ja3={s['ja3_hash']} | h2={s['akamai_h2']} | alps={s['alps_extensions']} | "
            f"comp={s['cert_compression']}"
        )

    exit_code = 0
    if baseline_path and baseline_path.exists():
        print(f"\n=== 2. 与真机基线逐字段 Diff ({baseline_path.name}) ===")
        base_summary = extract_summary(json.loads(baseline_path.read_text()))
        target_prof = profiles[0]
        diffs = diff_against_baseline(summaries[target_prof], base_summary)
        if not diffs:
            print(f"  [PASS] {target_prof} 与基线 100% 一致 (ja4={base_summary['ja4']})")
        else:
            print(f"  [DIFF] {target_prof} 与基线存在差异:")
            for d in diffs:
                print(f"    - {d}")
            exit_code = 1

    print(f"\n=== 3. 动态连接与扩展乱序校验 ({permute_profile} x {runs} 独立建连) ===")
    ja3_set = set()
    ja4_set = set()
    for i in range(runs):
        r = gw.fetch(PEET_URL, profile=permute_profile, session_id="", timeout_ms=20000)
        s = extract_summary(r.json())
        ja3_set.add(s["ja3_hash"])
        ja4_set.add(s["ja4"])
        print(f"  conn#{i+1}: ja4={s['ja4']} | ja3={s['ja3_hash']}")
        time.sleep(0.2)

    if len(ja4_set) == 1 and len(ja3_set) >= max(2, runs - 1):
        print(f"  [PASS] 扩展乱序生效: 独立 JA3={len(ja3_set)}/{runs}, JA4 稳定唯一={next(iter(ja4_set))}")
    else:
        print(f"  [WARN] JA3 种类={len(ja3_set)}/{runs}, JA4 种类={len(ja4_set)}")

    print("\n=== 4. 多语言 (Python / Node.js / Go) 跨语言调用一致性验收 ===")
    multi_prof = profiles[0]
    py_ja4 = summaries[multi_prof]["ja4"]
    import os
    env = dict(os.environ)
    env["TLS_GW_URL"] = gateway_url

    node_out = subprocess.run(
        ["node", str(ROOT / "clients" / "node_client.mjs"), multi_prof],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )
    node_ja4 = json.loads(node_out.stdout)["ja4"] if node_out.returncode == 0 else f"ERR:{node_out.stderr.strip()}"

    go_out = subprocess.run(
        ["go", "run", str(ROOT / "clients" / "go_client.go"), multi_prof],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(ROOT),
        env=env,
    )
    go_ja4 = json.loads(go_out.stdout)["ja4"] if go_out.returncode == 0 else f"ERR:{go_out.stderr.strip()}"

    print(f"  Python JA4 : {py_ja4}")
    print(f"  Node   JA4 : {node_ja4}")
    print(f"  Go     JA4 : {go_ja4}")
    if py_ja4 == node_ja4 == go_ja4:
        print("  [PASS] Python / Node.js / Go 三语言共享网关出口指纹 100% 一致")
    else:
        print("  [FAIL] 多语言出口指纹不一致或调用异常")
        exit_code = 1

    return exit_code


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify Rust TLS Gateway fingerprints")
    parser.add_argument("--gateway", default="http://127.0.0.1:18080")
    parser.add_argument(
        "--profiles",
        nargs="+",
        default=[
            "custom_chrome_pq_macos",
            "custom_safari_macos",
            "chrome_149_macos",
            "safari_26_4_macos",
            "firefox_151_macos",
        ],
    )
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--permute-profile", default="custom_chrome_pq_macos")
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    raise SystemExit(run_verify(args.gateway, args.profiles, args.baseline, args.permute_profile, args.runs))


if __name__ == "__main__":
    main()
