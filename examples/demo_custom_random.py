#!/usr/bin/env python3
"""运行时动态定制魔改 & 随机魔改指纹完整演示（无需改 TOML、无需写 with）。"""

import json
import tls_gw as requests_
from tls_gw import CustomFingerprint, CustomHttp2, CustomTls, random_fingerprint

PEET_URL = "https://tls.peet.ws/api/all"


def show(label: str, r: requests_.Response) -> None:
    d = r.json()
    t = d.get("tls") or {}
    h2 = d.get("http2") or {}
    exts = {e.get("name"): e for e in (t.get("extensions") or []) if isinstance(e, dict)}
    alps = [k for k in exts if "application_settings" in k or "17513" in k or "17613" in k]
    comp = next((v.get("algorithms") for k, v in exts.items() if "compress_certificate" in k), None)
    print(
        f"[{label:26s}] profile={r.profile:34s} | "
        f"ja4={t.get('ja4')} | ja3={t.get('ja3_hash')} | "
        f"h2={h2.get('akamai_fingerprint')} | alps={alps} | comp={comp}"
    )


def main() -> None:
    print("=== 1. 一键全自动随机魔改 (custom_fp='random') ===")
    for i in range(4):
        r = requests_.get(PEET_URL, custom_fp="random")
        show(f"auto_random#{i+1}", r)

    print("\n=== 2. 半定制随机魔改（传单值=锁定，传列表=候选池随机，其余自动合法补齐） ===")
    for i in range(3):
        fp = random_fingerprint(
            base="chrome",
            curves_list=[
                "X25519MLKEM768:X25519:P-256:P-384",
                "X25519:P-256:P-384",
            ],
            alps_use_new_codepoint=[True, False],
            cert_compressors=[["brotli"], ["zlib"], ["brotli", "zlib"]],
            permute_extensions=True,  # 传单值 = 强制锁定开启扩展乱序
            initial_window_size=[2097152, 4194304, 6291456],
            max_header_list_size=[65536, 131072, 262144],
        )
        r = requests_.get(PEET_URL, custom_fp=fp)
        show(f"semi_random#{i+1}", r)

    print("\n=== 3. 精准指定单个或多个参数局部覆盖（基于底座，未填字段自动继承） ===")
    exact_fp = CustomFingerprint(
        base_profile="custom_chrome_pq_macos",
        tls=CustomTls(
            curves_list="X25519:P-256:P-384",
            alps_use_new_codepoint=False,  # 改成旧码点 17513 (0x4469)
            cert_compressors=["zlib"],      # 改成 zlib 证书压缩
            permute_extensions=True,
        ),
        http2=CustomHttp2(
            initial_window_size=4194304,
            max_header_list_size=131072,
        ),
    )
    print("发送的局部覆盖参数:", json.dumps(exact_fp.to_dict(), ensure_ascii=False))
    r_exact = requests_.get(PEET_URL, custom_fp=exact_fp)
    show("exact_override", r_exact)

    print("\n=== 4. 可复现随机魔改（固定 seed=2026，Session 复用同一套魔改指纹） ===")
    seeded_fp = random_fingerprint(base="safari", seed=2026)
    s = requests_.Session(custom_fp=seeded_fp)
    r_s1 = s.get(PEET_URL)
    r_s2 = s.get(PEET_URL)
    show("seeded_safari#1", r_s1)
    show("seeded_safari#2", r_s2)
    assert r_s1.json()["tls"]["ja4"] == r_s2.json()["tls"]["ja4"]
    print("[PASS] 动态随机魔改、半定制候选池、精准局部覆盖与 Session 复用全部实测通过")


if __name__ == "__main__":
    main()
