#!/usr/bin/env python3
"""tls_gw Python 完整调用示例：
演示 4 种常用方式：
1. 自动托管/复用后台网关（GatewayProcess）
2. requests 风格快捷调用（tls_gw.get / tls_gw.post）
3. 持久会话复用（Session：复用 CookieJar、H2 连接、TLS Ticket，支持有序头、自定义 Cookie、代理）
4. 高并发异步调用（AsyncSession + asyncio.gather + Unix Domain Socket）
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

# 如果已执行 `pip install -e python_sdk`，下面这行可省略，任意目录直接 `import tls_gw`
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python_sdk"))

import tls_gw

PEET_URL = "https://tls.peet.ws/api/all"
UDS_PATH = "/tmp/tls-gw-demo.sock"


def demo_sync() -> None:
    print("=== 1. 快捷调用（类 requests.get，无状态一次性连接） ===")
    r = tls_gw.get(PEET_URL, profile="custom_chrome_pq_macos")
    info = r.json()
    print(
        f"  status={r.status_code} | {r.http_version} | {r.elapsed_ms}ms | "
        f"ja4={info['tls']['ja4']} | h2={info['http2']['akamai_fingerprint']}"
    )

    print("\n=== 2. Session 会话复用（复用 CookieJar / H2 / TLS Ticket + 有序请求头） ===")
    with tls_gw.Session(
        profile="safari_26_4_macos",
        session_id="demo_account_01",
        # proxy="http://user:pass@127.0.0.1:7890",  # 按需传代理
    ) as s:
        # 2.1 文档请求（使用 Profile 默认有序头，仅增量覆盖 accept-language）
        r1 = s.get(PEET_URL, headers=[("accept-language", "ko-KR,ko;q=0.9")])
        j1 = r1.json()
        print(f"  [safari_26_4_macos] ja4={j1['tls']['ja4']} | ja3={j1['tls']['ja3_hash']}")

        # 2.2 模拟 API/POST 请求（用 replace_default_headers=True 去掉导航头，按精确顺序发送 API 头与 Cookie）
        api_headers = [
            ("accept", "*/*"),
            ("content-type", "application/json"),
            ("origin", "https://example.com"),
            ("referer", "https://example.com/"),
            ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Safari/605.1.15"),
        ]
        r2 = s.post(
            "http://127.0.0.1:18080/healthz",
            headers=api_headers,
            cookies={"DEMO_ID": "00000000-0000-0000-0000-000000000000"},
            replace_default_headers=True,
        )
        print(f"  [api_post_check] status={r2.status_code} (预期 405 Method Not Allowed 于 /healthz), health={s.healthz()}")

        # 2.3 释放当前会话
        s.clear_session()
        print(f"  [after_clear] health={s.healthz()}")


async def demo_async() -> None:
    print("\n=== 3. AsyncSession 高并发异步调用（走 Unix Domain Socket） ===")
    async with tls_gw.AsyncSession(
        uds=UDS_PATH,
        profile="custom_chrome_pq_macos",
        session_id="async_pool_01",
    ) as s:
        t0 = time.time()
        # 并发 50 次本地回环转发 + 3 次外网指纹核验
        local_tasks = [s.get("http://127.0.0.1:18080/healthz") for _ in range(50)]
        local_res = await asyncio.gather(*local_tasks)
        dt = time.time() - t0
        ok_cnt = sum(1 for r in local_res if r.status_code == 200)
        print(f"  [UDS 50并发] ok={ok_cnt}/50 in {dt:.3f}s ({50/dt:.0f} req/s)")

        # 并发切换不同 Profile
        ext_res = await asyncio.gather(
            s.get(PEET_URL, profile="custom_chrome_pq_macos", session_id=""),
            s.get(PEET_URL, profile="safari_26_4_macos", session_id=""),
            s.get(PEET_URL, profile="firefox_151_macos", session_id=""),
        )
        for r in ext_res:
            j = r.json()
            print(f"  [{r.profile:24s}] ja4={j['tls']['ja4']} | h2={j['http2']['akamai_fingerprint']}")


def main() -> None:
    # 自动托管后台网关：如果 127.0.0.1:18080 已经手动启动则直接复用；没启动则自动拉起并在脚本结束时关闭
    with tls_gw.ensure_gateway(listen="127.0.0.1:18080", uds=UDS_PATH):
        demo_sync()
        asyncio.run(demo_async())


if __name__ == "__main__":
    main()
