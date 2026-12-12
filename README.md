# tls-gateway

[![PyPI version](https://img.shields.io/pypi/v/tls-gateway.svg)](https://pypi.org/project/tls-gateway/)
[![Python versions](https://img.shields.io/pypi/pyversions/tls-gateway.svg)](https://pypi.org/project/tls-gateway/)
[![GitHub Release](https://img.shields.io/github/v/release/a2894072263-sys/tls-gateway)](https://github.com/a2894072263-sys/tls-gateway/releases)

基于 Rust `wreq` (`=6.0.0-rc.31`) + `wreq-util` (`=3.0.0-rc.14`) + BoringSSL + HTTP/2 + `tokio` + `axum` + `moka` 构建的高并发 TLS / HTTP2 指纹客户端与多语言转发网关。

通过 `maturin` (`bindings = "bin"`) 将对应平台的 `tls-gateway` 单二进制与 52 套内置浏览器/魔改指纹配置直接打进跨平台 Python Wheel：**用户无需安装 Rust 或 C++ 编译环境，`pip install tls-gateway` 一步即可直接使用。**

---

## 一、安装（`pip` 一键安装）

```bash
pip install tls-gateway
```

- **更新到最新版本**：

```bash
pip install -U tls-gateway
```

- **国内镜像源刚发版尚未同步时（直连 PyPI 官方源）**：

```bash
pip install -U -i https://pypi.org/simple tls-gateway
```

- **已预编译支持的平台（Python 3.10 – 3.14 通用，免编译）**：

| 操作系统 | 架构 | Wheel 平台标识 |
| --- | --- | --- |
| macOS (Apple Silicon) | arm64 | `macosx_11_0_arm64` |
| macOS (Intel) | x86_64 | `macosx_11_0_x86_64` |
| Linux (x86_64) | x86_64 | `manylinux_2_28_x86_64` |
| Linux (ARM64) | aarch64 | `manylinux_2_28_aarch64` |
| Windows (64-bit) | x86_64 | `win_amd64` |

> 包内同时提供 `import tls_gateway` 与 `import tls_gw` 两个等价导入名，兼容新旧代码，且自带 PEP 561 `py.typed` 类型标注（PyCharm / VS Code 完整代码补全）。

---

## 二、Python 使用文档

### 1. 极简无状态请求（无需 `with`，用法对齐 `requests`）

首次发起请求时自动在后台拉起内置 Rust 网关，Python 进程退出时自动清理，无需手工启动服务或写 `with` 语句；模块级 `get` / `post` 默认 `session_id=""`，每次请求都会重新做完整 TLS 握手。

```python
import tls_gateway as requests_

r = requests_.get("https://tls.browserleaks.com/json")
print(r.status_code, r.http_version, r.json()["ja4"])

# 支持 get / post / put / patch / delete / head / options / request
r2 = requests_.post(
    "https://httpbin.org/post",
    json={"hello": "world"},
    timeout=10,
)
print(r2.status_code, r2.json()["json"])
```

### 2. 指定 52 套内置指纹（IDE 自动补全 & 市场份额加权随机）

```python
import tls_gateway as requests_
from tls_gateway import Profile

# 方式 A：使用 Profile 枚举（输入 Profile. 即可列出全部 52 套指纹，零拼写错误）
r1 = requests_.get("https://tls.browserleaks.com/json", profile=Profile.SAFARI_26_4_MACOS)

# 方式 B：直接传字符串（PyCharm / VS Code 同样自动提示）
r2 = requests_.get("https://tls.browserleaks.com/json", profile="firefox_151_macos")

# 方式 C：按全球浏览器真实市场占有率加权随机抽签
r3 = requests_.get("https://tls.browserleaks.com/json", profile=Profile.RANDOM_WEIGHTED)

# 查看当前网关已加载的全部 52 套指纹
print(requests_.list_profiles()["count"])
```

全部 52 套可选指纹明细与 `random_weighted` 权重分布见 [PROFILES.md](https://github.com/a2894072263-sys/tls-gateway/blob/main/PROFILES.md)。

### 3. 运行时随机魔改指纹（推荐：`random_fingerprint`）

`random_fingerprint(...)` 遵循统一的三态参数规则：
- **不传（`None`）**：从对应浏览器家族的协议合法池自动随机；
- **传单值**：强制锁定为该值（如 `enable_ech_grease=False`）；
- **传列表 / 元组**：从你的候选池随机抽选（如 `initial_window_size=[6291456, 4194304]`）；
- **传 `seed=<int>`**：固定随机种子，可 100% 复现某次抽到的指纹组合。

```python
import tls_gateway as requests_
from tls_gateway import random_fingerprint

# 稳定随机 Chrome 推荐写法：
# 1) enable_ech_grease=False 去除模拟 ECH GREASE 特征
# 2) curves_list 保留后量子 X25519MLKEM768，保证 ClientHello > 512B 避免自动插入 padding(21)
# 其余字段（OS 底座 / 扩展乱序 JA3 / ALPS 码点 JA4 / 证书压缩 / H2 窗口）每次自动随机
fp = random_fingerprint(
    base="chrome",
    enable_ech_grease=False,
    curves_list="X25519MLKEM768:X25519:P-256:P-384",
)

r = requests_.get("https://tls.browserleaks.com/json", custom_fp=fp)
d = r.json()
print("JA4:", d["ja4"], "JA3:", d["ja3_hash"], "H2:", d.get("akamai_hash"))

# 也可以一键全家族自动随机（Chrome / Safari / Firefox 混合）
r_any = requests_.get("https://tls.browserleaks.com/json", custom_fp="random")
```

### 4. 精准手工定制魔改（`CustomFingerprint` + `CustomTls` + `CustomHttp2`）

只需填写你想覆盖的字段，未填字段自动继承 `base_profile` 底座（可选 `custom_chrome_pq_macos` / `custom_chrome_pq_windows` / `custom_safari_macos` / `custom_safari_webkit_macos` / `custom_firefox_macos`）：

```python
import tls_gateway as requests_
from tls_gateway import CustomFingerprint, CustomHttp2, CustomTls

fp = CustomFingerprint(
    base_profile="custom_chrome_pq_macos",
    tls=CustomTls(
        curves_list="X25519MLKEM768:X25519:P-256:P-384",
        alps_use_new_codepoint=True,
        enable_ech_grease=False,
        permute_extensions=True,
        cert_compressors=["brotli"],
    ),
    http2=CustomHttp2(
        initial_window_size=6291456,
        initial_connection_window_size=15728640,
        max_header_list_size=262144,
    ),
)

r = requests_.get("https://tls.browserleaks.com/json", custom_fp=fp)
print(r.status_code, r.json()["ja4"])
```

### 5. 会话复用（`Session`）与高并发异步（`AsyncSession`）

`Session` / `AsyncSession` 默认分配独立 `session_id`，在 Rust 侧复用 CookieJar、HTTP/2 连接池与 TLS Session Ticket：

```python
import asyncio
import tls_gateway as requests_
from tls_gateway import AsyncSession, Profile, Session

# 同步会话（自动管理 Cookie 与连接复用）
with Session(profile=Profile.SAFARI_26_4_MACOS) as s:
    r1 = s.get("https://httpbin.org/cookies/set/demo/123", allow_redirects=True)
    r2 = s.get("https://httpbin.org/cookies")
    print(r2.json())

# 异步高并发（配合 asyncio.gather）
async def fetch_batch(urls: list[str]) -> None:
    async with AsyncSession(profile=Profile.CHROME_149_MACOS) as client:
        resps = await asyncio.gather(*(client.get(u) for u in urls))
        for resp in resps:
            print(resp.status_code, resp.elapsed_ms, resp.url)

asyncio.run(fetch_batch(["https://tls.browserleaks.com/json"] * 5))
```

### 6. 代理、有序请求头与 `replace_default_headers`

- **代理**：支持 `proxy="http://user:pass@host:port"`、`proxy="socks5h://host:port"`，也兼容 `requests` 风格的 `proxies={"https": "http://127.0.0.1:7890"}`。
- **严格保留 Header 顺序**：传入列表 `[("user-agent", "..."), ("accept", "...")]` 而不是无序拼接。
- **`replace_default_headers=True`**：彻底清空 Profile 自带的浏览器默认导航头（如 `sec-fetch-mode: navigate`、`upgrade-insecure-requests`），**发 XHR / GraphQL / JSON API 请求或完全自管请求头时务必开启**，避免导航头与 API 头混发冲突。

```python
import tls_gateway as requests_
from tls_gateway import random_fingerprint

fp = random_fingerprint(
    base="chrome",
    enable_ech_grease=False,
    curves_list="X25519MLKEM768:X25519:P-256:P-384",
)

api_headers = [
    ("content-type", "application/json"),
    ("accept", "*/*"),
    ("origin", "https://example.com"),
    ("referer", "https://example.com/"),
    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"),
]

r = requests_.post(
    "https://httpbin.org/post",
    custom_fp=fp,
    headers=api_headers,
    cookies={"session_token": "abc"},
    json={"ping": 1},
    replace_default_headers=True,
    # proxies={"https": "http://127.0.0.1:7890"},
)
print(r.status_code)
```

### 7. 高并发抗封调度：`AdaptivePool` / `IdentityPool` / `build_browser_headers`（v0.2.0+）

针对按 JA4 + JA4H 动态限频的风控站点，SDK 内置三项通用组件（全站点通用）：

```python
import tls_gateway as tls_gw

# 1) 自适应宽指纹熔断池：按域名统计健康度，代理异常不拉黑指纹，命中拦截自动指数冷却并切换其他真实浏览器
with tls_gw.AdaptivePool(
    proxies=["http://proxy-a:8080", "http://proxy-b:8080"],
    verify=False,  # 可选：跳过自签/抓包代理证书校验
    http1_fallback=True,  # 可选：H2 全轮拦截时自动切换 HTTP/1.1 独立 JA4H 轨道回退
    cookies_factory=tls_gw.random_analytics_cookies,  # 可选（默认关闭）：按需打散 JA4H-c（Cookie 名称集合哈希）
    proxy_headers_fn=lambda p: [("Proxy-Provider", "sail")] if p and ":33128" in p else None,
) as pool:
    # header_mode="navigate" / "cors" 自动生成与当前 TLS 严格配套且多语言分散的有序头
    r_page = pool.get("https://example.com/item/1", header_mode="navigate", attempts=4)
    r_api = pool.post(
        "https://api.example.com/graphql",
        header_mode="cors",
        origin="https://example.com",
        referer="https://example.com/",
        json={"query": "{ ok }"},
    )
    print(pool.health_snapshot())

# 2) 虚拟用户会话池（v0.3.0 推荐）：复用 CookieJar / H2 / TLS 1.3 PSK + OS/TTL 对齐 + 自动预热/Referer 链 + 熔断自愈
with tls_gw.IdentityPool(
    size=16,
    os_filter="unix",  # 仅用 TTL=64 的 macOS/iOS/Android/Linux 预设，对齐 Linux 代理机内核 TCP 栈
    warmup_url="https://example.com/",  # 新身份出生自动预热首页建连并拿 Cookie
    auto_referer=True,  # 自动沿用前序页面 URL 作为 Referer / Origin
    jitter=(0.1, 0.5),  # 可选：对数正态拟人节拍抖动
    min_interval=0.2,  # 可选：单身份最小请求间隔（总并发靠 size 并行撑起）
    http1_fallback=True,  # H2 全轮拦截自动切 H1 轨道回退
    max_requests_per_identity=50,
    ttl_secs=300,
) as ipool:
    # 一站式高可用抓取（自动复用会话，命中拦截自动淘汰受损身份 + 冷却 Profile + 换新身份重试）
    r = ipool.get("https://example.com/detail", header_mode="navigate", attempts=3)
    # 也可手动取出同一虚拟身份完成连续多步操作（页面 -> XHR API 共享 session 与 Referer）
    user = ipool.acquire()
    user.get("https://example.com/item/1", header_mode="navigate")
    r_api = user.post("https://api.example.com/graphql", header_mode="cors", json={"query": "{ ok }"})
    if r_api.status_code == 403:
        user.retire()  # 主动淘汰受损身份并销毁远端 session

# 3) 单独生成与指定 Profile 严格配套的 JA4H 有序浏览器头
headers = tls_gw.build_browser_headers("safari_26_4_macos", mode="cors", origin="https://example.com")
```

### 8. 常用参数与环境变量速查

| 参数 / 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `profile` | `"chrome_149_macos"` | 52 套内置/自定义模板名或 `Profile` 枚举 |
| `custom_fp` | `None` | 运行时魔改对象（`CustomFingerprint` / `dict` / `"random"`） |
| `session_id` | `get/post` 为 `""`；`Session` 自动生成 | 相同 `session_id` 复用 Cookie 与连接；传 `""` 每次全新握手 |
| `replace_default_headers` | `False` | `True` 时仅发本次 `headers`；`False` 时在保持默认浏览器头顺序的基础上覆盖/追加 |
| `proxy` / `proxies` | `None` | 支持 `http://`、`https://`、`socks5://`、`socks5h://` |
| `proxy_headers` | `None` | 发送给代理服务器（HTTP `CONNECT` 隧道）的自定义头 |
| `verify` | `True` | 是否校验上游 TLS 证书（调试/自签代理可传 `False`） |
| `force_http1` | `False` | 强制降级使用 HTTP/1.1 |
| `allow_redirects` | `False` | 是否自动跟随 3xx 重定向（最多 10 跳） |
| `TLS_GW_URL` | `http://127.0.0.1:18080` | 指定已独立部署的远端或本地网关地址（非本机地址不会自动拉起子进程） |
| `TLS_GW_BIN` | 自动探测 | 显式指定 `tls-gateway` 二进制路径（默认按 venv `bin/Scripts` → `PATH` → 源码目录自动定位） |
| `TLS_GW_PROFILES` | 内置 52 套配置 | 显式挂载外部 `profiles.toml` 文件，支持 `POST /v1/profiles/reload` 热重载 |

---

## 三、独立运行网关与多语言调用（Go / Node.js / Java）

安装完 `tls-gateway` 后，命令行也会自动安装 `tls-gateway` 可执行文件，可直接作为独立微服务常驻供任意语言调用：

```bash
# 直接启动（默认加载内置 52 套指纹，也可通过 --profiles 指定外部 TOML）
tls-gateway --listen 127.0.0.1:18080 --max-concurrency 2000 --max-sessions 10000

# Linux/macOS 高并发推荐额外开启 Unix Domain Socket，零本机端口消耗
tls-gateway --listen 127.0.0.1:18080 --uds /tmp/tls-gw.sock
```

| 网关接口 | 说明 |
| --- | --- |
| `GET /healthz` | 健康检查、已加载 Profile 数、缓存会话数、剩余并发槽位 |
| `GET /v1/profiles` | 查看已注册的全部内置与魔改 Profile |
| `POST /v1/profiles/reload` | 热重载外部 `profiles.toml` 并清空旧会话缓存 |
| `DELETE /v1/sessions/{id}` | 清理指定 `session_id`（传 `all` 清空全部会话） |
| `POST /v1/fetch` | 核心转发接口（有序二维数组传输请求头，避免破坏浏览器 Header 顺序） |

多语言客户端示例见 [clients/](https://github.com/a2894072263-sys/tls-gateway/tree/main/clients)（Python / Node.js / Go）。

---

## 四、源码编译与更多文档

```bash
# 源码编译 Rust 单二进制
cargo build --release

# 打包当前平台 Python Wheel
pip install maturin
maturin build --release -o dist
```

- 全部 52 套可选指纹与 `random_weighted` 权重速查：[PROFILES.md](https://github.com/a2894072263-sys/tls-gateway/blob/main/PROFILES.md)
- 指纹魔改字段详解、`wreq` 升级 SOP 与排错速查：[GUIDE.md](https://github.com/a2894072263-sys/tls-gateway/blob/main/GUIDE.md)
- 完整示例代码集：[examples/](https://github.com/a2894072263-sys/tls-gateway/tree/main/examples)
