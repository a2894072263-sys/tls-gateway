# Rust BoringSSL + HTTP/2 高并发多语言指纹网关 (`tls-gateway` / `tls-gw`)

基于 `wreq` (`=6.0.0-rc.31`) + `wreq-util` (`=3.0.0-rc.14`) + `tokio` + `axum` + `moka` 构建的单二进制 TLS/HTTP2 指纹网关，通过 `maturin` (`bindings = "bin"`) 打包为开箱即用的跨平台 Python Wheel（内置二进制与 52 套指纹配置，无需用户安装 Rust）。

## 一键安装（Python，免 Rust 环境）

```bash
# 从 GitHub Releases 安装对应平台的预编译 Wheel（推荐，无需本地编译）
# 查看全部平台包：https://github.com/a2894072263-sys/tls-gateway/releases
pip install https://github.com/a2894072263-sys/tls-gateway/releases/latest/download/<对应平台.whl>

# 或在本地源码目录直接打包安装
pip install maturin
maturin build --release -o dist
pip install dist/*.whl
```

```python
import tls_gw as requests_
from tls_gw import random_fingerprint

# 无需手启网关、无需 with，首次请求自动拉起内置 Rust 网关并在退出时清理
fp = random_fingerprint(
    base="chrome",
    enable_ech_grease=False,
    curves_list="X25519MLKEM768:X25519:P-256:P-384",
)
r = requests_.get("https://tls.browserleaks.com/json", custom_fp=fp)
print(r.status_code, r.json()["ja4"], r.json()["ja3_hash"])
```

## 架构特点

1. **上游依赖单文件隔离**：仅 `src/adapter.rs` 直接引用 `wreq`/`wreq-util`，对外 HTTP/JSON 协议在 `src/protocol.rs` 长期冻结。
2. **深度魔改免重编 + 热重载**：在 `config/profiles.toml` 中可同时声明内置最新浏览器预设（`chrome_149`、`safari_26_4`、`firefox_151`、`edge_148`）与深度自定义私有 BoringSSL + HTTP/2 Profile（后量子曲线 `X25519MLKEM768`、ALPS 新码点 `0x44cd`、证书压缩、扩展乱序/固定序、H2 `SETTINGS` 顺序与伪头顺序），修改后调用 `POST /v1/profiles/reload` 热生效。
3. **高并发会话复用**：`moka` LRU+TTL 会话池按 `(session_id, profile, proxy, force_http1, follow_redirects)` 复用独立 `Client`（CookieJar + H2 连接池 + TLS Session Ticket），支持 `Semaphore` 并发闸门保护与 Unix Domain Socket 监听。
4. **全语言复用**：Python、Node.js、Go、Java 等任意语言直接调用 `POST /v1/fetch`（有序二维数组传输请求头，避免 JSON Object 破坏浏览器 Header 顺序）。

## 编译与启动

```bash
# 1. 编译发布版单二进制
cargo build --release

# 2. 启动网关（TCP + 可选 UDS）
./target/release/tls-gateway \
  --listen 127.0.0.1:18080 \
  --profiles config/profiles.toml \
  --max-concurrency 2000 \
  --max-sessions 10000
```

## 常用接口

| 接口 | 说明 |
| --- | --- |
| `GET /healthz` | 健康状态、已加载 Profile 数、活跃会话数、剩余并发槽位 |
| `GET /v1/profiles` | 查看已注册的全部内置与魔改 Profile |
| `POST /v1/profiles/reload` | 热重载 `config/profiles.toml` 并清空旧会话缓存 |
| `DELETE /v1/sessions/{id}` | 清理指定 `session_id`（传 `all` 清空全部会话） |
| `POST /v1/fetch` | 核心转发接口 |

## 自动化验证

```bash
python3 verify/verify_fingerprint.py --gateway http://127.0.0.1:18080
```

## 详细文档

- 全部 52 套可选指纹与 `random_weighted` 权重速查：[PROFILES.md](./PROFILES.md)
- 指纹魔改字段详解、`wreq` 版本升级 SOP 与排错速查：[GUIDE.md](./GUIDE.md)

