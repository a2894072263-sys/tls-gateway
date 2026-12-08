# `tls-gateway` 指纹魔改、新增与长期升级维护手册

本手册对应 `tls-gateway` 仓库根目录（`pip install tls-gateway` 对应源码仓库），覆盖四件事：
1. 在哪里改指纹、如何新增内置/深度魔改指纹并热重载生效；
2. 如何把真机抓包翻译成私有 Profile 并验证生效；
3. 以后升级 `wreq` / `wreq-util` / BoringSSL / 系统工具链的注意事项与回归流程；
4. 如何一键发布跨平台 Wheel 至 GitHub Releases 与 PyPI。

---

## 一、改指纹与新增指纹：修改位置总览

| 需求 | 修改文件 | 是否需要重新编译 | 生效方式 |
| --- | --- | --- | --- |
| 新增/切换内置浏览器版本（如 Chrome 149 / Safari 26.4 / Firefox 151 / OkHttp 5） | `config/profiles.toml` | **否** | `POST /v1/profiles/reload` 热重载 |
| 深度魔改 TLS（套件、曲线/后量子组、签名算法、ALPN/ALPS、GREASE、证书压缩、扩展乱序或固定扩展序） | `config/profiles.toml` | **否** | `POST /v1/profiles/reload` 热重载 |
| 深度魔改 HTTP/2（`SETTINGS` 顺序与值、`WINDOW_UPDATE`、伪头顺序、流依赖）与默认有序 Header | `config/profiles.toml` | **否** | `POST /v1/profiles/reload` 热重载 |
| 暴露 `wreq` 尚未映射到 TOML 的底层新参数（如 `key_shares`、`delegated_credentials`、复杂 `priorities` 树） | `src/profiles.rs` + `src/adapter.rs` | **是** | `cargo build --release` 后重启 |
| 源码级魔改 BoringSSL / `wreq` 底层 C/Rust 实现 | `Cargo.toml` 增加 `[patch.crates-io]` 指向本地 fork | **是** | `cargo build --release` 后重启 |

**95% 的日常修改和新增指纹都在 `config/profiles.toml` 完成，改完调一次热重载接口立即生效，无需重编 Rust、无需重启进程、上层 Python/Node/Go 代码零改动。**

---

## 二、如何新增或修改指纹（`config/profiles.toml` 实操）

### 2.1 新增一个内置浏览器预设（`kind = "preset"`）

在 `config/profiles.toml` 末尾追加一个区块，区块名 `[profiles.<自定义名称>]` 就是调用方传给 `POST /v1/fetch` 的 `profile` 字段值：

```toml
[profiles.my_safari_18_5]
kind = "preset"
preset_profile = "safari_18.5"
preset_platform = "macos"
enable_http2 = true
enable_default_headers = true
```

#### 命名规则注意（常见报错点）
- `preset_platform` 允许值：`windows`、`macos`、`linux`、`android`、`ios`。
- `preset_profile` 允许值（按 `wreq-util =3.0.0-rc.14` 实测枚举）：
  - **Chrome（下划线）**：`chrome_100` ~ `chrome_149`
  - **Edge（下划线）**：`edge_101`、`edge_122`、`edge_127`、`edge_131`、`edge_134` ~ `edge_148`
  - **Firefox（下划线）**：`firefox_109`、`firefox_117`、`firefox_128`、`firefox_133`、`firefox_135` ~ `firefox_151`、`firefox_private_135`/`136`、`firefox_android_135`
  - **Opera（下划线）**：`opera_116` ~ `opera_131`
  - **Safari（小数版本号用点号 `.`，不是下划线）**：`safari_15.3`、`safari_15.5`、`safari_15.6.1`、`safari_16`、`safari_16.5`、`safari_17.0`、`safari_17.2.1`、`safari_17.4.1`、`safari_17.5`、`safari_17.6`、`safari_18`、`safari_18.2`、`safari_18.3`、`safari_18.3.1`、`safari_18.5`、`safari_26`、`safari_26.1`、`safari_26.2`、`safari_26.3`、`safari_26.4`、`safari_ios_16.5`、`safari_ios_17.2`、`safari_ios_17.4.1`、`safari_ios_18.1.1`、`safari_ios_26`、`safari_ios_26.2`、`safari_ipad_18`、`safari_ipad_26`、`safari_ipad_26.2`
  - **OkHttp（点号 `.`）**：`okhttp_3.9`、`okhttp_3.11`、`okhttp_3.13`、`okhttp_3.14`、`okhttp_4.9`、`okhttp_4.10`、`okhttp_4.12`、`okhttp_5`

---

### 2.2 新增或深度魔改一个私有指纹（`kind = "custom"`）

每个自定义 Profile 由三段构成：`[profiles.<名称>.tls]`、`[profiles.<名称>.http2]`、`[profiles.<名称>.headers]`。

#### A. TLS 段全字段说明（`[profiles.<名称>.tls]`）

| 字段 | 类型 / 示例 | 对指纹的具体影响 |
| --- | --- | --- |
| `min_tls_version` / `max_tls_version` | `"1.2"` / `"1.3"` | 控制 `supported_versions`（`0x002b`）范围 |
| `curves_list` | `"X25519MLKEM768:X25519:P-256:P-384"` | 控制 `supported_groups`（`0x000a`）与 `key_share`（`0x0033`）；加 `X25519MLKEM768` 可开启 Chrome/Safari 后量子混合密钥交换 |
| `cipher_list` | 冒号分隔 OpenSSL/BoringSSL 套件名 | 直接决定 `JA4` 的 `b` 段与套件数量（`a` 段第 6~7 位） |
| `sigalgs_list` | 冒号分隔签名算法名（如 `ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:...`） | 直接决定 `JA4` 的 `c` 段后半部分（签名算法哈希） |
| `alpn_protocols` | `["h2", "http/1.1"]` 或 `["http/1.1"]` | 决定 `JA4` 的 `a` 段末尾 2 字符（`h2` / `h1`）及是否协商 HTTP/2 |
| `alps_protocols` | `["h2"]`（Chrome 专用；Safari/Firefox 留空 `[]`） | 是否发送 `application_settings` 扩展 |
| `alps_use_new_codepoint` | `true`（`17613` / `0x44cd`，Chrome 133+） / `false`（`17513` / `0x4469`，旧 Chrome） | 直接改变扩展编号与 `JA4` 的 `c` 段 |
| `grease_enabled` | `true` / `false` | 控制是否在套件/扩展/曲线/版本中插入 RFC 8701 GREASE 值（Chrome/Safari 为 `true`，Firefox 为 `false`） |
| `enable_ech_grease` | `true` / `false` | 是否发送 Encrypted Client Hello GREASE 扩展（`65037` / `0xfe0d`，现代 Chrome 为 `true`） |
| `permute_extensions` | `true` / `false` | 每次握手是否随机打乱扩展顺序（Chrome 110+ 为 `true`；**切勿与 `extension_permutation` 同时启用**） |
| `extension_permutation` | `[0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27]` | 按 IANA 十进制扩展 ID 锁死精确扩展顺序（适用于模拟固定顺序的客户端或 App；使用时设 `permute_extensions = false`） |
| `session_ticket` | `true` / `false` | 是否发送 `session_ticket` 扩展（`35`）；Safari 通常为 `false` |
| `pre_shared_key` | `true` / `false` | 会话复用时是否发送 `pre_shared_key`（`41`） |
| `enable_ocsp_stapling` | `true` / `false` | 是否发送 `status_request`（`5`） |
| `enable_signed_cert_timestamps` | `true` / `false` | 是否发送 `signed_certificate_timestamp`（`18`） |
| `preserve_tls13_cipher_list` | `true` / `false` | 保留 `cipher_list` 中 TLS 1.3 套件的精确顺序（Safari 为 `true`） |
| `aes_hw_override` | `true` / `false` | 固定是否按硬件 AES 偏好排序 ChaCha20 与 AES-GCM |
| `record_size_limit` | `16385`（可选） | 发送 `record_size_limit` 扩展（`28`，Firefox 特征） |
| `cert_compressors` | `["brotli"]` / `["zlib"]` / `["zlib", "brotli", "zstd"]` | 发送 `compress_certificate` 扩展（`27`）：Chrome 用 `brotli`，Safari 用 `zlib`，Firefox 用三者 |

已支持的 `extension_permutation` 十进制扩展 ID：
`0` (`server_name`)、`5` (`status_request`)、`10` (`supported_groups`)、`11` (`ec_point_formats`)、`13` (`signature_algorithms`)、`14` (`srtp`)、`16` (`alpn`)、`18` (`sct`)、`21` (`padding`)、`23` (`extended_master_secret`)、`27` (`cert_compression`)、`28` (`record_size_limit`)、`34` (`delegated_credential`)、`35` (`session_ticket`)、`41` (`pre_shared_key`)、`42` (`early_data`)、`43` (`supported_versions`)、`44` (`cookie`)、`45` (`psk_key_exchange_modes`)、`47` (`certificate_authorities`)、`50` (`signature_algorithms_cert`)、`51` (`key_share`)、`17513` (`alps_old`)、`17613` (`alps_new`)、`65037` (`ech`)、`65281` (`renegotiate`)。

#### B. HTTP/2 段全字段说明（`[profiles.<名称>.http2]`）

对照 `tls.peet.ws/api/all` 返回的 `http2.akamai_fingerprint`（格式：`SETTINGS|WINDOW_UPDATE|PRIORITY|伪头顺序`）：

| Akamai H2 段 | 对应 TOML 字段 | 示例值 |
| --- | --- | --- |
| `1:65536` | `header_table_size = 65536` | Chrome `65536` |
| `2:0` | `enable_push = false` | `false` → `2:0` |
| `3:100` | `max_concurrent_streams = 100` | Safari `100` |
| `4:6291456` | `initial_window_size = 6291456` | Chrome `6291456` / Safari `2097152` / Firefox `131072` |
| `5:16384` | `max_frame_size = 16384` | Firefox `16384` |
| `6:262144` | `max_header_list_size = 262144` | Chrome `262144` |
| `8:1` | `enable_connect_protocol = true` | 可选 |
| `9:1` | `no_rfc7540_priorities = true` | Safari `true` → `9:1` |
| `WINDOW_UPDATE`（第二段） | `initial_connection_window_size` | 实际发送的增量为 `值 - 65535`（如填 `15728640` → 发出 `15663105`；填 `10485760` → 发出 `10420225`） |
| 伪头顺序（第四段） | `pseudo_order` | Chrome `["m","a","s","p"]`；Safari `["m","s","a","p"]`；Firefox `["m","p","a","s"]` |
| SETTINGS 帧内顺序 | `settings_order` | 如 `["HeaderTableSize","EnablePush","MaxConcurrentStreams","InitialWindowSize","MaxFrameSize","MaxHeaderListSize","EnableConnectProtocol","NoRfc7540Priorities"]` |
| HEADERS 帧流依赖 | `stream_dep_id` / `stream_dep_weight` / `stream_dep_exclusive` | Chrome 典型：`0` / `219` / `true` |

#### C. 默认有序头段（`[profiles.<名称>.headers]`）

```toml
[profiles.my_custom.headers]
default_headers = [
  ["user-agent", "Mozilla/5.0 ..."],
  ["accept", "text/html,..."],
  ["accept-encoding", "gzip, deflate, br, zstd"],
  ["accept-language", "ko-KR,ko;q=0.9"],
]
```
- 顺序与大小写会通过 `OrigHeaderMap` 原样保留。
- 调用 `/v1/fetch` 时，默认会合并传入的 `headers`；若传 `"replace_default_headers": true`，则完全以调用方本次传入的有序 `headers` 为准（适合 XHR / GraphQL API 请求覆盖掉文档导航头 `sec-fetch-mode: navigate`）。

---

### 2.3 新增/修改自定义指纹的标准 4 步工作流

1. **采集真机基线**：用目标真实浏览器访问 `https://tls.peet.ws/api/all`，把返回 JSON 保存为 `config/baselines/target_browser.json`。
2. **写入 `config/profiles.toml`**：复制一份现有的 `custom_chrome_pq_macos` 或 `custom_safari_macos` 区块，改名 `[profiles.my_target]`，按基线 JSON 调整 `curves_list`、`cipher_list`、`sigalgs_list`、`cert_compressors`、`http2` 参数及 `default_headers`。
3. **热重载生效（不重启进程）**：
   ```bash
   curl -s -X POST http://127.0.0.1:18080/v1/profiles/reload
   ```
   预期返回：`{"reloaded":true,"profile_count":10,"cleared_sessions":...}`。如果 TOML 语法或字段有误，会返回 `HTTP 400` 且保留旧配置继续服务，不会打挂线上流量。
4. **运行自动对拍验证**：
   ```bash
   python3 verify/verify_fingerprint.py \
     --gateway http://127.0.0.1:18080 \
     --profiles my_target \
     --baseline config/baselines/target_browser.json \
     --permute-profile my_target
   ```
   预期输出：`[PASS] my_target 与基线 100% 一致`，并自动检查 5 次独立建连的动态行为及 Python / Node / Go 三语言一致性。

---

## 三、以后升级与长期维护注意事项

### 3.1 何时需要升级、何时不要动
- **不要无故追新**：`Cargo.toml` 已精确锁死 `=6.0.0-rc.31` / `=3.0.0-rc.14` 且存在 `Cargo.lock`。只要现有指纹在目标站点稳定通过，不要频繁升级 crate。
- **需要升级的信号**：
  1. Chrome / Safari / Firefox 发布新大版本且引入新 TLS 扩展（如新后量子密钥交换算法、新 ALPS 码点、新证书压缩或 H2 新 Setting），旧版本开始被风控降权；
  2. 需要 `wreq` 上游修复特定代理、HTTP/2 流控或内存泄漏 bug。

### 3.2 升级 `wreq` / `wreq-util` 标准 SOP

1. **先备份现有可运行产物与锁文件**：
   ```bash
   cp target/release/tls-gateway target/release/tls-gateway.bak
   cp Cargo.toml Cargo.toml.bak && cp Cargo.lock Cargo.lock.bak
   ```
2. **查询最新版本号**（本机 Cargo 配置了 `rsproxy-sparse` 镜像，务必带 `--registry crates-io`）：
   ```bash
   cargo info wreq --registry crates-io
   cargo info wreq-util --registry crates-io
   ```
3. **只改版本锁并跑编译检查**：
   - 将 `Cargo.toml` 中的 `wreq = { version = "=..." }` 和 `wreq-util = { version = "=..." }` 更新为目标精确版本。
   - 执行 `cargo check`。
   - **架构红线**：因所有 `wreq` / `wreq-util` 类型都隔离在 `src/adapter.rs`，遇到上游 API 改名或结构体拆分时，**只修改 `src/adapter.rs`**，严禁破坏 `src/protocol.rs` 的对外 JSON 协议字段，确保 Python / Node / Go 所有业务零改动。
4. **检查 `config/profiles.toml` 预设名兼容性**：
   - 升级 `wreq-util` 后核对 `preset_profile` 字符串是否变更，并顺手把 `chrome_149` / `safari_26.4` / `firefox_151` 升到最新主流版本。
5. **编译并双端口灰度验证**：
   ```bash
   cargo build --release
   # 新二进制起在 18081，与 18080 旧版并存验收
   ./target/release/tls-gateway --listen 127.0.0.1:18081 --profiles config/profiles.toml &
   python3 verify/verify_fingerprint.py --gateway http://127.0.0.1:18081
   ```
   确认 `JA4`、`akamai_h2`、扩展乱序、三语言一致性全部 `PASS` 后，再切回 `18080` 并保留 `tls-gateway.bak` 观察一段时间。

### 3.3 环境与生产部署 5 个硬性注意项

| 场景 | 潜在坑点 | 处理方式 |
| --- | --- | --- |
| **macOS 升级 Xcode CLT / LLVM / CMake** | `btls-sys`（BoringSSL）增量缓存失效导致链接报错 | 执行 `cargo clean -p btls-sys && cargo build --release`；必要时显式指定 `LIBCLANG_PATH=/Library/Developer/CommandLineTools/usr/lib` |
| **跨平台部署到 Linux 服务器** | macOS 编译出的 Mach-O 二进制不能在 Linux 运行，且 BoringSSL 依赖本机 C/C++ 工具链 | 直接在 Linux 容器（Debian/Ubuntu）内安装 `build-essential cmake perl clang libclang-dev ninja-build pkg-config` 后 `cargo build --release` |
| **Linux 宿主机模拟 Windows/macOS 指纹** | 高强度 WAF 会比对 TCP SYN 指纹（JA4T / p0f，Linux 默认 `TTL=64`）与 UA/TLS 声明的 OS | 优先使用与宿主机/代理节点一致的 OS，或在目标要求不严时保持 TLS/H2/UA 内部版本完全自洽 |
| **高并发生产运行** | 默认文件描述符 `ulimit -n` 过低（256/1024）导致 `Too many open files` 或本机 TCP `TIME_WAIT` 耗尽 | 启动前提高 `ulimit -n 65535`（Linux systemd 设 `LimitNOFILE=1048576`）；本机调用优先走 `--uds /tmp/tls-gw.sock`；按内存调整 `--max-sessions`（每 10,000 活跃会话约占 `1.5 ~ 3.0 GB`） |
| **代理链路二次断 TLS** | 某些转发代理会在中间解密重连，导致目标看到的变成代理机指纹 | 接入新代理池前，务必通过 `/v1/fetch` 带上该 `proxy` 访问 `https://tls.peet.ws/api/all`，确认出口 `JA4` 与直连一致 |

---

## 四、常见排错速查

| 现象 | 最常见原因 | 排查动作 |
| --- | --- | --- |
| 修改了 `profiles.toml`，抓包发现指纹没变 | 未热重载，或复用了带旧 Client 的 `session_id` | 执行 `POST /v1/profiles/reload`（会自动清旧会话），或换新 `session_id` |
| `POST /v1/fetch` 返回 `400 CLIENT_INIT_ERROR: unknown variant` | `preset_profile` 拼写错误（尤其是 Safari/OkHttp 误用下划线） | 看报错信息里列出的 `expected one of ...`，Safari/OkHttp 改为点号（如 `safari_26.4`） |
| 某自定义 Profile 握手直接 `SSL_connect` 失败 | `cipher_list` / `curves_list` / `sigalgs_list` 中写入了 BoringSSL 不认识的名称，或 `min_tls_version > max_tls_version` | 先对比 `config/profiles.toml` 中的 `custom_chrome_pq_macos` 逐段删减定位非法字段 |
| 调用 API 请求时被目标返回 `403` 或 `200 0B`，但浏览器正常 | （1）Profile 默认带了文档导航头 `sec-fetch-mode: navigate`，发 XHR/GraphQL 时冲突；（2）缺少前端 JS 写入的业务 Cookie（如 `ZIGZAGUUID`）或签名 | 发 API 时传 `"replace_default_headers": true` 并传入完整有序 API 头；用真实浏览器对比 Cookie 与请求头做单变量隔离，确认卡点在 TLS 还是应用层 |
| `verify_fingerprint.py` 提示 Chrome 扩展未乱序 | 自定义配置里误把 `permute_extensions` 设为 `false`，或同时传了固定 `extension_permutation` | Chrome 110+ 配置设 `permute_extensions = true` 并删掉 `extension_permutation` |
| 关闭 `enable_ech_grease=False` 后扩展数仍是 16 导致被拦截 | 同时切成了经典曲线 `X25519:P-256:P-384`，ClientHello 落入 256–511 字节区间触发 BoringSSL 自动插入 `padding (21)` | 保持 `curves_list="X25519MLKEM768:X25519:P-256:P-384"`，使 ClientHello > 512 字节即可稳定保持 15 扩展 |

---

## 五、发布新版本至 PyPI 与 GitHub Releases（全自动 5 平台打包）

项目已配置 `.github/workflows/release.yml` 与 PyPI Trusted Publishing（Environment: `pypi`）。更新版本步骤：

1. 同步修改三处版本号：`Cargo.toml`、`pyproject.toml`、`python_sdk/pyproject.toml`（若修改了 `config/profiles.toml`，构建时会自动通过 `include_str!` 编进二进制）。
2. 本地构建并验收单平台 Wheel：
   ```bash
   maturin build --release -o dist
   ```
3. 提交、打标签并推送，GitHub Actions 会自动编译 5 个平台（macOS arm64/x86_64、Linux x86_64/arm64 `manylinux_2_28`、Windows x64）并自动发布到 GitHub Releases 与 PyPI：
   ```bash
   git add -A && git commit -m "release: v0.1.x"
   git tag v0.1.x && git push origin main --tags
   ```
