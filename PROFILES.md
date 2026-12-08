# 可选 TLS / HTTP2 指纹速查文档（共 52 套）

安装：`pip install tls-gateway`（内置全部 52 套配置，免 Rust 环境）。本表对应配置文件 [config/profiles.toml](./config/profiles.toml)，在 Python 中可通过两种方式自动补全调用（`import tls_gateway` 与 `import tls_gw` 均支持）：

```python
import tls_gateway as requests_
from tls_gateway import Profile

# 方式 1：传字符串（在 PyCharm / VS Code 中输入 profile="" 会自动弹出全部 52 个可选值）
r = requests_.get("https://tls.browserleaks.com/json", profile="safari_26_4_macos")

# 方式 2：用枚举类（输入 Profile. 会直接列出全部 52 个选项，零拼写错误）
r = requests_.get("https://tls.browserleaks.com/json", profile=Profile.SAFARI_26_4_MACOS)
```

---

## 一、`random_weighted`（市场份额加权随机）是什么

`profile="random_weighted"`（或 `Profile.RANDOM_WEIGHTED`）调用底层 `wreq-util` 的 `Emulation::weighted_random()`。它**不是**把老旧冷门浏览器和主流浏览器平均乱抽，而是按照 **StatCounter 全球真实浏览器市场占有率权重**动态抽签，并偏向各家族最新大版本，让大批量并发请求的指纹分布逼近真实公网流量。

### 精确抽签权重分布（源自 `wreq-util =3.0.0-rc.14`）

| 浏览器家族 | 抽中概率 | 内部权重 | 候选版本池 | 候选操作系统池 |
| --- | --- | --- | --- | --- |
| **Chrome** | `74.95%` | `7141` | `143` ~ `149`（偏向最新） | Windows / macOS / Linux / Android |
| **Safari (iOS / iPadOS)** | `13.01%` | `1240` | `iOS 18.1.1 / 26 / 26.2`、`iPad 18 / 26 / 26.2` | iOS |
| **Edge** | `5.27%` | `502` | `143` ~ `148` | Windows / macOS |
| **Safari (macOS)** | `2.49%` | `237` | `18.5`、`26` ~ `26.4` | macOS |
| **Firefox** | `2.47%` | `235` | `146` ~ `151` | Windows / macOS / Linux |
| **Opera** | `1.82%` | `173` | `126` ~ `131` | Windows / macOS / Linux / Android |

### 使用行为规则
- **配合 `session_id=""`（如直接 `requests_.get(url, profile="random_weighted")`）**：每次请求都重新加权抽一套指纹并做全新握手。
- **配合固定 `session_id`（如 `s = requests_.Session(profile="random_weighted")`）**：只在该 `Session` 首次建连时抽签一次，之后该 `Session` 整个生命周期固定保持抽中的那套浏览器，不会同一会话中途变脸。
- **注意**：因为抽签可能抽到任意浏览器，使用 `random_weighted` 时**不要自己硬塞冲突的 `User-Agent` 或 `Sec-Ch-Ua`**，让 Profile 自己带匹配的默认头即可。

---

## 二、按场景快速选型建议

| 业务场景 | 推荐 `profile` | 原因 |
| --- | --- | --- |
| **最稳通用桌面请求** | `chrome_149_macos` / `chrome_149_windows` | 市场份额最高 + 后量子曲线 `X25519MLKEM768` + ALPS 新码点 `17613` + 扩展乱序 |
| **目标站拦截常见 Chrome 模拟指纹** | `safari_26_4_macos` / `custom_safari_webkit_macos` / `firefox_151_macos` | 与 Chrome 完全不同的套件与 H2 帧；`safari_26_4_macos` 与本机真实 macOS WebKit 100% 一致 |
| **大批量无状态抓取分散流量特征** | `random_weighted` | 自动按全球真实占比混发 Chrome / Safari / Edge / Firefox / Opera |
| **H5 / 移动端网页** | `safari_ios_26_2` / `chrome_149_android` | 完整移动端 UA 与协议栈特征 |
| **Android 原生 App 接口** | `okhttp_5_android` / `okhttp_4_12_android` | 对齐 Android 原生 OkHttp TLS/H2 特征 |
| **需要自己改参数做深度魔改** | `custom_chrome_pq_macos` / `custom_safari_webkit_macos` / `custom_firefox_macos` | 所有 TLS / H2 / Header 字段明文暴露在 `config/profiles.toml`，改完热重载免编译 |

---

## 三、全部 52 套可选指纹明细表

### 1. 桌面端 Chrome（11 套，内置 `permute_extensions=true` 每次握手自动换 JA3）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 平台 | 特点 |
| --- | --- | --- | --- |
| `chrome_149_macos` | `Profile.CHROME_149_MACOS` | macOS | 最新 Chrome 149，后量子 `X25519MLKEM768` + ALPS `17613` + Brotli |
| `chrome_149_windows` | `Profile.CHROME_149_WINDOWS` | Windows | 同上，Windows 10/11 UA 与 `Sec-Ch-Ua-Platform` |
| `chrome_149_linux` | `Profile.CHROME_149_LINUX` | Linux | 同上，适合 Linux 服务器保持 OS 一致 |
| `chrome_148_macos` | `Profile.CHROME_148_MACOS` | macOS | Chrome 148 |
| `chrome_148_windows` | `Profile.CHROME_148_WINDOWS` | Windows | Chrome 148 |
| `chrome_147_windows` | `Profile.CHROME_147_WINDOWS` | Windows | Chrome 147 |
| `chrome_146_macos` | `Profile.CHROME_146_MACOS` | macOS | Chrome 146 |
| `chrome_145_windows` | `Profile.CHROME_145_WINDOWS` | Windows | Chrome 145 |
| `chrome_144_macos` | `Profile.CHROME_144_MACOS` | macOS | Chrome 144 |
| `chrome_140_windows` | `Profile.CHROME_140_WINDOWS` | Windows | Chrome 140 |
| `chrome_136_macos` | `Profile.CHROME_136_MACOS` | macOS | Chrome 136 |

### 2. 移动端 Chrome Android（3 套，内置 `permute_extensions=true`）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 平台 |
| --- | --- | --- |
| `chrome_149_android` | `Profile.CHROME_149_ANDROID` | Android |
| `chrome_148_android` | `Profile.CHROME_148_ANDROID` | Android |
| `chrome_145_android` | `Profile.CHROME_145_ANDROID` | Android |

### 3. 桌面端 Safari macOS（8 套，固定扩展序 + Zlib 证书压缩 + `m,s,a,p` H2）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 特点 |
| --- | --- | --- |
| `safari_26_4_macos` | `Profile.SAFARI_26_4_MACOS` | 实测 `JA4`/`JA3`/`H2` 与真实 macOS WebKit 100% 一致（`t13d2014h2_a09f3c656075_e42f34c56612`） |
| `safari_26_3_macos` | `Profile.SAFARI_26_3_MACOS` | Safari 26.3 |
| `safari_26_2_macos` | `Profile.SAFARI_26_2_MACOS` | Safari 26.2 |
| `safari_26_1_macos` | `Profile.SAFARI_26_1_MACOS` | Safari 26.1 |
| `safari_26_macos` | `Profile.SAFARI_26_MACOS` | Safari 26.0（带后量子 `X25519MLKEM768`） |
| `safari_18_5_macos` | `Profile.SAFARI_18_5_MACOS` | Safari 18.5 |
| `safari_18_3_1_macos` | `Profile.SAFARI_18_3_1_MACOS` | Safari 18.3.1 |
| `safari_17_6_macos` | `Profile.SAFARI_17_6_MACOS` | Safari 17.6 |

### 4. 移动端 Safari iOS / iPadOS（6 套）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 平台 |
| --- | --- | --- |
| `safari_ios_26_2` | `Profile.SAFARI_IOS_26_2` | iPhone iOS |
| `safari_ios_26` | `Profile.SAFARI_IOS_26` | iPhone iOS |
| `safari_ios_18_1_1` | `Profile.SAFARI_IOS_18_1_1` | iPhone iOS |
| `safari_ipad_26_2` | `Profile.SAFARI_IPAD_26_2` | iPadOS |
| `safari_ipad_26` | `Profile.SAFARI_IPAD_26` | iPadOS |
| `safari_ipad_18` | `Profile.SAFARI_IPAD_18` | iPadOS |

### 5. 桌面端 Edge（5 套，内置 `permute_extensions=true`）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 平台 |
| --- | --- | --- |
| `edge_148_windows` | `Profile.EDGE_148_WINDOWS` | Windows |
| `edge_148_macos` | `Profile.EDGE_148_MACOS` | macOS |
| `edge_147_windows` | `Profile.EDGE_147_WINDOWS` | Windows |
| `edge_145_windows` | `Profile.EDGE_145_WINDOWS` | Windows |
| `edge_142_macos` | `Profile.EDGE_142_MACOS` | macOS |

### 6. 桌面与移动端 Firefox（7 套，无 GREASE + `m,p,a,s` H2 + 三算法证书压缩）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 平台 |
| --- | --- | --- |
| `firefox_151_macos` | `Profile.FIREFOX_151_MACOS` | macOS |
| `firefox_151_windows` | `Profile.FIREFOX_151_WINDOWS` | Windows |
| `firefox_151_linux` | `Profile.FIREFOX_151_LINUX` | Linux |
| `firefox_150_windows` | `Profile.FIREFOX_150_WINDOWS` | Windows |
| `firefox_148_macos` | `Profile.FIREFOX_148_MACOS` | macOS |
| `firefox_145_windows` | `Profile.FIREFOX_145_WINDOWS` | Windows |
| `firefox_android_135` | `Profile.FIREFOX_ANDROID_135` | Android |

### 7. 桌面端 Opera（3 套，内置 `permute_extensions=true`）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 平台 |
| --- | --- | --- |
| `opera_131_windows` | `Profile.OPERA_131_WINDOWS` | Windows |
| `opera_131_macos` | `Profile.OPERA_131_MACOS` | macOS |
| `opera_130_windows` | `Profile.OPERA_130_WINDOWS` | Windows |

### 8. Android 原生 App OkHttp（3 套）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 特点 |
| --- | --- | --- |
| `okhttp_5_android` | `Profile.OKHTTP_5_ANDROID` | `JA4=t13d1613h2_46e7e9700bed_eca864cca44a`、`H2=4:16777216\|16711681\|0\|m,p,a,s` |
| `okhttp_4_12_android` | `Profile.OKHTTP_4_12_ANDROID` | OkHttp 4.12 |
| `okhttp_4_10_android` | `Profile.OKHTTP_4_10_ANDROID` | OkHttp 4.10 |

### 9. 智能随机（1 套）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 说明 |
| --- | --- | --- |
| `random_weighted` | `Profile.RANDOM_WEIGHTED` | 按全球真实浏览器市场占有率加权随机抽签 |

### 10. 深度魔改私有模板（5 套，可在 `config/profiles.toml` 中自由改参数并热重载）

| 字符串名（`profile=`） | 枚举名（`Profile.`） | 扩展乱序 | 说明 |
| --- | --- | --- | --- |
| `custom_chrome_pq_macos` | `Profile.CUSTOM_CHROME_PQ_MACOS` | `true` | Chrome 149 macOS 后量子私有魔改样板 |
| `custom_chrome_pq_windows` | `Profile.CUSTOM_CHROME_PQ_WINDOWS` | `true` | Chrome 149 Windows 后量子私有魔改样板 |
| `custom_safari_macos` | `Profile.CUSTOM_SAFARI_MACOS` | `false` | Safari macOS 后量子混合组 `X25519MLKEM768` 魔改样板 |
| `custom_safari_webkit_macos` | `Profile.CUSTOM_SAFARI_WEBKIT_MACOS` | `false` | 与真实 macOS WebKit 100% 对齐的可编辑样板 |
| `custom_firefox_macos` | `Profile.CUSTOM_FIREFOX_MACOS` | `false` | Firefox 151 固定 17 扩展序 + `record_size_limit=16385` 魔改样板 |

---

## 四、运行时动态定制与随机魔改入口（免改 `profiles.toml`）

除上述 52 套命名模板外，还提供直接从 Python 运行时传入自定义/随机魔改参数的入口，改动实时作用于 Rust BoringSSL 与 HTTP/2 底层：

| 入口 | 作用 | 写法 |
| --- | --- | --- |
| `custom_fp="random"` | 一键全自动随机魔改（在合法协议范围内随机组合底座、曲线、ALPS、证书压缩与 H2 窗口） | `requests_.get(url, custom_fp="random")` |
| `random_fingerprint(...)` | 半定制随机入口：**传单值 = 强制锁定；传列表 = 从候选池随机抽选；不传 = 按底座合法池自动随机**；支持 `seed=` 复现 | `fp = random_fingerprint(base="chrome", curves_list=[...], alps_use_new_codepoint=[True, False], permute_extensions=True)` |
| `CustomFingerprint(base_profile=..., tls=CustomTls(...), http2=CustomHttp2(...))` | 精准局部覆盖：只填你想改的 1~N 个参数，其余自动继承 `base_profile` 底座 | `requests_.get(url, custom_fp=fp)` 或 `requests_.Session(custom_fp=fp)` |

完整可运行示例见 [examples/demo_custom_random.py](./examples/demo_custom_random.py) 与最简稳定随机示例 [examples/demo_stable_random.py](./examples/demo_stable_random.py)。

---

## 五、运行时查看网关当前加载的全部指纹

如果你通过 `--profiles` 挂载了外部 `config/profiles.toml` 并新增了自定义名字，随时在 Python 里打印最新全量列表：

```python
import tls_gateway

for item in tls_gateway.list_profiles()["profiles"]:
    print(f"{item['name']:30s} | {item['kind']:15s} | {item['detail']}")
```
