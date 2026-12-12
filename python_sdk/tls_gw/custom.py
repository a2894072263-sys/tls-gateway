"""运行时动态魔改指纹与随机魔改生成器。

提供两类入口：
1. CustomFingerprint / CustomTls / CustomHttp2：按需精准覆盖任意 TLS / HTTP/2 字段（未填字段自动继承 base_profile 底座）。
2. random_fingerprint(...)：一键随机魔改或半定制随机魔改——传单值即强制锁定，传列表/元组即从你的候选池随机抽选，不传则按底座协议合法范围自动随机。
"""

from __future__ import annotations

import random as _random
import time as _time
from dataclasses import asdict, dataclass
from typing import Any, Literal, Mapping, Optional, Sequence, TypeVar, Union

T = TypeVar("T")

BaseFamily = Literal["any", "chrome", "chrome_macos", "chrome_windows", "safari", "firefox"]


@dataclass
class CustomTls:
    """仅填写你想覆盖的 TLS 字段，留空（None）的字段自动沿用 base_profile 底座。"""

    min_tls_version: Optional[str] = None
    max_tls_version: Optional[str] = None
    curves_list: Optional[str] = None
    cipher_list: Optional[str] = None
    sigalgs_list: Optional[str] = None
    alpn_protocols: Optional[list[str]] = None
    alps_protocols: Optional[list[str]] = None
    alps_use_new_codepoint: Optional[bool] = None
    session_ticket: Optional[bool] = None
    grease_enabled: Optional[bool] = None
    enable_ech_grease: Optional[bool] = None
    permute_extensions: Optional[bool] = None
    pre_shared_key: Optional[bool] = None
    enable_ocsp_stapling: Optional[bool] = None
    enable_signed_cert_timestamps: Optional[bool] = None
    preserve_tls13_cipher_list: Optional[bool] = None
    aes_hw_override: Optional[bool] = None
    record_size_limit: Optional[int] = None
    cert_compressors: Optional[list[str]] = None
    extension_permutation: Optional[list[int]] = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class CustomHttp2:
    """仅填写你想覆盖的 HTTP/2 帧字段，留空（None）的字段自动沿用 base_profile 底座。"""

    header_table_size: Optional[int] = None
    enable_push: Optional[bool] = None
    max_concurrent_streams: Optional[int] = None
    initial_window_size: Optional[int] = None
    max_frame_size: Optional[int] = None
    max_header_list_size: Optional[int] = None
    initial_connection_window_size: Optional[int] = None
    enable_connect_protocol: Optional[bool] = None
    no_rfc7540_priorities: Optional[bool] = None
    pseudo_order: Optional[list[str]] = None
    settings_order: Optional[list[str]] = None
    stream_dep_id: Optional[int] = None
    stream_dep_weight: Optional[int] = None
    stream_dep_exclusive: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class CustomFingerprint:
    """单次请求或 Session 级动态魔改指纹对象。

    - base_profile: 继承的 custom 底座名（如 "custom_chrome_pq_macos" / "custom_safari_webkit_macos" / "custom_firefox_macos"；传 "" 表示不继承底座完全从零拼装）
    - tls: CustomTls 局部或全量覆写
    - http2: CustomHttp2 局部或全量覆写
    - default_headers: 可选有序默认请求头二维列表 [[k, v], ...]
    """

    base_profile: Optional[str] = "custom_chrome_pq_macos"
    tls: Optional[CustomTls] = None
    http2: Optional[CustomHttp2] = None
    default_headers: Optional[list[list[str]]] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.base_profile is not None:
            out["base_profile"] = self.base_profile
        if self.tls is not None:
            tls_d = self.tls.to_dict()
            if tls_d:
                out["tls"] = tls_d
        if self.http2 is not None:
            h2_d = self.http2.to_dict()
            if h2_d:
                out["http2"] = h2_d
        if self.default_headers is not None:
            out["default_headers"] = [[str(k), str(v)] for k, v in self.default_headers]
        return out


CustomFingerprintInput = Union[CustomFingerprint, Mapping[str, Any], Literal["random"]]


def _pick_scalar(rng: _random.Random, user_val: Any, default_pool: Sequence[T]) -> T:
    """用户传单值则锁定；传 list/tuple 则从中随机抽；未传则从默认合法池随机抽。"""
    if user_val is None:
        return rng.choice(default_pool)
    if isinstance(user_val, (list, tuple)):
        if not user_val:
            raise ValueError("candidate pool list/tuple cannot be empty")
        return rng.choice(user_val)
    return user_val


def _pick_list_field(
    rng: _random.Random,
    user_val: Any,
    default_pool: Sequence[list[Any]],
) -> list[Any]:
    """针对本身类型为 list 的字段（如 cert_compressors / pseudo_order）：
    - 传 ['brotli']（元素非 list/tuple）视为固定单值
    - 传 [['brotli'], ['zlib']]（元素为 list/tuple）视为候选池随机抽取
    - 传 None 从默认合法池随机抽取
    """
    if user_val is None:
        return list(rng.choice(default_pool))
    if isinstance(user_val, (list, tuple)):
        if not user_val:
            return []
        if isinstance(user_val[0], (list, tuple)):
            return list(rng.choice(user_val))
        return list(user_val)
    raise TypeError(f"expected list or list-of-lists, got {type(user_val)!r}")


# 各浏览器家族协议合法的默认随机扰动池（保证每次生成都能正常完成 TLS 1.3 + HTTP/2 握手）
_FAMILY_DEFAULTS: dict[str, dict[str, Any]] = {
    "chrome_macos": {
        "base_profile": "custom_chrome_pq_macos",
        "curves_list": [
            "X25519MLKEM768:X25519:P-256:P-384",
            "X25519:P-256:P-384",
        ],
        "alps_use_new_codepoint": [True, False],
        "enable_ech_grease": [True, False],
        "permute_extensions": [True],
        "cert_compressors": [["brotli"], ["brotli", "zlib"]],
        "initial_window_size": [6291456, 4194304, 2097152],
        "initial_connection_window_size": [15728640, 10485760],
        "max_header_list_size": [262144, 131072, 65536],
        "max_concurrent_streams": [None, 1000],
    },
    "chrome_windows": {
        "base_profile": "custom_chrome_pq_windows",
        "curves_list": [
            "X25519MLKEM768:X25519:P-256:P-384",
            "X25519:P-256:P-384",
        ],
        "alps_use_new_codepoint": [True, False],
        "enable_ech_grease": [True, False],
        "permute_extensions": [True],
        "cert_compressors": [["brotli"], ["brotli", "zlib"]],
        "initial_window_size": [6291456, 4194304, 2097152],
        "initial_connection_window_size": [15728640, 10485760],
        "max_header_list_size": [262144, 131072],
        "max_concurrent_streams": [None, 1000],
    },
    "safari": {
        "base_profile": "custom_safari_webkit_macos",
        "curves_list": [
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
            "X25519:P-256:P-384:P-521",
        ],
        "alps_use_new_codepoint": [None],
        "enable_ech_grease": [False],
        "permute_extensions": [False],
        "cert_compressors": [["zlib"]],
        "initial_window_size": [2097152, 4194304],
        "initial_connection_window_size": [10485760, 10551295],
        "max_header_list_size": [None],
        "max_concurrent_streams": [100, 128],
    },
    "firefox": {
        "base_profile": "custom_firefox_macos",
        "curves_list": [
            "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
            "X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
        ],
        "alps_use_new_codepoint": [None],
        "enable_ech_grease": [True, False],
        "permute_extensions": [False],
        "cert_compressors": [["zlib", "brotli", "zstd"], ["zlib", "brotli"]],
        "initial_window_size": [131072, 262144],
        "initial_connection_window_size": [12582912, 10485760],
        "max_header_list_size": [None],
        "max_concurrent_streams": [None, 100],
    },
}


def random_fingerprint(
    *,
    base: BaseFamily = "any",
    base_profile: Optional[str] = None,
    seed: Optional[int] = None,
    curves_list: Optional[Union[str, Sequence[str]]] = None,
    cipher_list: Optional[Union[str, Sequence[str]]] = None,
    sigalgs_list: Optional[Union[str, Sequence[str]]] = None,
    alpn_protocols: Optional[Union[list[str], Sequence[list[str]]]] = None,
    alps_protocols: Optional[Union[list[str], Sequence[list[str]]]] = None,
    alps_use_new_codepoint: Optional[Union[bool, Sequence[bool]]] = None,
    session_ticket: Optional[Union[bool, Sequence[bool]]] = None,
    grease_enabled: Optional[Union[bool, Sequence[bool]]] = None,
    enable_ech_grease: Optional[Union[bool, Sequence[bool]]] = None,
    permute_extensions: Optional[Union[bool, Sequence[bool]]] = None,
    pre_shared_key: Optional[Union[bool, Sequence[bool]]] = None,
    enable_ocsp_stapling: Optional[Union[bool, Sequence[bool]]] = None,
    enable_signed_cert_timestamps: Optional[Union[bool, Sequence[bool]]] = None,
    preserve_tls13_cipher_list: Optional[Union[bool, Sequence[bool]]] = None,
    record_size_limit: Optional[Union[int, Sequence[int]]] = None,
    cert_compressors: Optional[Union[list[str], Sequence[list[str]]]] = None,
    extension_permutation: Optional[Union[list[int], Sequence[list[int]]]] = None,
    header_table_size: Optional[Union[int, Sequence[int]]] = None,
    enable_push: Optional[Union[bool, Sequence[bool]]] = None,
    max_concurrent_streams: Optional[Union[int, Sequence[int]]] = None,
    initial_window_size: Optional[Union[int, Sequence[int]]] = None,
    max_frame_size: Optional[Union[int, Sequence[int]]] = None,
    max_header_list_size: Optional[Union[int, Sequence[int]]] = None,
    initial_connection_window_size: Optional[Union[int, Sequence[int]]] = None,
    pseudo_order: Optional[Union[list[str], Sequence[list[str]]]] = None,
    settings_order: Optional[Union[list[str], Sequence[list[str]]]] = None,
    default_headers: Optional[list[list[str]]] = None,
) -> CustomFingerprint:
    """随机魔改指纹生成入口（支持全自动随机、半定制锁定、或传入自定义候选池随机抽选）。

    参数传入规则（所有字段通用）：
    - 不传（None）：从对应底座家族的协议合法随机池中自动随机。
    - 传单值（如 permute_extensions=True, curves_list="X25519:P-256"）：强制锁定为该值。
    - 传列表/元组（如 curves_list=["A", "B"] 或 cert_compressors=[["brotli"], ["zlib"]]）：从你给的候选池随机抽一个。
    - 传 seed=<int>：固定随机数种子，可 100% 复现某次抽到的指纹组合。
    """
    rng = _random.Random(seed)

    if base == "any":
        family = rng.choices(
            ["chrome_macos", "chrome_windows", "safari", "firefox"],
            weights=[45, 30, 15, 10],
            k=1,
        )[0]
    elif base == "chrome":
        family = rng.choice(["chrome_macos", "chrome_windows"])
    else:
        family = base

    cfg = _FAMILY_DEFAULTS[family]
    resolved_base = cfg["base_profile"] if base_profile is None else base_profile

    tls = CustomTls(
        curves_list=_pick_scalar(rng, curves_list, cfg["curves_list"]),
        cipher_list=_pick_scalar(rng, cipher_list, [None]) if cipher_list is not None else None,
        sigalgs_list=_pick_scalar(rng, sigalgs_list, [None]) if sigalgs_list is not None else None,
        alpn_protocols=_pick_list_field(rng, alpn_protocols, []) if alpn_protocols is not None else None,
        alps_protocols=_pick_list_field(rng, alps_protocols, []) if alps_protocols is not None else None,
        alps_use_new_codepoint=_pick_scalar(rng, alps_use_new_codepoint, cfg["alps_use_new_codepoint"]),
        session_ticket=_pick_scalar(rng, session_ticket, [None]) if session_ticket is not None else None,
        grease_enabled=_pick_scalar(rng, grease_enabled, [None]) if grease_enabled is not None else None,
        enable_ech_grease=_pick_scalar(rng, enable_ech_grease, cfg["enable_ech_grease"]),
        permute_extensions=_pick_scalar(rng, permute_extensions, cfg["permute_extensions"]),
        pre_shared_key=_pick_scalar(rng, pre_shared_key, [None]) if pre_shared_key is not None else None,
        enable_ocsp_stapling=_pick_scalar(rng, enable_ocsp_stapling, [None]) if enable_ocsp_stapling is not None else None,
        enable_signed_cert_timestamps=_pick_scalar(rng, enable_signed_cert_timestamps, [None]) if enable_signed_cert_timestamps is not None else None,
        preserve_tls13_cipher_list=_pick_scalar(rng, preserve_tls13_cipher_list, [None]) if preserve_tls13_cipher_list is not None else None,
        record_size_limit=_pick_scalar(rng, record_size_limit, [None]) if record_size_limit is not None else None,
        cert_compressors=_pick_list_field(rng, cert_compressors, cfg["cert_compressors"]),
        extension_permutation=_pick_list_field(rng, extension_permutation, []) if extension_permutation is not None else None,
    )

    h2 = CustomHttp2(
        header_table_size=_pick_scalar(rng, header_table_size, [None]) if header_table_size is not None else None,
        enable_push=_pick_scalar(rng, enable_push, [None]) if enable_push is not None else None,
        max_concurrent_streams=_pick_scalar(rng, max_concurrent_streams, cfg["max_concurrent_streams"]),
        initial_window_size=_pick_scalar(rng, initial_window_size, cfg["initial_window_size"]),
        max_frame_size=_pick_scalar(rng, max_frame_size, [None]) if max_frame_size is not None else None,
        max_header_list_size=_pick_scalar(rng, max_header_list_size, cfg["max_header_list_size"]),
        initial_connection_window_size=_pick_scalar(rng, initial_connection_window_size, cfg["initial_connection_window_size"]),
        pseudo_order=_pick_list_field(rng, pseudo_order, []) if pseudo_order is not None else None,
        settings_order=_pick_list_field(rng, settings_order, []) if settings_order is not None else None,
    )

    return CustomFingerprint(
        base_profile=resolved_base,
        tls=tls,
        http2=h2,
        default_headers=default_headers,
    )


DEFAULT_ACCEPT_LANGUAGES: tuple[str, ...] = (
    "en-US,en;q=0.9",
    "en-US,en;q=0.8",
    "en-GB,en;q=0.9,en-US;q=0.8",
    "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
    "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
    "zh-CN,zh;q=0.9,en;q=0.8",
    "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
    "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7",
)

HeaderMode = Literal["navigate", "cors"]


def _infer_profile_meta(profile_or_family: str) -> tuple[str, str, str]:
    """根据 profile 名或家族名推断 (family, platform, version_token)。"""
    p = str(profile_or_family).lower()
    if "safari" in p:
        family = "safari"
        if "ios" in p:
            platform = "ios"
        elif "ipad" in p:
            platform = "ipad"
        else:
            platform = "macos"
        for tok in ("26_4", "26_3", "26_2", "26_1", "26", "18_5", "18_3_1", "18_1_1", "18", "17_6"):
            if tok in p:
                return family, platform, tok.replace("_", ".")
        return family, platform, "26.4"

    if "firefox" in p:
        family = "firefox"
        if "windows" in p:
            platform = "windows"
        elif "linux" in p:
            platform = "linux"
        elif "android" in p:
            platform = "android"
        else:
            platform = "macos"
        for tok in ("151", "150", "148", "145", "135"):
            if tok in p:
                return family, platform, tok
        return family, platform, "151"

    if "okhttp" in p:
        for tok in ("5", "4_12", "4_10"):
            if tok in p:
                return "okhttp", "android", tok.replace("_", ".")
        return "okhttp", "android", "5.0"

    if "edge" in p:
        platform = "macos" if "macos" in p else "windows"
        for tok in ("148", "147", "145", "142"):
            if tok in p:
                return "edge", platform, tok
        return "edge", platform, "148"

    if "opera" in p:
        platform = "macos" if "macos" in p else "windows"
        ver = "130" if "130" in p else "131"
        return "opera", platform, ver

    # 默认 Chrome 家族
    if "windows" in p:
        platform = "windows"
    elif "linux" in p:
        platform = "linux"
    elif "android" in p:
        platform = "android"
    else:
        platform = "macos"
    for tok in ("149", "148", "147", "146", "145", "144", "140", "136"):
        if tok in p:
            return "chrome", platform, tok
    return "chrome", platform, "149"


def _ua_for_meta(family: str, platform: str, ver: str) -> str:
    if family == "okhttp":
        return f"okhttp/{ver}.0" if ver.count(".") < 2 else f"okhttp/{ver}"
    if family == "safari":
        if platform == "ios":
            os_ver = ver.replace(".", "_")
            return (
                f"Mozilla/5.0 (iPhone; CPU iPhone OS {os_ver} like Mac OS X) "
                f"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{ver} Mobile/15E148 Safari/604.1"
            )
        if platform == "ipad":
            os_ver = ver.replace(".", "_")
            return (
                f"Mozilla/5.0 (iPad; CPU OS {os_ver} like Mac OS X) "
                f"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{ver} Mobile/15E148 Safari/604.1"
            )
        return (
            f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            f"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{ver} Safari/605.1.15"
        )
    if family == "firefox":
        if platform == "windows":
            return f"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{ver}.0) Gecko/20100101 Firefox/{ver}.0"
        if platform == "linux":
            return f"Mozilla/5.0 (X11; Linux x86_64; rv:{ver}.0) Gecko/20100101 Firefox/{ver}.0"
        if platform == "android":
            return f"Mozilla/5.0 (Android 14; Mobile; rv:{ver}.0) Gecko/{ver}.0 Firefox/{ver}.0"
        return f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{ver}.0) Gecko/20100101 Firefox/{ver}.0"

    if platform == "windows":
        os_part = "Windows NT 10.0; Win64; x64"
    elif platform == "linux":
        os_part = "X11; Linux x86_64"
    elif platform == "android":
        os_part = "Linux; Android 14; Pixel 8"
    else:
        os_part = "Macintosh; Intel Mac OS X 10_15_7"

    if family == "edge":
        return f"Mozilla/5.0 ({os_part}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ver}.0.0.0 Safari/537.36 Edg/{ver}.0.0.0"
    if family == "opera":
        chr_ver = "145" if ver == "131" else "144"
        return f"Mozilla/5.0 ({os_part}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chr_ver}.0.0.0 Safari/537.36 OPR/{ver}.0.0.0"
    if platform == "android":
        return f"Mozilla/5.0 ({os_part}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ver}.0.0.0 Mobile Safari/537.36"
    return f"Mozilla/5.0 ({os_part}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ver}.0.0.0 Safari/537.36"


def build_browser_headers(
    profile_or_family: Union[str, CustomFingerprint],
    *,
    mode: HeaderMode = "navigate",
    accept_language: Optional[Union[str, Sequence[str]]] = None,
    origin: Optional[str] = None,
    referer: Optional[str] = None,
    content_type: Optional[str] = None,
    sec_fetch_site: Optional[str] = None,
    extra_headers: Optional[Sequence[tuple[str, str]]] = None,
    seed: Optional[int] = None,
) -> list[tuple[str, str]]:
    """生成与目标 TLS Profile 严格自洽的有序浏览器请求头（防 JA4/JA4H 错配与聚合）。

    - mode="navigate"：页面文档导航头（含完整 accept / accept-encoding / sec-fetch-* / sec-ch-ua* / priority）
    - mode="cors"：前端 XHR/Fetch/GraphQL 接口头（必含 accept-encoding 与对应浏览器头顺序）
    - accept_language：传字符串锁定；传序列随机抽取；传 None 从 DEFAULT_ACCEPT_LANGUAGES 随机抽取
    """
    rng = _random.Random(seed)
    ref_name = (
        (profile_or_family.base_profile or "chrome")
        if isinstance(profile_or_family, CustomFingerprint)
        else str(profile_or_family)
    )
    family, platform, ver = _infer_profile_meta(ref_name)
    ua = _ua_for_meta(family, platform, ver)

    if accept_language is None:
        lang = rng.choice(DEFAULT_ACCEPT_LANGUAGES)
    elif isinstance(accept_language, str):
        lang = accept_language
    else:
        lang = rng.choice(list(accept_language)) if accept_language else DEFAULT_ACCEPT_LANGUAGES[0]

    headers: list[tuple[str, str]] = []

    if family == "okhttp":
        if mode == "cors":
            headers.append(("content-type", content_type or "application/json"))
            headers.append(("accept", "*/*"))
            if origin:
                headers.append(("origin", origin))
            if referer:
                headers.append(("referer", referer))
        else:
            headers.append(("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"))
        headers.append(("accept-encoding", "gzip"))
        headers.append(("accept-language", lang))
        headers.append(("user-agent", ua))
    elif family == "safari":
        try:
            major_ver = int(ver.split(".", 1)[0])
        except ValueError:
            major_ver = 26
        if mode == "navigate":
            site = sec_fetch_site or ("same-origin" if referer else "none")
            if major_ver >= 18:
                # 对齐 wreq-util Safari 18/26 原生顺序（sec-fetch-dest 居首，accept-encoding 居尾）
                headers = [
                    ("sec-fetch-dest", "document"),
                    ("user-agent", ua),
                    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                    ("sec-fetch-site", site),
                    ("sec-fetch-mode", "navigate"),
                    ("accept-language", lang),
                    ("priority", "u=0, i"),
                    ("accept-encoding", "gzip, deflate, br"),
                ]
                if referer:
                    headers.insert(3, ("referer", referer))
            else:
                # Safari 16/17 原生顺序（无 priority）
                headers = [
                    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                    ("sec-fetch-site", site),
                    ("accept-encoding", "gzip, deflate, br"),
                    ("sec-fetch-mode", "navigate"),
                    ("user-agent", ua),
                    ("accept-language", lang),
                    ("sec-fetch-dest", "document"),
                ]
                if referer:
                    headers.insert(4, ("referer", referer))
        else:
            site = sec_fetch_site or "same-site"
            headers = [
                ("content-type", content_type or "application/json"),
                ("accept", "*/*"),
                ("accept-encoding", "gzip, deflate, br"),
                ("sec-fetch-site", site),
                ("accept-language", lang),
                ("sec-fetch-mode", "cors"),
            ]
            if origin:
                headers.append(("origin", origin))
            headers.append(("user-agent", ua))
            if referer:
                headers.append(("referer", referer))
            headers.append(("sec-fetch-dest", "empty"))
            if major_ver >= 18:
                headers.append(("priority", "u=3, i"))
    elif family == "firefox":
        if mode == "navigate":
            site = sec_fetch_site or ("same-origin" if referer else "none")
            headers = [
                ("user-agent", ua),
                ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                ("accept-language", lang),
                ("accept-encoding", "gzip, deflate, br, zstd"),
                ("upgrade-insecure-requests", "1"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", site),
                ("sec-fetch-user", "?1"),
                ("priority", "u=0, i"),
                ("te", "trailers"),
            ]
            if referer:
                headers.insert(4, ("referer", referer))
        else:
            site = sec_fetch_site or "same-site"
            headers = [
                ("user-agent", ua),
                ("accept", "*/*"),
                ("accept-language", lang),
                ("accept-encoding", "gzip, deflate, br, zstd"),
                ("content-type", content_type or "application/json"),
            ]
            if origin:
                headers.append(("origin", origin))
            if referer:
                headers.append(("referer", referer))
            headers.extend([
                ("sec-fetch-dest", "empty"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-site", site),
                ("priority", "u=4"),
                ("te", "trailers"),
            ])
    else:
        # Chromium 家族（Chrome / Edge / Opera）
        plat_hdr = {
            "macos": '"macOS"',
            "windows": '"Windows"',
            "linux": '"Linux"',
            "android": '"Android"',
        }.get(platform, '"macOS"')
        mobile_hdr = "?1" if platform == "android" else "?0"
        if family == "edge":
            brand_hdr = f'"Chromium";v="{ver}", "Microsoft Edge";v="{ver}", "Not:A-Brand";v="24"'
        elif family == "opera":
            chr_ver = "145" if ver == "131" else "144"
            brand_hdr = f'"Chromium";v="{chr_ver}", "Opera";v="{ver}", "Not:A-Brand";v="24"'
        else:
            brand_hdr = f'"Chromium";v="{ver}", "Google Chrome";v="{ver}", "Not:A-Brand";v="24"'

        if mode == "navigate":
            site = sec_fetch_site or ("same-origin" if referer else "none")
            headers = [
                ("sec-ch-ua", brand_hdr),
                ("sec-ch-ua-mobile", mobile_hdr),
                ("sec-ch-ua-platform", plat_hdr),
                ("upgrade-insecure-requests", "1"),
                ("user-agent", ua),
                ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
                ("sec-fetch-site", site),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-user", "?1"),
                ("sec-fetch-dest", "document"),
                ("accept-encoding", "gzip, deflate, br, zstd"),
                ("accept-language", lang),
                ("priority", "u=0, i"),
            ]
            if referer:
                headers.insert(10, ("referer", referer))
        else:
            site = sec_fetch_site or "same-site"
            headers = [
                ("sec-ch-ua", brand_hdr),
                ("sec-ch-ua-mobile", mobile_hdr),
                ("sec-ch-ua-platform", plat_hdr),
                ("content-type", content_type or "application/json"),
                ("accept", "*/*"),
                ("user-agent", ua),
            ]
            if origin:
                headers.append(("origin", origin))
            headers.extend([
                ("sec-fetch-site", site),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
            ])
            if referer:
                headers.append(("referer", referer))
            headers.extend([
                ("accept-encoding", "gzip, deflate, br, zstd"),
                ("accept-language", lang),
                ("priority", "u=1, i"),
            ])

    if extra_headers:
        for ek, ev in extra_headers:
            replaced = False
            for idx, (k, _) in enumerate(headers):
                if k.lower() == ek.lower():
                    headers[idx] = (ek, ev)
                    replaced = True
                    break
            if not replaced:
                headers.append((ek, ev))

    return headers


def _rand_hex(rng: _random.Random, length: int) -> str:
    return f"{rng.getrandbits(length * 4):0{length}x}"


def _rand_uuid4(rng: _random.Random) -> str:
    bits = rng.getrandbits(128)
    bits = (bits & ~(0xF << 76)) | (0x4 << 76)
    bits = (bits & ~(0x3 << 62)) | (0x2 << 62)
    h = f"{bits:032x}"
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def random_analytics_cookies(
    *,
    min_count: int = 2,
    max_count: int = 5,
    names: Optional[Sequence[str]] = None,
    extra: Optional[Mapping[str, str]] = None,
    seed: Optional[int] = None,
) -> dict[str, str]:
    """生成高覆盖率、无伪造站点 ID 的通用前端分析 Cookie 子集，用于按需打散 JA4H-c。

    - 默认仅使用全球高普及率且不含站点专属 ID 的通用分析 Cookie（Google Analytics / Meta Pixel /
      Google Ads / Microsoft Clarity），避免塞入冷门或伪造 ID 的 Cookie 被 WAF 按名称反向拉黑。
    - names：可选自定义候选 Cookie 名称列表（按目标站实际接入的第三方 SDK 精确匹配）。
    - extra：可选附加站点自身所需的 Cookie（同名时以 extra 为准）。
    """
    rng = _random.Random(seed)
    ts = int(_time.time()) - rng.randint(60, 86400 * 30)
    ri = rng.randint

    known_generators: dict[str, Any] = {
        "_ga": lambda: f"GA1.1.{ri(100000000, 1999999999)}.{ts}",
        "_gid": lambda: f"GA1.2.{ri(100000000, 1999999999)}.{ts}",
        "_fbp": lambda: f"fb.1.{ts * 1000}.{ri(1000000000, 9999999999)}",
        "_fbc": lambda: f"fb.1.{ts * 1000}.IwAR{_rand_hex(rng, 14)}",
        "_gcl_au": lambda: f"1.1.{ri(100000000, 1999999999)}.{ts}",
        "_clck": lambda: f"{_rand_hex(rng, 7)}%7C2%7Cf{ri(10, 99)}%7C0%7C{ri(1500, 2200)}",
        "_clsk": lambda: f"{_rand_hex(rng, 7)}%7C{ts * 1000}%7C{ri(1, 9)}%7C1%7C",
        "wcs_bt": lambda: f"{_rand_hex(rng, 12)}:{ts:x}",
        "_fwb": lambda: f"{ri(100, 999)}{_rand_hex(rng, 16)}.{ts * 1000}",
    }

    default_names = ("_ga", "_gid", "_fbp", "_fbc", "_gcl_au", "_clck", "_clsk")
    candidate_names = tuple(dict.fromkeys(str(n) for n in names)) if names else default_names
    if not candidate_names:
        candidate_names = default_names

    lo = max(1, min(min_count, len(candidate_names)))
    hi = max(lo, min(max_count, len(candidate_names)))
    cookies: dict[str, str] = {}
    for name in rng.sample(candidate_names, rng.randint(lo, hi)):
        gen = known_generators.get(name)
        cookies[name] = gen() if gen is not None else _rand_hex(rng, 24)
    if extra:
        for k, v in extra.items():
            cookies[str(k)] = str(v)
    return cookies


def normalize_custom_fp(custom_fp: Optional[CustomFingerprintInput]) -> Optional[dict[str, Any]]:
    if custom_fp is None:
        return None
    if custom_fp == "random":
        return random_fingerprint().to_dict()
    if isinstance(custom_fp, CustomFingerprint):
        return custom_fp.to_dict()
    if isinstance(custom_fp, Mapping):
        return dict(custom_fp)
    raise TypeError(f"unsupported custom_fp type: {type(custom_fp)!r}")
