"""运行时动态魔改指纹与随机魔改生成器。

提供两类入口：
1. CustomFingerprint / CustomTls / CustomHttp2：按需精准覆盖任意 TLS / HTTP/2 字段（未填字段自动继承 base_profile 底座）。
2. random_fingerprint(...)：一键随机魔改或半定制随机魔改——传单值即强制锁定，传列表/元组即从你的候选池随机抽选，不传则按底座协议合法范围自动随机。
"""

from __future__ import annotations

import random as _random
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
