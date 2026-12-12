"""通用高抗封调度层：自适应宽指纹熔断池（AdaptivePool）与虚拟用户会话池（IdentityPool）。

两者均为全站点通用组件，不耦合任何具体业务站点：
1. AdaptivePool：按目标域名独立追踪每个真实浏览器 Profile 的健康度；区分代理/网络异常
   （换出口重试、不拉黑指纹）与 WAF/业务拦截（指数冷却 + 自动切池 + 到期半开恢复）。
2. IdentityPool：基于 Rust 侧 SessionPool 维护一组“虚拟浏览器用户”（每个身份绑定独立
   session_id + Profile + 代理 + 语言，自动复用 CookieJar / H2 连接 / TLS 1.3 PSK），
   达到最大请求数、TTL 到期或主动 retire 时自动清理并轮换新身份。
"""

from __future__ import annotations

import logging
import math
import random
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Mapping, Optional, Sequence, Union
from urllib.parse import urlsplit

import httpx

from .client import HeadersInput, Response, Session
from .custom import (
    DEFAULT_ACCEPT_LANGUAGES,
    CustomFingerprintInput,
    build_browser_headers,
)
from .profiles import Profile, ProfileInput

_LOGGER = logging.getLogger(__name__)

# 默认宽池：覆盖桌面/移动端多内核高信誉真实大盘指纹（不针对单一站点删减）
DEFAULT_ADAPTIVE_PROFILES: tuple[str, ...] = (
    Profile.CHROME_149_MACOS.value,
    Profile.CHROME_148_MACOS.value,
    Profile.CHROME_147_WINDOWS.value,
    Profile.CHROME_146_MACOS.value,
    Profile.CHROME_149_ANDROID.value,
    Profile.SAFARI_26_4_MACOS.value,
    Profile.SAFARI_26_2_MACOS.value,
    Profile.SAFARI_18_5_MACOS.value,
    Profile.SAFARI_17_6_MACOS.value,
    Profile.SAFARI_IOS_26_2.value,
    Profile.SAFARI_IOS_18_1_1.value,
    Profile.SAFARI_IPAD_18.value,
    Profile.EDGE_148_WINDOWS.value,
    Profile.EDGE_148_MACOS.value,
    Profile.FIREFOX_151_MACOS.value,
    Profile.FIREFOX_150_WINDOWS.value,
    Profile.FIREFOX_148_MACOS.value,
    Profile.OPERA_131_WINDOWS.value,
    Profile.OPERA_131_MACOS.value,
    Profile.OKHTTP_5_ANDROID.value,
    Profile.OKHTTP_4_12_ANDROID.value,
    Profile.CUSTOM_CHROME_PQ_MACOS.value,
    Profile.CUSTOM_SAFARI_WEBKIT_MACOS.value,
    Profile.CUSTOM_FIREFOX_MACOS.value,
)


OsFilter = Literal["all", "unix", "macos", "windows", "linux", "mobile", "desktop"]


def profiles_for(
    os_filter: OsFilter = "all",
    *,
    profiles: Sequence[ProfileInput] = DEFAULT_ADAPTIVE_PROFILES,
) -> tuple[str, ...]:
    """按操作系统 / 设备形态筛选 Profile 列表（全站通用）。

    - "unix": 过滤掉 Windows（初始 TTL=128），仅保留初始 TTL=64 的 macOS/iOS/iPadOS/Android/Linux 预设，
      可零成本与 90%+ Linux 代理出口及移动住宅代理内核 TCP 栈对齐，消除 JA4T TTL 错配。
    - "macos" / "windows" / "linux" / "mobile" / "desktop" / "all": 按目标平台精确筛选。
    """
    all_names = tuple(str(p) for p in profiles)
    key = str(os_filter).lower()
    if key == "all":
        return all_names
    if key == "unix":
        out = tuple(p for p in all_names if "windows" not in p.lower())
    elif key == "macos":
        out = tuple(p for p in all_names if "macos" in p.lower())
    elif key == "windows":
        out = tuple(p for p in all_names if "windows" in p.lower())
    elif key == "linux":
        out = tuple(p for p in all_names if "linux" in p.lower())
    elif key == "mobile":
        out = tuple(p for p in all_names if any(tok in p.lower() for tok in ("ios", "ipad", "android")))
    elif key == "desktop":
        out = tuple(p for p in all_names if not any(tok in p.lower() for tok in ("ios", "ipad", "android")))
    else:
        raise ValueError(f"unsupported os_filter: {os_filter!r}")
    if not out:
        raise ValueError(f"os_filter={os_filter!r} matched 0 profiles")
    return out


def default_is_blocked(resp: Response) -> bool:
    """通用默认拦截判定：403 / 429 或 HTTP 200 空响应体。"""
    if resp.status_code in (403, 429):
        return True
    if resp.status_code == 200 and not resp.content:
        return True
    return False


def _host_key(url: str) -> str:
    parts = urlsplit(url)
    return (parts.hostname or url).lower()


def _origin_of(url: str) -> Optional[str]:
    parts = urlsplit(url)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return None


def _sample_jitter(jitter: Optional[tuple[float, float]]) -> float:
    """基于截断对数正态分布采样拟人随机延时（比均匀分布更接近真实用户停顿节拍）。"""
    if jitter is None:
        return 0.0
    lo, hi = float(jitter[0]), float(jitter[1])
    if hi <= 0:
        return 0.0
    lo = max(0.0, lo)
    if hi <= lo:
        return lo
    # 均值偏向前 35% 区间，偶发长尾停顿，模拟真实页面浏览节奏
    span = hi - lo
    raw = random.lognormvariate(math.log(0.35), 0.55)
    frac = min(1.0, max(0.0, raw))
    return lo + span * frac


def _merge_cookies(
    base_cookies: Optional[Mapping[str, str]],
    req_cookies: Optional[Union[Mapping[str, str], str]],
) -> Optional[Union[Mapping[str, str], str]]:
    if not base_cookies:
        return req_cookies
    if isinstance(req_cookies, str):
        return req_cookies
    merged: dict[str, str] = {str(k): str(v) for k, v in base_cookies.items()}
    if req_cookies:
        for k, v in req_cookies.items():
            merged[str(k)] = str(v)
    return merged


class AdaptivePool:
    """按目标域名自动追踪 Profile 健康度与指数冷却熔断的通用请求池。"""

    def __init__(
        self,
        *,
        session: Optional[Session] = None,
        profiles: Sequence[ProfileInput] = DEFAULT_ADAPTIVE_PROFILES,
        os_filter: Optional[OsFilter] = None,
        proxies: Optional[Sequence[Optional[str]]] = None,
        proxy_headers_fn: Optional[Callable[[Optional[str]], Optional[HeadersInput]]] = None,
        accept_languages: Sequence[str] = DEFAULT_ACCEPT_LANGUAGES,
        cooldown_steps: Sequence[float] = (180.0, 600.0, 1800.0),
        is_blocked: Optional[Callable[[Response], bool]] = None,
        verify: bool = True,
        timeout: float = 15.0,
        per_host_isolation: bool = True,
        http1_fallback: bool = False,
        http1_fallback_attempts: int = 2,
        cookies_factory: Optional[Callable[[], Mapping[str, str]]] = None,
        jitter: Optional[tuple[float, float]] = None,
    ) -> None:
        if not profiles:
            raise ValueError("profiles cannot be empty")
        resolved_profiles = (
            profiles_for(os_filter, profiles=profiles)
            if os_filter is not None
            else tuple(str(p) for p in profiles)
        )
        self._owned_session = session is None
        self.session = Session(session_id="", verify=verify, timeout=timeout) if session is None else session
        self.profiles = resolved_profiles
        self.proxies = tuple(proxies) if proxies else (None,)
        self.proxy_headers_fn = proxy_headers_fn
        self.accept_languages = tuple(accept_languages) or DEFAULT_ACCEPT_LANGUAGES
        self.cooldown_steps = tuple(float(s) for s in cooldown_steps) or (180.0, 600.0, 1800.0)
        self.is_blocked = default_is_blocked if is_blocked is None else is_blocked
        self.verify = verify
        self.timeout = timeout
        self.per_host_isolation = per_host_isolation
        self.http1_fallback = bool(http1_fallback)
        self.http1_fallback_attempts = max(1, int(http1_fallback_attempts))
        self.cookies_factory = cookies_factory
        self.jitter = jitter
        self._lock = threading.Lock()
        # host -> profile -> {blocks, cooldown_until, ok_count, fail_count}
        self._state: dict[str, dict[str, dict[str, Any]]] = {}

    def _bucket(self, host: str) -> dict[str, dict[str, Any]]:
        key = host if self.per_host_isolation else "__global__"
        bucket = self._state.get(key)
        if bucket is None:
            bucket = {
                p: {"blocks": 0, "cooldown_until": 0.0, "ok_count": 0, "fail_count": 0}
                for p in self.profiles
            }
            self._state[key] = bucket
        return bucket

    def pick(self, host: str, exclude: Sequence[str] = ()) -> str:
        now = time.time()
        excluded = set(exclude)
        with self._lock:
            bucket = self._bucket(host)
            ready = [
                p for p in self.profiles
                if p not in excluded and bucket[p]["cooldown_until"] <= now
            ]
            if ready:
                return random.choice(ready)
            candidates = [p for p in self.profiles if p not in excluded] or list(self.profiles)
            return min(candidates, key=lambda p: bucket[p]["cooldown_until"])

    def record_success(self, host: str, profile: str) -> None:
        with self._lock:
            st = self._bucket(host).get(profile)
            if st is not None:
                st["blocks"] = 0
                st["cooldown_until"] = 0.0
                st["ok_count"] += 1

    def record_block(self, host: str, profile: str) -> float:
        now = time.time()
        with self._lock:
            bucket = self._bucket(host)
            st = bucket.get(profile)
            if st is None:
                return 0.0
            st["blocks"] += 1
            st["fail_count"] += 1
            idx = min(st["blocks"] - 1, len(self.cooldown_steps) - 1)
            cooldown = self.cooldown_steps[idx]
            st["cooldown_until"] = now + cooldown
            healthy = sum(1 for v in bucket.values() if v["cooldown_until"] <= now)
        _LOGGER.info(
            "tls_gw AdaptivePool[%s] cooldown %s for %.0fs (blocks=%d, healthy=%d/%d)",
            host, profile, cooldown, st["blocks"], healthy, len(self.profiles),
        )
        return cooldown

    def health_snapshot(self, host: Optional[str] = None) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            targets = [host] if host is not None else list(self._state.keys())
            out: dict[str, Any] = {}
            for h in targets:
                if h is None:
                    continue
                bucket = self._bucket(h)
                healthy = [p for p, v in bucket.items() if v["cooldown_until"] <= now]
                cooled = {
                    p: round(v["cooldown_until"] - now, 1)
                    for p, v in bucket.items()
                    if v["cooldown_until"] > now
                }
                out[h] = {
                    "healthy_count": len(healthy),
                    "total_count": len(self.profiles),
                    "cooled": cooled,
                }
            return out

    def _pick_proxies(self, attempts: int) -> list[Optional[str]]:
        if len(self.proxies) <= 1:
            return [self.proxies[0]] * attempts
        pool = list(self.proxies)
        random.shuffle(pool)
        return [pool[i % len(pool)] for i in range(attempts)]

    def fetch(
        self,
        method: str,
        url: str,
        *,
        attempts: int = 4,
        header_mode: Literal["native", "navigate", "cors"] = "native",
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        params: Optional[Mapping[str, Any]] = None,
        data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
        json: Any = None,
        origin: Optional[str] = None,
        referer: Optional[str] = None,
        content_type: Optional[str] = None,
        proxy: Optional[str] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: Optional[bool] = None,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
        http1_fallback: Optional[bool] = None,
        is_blocked: Optional[Callable[[Response], bool]] = None,
    ) -> Response:
        """带自适应多指纹 + 多出口容错重试（+ 可选 HTTP/1.1 轨道回退）的请求入口。"""
        host = _host_key(url)
        checker = self.is_blocked if is_blocked is None else is_blocked
        eff_verify = self.verify if verify is None else verify
        eff_timeout = self.timeout if timeout is None else timeout
        eff_h1_fallback = self.http1_fallback if http1_fallback is None else bool(http1_fallback)
        exit_list = [proxy] * max(1, attempts) if proxy is not None else self._pick_proxies(max(1, attempts))

        tried_profiles: list[str] = []
        last_resp: Optional[Response] = None
        last_exc: Optional[Exception] = None
        saw_block = False

        extra_pairs: Optional[list[tuple[str, str]]] = None
        if headers is not None:
            raw_items = headers.items() if isinstance(headers, Mapping) else headers
            extra_pairs = [(str(k), str(v)) for k, v in raw_items]

        def _build_req_headers(prof: str) -> tuple[Optional[HeadersInput], bool]:
            if header_mode == "native":
                return headers, False
            return (
                build_browser_headers(
                    prof,
                    mode=header_mode,
                    accept_language=self.accept_languages,
                    origin=origin,
                    referer=referer,
                    content_type=content_type,
                    extra_headers=extra_pairs,
                ),
                True,
            )

        for idx, exit_url in enumerate(exit_list):
            if idx == 0 and self.jitter is not None:
                delay = _sample_jitter(self.jitter)
                if delay > 0:
                    time.sleep(delay)
            prof = self.pick(host, exclude=tried_profiles)
            tried_profiles.append(prof)
            req_headers, replace_defaults = _build_req_headers(prof)

            eff_pheaders = proxy_headers
            if eff_pheaders is None and self.proxy_headers_fn is not None:
                eff_pheaders = self.proxy_headers_fn(exit_url)
            eff_cookies = (
                _merge_cookies(self.cookies_factory(), cookies)
                if self.cookies_factory is not None
                else cookies
            )

            try:
                resp = self.session.request(
                    method,
                    url,
                    params=params,
                    headers=req_headers,
                    cookies=eff_cookies,
                    data=data,
                    json=json,
                    profile=prof,
                    session_id="",
                    proxy=exit_url,
                    proxy_headers=eff_pheaders,
                    verify=eff_verify,
                    replace_default_headers=replace_defaults,
                    timeout=eff_timeout,
                    allow_redirects=allow_redirects,
                    force_http1=force_http1,
                )
            except Exception as exc:
                # 代理/网络层错误不惩罚 Profile，直接换出口重试
                last_exc = exc
                continue

            last_resp = resp
            if not checker(resp):
                self.record_success(host, prof)
                return resp
            saw_block = True
            self.record_block(host, prof)

        # 可选 HTTP/1.1 独立轨道回退：当 H2 尝试全部触发 WAF 拦截且未显式锁定 force_http1 时，
        # 切换至 force_http1=True（JA4H 协议前缀从 *20* 变为 *11*，与 H2 封禁桶解耦）。
        if eff_h1_fallback and force_http1 is None and saw_block:
            h1_exits = (
                [proxy] * self.http1_fallback_attempts
                if proxy is not None
                else self._pick_proxies(self.http1_fallback_attempts)
            )
            h1_tried: list[str] = []
            for exit_url in h1_exits:
                prof = self.pick(host, exclude=h1_tried)
                h1_tried.append(prof)
                req_headers, replace_defaults = _build_req_headers(prof)

                eff_pheaders = proxy_headers
                if eff_pheaders is None and self.proxy_headers_fn is not None:
                    eff_pheaders = self.proxy_headers_fn(exit_url)
                eff_cookies = (
                    _merge_cookies(self.cookies_factory(), cookies)
                    if self.cookies_factory is not None
                    else cookies
                )

                try:
                    resp = self.session.request(
                        method,
                        url,
                        params=params,
                        headers=req_headers,
                        cookies=eff_cookies,
                        data=data,
                        json=json,
                        profile=prof,
                        session_id="",
                        proxy=exit_url,
                        proxy_headers=eff_pheaders,
                        verify=eff_verify,
                        replace_default_headers=replace_defaults,
                        timeout=eff_timeout,
                        allow_redirects=allow_redirects,
                        force_http1=True,
                    )
                except Exception as exc:
                    last_exc = exc
                    continue

                last_resp = resp
                if not checker(resp):
                    return resp

        if last_resp is not None:
            return last_resp
        assert last_exc is not None
        raise last_exc

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.fetch("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.fetch("POST", url, **kwargs)

    def close(self) -> None:
        if self._owned_session:
            self.session.close()

    def __enter__(self) -> "AdaptivePool":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


@dataclass
class BrowserIdentity:
    """一个持续存在的虚拟浏览器身份（共享 session_id、CookieJar、H2 连接、TLS 1.3 PSK 与浏览上下文）。"""

    session_id: str
    profile: str
    accept_language: str
    proxy: Optional[str] = None
    proxy_headers: Optional[HeadersInput] = None
    custom_fp: Optional[CustomFingerprintInput] = None
    base_cookies: Optional[dict[str, str]] = None
    created_at: float = field(default_factory=time.time)
    request_count: int = 0
    last_url: Optional[str] = None
    last_request_at: float = 0.0
    warmed_up: bool = False
    _warmup_failures: int = field(default=0, repr=False, compare=False)
    _next_allowed_at: float = field(default=0.0, repr=False, compare=False)
    _seeded_origins: set[str] = field(default_factory=set, repr=False, compare=False)
    _jar_seeding_supported: bool = field(default=True, repr=False, compare=False)
    _req_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    _pace_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    _cookie_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    _pool: Optional["IdentityPool"] = field(default=None, repr=False, compare=False)

    def _pace(self) -> None:
        assert self._pool is not None
        min_iv = self._pool.min_interval
        jitter_cfg = self._pool.jitter
        if min_iv <= 0 and jitter_cfg is None:
            return
        # 在 _pace_lock 内原子抢占未来发送时间槽，消除高并发下多线程共享同一身份时的竞态
        with self._pace_lock:
            now = time.monotonic()
            jitter_wait = _sample_jitter(jitter_cfg) if jitter_cfg is not None else 0.0
            if self._next_allowed_at <= 0.0:
                slot = now + jitter_wait
            else:
                slot = max(now, self._next_allowed_at) + jitter_wait
            self._next_allowed_at = slot + min_iv
            wait = slot - now
        if wait > 0:
            time.sleep(wait)

    def _ensure_cookies_seeded(self, target_url: str) -> bool:
        """将 base_cookies 一次性注入 Rust 侧托管 Jar，避免与服务端 Set-Cookie 产生重复/冲突 Cookie 头。"""
        assert self._pool is not None
        if not self.base_cookies:
            return True
        origin = _origin_of(target_url) or target_url
        if origin in self._seeded_origins:
            return True
        if not self._jar_seeding_supported:
            return False
        with self._cookie_lock:
            if origin in self._seeded_origins:
                return True
            if not self._jar_seeding_supported:
                return False
            try:
                self._pool.session.set_session_cookies(
                    target_url,
                    self.base_cookies,
                    session_id=self.session_id,
                )
                self._seeded_origins.add(origin)
                return True
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code in (404, 405):
                    # 兼容旧版未实现 /cookies 端点的网关二进制，自动回退手动 Cookie 头模式
                    self._jar_seeding_supported = False
                _LOGGER.debug("tls_gw cookie seeding HTTP error (%s): %s", self.session_id, exc)
                return False
            except Exception as exc:
                _LOGGER.debug("tls_gw cookie seeding failed (%s): %s", self.session_id, exc)
                return False

    def _ensure_warmed_up(self, target_url: str, verify: Optional[bool], timeout: Optional[float]) -> None:
        assert self._pool is not None
        warmup_url = self._pool.warmup_url
        if not warmup_url or self.warmed_up or target_url == warmup_url:
            return
        with self._req_lock:
            if self.warmed_up:
                return
            seeded = self._ensure_cookies_seeded(warmup_url)
            req_headers = build_browser_headers(
                self.profile,
                mode="navigate",
                accept_language=self.accept_language,
            )
            eff_cookies = None if seeded else _merge_cookies(self.base_cookies, None)
            try:
                resp = self._pool.session.request(
                    "GET",
                    warmup_url,
                    headers=req_headers,
                    cookies=eff_cookies,
                    profile=self.profile,
                    custom_fp=self.custom_fp,
                    session_id=self.session_id,
                    proxy=self.proxy,
                    proxy_headers=self.proxy_headers,
                    verify=self._pool.verify if verify is None else verify,
                    replace_default_headers=True,
                    timeout=self._pool.timeout if timeout is None else timeout,
                    allow_redirects=True,
                )
                if resp.status_code < 500:
                    self.warmed_up = True
                    self._warmup_failures = 0
                    self.last_url = resp.url or warmup_url
                    self.last_request_at = time.time()
                    if self._pool.min_interval > 0:
                        with self._pace_lock:
                            self._next_allowed_at = max(
                                self._next_allowed_at,
                                time.monotonic() + self._pool.min_interval,
                            )
                else:
                    self._warmup_failures += 1
                    _LOGGER.debug(
                        "tls_gw IdentityPool warmup got HTTP %d (%s, attempt=%d)",
                        resp.status_code,
                        self.session_id,
                        self._warmup_failures,
                    )
                    if self._warmup_failures >= 3:
                        self.warmed_up = True
            except Exception as exc:
                self._warmup_failures += 1
                _LOGGER.debug(
                    "tls_gw IdentityPool warmup failed (%s, attempt=%d): %s",
                    self.session_id,
                    self._warmup_failures,
                    exc,
                )
                if self._warmup_failures >= 3:
                    self.warmed_up = True

    def request(
        self,
        method: str,
        url: str,
        *,
        header_mode: Literal["native", "navigate", "cors"] = "native",
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        params: Optional[Mapping[str, Any]] = None,
        data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
        json: Any = None,
        origin: Optional[str] = None,
        referer: Optional[str] = None,
        content_type: Optional[str] = None,
        verify: Optional[bool] = None,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
    ) -> Response:
        assert self._pool is not None, "BrowserIdentity is not bound to an IdentityPool"
        self._ensure_warmed_up(url, verify=verify, timeout=timeout)
        seeded = self._ensure_cookies_seeded(url)
        self._pace()

        eff_referer = referer
        eff_origin = origin
        if self._pool.auto_referer and self.last_url:
            if eff_referer is None:
                eff_referer = self.last_url
            if header_mode == "cors" and eff_origin is None:
                eff_origin = _origin_of(self.last_url)

        if header_mode == "native":
            req_headers = headers
            replace_defaults = False
        else:
            extra_pairs = None
            if headers is not None:
                raw_items = headers.items() if isinstance(headers, Mapping) else headers
                extra_pairs = [(str(k), str(v)) for k, v in raw_items]
            req_headers = build_browser_headers(
                self.profile,
                mode=header_mode,
                accept_language=self.accept_language,
                origin=eff_origin,
                referer=eff_referer,
                content_type=content_type,
                extra_headers=extra_pairs,
            )
            replace_defaults = True

        self.request_count += 1
        eff_cookies = cookies if seeded else _merge_cookies(self.base_cookies, cookies)
        resp = self._pool.session.request(
            method,
            url,
            params=params,
            headers=req_headers,
            cookies=eff_cookies,
            data=data,
            json=json,
            profile=self.profile,
            custom_fp=self.custom_fp,
            session_id=self.session_id,
            proxy=self.proxy,
            proxy_headers=self.proxy_headers,
            verify=self._pool.verify if verify is None else verify,
            replace_default_headers=replace_defaults,
            timeout=self._pool.timeout if timeout is None else timeout,
            allow_redirects=allow_redirects,
            force_http1=force_http1,
        )
        self.last_request_at = time.time()
        # 仅用文档导航/GET 页面更新浏览历史 last_url，避免把 POST 接口地址当成后续 Referer
        if method.upper() == "GET" and header_mode != "cors":
            self.last_url = resp.url or url
        return resp

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def retire(self) -> None:
        if self._pool is not None:
            self._pool.retire(self)


class IdentityPool:
    """虚拟用户会话池（v0.3.0 双池合体）：
    - 复用 Rust 侧 CookieJar / H2 连接 / TLS 1.3 PSK；
    - 支持 os_filter（如 "unix" 对齐代理机 TTL=64）、warmup_url 会话预热、auto_referer 自动链路、
      单身份拟人节拍（min_interval + jitter）与可选 cookies_factory；
    - 提供 fetch()/get()/post()：命中 WAF 拦截自动淘汰受损身份 + 指数冷却 Profile + 换新身份重试 + 可选 H1 回退。
    """

    def __init__(
        self,
        *,
        size: int = 16,
        session: Optional[Session] = None,
        profiles: Sequence[ProfileInput] = DEFAULT_ADAPTIVE_PROFILES,
        os_filter: Optional[OsFilter] = None,
        proxies: Optional[Sequence[Optional[str]]] = None,
        proxy_headers_fn: Optional[Callable[[Optional[str]], Optional[HeadersInput]]] = None,
        accept_languages: Sequence[str] = DEFAULT_ACCEPT_LANGUAGES,
        max_requests_per_identity: int = 50,
        ttl_secs: float = 300.0,
        verify: bool = True,
        timeout: float = 15.0,
        cookies_factory: Optional[Callable[[], Mapping[str, str]]] = None,
        warmup_url: Optional[str] = None,
        auto_referer: bool = False,
        jitter: Optional[tuple[float, float]] = None,
        min_interval: float = 0.0,
        cooldown_steps: Sequence[float] = (180.0, 600.0, 1800.0),
        is_blocked: Optional[Callable[[Response], bool]] = None,
        http1_fallback: bool = False,
        http1_fallback_attempts: int = 2,
        per_host_isolation: bool = True,
    ) -> None:
        if size < 1:
            raise ValueError("size must be >= 1")
        if not profiles:
            raise ValueError("profiles cannot be empty")
        resolved_profiles = (
            profiles_for(os_filter, profiles=profiles)
            if os_filter is not None
            else tuple(str(p) for p in profiles)
        )
        self._owned_session = session is None
        self.session = Session(session_id="", verify=verify, timeout=timeout) if session is None else session
        self.size = size
        self.profiles = resolved_profiles
        self.proxies = tuple(proxies) if proxies else (None,)
        self.proxy_headers_fn = proxy_headers_fn
        self.accept_languages = tuple(accept_languages) or DEFAULT_ACCEPT_LANGUAGES
        self.max_requests_per_identity = max_requests_per_identity
        self.ttl_secs = ttl_secs
        self.verify = verify
        self.timeout = timeout
        self.cookies_factory = cookies_factory
        self.warmup_url = warmup_url
        self.auto_referer = bool(auto_referer)
        self.jitter = jitter
        self.min_interval = max(0.0, float(min_interval))
        self.cooldown_steps = tuple(float(s) for s in cooldown_steps) or (180.0, 600.0, 1800.0)
        self.is_blocked = default_is_blocked if is_blocked is None else is_blocked
        self.http1_fallback = bool(http1_fallback)
        self.http1_fallback_attempts = max(1, int(http1_fallback_attempts))
        self.per_host_isolation = per_host_isolation
        self._lock = threading.Lock()
        self._profile_state: dict[str, dict[str, dict[str, Any]]] = {}
        self._identities: list[BrowserIdentity] = [self._spawn() for _ in range(size)]
        self._cursor = 0

    def _bucket(self, host: str) -> dict[str, dict[str, Any]]:
        key = host if self.per_host_isolation else "__global__"
        bucket = self._profile_state.get(key)
        if bucket is None:
            bucket = {
                p: {"blocks": 0, "cooldown_until": 0.0, "ok_count": 0, "fail_count": 0}
                for p in self.profiles
            }
            self._profile_state[key] = bucket
        return bucket

    def _pick_healthy_profile(self, host: Optional[str] = None, exclude: Sequence[str] = ()) -> str:
        excluded = set(exclude)
        if host is None:
            pool = [p for p in self.profiles if p not in excluded] or list(self.profiles)
            return random.choice(pool)
        now = time.time()
        bucket = self._bucket(host)
        ready = [p for p in self.profiles if p not in excluded and bucket[p]["cooldown_until"] <= now]
        if ready:
            return random.choice(ready)
        candidates = [p for p in self.profiles if p not in excluded] or list(self.profiles)
        return min(candidates, key=lambda p: bucket[p]["cooldown_until"])

    def _record_success(self, host: str, profile: str) -> None:
        with self._lock:
            st = self._bucket(host).get(profile)
            if st is not None:
                st["blocks"] = 0
                st["cooldown_until"] = 0.0
                st["ok_count"] += 1

    def _record_block(self, host: str, profile: str) -> float:
        now = time.time()
        with self._lock:
            bucket = self._bucket(host)
            st = bucket.get(profile)
            if st is None:
                return 0.0
            st["blocks"] += 1
            st["fail_count"] += 1
            idx = min(st["blocks"] - 1, len(self.cooldown_steps) - 1)
            cooldown = self.cooldown_steps[idx]
            st["cooldown_until"] = now + cooldown
            healthy = sum(1 for v in bucket.values() if v["cooldown_until"] <= now)
        _LOGGER.info(
            "tls_gw IdentityPool[%s] cooldown %s for %.0fs (blocks=%d, healthy=%d/%d)",
            host, profile, cooldown, st["blocks"], healthy, len(self.profiles),
        )
        return cooldown

    def health_snapshot(self, host: Optional[str] = None) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            targets = [host] if host is not None else list(self._profile_state.keys())
            out: dict[str, Any] = {}
            for h in targets:
                if h is None:
                    continue
                bucket = self._bucket(h)
                healthy = [p for p, v in bucket.items() if v["cooldown_until"] <= now]
                cooled = {
                    p: round(v["cooldown_until"] - now, 1)
                    for p, v in bucket.items()
                    if v["cooldown_until"] > now
                }
                out[h] = {
                    "healthy_count": len(healthy),
                    "total_count": len(self.profiles),
                    "cooled": cooled,
                }
            return out

    def _spawn(
        self,
        host: Optional[str] = None,
        exclude_profiles: Sequence[str] = (),
        exclude_proxies: Sequence[Optional[str]] = (),
    ) -> BrowserIdentity:
        avail_proxies = [p for p in self.proxies if p not in exclude_proxies] or list(self.proxies)
        proxy = random.choice(avail_proxies)
        pheaders = self.proxy_headers_fn(proxy) if self.proxy_headers_fn is not None else None
        base_cookies = (
            {str(k): str(v) for k, v in self.cookies_factory().items()}
            if self.cookies_factory is not None
            else None
        )
        return BrowserIdentity(
            session_id=f"id_{uuid.uuid4().hex[:14]}",
            profile=self._pick_healthy_profile(host=host, exclude=exclude_profiles),
            accept_language=random.choice(self.accept_languages),
            proxy=proxy,
            proxy_headers=pheaders,
            base_cookies=base_cookies,
            _pool=self,
        )

    def _is_expired(self, ident: BrowserIdentity, now: float) -> bool:
        if ident.request_count >= self.max_requests_per_identity:
            return True
        if self.ttl_secs > 0 and (now - ident.created_at) >= self.ttl_secs:
            return True
        return False

    def _clear_remote(self, session_id: str) -> None:
        try:
            self.session.clear_session(session_id)
        except Exception:
            pass

    def acquire(self, *, host: Optional[str] = None, exclude_profiles: Sequence[str] = ()) -> BrowserIdentity:
        now = time.time()
        old_sid: Optional[str] = None
        excluded = set(exclude_profiles)
        with self._lock:
            n = len(self._identities)
            chosen_idx = self._cursor % n
            if host is not None or excluded:
                bucket = self._bucket(host) if host is not None else None
                for offset in range(n):
                    cand_idx = (self._cursor + offset) % n
                    cand = self._identities[cand_idx]
                    if cand.profile in excluded:
                        continue
                    if bucket is not None and bucket[cand.profile]["cooldown_until"] > now:
                        continue
                    chosen_idx = cand_idx
                    break
            self._cursor = (chosen_idx + 1) % n
            ident = self._identities[chosen_idx]
            need_respawn = self._is_expired(ident, now) or (ident.profile in excluded)
            if not need_respawn and host is not None:
                bucket = self._bucket(host)
                if bucket[ident.profile]["cooldown_until"] > now:
                    need_respawn = True
            if need_respawn:
                old_sid = ident.session_id
                ident = self._spawn(host=host, exclude_profiles=exclude_profiles)
                self._identities[chosen_idx] = ident
        if old_sid is not None:
            self._clear_remote(old_sid)
        return ident

    def retire(self, identity: BrowserIdentity, *, host: Optional[str] = None) -> None:
        replaced = False
        with self._lock:
            for idx, cur in enumerate(self._identities):
                if cur.session_id == identity.session_id:
                    self._identities[idx] = self._spawn(
                        host=host,
                        exclude_profiles=(identity.profile,),
                        exclude_proxies=(identity.proxy,) if len(self.proxies) > 1 else (),
                    )
                    replaced = True
                    break
        if replaced:
            self._clear_remote(identity.session_id)

    def fetch(
        self,
        method: str,
        url: str,
        *,
        attempts: int = 3,
        header_mode: Literal["native", "navigate", "cors"] = "native",
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        params: Optional[Mapping[str, Any]] = None,
        data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
        json: Any = None,
        origin: Optional[str] = None,
        referer: Optional[str] = None,
        content_type: Optional[str] = None,
        verify: Optional[bool] = None,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
        http1_fallback: Optional[bool] = None,
        is_blocked: Optional[Callable[[Response], bool]] = None,
    ) -> Response:
        """带会话复用 + 预热 + 自动淘汰熔断 + 可选 H1 回退的一站式请求入口。"""
        host = _host_key(url)
        checker = self.is_blocked if is_blocked is None else is_blocked
        eff_h1_fallback = self.http1_fallback if http1_fallback is None else bool(http1_fallback)

        tried_profiles: list[str] = []
        last_resp: Optional[Response] = None
        last_exc: Optional[Exception] = None
        saw_block = False

        for _ in range(max(1, attempts)):
            ident = self.acquire(host=host, exclude_profiles=tried_profiles)
            tried_profiles.append(ident.profile)
            try:
                resp = ident.request(
                    method,
                    url,
                    header_mode=header_mode,
                    headers=headers,
                    cookies=cookies,
                    params=params,
                    data=data,
                    json=json,
                    origin=origin,
                    referer=referer,
                    content_type=content_type,
                    verify=verify,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    force_http1=force_http1,
                )
            except Exception as exc:
                # 代理/网络异常不冷却 Profile，直接换新身份重试
                last_exc = exc
                continue

            last_resp = resp
            if not checker(resp):
                self._record_success(host, ident.profile)
                return resp

            saw_block = True
            self._record_block(host, ident.profile)
            self.retire(ident, host=host)

        if eff_h1_fallback and force_http1 is None and saw_block:
            h1_tried: list[str] = []
            for _ in range(self.http1_fallback_attempts):
                ident = self.acquire(host=host, exclude_profiles=h1_tried)
                h1_tried.append(ident.profile)
                try:
                    resp = ident.request(
                        method,
                        url,
                        header_mode=header_mode,
                        headers=headers,
                        cookies=cookies,
                        params=params,
                        data=data,
                        json=json,
                        origin=origin,
                        referer=referer,
                        content_type=content_type,
                        verify=verify,
                        timeout=timeout,
                        allow_redirects=allow_redirects,
                        force_http1=True,
                    )
                except Exception as exc:
                    last_exc = exc
                    continue

                last_resp = resp
                if not checker(resp):
                    return resp
                self.retire(ident, host=host)

        if last_resp is not None:
            return last_resp
        assert last_exc is not None
        raise last_exc

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.fetch("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.fetch("POST", url, **kwargs)

    def close(self) -> None:
        with self._lock:
            sids = [i.session_id for i in self._identities]
            self._identities.clear()
        for sid in sids:
            self._clear_remote(sid)
        if self._owned_session:
            self.session.close()

    def __enter__(self) -> "IdentityPool":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
