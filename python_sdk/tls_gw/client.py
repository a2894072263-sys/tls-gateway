from __future__ import annotations

import atexit
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import sysconfig
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx

from .custom import (
    CustomFingerprint,
    CustomFingerprintInput,
    CustomHttp2,
    CustomTls,
    normalize_custom_fp,
)
from .profiles import Profile, ProfileInput

DEFAULT_GATEWAY_URL = os.environ.get("TLS_GW_URL", "http://127.0.0.1:18080")
_BIN_NAME = "tls-gateway.exe" if sys.platform == "win32" else "tls-gateway"
DEFAULT_PROJECT_ROOT = Path(__file__).resolve().parents[2] if len(Path(__file__).resolve().parents) >= 3 else Path(__file__).resolve().parent
DEFAULT_PROFILES: Optional[Path] = (
    DEFAULT_PROJECT_ROOT / "config" / "profiles.toml"
    if (DEFAULT_PROJECT_ROOT / "config" / "profiles.toml").is_file()
    else None
)


def resolve_gateway_binary() -> Path:
    """按优先级定位 tls-gateway 可执行文件，兼容 wheel 安装与源码开发目录。"""
    candidates: list[Path] = []

    env_bin = os.environ.get("TLS_GW_BIN")
    if env_bin:
        candidates.append(Path(env_bin))

    # 1. venv / conda 安装后的 scripts 目录（保留未解引用的 sys.executable.parent 以兼容 venv symlink）
    candidates.append(Path(sys.executable).parent / _BIN_NAME)
    candidates.append(Path(sys.executable).resolve().parent / _BIN_NAME)
    scripts_dir = sysconfig.get_path("scripts")
    if scripts_dir:
        candidates.append(Path(scripts_dir) / _BIN_NAME)

    # 2. 包内自带 bin 目录
    candidates.append(Path(__file__).resolve().parent / "bin" / _BIN_NAME)

    # 3. 系统 PATH
    which_bin = shutil.which(_BIN_NAME)
    if which_bin:
        candidates.append(Path(which_bin))

    # 4. 本地源码仓库构建产物兜底
    dev_bin = DEFAULT_PROJECT_ROOT / "target" / "release" / _BIN_NAME
    candidates.append(dev_bin)

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return dev_bin


DEFAULT_BINARY = resolve_gateway_binary()

HeadersInput = Union[
    Mapping[str, str],
    Iterable[tuple[str, str]],
    Iterable[list[str]],
]


class GatewayError(RuntimeError):
    """网关通信或上游请求失败异常。"""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(f"[{status_code} {code}] {message}")
        self.status_code = status_code
        self.code = code
        self.message = message


class CaseInsensitiveHeaderView:
    """兼容 requests 风格 r.headers.get('server')，同时保留多值头（如多条 Set-Cookie）。"""

    def __init__(self, raw_headers: list[list[str]]) -> None:
        self._raw = raw_headers

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        target = name.lower()
        for k, v in self._raw:
            if k.lower() == target:
                return v
        return default

    def get_list(self, name: str) -> list[str]:
        target = name.lower()
        return [v for k, v in self._raw if k.lower() == target]

    def items(self) -> list[tuple[str, str]]:
        return [(k, v) for k, v in self._raw]

    def __getitem__(self, name: str) -> str:
        val = self.get(name)
        if val is None:
            raise KeyError(name)
        return val

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.get(name) is not None

    def __iter__(self):
        return iter(self._raw)

    def __len__(self) -> int:
        return len(self._raw)

    def __repr__(self) -> str:
        return f"Headers({self._raw!r})"


@dataclass
class Response:
    """与 requests.Response 用法一致的响应对象。"""

    status_code: int
    http_version: str
    url: str
    headers: CaseInsensitiveHeaderView
    content: bytes
    elapsed_ms: int
    profile: str
    session_id: str

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8"))

    @property
    def set_cookies(self) -> list[str]:
        return self.headers.get_list("set-cookie")

    def raise_for_status(self) -> "Response":
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code} for {self.url}",
                request=httpx.Request("GET", self.url),
                response=httpx.Response(self.status_code),
            )
        return self


def _merge_query_params(url: str, params: Optional[Mapping[str, Any]]) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    extra = urlencode(params, doseq=True)
    query = f"{parts.query}&{extra}" if parts.query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _normalize_headers(
    base_headers: Optional[HeadersInput],
    req_headers: Optional[HeadersInput],
    cookies: Optional[Union[Mapping[str, str], str]],
    has_json: bool,
) -> list[list[str]]:
    ordered: list[list[str]] = []

    def add_items(src: Optional[HeadersInput]) -> None:
        if not src:
            return
        items = src.items() if isinstance(src, Mapping) else src
        for pair in items:
            k, v = str(pair[0]), str(pair[1])
            # 同名覆盖时保持原有位置（维持浏览器 Header 顺序）
            replaced = False
            for idx, (ek, _) in enumerate(ordered):
                if ek.lower() == k.lower():
                    ordered[idx] = [k, v]
                    replaced = True
                    break
            if not replaced:
                ordered.append([k, v])

    add_items(base_headers)
    add_items(req_headers)

    if cookies:
        cookie_str = (
            cookies
            if isinstance(cookies, str)
            else "; ".join(f"{k}={v}" for k, v in cookies.items())
        )
        add_items([("cookie", cookie_str)])

    if has_json and not any(k.lower() == "content-type" for k, _ in ordered):
        ordered.append(["content-type", "application/json"])

    return ordered


def _normalize_proxy_headers(
    base_proxy_headers: Optional[HeadersInput],
    req_proxy_headers: Optional[HeadersInput],
) -> list[list[str]]:
    return _normalize_headers(base_proxy_headers, req_proxy_headers, cookies=None, has_json=False)


def _build_payload(
    method: str,
    url: str,
    *,
    profile: str,
    custom_fp: Optional[CustomFingerprintInput],
    session_id: str,
    proxy: Optional[str],
    proxy_headers: Optional[list[list[str]]] = None,
    verify: bool = True,
    params: Optional[Mapping[str, Any]],
    base_headers: Optional[HeadersInput],
    headers: Optional[HeadersInput],
    cookies: Optional[Union[Mapping[str, str], str]],
    replace_default_headers: bool,
    data: Optional[Union[bytes, str, Mapping[str, Any]]],
    json_body: Any,
    timeout: float,
    allow_redirects: bool,
    force_http1: bool,
) -> dict[str, Any]:
    final_url = _merge_query_params(url, params)
    ordered_headers = _normalize_headers(base_headers, headers, cookies, has_json=(json_body is not None))

    payload: dict[str, Any] = {
        "method": method.upper(),
        "url": final_url,
        "profile": profile,
        "session_id": session_id,
        "proxy": proxy,
        "verify": bool(verify),
        "headers": ordered_headers,
        "replace_default_headers": replace_default_headers,
        "timeout_ms": int(max(0.5, timeout) * 1000),
        "follow_redirects": allow_redirects,
        "force_http1": force_http1,
    }
    if proxy_headers:
        payload["proxy_headers"] = proxy_headers
    fp_dict = normalize_custom_fp(custom_fp)
    if fp_dict is not None:
        payload["custom_fp"] = fp_dict

    if json_body is not None:
        payload["body_text"] = json.dumps(json_body, separators=(",", ":"), ensure_ascii=False)
    elif data is not None:
        if isinstance(data, bytes):
            payload["body_b64"] = base64.b64encode(data).decode("ascii")
        elif isinstance(data, str):
            payload["body_text"] = data
        elif isinstance(data, Mapping):
            payload["body_text"] = urlencode(data, doseq=True)
            if not any(k.lower() == "content-type" for k, _ in ordered_headers):
                ordered_headers.append(["content-type", "application/x-www-form-urlencoded"])
        else:
            raise TypeError(f"unsupported data type: {type(data)!r}")

    return payload


def _parse_gateway_response(raw_resp: httpx.Response) -> Response:
    if raw_resp.status_code != 200:
        try:
            err = raw_resp.json()
            raise GatewayError(
                raw_resp.status_code,
                str(err.get("code", "GATEWAY_ERROR")),
                str(err.get("error", raw_resp.text)),
            )
        except GatewayError:
            raise
        except Exception:
            raise GatewayError(raw_resp.status_code, "HTTP_ERROR", raw_resp.text)

    d = raw_resp.json()
    return Response(
        status_code=int(d["status"]),
        http_version=str(d["http_version"]),
        url=str(d["final_url"]),
        headers=CaseInsensitiveHeaderView(d["headers"]),
        content=base64.b64decode(d["body_b64"]),
        elapsed_ms=int(d["elapsed_ms"]),
        profile=str(d["profile"]),
        session_id=str(d["session_id"]),
    )


def _is_port_in_use(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


def _pick_free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


class GatewayProcess:
    """可选的本机网关子进程托管器：自动拉起 tls-gateway，退出时自动清理。"""

    def __init__(
        self,
        listen: str = "127.0.0.1:18080",
        *,
        uds: Optional[str] = None,
        binary: Optional[Union[str, Path]] = None,
        profiles: Optional[Union[str, Path]] = None,
        max_concurrency: int = 2000,
        max_sessions: int = 10000,
    ) -> None:
        self.listen = listen
        self.base_url = f"http://{listen}"
        self.uds = uds
        self.binary = Path(binary) if binary is not None else resolve_gateway_binary()
        self.profiles = Path(profiles) if profiles is not None else DEFAULT_PROFILES
        self.max_concurrency = max_concurrency
        self.max_sessions = max_sessions
        self._proc: Optional[subprocess.Popen[bytes]] = None

    def start(self, wait_secs: float = 10.0) -> "GatewayProcess":
        if self.is_healthy():
            return self
        if not self.binary.exists():
            raise FileNotFoundError(
                f"tls-gateway binary not found at {self.binary}; "
                "reinstall wheel or set TLS_GW_BIN / run `cargo build --release`"
            )
        if sys.platform != "win32":
            try:
                mode = self.binary.stat().st_mode
                if not (mode & 0o111):
                    os.chmod(self.binary, mode | 0o755)
            except OSError:
                pass

        # 若目标端口已被其他非 tls-gateway 进程占用，自动切换到随机空闲端口
        host, _, port_str = self.listen.rpartition(":")
        if host and port_str.isdigit() and _is_port_in_use(host, int(port_str)):
            free_port = _pick_free_port(host)
            self.listen = f"{host}:{free_port}"
            self.base_url = f"http://{self.listen}"

        cmd = [
            str(self.binary),
            "--listen",
            self.listen,
            "--max-concurrency",
            str(self.max_concurrency),
            "--max-sessions",
            str(self.max_sessions),
        ]
        if self.profiles is not None and self.profiles.is_file():
            cmd.extend(["--profiles", str(self.profiles)])
        if self.uds:
            cmd.extend(["--uds", self.uds])
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        atexit.register(self.stop)

        deadline = time.time() + wait_secs
        while time.time() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(f"tls-gateway exited early with code {self._proc.returncode}")
            if self.is_healthy():
                return self
            time.sleep(0.15)
        self.stop()
        raise TimeoutError(f"tls-gateway did not become healthy on {self.base_url} within {wait_secs}s")

    def is_healthy(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/healthz", timeout=1.0, trust_env=False)
            if r.status_code != 200:
                return False
            data = r.json()
            return data.get("status") == "ok" and "loaded_profiles" in data
        except Exception:
            return False

    def stop(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    def __enter__(self) -> "GatewayProcess":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()


def ensure_gateway(
    listen: str = "127.0.0.1:18080",
    *,
    uds: Optional[str] = None,
    binary: Optional[Union[str, Path]] = None,
    profiles: Optional[Union[str, Path]] = None,
) -> GatewayProcess:
    """若网关未启动则自动拉起，已运行则直接复用。"""
    return GatewayProcess(listen=listen, uds=uds, binary=binary, profiles=profiles).start()


def _resolve_proxy(
    proxy: Optional[str],
    proxies: Optional[Mapping[str, str]],
) -> Optional[str]:
    if proxy:
        return proxy
    if proxies:
        return proxies.get("https") or proxies.get("http") or proxies.get("all")
    return None


def _is_local_gateway(url: str) -> bool:
    parts = urlsplit(url)
    return parts.hostname in ("127.0.0.1", "localhost", "::1")


def _extract_listen_addr(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or 18080
    return f"{host}:{port}"


class Session:
    """同步会话客户端：用法对齐 requests.Session，内部复用 Rust 侧 CookieJar、H2 连接与 TLS Ticket。"""

    def __init__(
        self,
        *,
        gateway_url: str = DEFAULT_GATEWAY_URL,
        uds: Optional[str] = None,
        profile: ProfileInput = "chrome_149_macos",
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: bool = True,
        headers: Optional[HeadersInput] = None,
        timeout: float = 15.0,
        allow_redirects: bool = False,
        force_http1: bool = False,
        auto_start: Optional[bool] = None,
    ) -> None:
        self.gateway_url = ("http://localhost" if uds else gateway_url).rstrip("/")
        self.uds = uds
        self.profile = str(profile)
        self.custom_fp = custom_fp
        # 默认为每个 Session 生成唯一 session_id，自动开启 Rust 端 Cookie 与连接复用
        self.session_id = f"py_{uuid.uuid4().hex[:12]}" if session_id is None else session_id
        self.proxy = _resolve_proxy(proxy, proxies)
        self.proxy_headers = proxy_headers
        self.verify = verify
        self.headers = headers
        self.timeout = timeout
        self.allow_redirects = allow_redirects
        self.force_http1 = force_http1
        self._owned_gw: Optional[GatewayProcess] = None

        # 本地地址默认自动检测并按需拉起网关（已运行则直接复用，Python 退出时自动清理）
        should_auto_start = (
            _is_local_gateway(gateway_url) if auto_start is None else auto_start
        )
        if should_auto_start:
            self._owned_gw = ensure_gateway(listen=_extract_listen_addr(gateway_url), uds=uds)
            if not uds:
                self.gateway_url = self._owned_gw.base_url.rstrip("/")

        limits = httpx.Limits(max_connections=256, max_keepalive_connections=64)
        transport = httpx.HTTPTransport(uds=uds, limits=limits) if uds else httpx.HTTPTransport(limits=limits)
        self._client = httpx.Client(
            transport=transport,
            timeout=httpx.Timeout(connect=5.0, read=60.0, write=30.0, pool=5.0),
            trust_env=False,
        )

    def healthz(self) -> dict[str, Any]:
        r = self._client.get(f"{self.gateway_url}/healthz")
        r.raise_for_status()
        return r.json()

    def list_profiles(self) -> dict[str, Any]:
        r = self._client.get(f"{self.gateway_url}/v1/profiles")
        r.raise_for_status()
        return r.json()

    def reload_profiles(self) -> dict[str, Any]:
        r = self._client.post(f"{self.gateway_url}/v1/profiles/reload")
        r.raise_for_status()
        return r.json()

    def clear_session(self, session_id: Optional[str] = None) -> dict[str, Any]:
        sid = self.session_id if session_id is None else session_id
        r = self._client.delete(f"{self.gateway_url}/v1/sessions/{sid}")
        r.raise_for_status()
        return r.json()

    def set_session_cookies(
        self,
        url: str,
        cookies: HeadersInput,
        *,
        session_id: Optional[str] = None,
    ) -> dict[str, Any]:
        sid = (self.session_id if session_id is None else session_id).strip()
        if not sid:
            raise ValueError("session_id cannot be empty when setting session cookies")
        raw_items = cookies.items() if isinstance(cookies, Mapping) else cookies
        pairs = [[str(k), str(v)] for k, v in raw_items]
        r = self._client.post(
            f"{self.gateway_url}/v1/sessions/{sid}/cookies",
            json={"url": url, "cookies": pairs},
        )
        r.raise_for_status()
        return r.json()

    def get_session_cookies(
        self,
        url: Optional[str] = None,
        *,
        include_http_only: bool = True,
        session_id: Optional[str] = None,
    ) -> dict[str, Any]:
        sid = (self.session_id if session_id is None else session_id).strip()
        if not sid:
            raise ValueError("session_id cannot be empty when reading session cookies")
        params: dict[str, Any] = {"include_http_only": "true" if include_http_only else "false"}
        if url:
            params["url"] = url
        r = self._client.get(
            f"{self.gateway_url}/v1/sessions/{sid}/cookies",
            params=params,
        )
        r.raise_for_status()
        return r.json()

    def ws_proxy_url(
        self,
        target_url: str,
        *,
        session_id: Optional[str] = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        headers: Optional[HeadersInput] = None,
        protocols: Optional[Sequence[str]] = None,
        proxy: Optional[str] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
    ) -> str:
        base = self.gateway_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
        q: dict[str, str] = {"url": target_url}
        sid = (self.session_id if session_id is None else session_id).strip()
        if sid:
            q["session_id"] = sid
        prof = str(self.profile if profile is None else profile)
        if prof:
            q["profile"] = prof
        eff_proxy = self.proxy if proxy is None else proxy
        if eff_proxy:
            q["proxy"] = eff_proxy
        eff_verify = self.verify if verify is None else verify
        if not eff_verify:
            q["verify"] = "false"
        if replace_default_headers:
            q["replace_default_headers"] = "true"
        if protocols:
            q["protocols"] = ",".join(str(p) for p in protocols)
        if headers:
            raw_items = headers.items() if isinstance(headers, Mapping) else headers
            pairs = [[str(k), str(v)] for k, v in raw_items]
            q["headers_b64"] = base64.b64encode(json.dumps(pairs).encode("utf-8")).decode("ascii")
        eff_fp = self.custom_fp if custom_fp is None else custom_fp
        norm_fp = normalize_custom_fp(eff_fp)
        if norm_fp is not None:
            q["custom_fp_b64"] = base64.b64encode(json.dumps(norm_fp).encode("utf-8")).decode("ascii")
        return f"{base}/v1/ws?{urlencode(q)}"

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
        json: Any = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
    ) -> Response:
        eff_timeout = self.timeout if timeout is None else timeout
        eff_proxy = _resolve_proxy(proxy, proxies)
        eff_proxy_headers = _normalize_proxy_headers(self.proxy_headers, proxy_headers)
        eff_verify = self.verify if verify is None else verify
        eff_custom_fp = self.custom_fp if custom_fp is None else custom_fp
        payload = _build_payload(
            method,
            url,
            profile=self.profile if profile is None else str(profile),
            custom_fp=eff_custom_fp,
            session_id=self.session_id if session_id is None else session_id,
            proxy=self.proxy if eff_proxy is None else eff_proxy,
            proxy_headers=eff_proxy_headers,
            verify=eff_verify,
            params=params,
            base_headers=self.headers,
            headers=headers,
            cookies=cookies,
            replace_default_headers=replace_default_headers,
            data=data,
            json_body=json,
            timeout=eff_timeout,
            allow_redirects=self.allow_redirects if allow_redirects is None else allow_redirects,
            force_http1=self.force_http1 if force_http1 is None else force_http1,
        )
        raw = self._client.post(
            f"{self.gateway_url}/v1/fetch",
            json=payload,
            timeout=max(10.0, eff_timeout + 5.0),
        )
        return _parse_gateway_response(raw)

    def get(
        self,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
    ) -> Response:
        return self.request(
            "GET",
            url,
            params=params,
            headers=headers,
            cookies=cookies,
            profile=profile,
            custom_fp=custom_fp,
            session_id=session_id,
            proxy=proxy,
            proxies=proxies,
            proxy_headers=proxy_headers,
            verify=verify,
            replace_default_headers=replace_default_headers,
            timeout=timeout,
            allow_redirects=allow_redirects,
            force_http1=force_http1,
        )

    def post(
        self,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
        json: Any = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
    ) -> Response:
        return self.request(
            "POST",
            url,
            params=params,
            headers=headers,
            cookies=cookies,
            data=data,
            json=json,
            profile=profile,
            custom_fp=custom_fp,
            session_id=session_id,
            proxy=proxy,
            proxies=proxies,
            proxy_headers=proxy_headers,
            verify=verify,
            replace_default_headers=replace_default_headers,
            timeout=timeout,
            allow_redirects=allow_redirects,
            force_http1=force_http1,
        )

    def put(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return self.request("PUT", url, profile=profile, **kwargs)

    def patch(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return self.request("PATCH", url, profile=profile, **kwargs)

    def delete(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return self.request("DELETE", url, profile=profile, **kwargs)

    def head(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return self.request("HEAD", url, profile=profile, **kwargs)

    def options(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return self.request("OPTIONS", url, profile=profile, **kwargs)

    def close(self) -> None:
        self._client.close()
        if self._owned_gw is not None:
            self._owned_gw.stop()
            self._owned_gw = None

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class AsyncSession:
    """高并发异步客户端：配合 asyncio.gather 使用，支持 TCP 与 Unix Domain Socket。"""

    def __init__(
        self,
        *,
        gateway_url: str = DEFAULT_GATEWAY_URL,
        uds: Optional[str] = None,
        profile: ProfileInput = "chrome_149_macos",
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: bool = True,
        headers: Optional[HeadersInput] = None,
        timeout: float = 15.0,
        allow_redirects: bool = False,
        force_http1: bool = False,
        auto_start: Optional[bool] = None,
    ) -> None:
        self.gateway_url = ("http://localhost" if uds else gateway_url).rstrip("/")
        self.uds = uds
        self.profile = str(profile)
        self.custom_fp = custom_fp
        self.session_id = f"pya_{uuid.uuid4().hex[:12]}" if session_id is None else session_id
        self.proxy = _resolve_proxy(proxy, proxies)
        self.proxy_headers = proxy_headers
        self.verify = verify
        self.headers = headers
        self.timeout = timeout
        self.allow_redirects = allow_redirects
        self.force_http1 = force_http1
        self._owned_gw: Optional[GatewayProcess] = None

        should_auto_start = (
            _is_local_gateway(gateway_url) if auto_start is None else auto_start
        )
        if should_auto_start:
            self._owned_gw = ensure_gateway(listen=_extract_listen_addr(gateway_url), uds=uds)
            if not uds:
                self.gateway_url = self._owned_gw.base_url.rstrip("/")

        limits = httpx.Limits(max_connections=512, max_keepalive_connections=128)
        transport = (
            httpx.AsyncHTTPTransport(uds=uds, limits=limits)
            if uds
            else httpx.AsyncHTTPTransport(limits=limits)
        )
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(connect=5.0, read=60.0, write=30.0, pool=5.0),
            trust_env=False,
        )

    async def healthz(self) -> dict[str, Any]:
        r = await self._client.get(f"{self.gateway_url}/healthz")
        r.raise_for_status()
        return r.json()

    async def list_profiles(self) -> dict[str, Any]:
        r = await self._client.get(f"{self.gateway_url}/v1/profiles")
        r.raise_for_status()
        return r.json()

    async def reload_profiles(self) -> dict[str, Any]:
        r = await self._client.post(f"{self.gateway_url}/v1/profiles/reload")
        r.raise_for_status()
        return r.json()

    async def clear_session(self, session_id: Optional[str] = None) -> dict[str, Any]:
        sid = self.session_id if session_id is None else session_id
        r = await self._client.delete(f"{self.gateway_url}/v1/sessions/{sid}")
        r.raise_for_status()
        return r.json()

    async def set_session_cookies(
        self,
        url: str,
        cookies: HeadersInput,
        *,
        session_id: Optional[str] = None,
    ) -> dict[str, Any]:
        sid = (self.session_id if session_id is None else session_id).strip()
        if not sid:
            raise ValueError("session_id cannot be empty when setting session cookies")
        raw_items = cookies.items() if isinstance(cookies, Mapping) else cookies
        pairs = [[str(k), str(v)] for k, v in raw_items]
        r = await self._client.post(
            f"{self.gateway_url}/v1/sessions/{sid}/cookies",
            json={"url": url, "cookies": pairs},
        )
        r.raise_for_status()
        return r.json()

    async def get_session_cookies(
        self,
        url: Optional[str] = None,
        *,
        include_http_only: bool = True,
        session_id: Optional[str] = None,
    ) -> dict[str, Any]:
        sid = (self.session_id if session_id is None else session_id).strip()
        if not sid:
            raise ValueError("session_id cannot be empty when reading session cookies")
        params: dict[str, Any] = {"include_http_only": "true" if include_http_only else "false"}
        if url:
            params["url"] = url
        r = await self._client.get(
            f"{self.gateway_url}/v1/sessions/{sid}/cookies",
            params=params,
        )
        r.raise_for_status()
        return r.json()

    def ws_proxy_url(
        self,
        target_url: str,
        *,
        session_id: Optional[str] = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        headers: Optional[HeadersInput] = None,
        protocols: Optional[Sequence[str]] = None,
        proxy: Optional[str] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
    ) -> str:
        base = self.gateway_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
        q: dict[str, str] = {"url": target_url}
        sid = (self.session_id if session_id is None else session_id).strip()
        if sid:
            q["session_id"] = sid
        prof = str(self.profile if profile is None else profile)
        if prof:
            q["profile"] = prof
        eff_proxy = self.proxy if proxy is None else proxy
        if eff_proxy:
            q["proxy"] = eff_proxy
        eff_verify = self.verify if verify is None else verify
        if not eff_verify:
            q["verify"] = "false"
        if replace_default_headers:
            q["replace_default_headers"] = "true"
        if protocols:
            q["protocols"] = ",".join(str(p) for p in protocols)
        if headers:
            raw_items = headers.items() if isinstance(headers, Mapping) else headers
            pairs = [[str(k), str(v)] for k, v in raw_items]
            q["headers_b64"] = base64.b64encode(json.dumps(pairs).encode("utf-8")).decode("ascii")
        eff_fp = self.custom_fp if custom_fp is None else custom_fp
        norm_fp = normalize_custom_fp(eff_fp)
        if norm_fp is not None:
            q["custom_fp_b64"] = base64.b64encode(json.dumps(norm_fp).encode("utf-8")).decode("ascii")
        return f"{base}/v1/ws?{urlencode(q)}"

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
        json: Any = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
    ) -> Response:
        eff_timeout = self.timeout if timeout is None else timeout
        eff_proxy = _resolve_proxy(proxy, proxies)
        eff_proxy_headers = _normalize_proxy_headers(self.proxy_headers, proxy_headers)
        eff_verify = self.verify if verify is None else verify
        eff_custom_fp = self.custom_fp if custom_fp is None else custom_fp
        payload = _build_payload(
            method,
            url,
            profile=self.profile if profile is None else str(profile),
            custom_fp=eff_custom_fp,
            session_id=self.session_id if session_id is None else session_id,
            proxy=self.proxy if eff_proxy is None else eff_proxy,
            proxy_headers=eff_proxy_headers,
            verify=eff_verify,
            params=params,
            base_headers=self.headers,
            headers=headers,
            cookies=cookies,
            replace_default_headers=replace_default_headers,
            data=data,
            json_body=json,
            timeout=eff_timeout,
            allow_redirects=self.allow_redirects if allow_redirects is None else allow_redirects,
            force_http1=self.force_http1 if force_http1 is None else force_http1,
        )
        raw = await self._client.post(
            f"{self.gateway_url}/v1/fetch",
            json=payload,
            timeout=max(10.0, eff_timeout + 5.0),
        )
        return _parse_gateway_response(raw)

    async def get(
        self,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
    ) -> Response:
        return await self.request(
            "GET",
            url,
            params=params,
            headers=headers,
            cookies=cookies,
            profile=profile,
            custom_fp=custom_fp,
            session_id=session_id,
            proxy=proxy,
            proxies=proxies,
            proxy_headers=proxy_headers,
            verify=verify,
            replace_default_headers=replace_default_headers,
            timeout=timeout,
            allow_redirects=allow_redirects,
            force_http1=force_http1,
        )

    async def post(
        self,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[HeadersInput] = None,
        cookies: Optional[Union[Mapping[str, str], str]] = None,
        data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
        json: Any = None,
        profile: Optional[ProfileInput] = None,
        custom_fp: Optional[CustomFingerprintInput] = None,
        session_id: Optional[str] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Mapping[str, str]] = None,
        proxy_headers: Optional[HeadersInput] = None,
        verify: Optional[bool] = None,
        replace_default_headers: bool = False,
        timeout: Optional[float] = None,
        allow_redirects: Optional[bool] = None,
        force_http1: Optional[bool] = None,
    ) -> Response:
        return await self.request(
            "POST",
            url,
            params=params,
            headers=headers,
            cookies=cookies,
            data=data,
            json=json,
            profile=profile,
            custom_fp=custom_fp,
            session_id=session_id,
            proxy=proxy,
            proxies=proxies,
            proxy_headers=proxy_headers,
            verify=verify,
            replace_default_headers=replace_default_headers,
            timeout=timeout,
            allow_redirects=allow_redirects,
            force_http1=force_http1,
        )

    async def put(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return await self.request("PUT", url, profile=profile, **kwargs)

    async def patch(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return await self.request("PATCH", url, profile=profile, **kwargs)

    async def delete(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return await self.request("DELETE", url, profile=profile, **kwargs)

    async def head(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return await self.request("HEAD", url, profile=profile, **kwargs)

    async def options(self, url: str, *, profile: Optional[ProfileInput] = None, **kwargs: Any) -> Response:
        return await self.request("OPTIONS", url, profile=profile, **kwargs)

    async def aclose(self) -> None:
        await self._client.aclose()
        if self._owned_gw is not None:
            self._owned_gw.stop()
            self._owned_gw = None

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()


# 模块级快捷方法（像 requests.get / requests.post 一样直接用，默认无状态一次性连接）
_DEFAULT_SESSION: Optional[Session] = None
_DEFAULT_SESSION_LOCK = threading.Lock()


def _get_default_session() -> Session:
    global _DEFAULT_SESSION
    if _DEFAULT_SESSION is None:
        with _DEFAULT_SESSION_LOCK:
            if _DEFAULT_SESSION is None:
                _DEFAULT_SESSION = Session(session_id="")
    return _DEFAULT_SESSION


def request(
    method: str,
    url: str,
    *,
    params: Optional[Mapping[str, Any]] = None,
    headers: Optional[HeadersInput] = None,
    cookies: Optional[Union[Mapping[str, str], str]] = None,
    data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
    json: Any = None,
    profile: ProfileInput = "chrome_149_macos",
    custom_fp: Optional[CustomFingerprintInput] = None,
    session_id: str = "",
    proxy: Optional[str] = None,
    proxies: Optional[Mapping[str, str]] = None,
    proxy_headers: Optional[HeadersInput] = None,
    verify: bool = True,
    replace_default_headers: bool = False,
    timeout: float = 15.0,
    allow_redirects: bool = False,
    force_http1: bool = False,
) -> Response:
    return _get_default_session().request(
        method,
        url,
        params=params,
        headers=headers,
        cookies=cookies,
        data=data,
        json=json,
        profile=profile,
        custom_fp=custom_fp,
        session_id=session_id,
        proxy=proxy,
        proxies=proxies,
        proxy_headers=proxy_headers,
        verify=verify,
        replace_default_headers=replace_default_headers,
        timeout=timeout,
        allow_redirects=allow_redirects,
        force_http1=force_http1,
    )


def get(
    url: str,
    *,
    params: Optional[Mapping[str, Any]] = None,
    headers: Optional[HeadersInput] = None,
    cookies: Optional[Union[Mapping[str, str], str]] = None,
    profile: ProfileInput = "chrome_149_macos",
    custom_fp: Optional[CustomFingerprintInput] = None,
    session_id: str = "",
    proxy: Optional[str] = None,
    proxies: Optional[Mapping[str, str]] = None,
    proxy_headers: Optional[HeadersInput] = None,
    verify: bool = True,
    replace_default_headers: bool = False,
    timeout: float = 15.0,
    allow_redirects: bool = False,
    force_http1: bool = False,
) -> Response:
    return request(
        "GET",
        url,
        params=params,
        headers=headers,
        cookies=cookies,
        profile=profile,
        custom_fp=custom_fp,
        session_id=session_id,
        proxy=proxy,
        proxies=proxies,
        proxy_headers=proxy_headers,
        verify=verify,
        replace_default_headers=replace_default_headers,
        timeout=timeout,
        allow_redirects=allow_redirects,
        force_http1=force_http1,
    )


def post(
    url: str,
    *,
    params: Optional[Mapping[str, Any]] = None,
    headers: Optional[HeadersInput] = None,
    cookies: Optional[Union[Mapping[str, str], str]] = None,
    data: Optional[Union[bytes, str, Mapping[str, Any]]] = None,
    json: Any = None,
    profile: ProfileInput = "chrome_149_macos",
    custom_fp: Optional[CustomFingerprintInput] = None,
    session_id: str = "",
    proxy: Optional[str] = None,
    proxies: Optional[Mapping[str, str]] = None,
    proxy_headers: Optional[HeadersInput] = None,
    verify: bool = True,
    replace_default_headers: bool = False,
    timeout: float = 15.0,
    allow_redirects: bool = False,
    force_http1: bool = False,
) -> Response:
    return request(
        "POST",
        url,
        params=params,
        headers=headers,
        cookies=cookies,
        data=data,
        json=json,
        profile=profile,
        custom_fp=custom_fp,
        session_id=session_id,
        proxy=proxy,
        proxies=proxies,
        proxy_headers=proxy_headers,
        verify=verify,
        replace_default_headers=replace_default_headers,
        timeout=timeout,
        allow_redirects=allow_redirects,
        force_http1=force_http1,
    )


def put(url: str, *, profile: ProfileInput = "chrome_149_macos", **kwargs: Any) -> Response:
    return request("PUT", url, profile=profile, **kwargs)


def patch(url: str, *, profile: ProfileInput = "chrome_149_macos", **kwargs: Any) -> Response:
    return request("PATCH", url, profile=profile, **kwargs)


def delete(url: str, *, profile: ProfileInput = "chrome_149_macos", **kwargs: Any) -> Response:
    return request("DELETE", url, profile=profile, **kwargs)


def head(url: str, *, profile: ProfileInput = "chrome_149_macos", **kwargs: Any) -> Response:
    return request("HEAD", url, profile=profile, **kwargs)


def options(url: str, *, profile: ProfileInput = "chrome_149_macos", **kwargs: Any) -> Response:
    return request("OPTIONS", url, profile=profile, **kwargs)


def list_profiles() -> dict[str, Any]:
    return _get_default_session().list_profiles()


def reload_profiles() -> dict[str, Any]:
    return _get_default_session().reload_profiles()

