"""Rust TLS Gateway - Python 复用客户端（支持持久 Keep-Alive 与多会话隔离）"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Iterable, Optional

import requests


@dataclass
class GatewayResponse:
    status: int
    http_version: str
    final_url: str
    headers: list[list[str]]
    body: bytes
    elapsed_ms: int
    profile: str
    session_id: str

    def text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        return self.body.decode(encoding, errors=errors)

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def header(self, name: str) -> Optional[str]:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return None


class TlsGatewayClient:
    def __init__(self, base_url: str = "http://127.0.0.1:18080") -> None:
        self.base_url = base_url.rstrip("/")
        self._http = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=64, pool_maxsize=256)
        self._http.mount("http://", adapter)
        self._http.mount("https://", adapter)

    def healthz(self) -> dict[str, Any]:
        r = self._http.get(f"{self.base_url}/healthz", timeout=5)
        r.raise_for_status()
        return r.json()

    def list_profiles(self) -> dict[str, Any]:
        r = self._http.get(f"{self.base_url}/v1/profiles", timeout=5)
        r.raise_for_status()
        return r.json()

    def reload_profiles(self) -> dict[str, Any]:
        r = self._http.post(f"{self.base_url}/v1/profiles/reload", timeout=10)
        r.raise_for_status()
        return r.json()

    def clear_session(self, session_id: str = "all") -> dict[str, Any]:
        r = self._http.delete(f"{self.base_url}/v1/sessions/{session_id}", timeout=5)
        r.raise_for_status()
        return r.json()

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        profile: str = "chrome_149_macos",
        session_id: str = "",
        proxy: Optional[str] = None,
        headers: Optional[Iterable[tuple[str, str] | list[str]]] = None,
        replace_default_headers: bool = False,
        body: Optional[bytes | str] = None,
        json_body: Any = None,
        timeout_ms: int = 15000,
        follow_redirects: bool = False,
        force_http1: bool = False,
    ) -> GatewayResponse:
        ordered_headers = [[k, v] for k, v in (headers or [])]
        payload: dict[str, Any] = {
            "method": method.upper(),
            "url": url,
            "profile": profile,
            "session_id": session_id,
            "proxy": proxy,
            "headers": ordered_headers,
            "replace_default_headers": replace_default_headers,
            "timeout_ms": timeout_ms,
            "follow_redirects": follow_redirects,
            "force_http1": force_http1,
        }
        if json_body is not None:
            payload["body_text"] = json.dumps(json_body, separators=(",", ":"), ensure_ascii=False)
            if not any(k.lower() == "content-type" for k, _ in ordered_headers):
                ordered_headers.append(["content-type", "application/json"])
        elif isinstance(body, bytes):
            payload["body_b64"] = base64.b64encode(body).decode("ascii")
        elif isinstance(body, str):
            payload["body_text"] = body

        r = self._http.post(
            f"{self.base_url}/v1/fetch",
            json=payload,
            timeout=(5, max(10, timeout_ms / 1000 + 5)),
        )
        if r.status_code != 200:
            raise RuntimeError(f"gateway error {r.status_code}: {r.text}")
        data = r.json()
        return GatewayResponse(
            status=data["status"],
            http_version=data["http_version"],
            final_url=data["final_url"],
            headers=data["headers"],
            body=base64.b64decode(data["body_b64"]),
            elapsed_ms=data["elapsed_ms"],
            profile=data["profile"],
            session_id=data["session_id"],
        )


if __name__ == "__main__":
    gw = TlsGatewayClient()
    resp = gw.fetch("https://tls.peet.ws/api/all", profile="custom_chrome_pq_macos")
    info = resp.json()
    print(
        json.dumps(
            {
                "client": "python",
                "status": resp.status,
                "http_version": resp.http_version,
                "ja4": info.get("tls", {}).get("ja4"),
                "ja3_hash": info.get("tls", {}).get("ja3_hash"),
                "akamai_h2": info.get("http2", {}).get("akamai_fingerprint"),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
