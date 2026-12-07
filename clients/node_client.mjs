// Rust TLS Gateway - Node.js (ESM, 零外部依赖) 复用客户端
import { pathToFileURL } from "node:url";

export class TlsGatewayClient {
  constructor(baseUrl = "http://127.0.0.1:18080") {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  async fetch(url, opts = {}) {
    const {
      method = "GET",
      profile = "chrome_149_macos",
      sessionId = "",
      proxy = null,
      headers = [],
      replaceDefaultHeaders = false,
      bodyText = null,
      bodyBytes = null,
      timeoutMs = 15000,
      followRedirects = false,
      forceHttp1 = false,
    } = opts;

    const payload = {
      method: method.toUpperCase(),
      url,
      profile,
      session_id: sessionId,
      proxy,
      headers,
      replace_default_headers: replaceDefaultHeaders,
      body_text: bodyText,
      body_b64: bodyBytes ? Buffer.from(bodyBytes).toString("base64") : null,
      timeout_ms: timeoutMs,
      follow_redirects: followRedirects,
      force_http1: forceHttp1,
    };

    const res = await fetch(`${this.baseUrl}/v1/fetch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      throw new Error(`gateway error ${res.status}: ${await res.text()}`);
    }

    const data = await res.json();
    const body = Buffer.from(data.body_b64, "base64");
    return {
      status: data.status,
      httpVersion: data.http_version,
      finalUrl: data.final_url,
      headers: data.headers,
      body,
      text: () => body.toString("utf8"),
      json: () => JSON.parse(body.toString("utf8")),
      elapsedMs: data.elapsed_ms,
      profile: data.profile,
      sessionId: data.session_id,
    };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const gw = new TlsGatewayClient(process.env.TLS_GW_URL || "http://127.0.0.1:18080");
  const resp = await gw.fetch("https://tls.peet.ws/api/all", {
    profile: process.argv[2] || "custom_safari_macos",
  });
  const info = resp.json();
  console.log(
    JSON.stringify(
      {
        client: "node",
        status: resp.status,
        http_version: resp.httpVersion,
        ja4: info?.tls?.ja4,
        ja3_hash: info?.tls?.ja3_hash,
        akamai_h2: info?.http2?.akamai_fingerprint,
      },
      null,
      2,
    ),
  );
}
