use std::{
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use wreq::{
    Client, Emulation, Group, IntoEmulation, Method, Proxy, Version,
    cookie::Jar,
    header::{HeaderMap, HeaderName, HeaderValue, OrigHeaderMap},
    http2::{
        Http2Options, PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId,
    },
    redirect,
    tls::{
        AlpnProtocol, AlpsProtocol, ExtensionType, KeyShare, TlsOptions, TlsVersion,
        compress::CertificateCompressor,
    },
    ws::WebSocket as UpstreamWebSocket,
};
use wreq_util::{
    Emulation as PresetEmulation, Platform, Profile,
    emulate::compress::{BrotliCompressor, ZlibCompressor, ZstdCompressor},
};

use crate::{
    profiles::{CustomHttp2Spec, CustomTlsSpec, ProfileSpec},
    protocol::{FetchRequest, FetchResponse},
};

/// 底层 wreq 客户端封装（全仓唯一直接依赖 wreq / wreq-util 的模块）
#[derive(Clone)]
pub struct UnderlyingClient {
    pub client: Client,
    pub default_orig_headers: OrigHeaderMap,
    pub cookie_jar: Option<Arc<Jar>>,
}

#[derive(Debug, Clone)]
pub struct ClientBuildParams {
    pub profile_name: String,
    pub spec: ProfileSpec,
    pub proxy: Option<String>,
    pub proxy_headers: Vec<[String; 2]>,
    pub verify: bool,
    pub force_http1: bool,
    pub cookie_jar: Option<Arc<Jar>>,
    pub connect_timeout: Duration,
    pub pool_max_idle_per_host: usize,
    pub pool_idle_timeout: Duration,
}

/// 按各真实浏览器内核的确定性 Header 顺序生成 OrigHeaderMap，避免遍历 HeaderMap 哈希桶导致 JA4H 乱序。
fn preset_default_orig_headers(profile_hint: &str, headers: &HeaderMap) -> OrigHeaderMap {
    let hint = profile_hint.to_ascii_lowercase();
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    const CHROME_ORDER: &[&str] = &[
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "upgrade-insecure-requests",
        "user-agent",
        "accept",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-user",
        "sec-fetch-dest",
        "accept-encoding",
        "accept-language",
        "priority",
    ];
    const OPERA_ORDER: &[&str] = &[
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "user-agent",
        "accept",
        "accept-encoding",
        "accept-language",
        "priority",
    ];
    const FIREFOX_ORDER: &[&str] = &[
        "user-agent",
        "accept",
        "accept-language",
        "accept-encoding",
        "upgrade-insecure-requests",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
        "priority",
        "te",
    ];
    const SAFARI_18_ORDER: &[&str] = &[
        "sec-fetch-dest",
        "user-agent",
        "accept",
        "sec-fetch-site",
        "sec-fetch-mode",
        "accept-language",
        "priority",
        "accept-encoding",
    ];
    const SAFARI_16_17_ORDER: &[&str] = &[
        "accept",
        "sec-fetch-site",
        "accept-encoding",
        "sec-fetch-mode",
        "user-agent",
        "accept-language",
        "sec-fetch-dest",
    ];
    const SAFARI_15_ORDER: &[&str] = &[
        "user-agent",
        "accept",
        "accept-language",
        "accept-encoding",
    ];
    const OKHTTP_ORDER: &[&str] = &[
        "accept",
        "accept-language",
        "user-agent",
        "accept-encoding",
    ];

    let template: &[&str] = if hint.contains("firefox")
        || headers.contains_key("te")
        || ua.contains("firefox/")
    {
        FIREFOX_ORDER
    } else if hint.contains("okhttp") || ua.contains("okhttp/") {
        OKHTTP_ORDER
    } else if hint.contains("opera") || ua.contains("opr/") {
        OPERA_ORDER
    } else if hint.contains("safari")
        || (!headers.contains_key("sec-ch-ua")
            && ua.contains("safari/")
            && !ua.contains("chrome/")
            && !ua.contains("crios/"))
    {
        if headers.contains_key("priority") {
            SAFARI_18_ORDER
        } else if headers.contains_key("sec-fetch-site") {
            SAFARI_16_17_ORDER
        } else {
            SAFARI_15_ORDER
        }
    } else {
        CHROME_ORDER
    };

    let mut orig = OrigHeaderMap::with_capacity(headers.len());
    for &name in template {
        if headers.contains_key(name) {
            orig.insert(name);
        }
    }

    // 兜底：若有模板未覆盖的键，按字典序稳定追加，绝不依赖哈希表桶序
    let mut extras: Vec<&str> = headers
        .keys()
        .map(HeaderName::as_str)
        .filter(|k| !template.contains(k))
        .collect();
    extras.sort_unstable();
    extras.dedup();
    for name in extras {
        orig.insert(name.to_string());
    }

    orig
}

pub fn build_client(params: &ClientBuildParams) -> Result<UnderlyingClient> {
    let emulation = compile_emulation(&params.profile_name, &params.spec)?;
    let default_orig_headers = emulation.orig_headers.clone();

    let mut builder = Client::builder()
        .emulation(emulation)
        .tls_cert_verification(params.verify)
        .redirect(redirect::Policy::none())
        .connect_timeout(params.connect_timeout)
        .pool_max_idle_per_host(params.pool_max_idle_per_host)
        .pool_idle_timeout(params.pool_idle_timeout);

    if let Some(jar) = &params.cookie_jar {
        builder = builder.cookie_provider(jar.clone());
    } else {
        builder = builder.cookie_store(false);
    }

    if params.force_http1 {
        builder = builder.http1_only();
    }

    if let Some(proxy_url) = &params.proxy {
        if !proxy_url.trim().is_empty() {
            let mut proxy = Proxy::all(proxy_url.as_str())
                .with_context(|| format!("invalid proxy url: {proxy_url}"))?;
            if !params.proxy_headers.is_empty() {
                let (phmap, _) = parse_ordered_headers(&params.proxy_headers)?;
                proxy = proxy.custom_http_headers(phmap);
            }
            builder = builder.proxy(proxy);
        }
    }

    let client = builder
        .build()
        .context("failed to build wreq::Client from emulation profile")?;
    Ok(UnderlyingClient {
        client,
        default_orig_headers,
        cookie_jar: params.cookie_jar.clone(),
    })
}

pub fn compile_emulation(profile_name: &str, spec: &ProfileSpec) -> Result<Emulation> {
    match spec {
        ProfileSpec::WeightedRandom => {
            let mut emul = PresetEmulation::weighted_random().into_emulation();
            if emul.orig_headers.is_empty() && !emul.headers.is_empty() {
                emul.orig_headers = preset_default_orig_headers(profile_name, &emul.headers);
            }
            Ok(emul)
        }
        ProfileSpec::Preset {
            preset_profile,
            preset_platform,
            enable_http2,
            enable_default_headers,
        } => {
            let profile: Profile = serde_json::from_value(serde_json::Value::String(
                preset_profile.clone(),
            ))
            .with_context(|| format!("unknown preset_profile: {preset_profile}"))?;
            let platform: Platform = serde_json::from_value(serde_json::Value::String(
                preset_platform.clone(),
            ))
            .with_context(|| format!("unknown preset_platform: {preset_platform}"))?;

            let preset = PresetEmulation::builder()
                .profile(profile)
                .platform(platform)
                .http2(*enable_http2)
                .headers(*enable_default_headers)
                .build();
            let mut emul = preset.into_emulation();
            if emul.orig_headers.is_empty() && !emul.headers.is_empty() {
                emul.orig_headers = preset_default_orig_headers(preset_profile, &emul.headers);
            }
            Ok(emul)
        }
        ProfileSpec::Custom {
            tls,
            http2,
            headers,
        } => {
            let tls_opts = build_custom_tls(tls)?;
            let mut builder = Emulation::builder().tls_options(tls_opts);

            if let Some(h2_spec) = http2 {
                builder = builder.http2_options(build_custom_http2(h2_spec)?);
            }

            if let Some(hdr_spec) = headers {
                let (hmap, orig) = parse_ordered_headers(&hdr_spec.default_headers)?;
                builder = builder.headers(hmap).orig_headers(orig);
            }

            Ok(builder.build(Group::new(profile_name.to_string())))
        }
    }
}

fn build_custom_tls(spec: &CustomTlsSpec) -> Result<TlsOptions> {
    let mut builder = TlsOptions::builder()
        .min_tls_version(parse_tls_version(&spec.min_tls_version)?)
        .max_tls_version(parse_tls_version(&spec.max_tls_version)?)
        .session_ticket(spec.session_ticket)
        .grease_enabled(spec.grease_enabled)
        .enable_ech_grease(spec.enable_ech_grease)
        .permute_extensions(spec.permute_extensions)
        .pre_shared_key(spec.pre_shared_key)
        .enable_ocsp_stapling(spec.enable_ocsp_stapling)
        .enable_signed_cert_timestamps(spec.enable_signed_cert_timestamps);

    if let Some(curves) = &spec.curves_list {
        builder = builder.curves_list(curves.clone());
    }
    if let Some(ciphers) = &spec.cipher_list {
        builder = builder.cipher_list(ciphers.clone());
    }
    if let Some(sigalgs) = &spec.sigalgs_list {
        builder = builder.sigalgs_list(sigalgs.clone());
    }
    if !spec.alpn_protocols.is_empty() {
        let mut alpns = Vec::with_capacity(spec.alpn_protocols.len());
        for p in &spec.alpn_protocols {
            alpns.push(parse_alpn(p)?);
        }
        builder = builder.alpn_protocols(alpns);
    }
    if !spec.alps_protocols.is_empty() {
        let mut alps = Vec::with_capacity(spec.alps_protocols.len());
        for p in &spec.alps_protocols {
            alps.push(parse_alps(p)?);
        }
        builder = builder
            .alps_protocols(alps)
            .alps_use_new_codepoint(spec.alps_use_new_codepoint);
    }
    if let Some(preserve) = spec.preserve_tls13_cipher_list {
        builder = builder.preserve_tls13_cipher_list(preserve);
    }
    if let Some(aes_hw) = spec.aes_hw_override {
        builder = builder.aes_hw_override(aes_hw);
    }
    if let Some(rand_aes) = spec.random_aes_hw_override {
        builder = builder.random_aes_hw_override(rand_aes);
    }
    if let Some(limit) = spec.record_size_limit {
        builder = builder.record_size_limit(limit);
    }
    if let Some(skip_ticket) = spec.psk_skip_session_ticket {
        builder = builder.psk_skip_session_ticket(skip_ticket);
    }
    if let Some(dhe_ke) = spec.psk_dhe_ke {
        builder = builder.psk_dhe_ke(dhe_ke);
    }
    if let Some(reneg) = spec.renegotiation {
        builder = builder.renegotiation(reneg);
    }
    if let Some(dc) = &spec.delegated_credentials {
        builder = builder.delegated_credentials(dc.clone());
    }
    if !spec.key_shares.is_empty() {
        let mut shares = Vec::with_capacity(spec.key_shares.len());
        for ks in &spec.key_shares {
            shares.push(parse_key_share(ks)?);
        }
        builder = builder.key_shares(shares);
    }
    if !spec.cert_compressors.is_empty() {
        let mut comps: Vec<&'static dyn CertificateCompressor> =
            Vec::with_capacity(spec.cert_compressors.len());
        for c in &spec.cert_compressors {
            match c.to_ascii_lowercase().as_str() {
                "brotli" | "br" => comps.push(&BrotliCompressor),
                "zlib" => comps.push(&ZlibCompressor),
                "zstd" => comps.push(&ZstdCompressor),
                other => bail!("unsupported cert_compressor: {other}"),
            }
        }
        builder = builder.certificate_compressors(comps);
    }
    if !spec.extension_permutation.is_empty() {
        let mut exts = Vec::with_capacity(spec.extension_permutation.len());
        for &id in &spec.extension_permutation {
            exts.push(parse_extension_type(id)?);
        }
        builder = builder.extension_permutation(exts);
    }

    Ok(builder.build())
}

fn build_custom_http2(spec: &CustomHttp2Spec) -> Result<Http2Options> {
    let mut builder = Http2Options::builder();

    if let Some(v) = spec.header_table_size {
        builder = builder.header_table_size(v);
    }
    if let Some(v) = spec.enable_push {
        builder = builder.enable_push(v);
    }
    if let Some(v) = spec.max_concurrent_streams {
        builder = builder.max_concurrent_streams(v);
    }
    if let Some(v) = spec.initial_window_size {
        builder = builder.initial_window_size(v);
    }
    if let Some(v) = spec.max_frame_size {
        builder = builder.max_frame_size(v);
    }
    if let Some(v) = spec.max_header_list_size {
        builder = builder.max_header_list_size(v);
    }
    if let Some(v) = spec.initial_connection_window_size {
        builder = builder.initial_connection_window_size(v);
    }
    if let Some(v) = spec.enable_connect_protocol {
        builder = builder.enable_connect_protocol(v);
    }
    if let Some(v) = spec.no_rfc7540_priorities {
        builder = builder.no_rfc7540_priorities(v);
    }
    if !spec.pseudo_order.is_empty() {
        let mut ids = Vec::with_capacity(spec.pseudo_order.len());
        for p in &spec.pseudo_order {
            ids.push(match p.to_ascii_lowercase().as_str() {
                "m" | "method" | ":method" => PseudoId::Method,
                "a" | "authority" | ":authority" => PseudoId::Authority,
                "s" | "scheme" | ":scheme" => PseudoId::Scheme,
                "p" | "path" | ":path" => PseudoId::Path,
                other => bail!("unknown HTTP/2 pseudo header id: {other}"),
            });
        }
        builder = builder.headers_pseudo_order(PseudoOrder::builder().extend(ids).build());
    }
    if !spec.settings_order.is_empty() {
        let mut sids = Vec::with_capacity(spec.settings_order.len());
        for s in &spec.settings_order {
            sids.push(match s.as_str() {
                "HeaderTableSize" | "1" => SettingId::HeaderTableSize,
                "EnablePush" | "2" => SettingId::EnablePush,
                "MaxConcurrentStreams" | "3" => SettingId::MaxConcurrentStreams,
                "InitialWindowSize" | "4" => SettingId::InitialWindowSize,
                "MaxFrameSize" | "5" => SettingId::MaxFrameSize,
                "MaxHeaderListSize" | "6" => SettingId::MaxHeaderListSize,
                "EnableConnectProtocol" | "8" => SettingId::EnableConnectProtocol,
                "NoRfc7540Priorities" | "9" => SettingId::NoRfc7540Priorities,
                other => bail!("unknown HTTP/2 setting id: {other}"),
            });
        }
        builder = builder.settings_order(SettingsOrder::builder().extend(sids).build());
    }
    if let (Some(dep_id), Some(weight), Some(exclusive)) = (
        spec.stream_dep_id,
        spec.stream_dep_weight,
        spec.stream_dep_exclusive,
    ) {
        let sid = if dep_id == 0 {
            StreamId::zero()
        } else {
            StreamId::from(dep_id)
        };
        builder = builder.headers_stream_dependency(StreamDependency::new(sid, weight, exclusive));
    }

    Ok(builder.build())
}

pub async fn execute_fetch(
    client: &UnderlyingClient,
    req: &FetchRequest,
    effective_profile: &str,
) -> Result<FetchResponse> {
    let t0 = Instant::now();
    let method = Method::from_str(&req.method.to_ascii_uppercase())
        .with_context(|| format!("invalid HTTP method: {}", req.method))?;

    let mut rb = client
        .client
        .request(method, &req.url)
        .timeout(Duration::from_millis(req.timeout_ms.max(500)))
        .redirect(if req.follow_redirects {
            redirect::Policy::limited(10)
        } else {
            redirect::Policy::none()
        });

    if req.force_http1 {
        rb = rb.version(Version::HTTP_11);
    }

    if req.replace_default_headers {
        rb = rb.default_headers(false);
        if !req.headers.is_empty() {
            let (hmap, orig) = parse_ordered_headers(&req.headers)?;
            rb = rb.headers(hmap).orig_headers(orig);
        } else {
            rb = rb.orig_headers(OrigHeaderMap::new());
        }
    } else if !req.headers.is_empty() {
        let mut merged_orig = client.default_orig_headers.clone();
        for [k, v] in &req.headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid header name: {k}"))?;
            let val = HeaderValue::from_str(v)
                .with_context(|| format!("invalid header value for {k}"))?;
            rb = rb.header(name.clone(), val);
            if !merged_orig.iter().any(|(existing, _)| existing == &name) {
                merged_orig.insert(k.clone());
            }
        }
        if !merged_orig.is_empty() {
            rb = rb.orig_headers(merged_orig);
        }
    }

    if let Some(b64) = &req.body_b64 {
        let raw = B64
            .decode(b64)
            .context("invalid base64 in request body_b64")?;
        rb = rb.body(Bytes::from(raw));
    } else if let Some(text) = &req.body_text {
        rb = rb.body(text.clone());
    }

    let resp = rb.send().await.context("upstream request failed")?;
    let status = resp.status().as_u16();
    let http_version = format_version(resp.version());
    let final_url = resp.uri().to_string();

    let mut resp_headers = Vec::with_capacity(resp.headers().len());
    for (k, v) in resp.headers().iter() {
        let val = String::from_utf8_lossy(v.as_bytes()).into_owned();
        resp_headers.push([k.as_str().to_string(), val]);
    }

    let body_bytes = resp
        .bytes()
        .await
        .context("failed to read upstream response body")?;
    let body_len = body_bytes.len();
    let body_b64 = B64.encode(&body_bytes);
    let body_text = if req.include_body_text {
        Some(String::from_utf8_lossy(&body_bytes).into_owned())
    } else {
        None
    };

    Ok(FetchResponse {
        status,
        http_version,
        final_url,
        headers: resp_headers,
        body_len,
        body_b64,
        body_text,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        profile: effective_profile.to_string(),
        session_id: req.session_id.clone(),
    })
}

fn parse_ordered_headers(pairs: &[[String; 2]]) -> Result<(HeaderMap, OrigHeaderMap)> {
    let mut hmap = HeaderMap::with_capacity(pairs.len());
    let mut orig = OrigHeaderMap::with_capacity(pairs.len());
    for [k, v] in pairs {
        let name = HeaderName::from_bytes(k.as_bytes())
            .with_context(|| format!("invalid header name: {k}"))?;
        let val = HeaderValue::from_str(v)
            .with_context(|| format!("invalid header value for {k}"))?;
        hmap.append(name, val);
        orig.insert(k.clone());
    }
    Ok((hmap, orig))
}

fn parse_tls_version(s: &str) -> Result<TlsVersion> {
    match s.trim() {
        "1.0" | "TLS1.0" => Ok(TlsVersion::TLS_1_0),
        "1.1" | "TLS1.1" => Ok(TlsVersion::TLS_1_1),
        "1.2" | "TLS1.2" => Ok(TlsVersion::TLS_1_2),
        "1.3" | "TLS1.3" => Ok(TlsVersion::TLS_1_3),
        other => Err(anyhow!("unsupported TLS version: {other}")),
    }
}

fn parse_alpn(s: &str) -> Result<AlpnProtocol> {
    match s.to_ascii_lowercase().as_str() {
        "h2" | "http2" => Ok(AlpnProtocol::HTTP2),
        "http/1.1" | "http1" | "h1" => Ok(AlpnProtocol::HTTP1),
        "h3" | "http3" => Ok(AlpnProtocol::HTTP3),
        other => Err(anyhow!("unsupported ALPN protocol: {other}")),
    }
}

fn parse_alps(s: &str) -> Result<AlpsProtocol> {
    match s.to_ascii_lowercase().as_str() {
        "h2" | "http2" => Ok(AlpsProtocol::HTTP2),
        "http/1.1" | "http1" | "h1" => Ok(AlpsProtocol::HTTP1),
        "h3" | "http3" => Ok(AlpsProtocol::HTTP3),
        other => Err(anyhow!("unsupported ALPS protocol: {other}")),
    }
}

fn parse_extension_type(id: u16) -> Result<ExtensionType> {
    match id {
        0 => Ok(ExtensionType::SERVER_NAME),
        5 => Ok(ExtensionType::STATUS_REQUEST),
        10 => Ok(ExtensionType::SUPPORTED_GROUPS),
        11 => Ok(ExtensionType::EC_POINT_FORMATS),
        13 => Ok(ExtensionType::SIGNATURE_ALGORITHMS),
        14 => Ok(ExtensionType::SRTP),
        16 => Ok(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION),
        18 => Ok(ExtensionType::CERTIFICATE_TIMESTAMP),
        21 => Ok(ExtensionType::PADDING),
        23 => Ok(ExtensionType::EXTENDED_MASTER_SECRET),
        27 => Ok(ExtensionType::CERT_COMPRESSION),
        28 => Ok(ExtensionType::RECORD_SIZE_LIMIT),
        34 => Ok(ExtensionType::DELEGATED_CREDENTIAL),
        35 => Ok(ExtensionType::SESSION_TICKET),
        41 => Ok(ExtensionType::PRE_SHARED_KEY),
        42 => Ok(ExtensionType::EARLY_DATA),
        43 => Ok(ExtensionType::SUPPORTED_VERSIONS),
        44 => Ok(ExtensionType::COOKIE),
        45 => Ok(ExtensionType::PSK_KEY_EXCHANGE_MODES),
        47 => Ok(ExtensionType::CERTIFICATE_AUTHORITIES),
        50 => Ok(ExtensionType::SIGNATURE_ALGORITHMS_CERT),
        51 => Ok(ExtensionType::KEY_SHARE),
        17513 => Ok(ExtensionType::APPLICATION_SETTINGS_OLD),
        17613 => Ok(ExtensionType::APPLICATION_SETTINGS),
        65037 => Ok(ExtensionType::ENCRYPTED_CLIENT_HELLO),
        65281 => Ok(ExtensionType::RENEGOTIATE),
        other => Err(anyhow!("unsupported TLS extension id in permutation: {other}")),
    }
}

fn parse_key_share(s: &str) -> Result<KeyShare> {
    match s.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "P256" | "P_256" | "SECP256R1" | "23" => Ok(KeyShare::P256),
        "P384" | "P_384" | "SECP384R1" | "24" => Ok(KeyShare::P384),
        "P521" | "P_521" | "SECP521R1" | "25" => Ok(KeyShare::P521),
        "X25519" | "29" => Ok(KeyShare::X25519),
        "X25519MLKEM768" | "X25519_MLKEM768" | "4588" => Ok(KeyShare::X25519_MLKEM768),
        "X25519KYBER768" | "X25519_KYBER768_DRAFT00" | "25497" => {
            Ok(KeyShare::X25519_KYBER768_DRAFT00)
        }
        "P256KYBER768" | "P256_KYBER768_DRAFT00" | "25498" => Ok(KeyShare::P256_KYBER768_DRAFT00),
        "MLKEM1024" | "ML_KEM_1024" | "514" => Ok(KeyShare::MLKEM1024),
        other => Err(anyhow!("unsupported TLS key_share group: {other}")),
    }
}

pub async fn open_upstream_ws(
    client: &UnderlyingClient,
    url: &str,
    headers: &[[String; 2]],
    protocols: &[String],
    replace_default_headers: bool,
) -> Result<UpstreamWebSocket> {
    let mut wb = client.client.websocket(url);
    if !protocols.is_empty() {
        wb = wb.protocols(protocols.to_vec());
    }
    if replace_default_headers {
        wb = wb.default_headers(false);
        if !headers.is_empty() {
            let (hmap, orig) = parse_ordered_headers(headers)?;
            wb = wb.headers(hmap).orig_headers(orig);
        } else {
            wb = wb.orig_headers(OrigHeaderMap::new());
        }
    } else if !headers.is_empty() {
        let mut merged_orig = client.default_orig_headers.clone();
        for [k, v] in headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid ws header name: {k}"))?;
            let val = HeaderValue::from_str(v)
                .with_context(|| format!("invalid ws header value for {k}"))?;
            wb = wb.header(name.clone(), val);
            if !merged_orig.iter().any(|(existing, _)| existing == &name) {
                merged_orig.insert(k.clone());
            }
        }
        if !merged_orig.is_empty() {
            wb = wb.orig_headers(merged_orig);
        }
    }
    let resp = wb.send().await.context("upstream websocket handshake failed")?;
    resp.into_websocket()
        .await
        .context("failed to upgrade upstream websocket connection")
}

fn format_version(v: Version) -> String {
    match v {
        Version::HTTP_09 => "HTTP/0.9".to_string(),
        Version::HTTP_10 => "HTTP/1.0".to_string(),
        Version::HTTP_11 => "HTTP/1.1".to_string(),
        Version::HTTP_2 => "HTTP/2".to_string(),
        Version::HTTP_3 => "HTTP/3".to_string(),
        other => format!("{other:?}"),
    }
}
