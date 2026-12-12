use serde::{Deserialize, Serialize};

/// 单次请求动态覆盖 TLS 参数（仅传想改的字段，未传字段继承 base_profile 底座）
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct PartialTlsSpec {
    pub min_tls_version: Option<String>,
    pub max_tls_version: Option<String>,
    pub curves_list: Option<String>,
    pub cipher_list: Option<String>,
    pub sigalgs_list: Option<String>,
    pub alpn_protocols: Option<Vec<String>>,
    pub alps_protocols: Option<Vec<String>>,
    pub alps_use_new_codepoint: Option<bool>,
    pub session_ticket: Option<bool>,
    pub grease_enabled: Option<bool>,
    pub enable_ech_grease: Option<bool>,
    pub permute_extensions: Option<bool>,
    pub pre_shared_key: Option<bool>,
    pub enable_ocsp_stapling: Option<bool>,
    pub enable_signed_cert_timestamps: Option<bool>,
    pub preserve_tls13_cipher_list: Option<bool>,
    pub aes_hw_override: Option<bool>,
    pub random_aes_hw_override: Option<bool>,
    pub record_size_limit: Option<u16>,
    pub psk_skip_session_ticket: Option<bool>,
    pub psk_dhe_ke: Option<bool>,
    pub renegotiation: Option<bool>,
    pub delegated_credentials: Option<String>,
    pub key_shares: Option<Vec<String>>,
    pub cert_compressors: Option<Vec<String>>,
    pub extension_permutation: Option<Vec<u16>>,
}

/// 单次请求动态覆盖 HTTP/2 参数（仅传想改的字段，未传字段继承 base_profile 底座）
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct PartialHttp2Spec {
    pub header_table_size: Option<u32>,
    pub enable_push: Option<bool>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
    pub initial_connection_window_size: Option<u32>,
    pub enable_connect_protocol: Option<bool>,
    pub no_rfc7540_priorities: Option<bool>,
    pub pseudo_order: Option<Vec<String>>,
    pub settings_order: Option<Vec<String>>,
    pub stream_dep_id: Option<u32>,
    pub stream_dep_weight: Option<u8>,
    pub stream_dep_exclusive: Option<bool>,
}

/// 单次请求动态魔改指纹配置（免改 TOML，直接从 Python/Node/Go 运行时传入）
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CustomFingerprintOverride {
    /// 继承的 custom 底座名（默认 custom_chrome_pq_macos；传 "" 表示完全从零构建）
    #[serde(default)]
    pub base_profile: Option<String>,
    #[serde(default)]
    pub tls: Option<PartialTlsSpec>,
    #[serde(default)]
    pub http2: Option<PartialHttp2Spec>,
    #[serde(default)]
    pub default_headers: Option<Vec<[String; 2]>>,
}

/// 外部稳定的转发请求契约（与底层 wreq 类型完全解耦）
#[derive(Debug, Clone, Deserialize)]
pub struct FetchRequest {
    #[serde(default = "default_method")]
    pub method: String,
    pub url: String,
    #[serde(default = "default_profile")]
    pub profile: String,
    /// 可选：运行时动态传入的自定义/随机魔改 TLS + HTTP/2 参数（优先于 profile）
    #[serde(default)]
    pub custom_fp: Option<CustomFingerprintOverride>,
    /// 非空时按 (session_id, profile, custom_fp, proxy, proxy_headers, verify, force_http1) 复用 Client（共享 CookieJar/H2/TLS Ticket）；
    /// follow_redirects 与 replace_default_headers 为单次请求级参数，不会拆裂连接池
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub proxy: Option<String>,
    /// 可选：发送给代理服务器（HTTP CONNECT / 代理转发）的自定义请求头
    #[serde(default)]
    pub proxy_headers: Vec<[String; 2]>,
    /// 是否校验证书（默认 true；调试抓包或自签代理可传 false）
    #[serde(default = "default_true")]
    pub verify: bool,
    /// 有序请求头二维数组，保留多语言调用方的精确顺序与大小写
    #[serde(default)]
    pub headers: Vec<[String; 2]>,
    /// 若为 true，仅发送传入的 headers，不叠加 Profile 默认头
    #[serde(default)]
    pub replace_default_headers: bool,
    /// 请求体纯文本（与 body_b64 二选一）
    #[serde(default)]
    pub body_text: Option<String>,
    /// 请求体 Base64（与 body_text 二选一，二进制安全）
    #[serde(default)]
    pub body_b64: Option<String>,
    /// 单次请求超时（毫秒）
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub follow_redirects: bool,
    #[serde(default)]
    pub force_http1: bool,
    /// 若为 true，在响应中附带 UTF-8 预览文本（同时始终返回完整 body_b64）
    #[serde(default)]
    pub include_body_text: bool,
}

fn default_method() -> String {
    "GET".to_string()
}

fn default_profile() -> String {
    "chrome_149_macos".to_string()
}

fn default_timeout_ms() -> u64 {
    15_000
}

fn default_true() -> bool {
    true
}

/// 外部稳定的转发响应契约
#[derive(Debug, Clone, Serialize)]
pub struct FetchResponse {
    pub status: u16,
    pub http_version: String,
    pub final_url: String,
    /// 保留全部响应头（含多条 Set-Cookie）
    pub headers: Vec<[String; 2]>,
    pub body_len: usize,
    pub body_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_text: Option<String>,
    pub elapsed_ms: u64,
    pub profile: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorResponse {
    pub error: String,
    pub code: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub loaded_profiles: usize,
    pub cached_sessions: u64,
    pub available_concurrency: usize,
    pub max_concurrency: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileInfo {
    pub name: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileListResponse {
    pub count: usize,
    pub profiles: Vec<ProfileInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReloadResponse {
    pub reloaded: bool,
    pub profile_count: usize,
    pub cleared_sessions: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetSessionCookiesRequest {
    pub url: String,
    #[serde(default)]
    pub cookies: Vec<[String; 2]>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetSessionCookiesResponse {
    pub session_id: String,
    pub added: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GetSessionCookiesQuery {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub include_http_only: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionCookieItem {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub http_only: bool,
    pub secure: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GetSessionCookiesResponse {
    pub session_id: String,
    pub cookies: Vec<SessionCookieItem>,
    pub cookie_header: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WsProxyQuery {
    pub url: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub verify: Option<bool>,
    #[serde(default)]
    pub headers_b64: Option<String>,
    #[serde(default)]
    pub protocols: Option<String>,
    #[serde(default)]
    pub custom_fp_b64: Option<String>,
    #[serde(default)]
    pub replace_default_headers: Option<bool>,
}
