use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use anyhow::{Context, Result, anyhow};
use serde::Deserialize;

use crate::protocol::{CustomFingerprintOverride, PartialHttp2Spec, PartialTlsSpec, ProfileInfo};

#[derive(Debug, Clone, Deserialize)]
pub struct ProfilesConfigFile {
    pub profiles: BTreeMap<String, ProfileSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProfileSpec {
    Preset {
        preset_profile: String,
        #[serde(default = "default_platform")]
        preset_platform: String,
        #[serde(default = "default_true")]
        enable_http2: bool,
        #[serde(default = "default_true")]
        enable_default_headers: bool,
    },
    WeightedRandom,
    Custom {
        tls: CustomTlsSpec,
        #[serde(default)]
        http2: Option<CustomHttp2Spec>,
        #[serde(default)]
        headers: Option<CustomHeadersSpec>,
    },
}

fn default_platform() -> String {
    "macos".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustomTlsSpec {
    #[serde(default = "default_min_tls")]
    pub min_tls_version: String,
    #[serde(default = "default_max_tls")]
    pub max_tls_version: String,
    pub curves_list: Option<String>,
    pub cipher_list: Option<String>,
    pub sigalgs_list: Option<String>,
    #[serde(default)]
    pub alpn_protocols: Vec<String>,
    #[serde(default)]
    pub alps_protocols: Vec<String>,
    #[serde(default)]
    pub alps_use_new_codepoint: bool,
    #[serde(default = "default_true")]
    pub session_ticket: bool,
    #[serde(default)]
    pub grease_enabled: bool,
    #[serde(default)]
    pub enable_ech_grease: bool,
    #[serde(default)]
    pub permute_extensions: bool,
    #[serde(default)]
    pub pre_shared_key: bool,
    #[serde(default)]
    pub enable_ocsp_stapling: bool,
    #[serde(default)]
    pub enable_signed_cert_timestamps: bool,
    #[serde(default)]
    pub preserve_tls13_cipher_list: Option<bool>,
    #[serde(default)]
    pub aes_hw_override: Option<bool>,
    #[serde(default)]
    pub random_aes_hw_override: Option<bool>,
    #[serde(default)]
    pub record_size_limit: Option<u16>,
    #[serde(default)]
    pub psk_skip_session_ticket: Option<bool>,
    #[serde(default)]
    pub psk_dhe_ke: Option<bool>,
    #[serde(default)]
    pub renegotiation: Option<bool>,
    #[serde(default)]
    pub delegated_credentials: Option<String>,
    #[serde(default)]
    pub key_shares: Vec<String>,
    #[serde(default)]
    pub cert_compressors: Vec<String>,
    /// 可选：按 IANA 扩展 ID 固定扩展顺序（与 permute_extensions = true 互斥）
    #[serde(default)]
    pub extension_permutation: Vec<u16>,
}

fn default_min_tls() -> String {
    "1.2".to_string()
}

fn default_max_tls() -> String {
    "1.3".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CustomHttp2Spec {
    pub header_table_size: Option<u32>,
    pub enable_push: Option<bool>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
    pub initial_connection_window_size: Option<u32>,
    pub enable_connect_protocol: Option<bool>,
    pub no_rfc7540_priorities: Option<bool>,
    #[serde(default)]
    pub pseudo_order: Vec<String>,
    #[serde(default)]
    pub settings_order: Vec<String>,
    pub stream_dep_id: Option<u32>,
    pub stream_dep_weight: Option<u8>,
    pub stream_dep_exclusive: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustomHeadersSpec {
    #[serde(default)]
    pub default_headers: Vec<[String; 2]>,
}

#[derive(Clone)]
pub struct ProfileRegistry {
    path: Option<PathBuf>,
    embedded_toml: Option<&'static str>,
    inner: Arc<RwLock<BTreeMap<String, ProfileSpec>>>,
}

impl ProfileRegistry {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let map = read_profiles_file(&path_buf)?;
        Ok(Self {
            path: Some(path_buf),
            embedded_toml: None,
            inner: Arc::new(RwLock::new(map)),
        })
    }

    pub fn from_embedded(raw: &'static str) -> Result<Self> {
        let map = parse_profiles_toml(raw, "<embedded profiles.toml>")?;
        Ok(Self {
            path: None,
            embedded_toml: Some(raw),
            inner: Arc::new(RwLock::new(map)),
        })
    }

    pub fn reload(&self) -> Result<usize> {
        let map = match (&self.path, self.embedded_toml) {
            (Some(path), _) => read_profiles_file(path)?,
            (None, Some(raw)) => parse_profiles_toml(raw, "<embedded profiles.toml>")?,
            (None, None) => return Err(anyhow!("profile registry has neither file path nor embedded config")),
        };
        let count = map.len();
        let mut guard = self
            .inner
            .write()
            .expect("profile registry rwlock poisoned");
        *guard = map;
        Ok(count)
    }

    pub fn get(&self, name: &str) -> Option<ProfileSpec> {
        let guard = self.inner.read().expect("profile registry rwlock poisoned");
        guard.get(name).cloned()
    }

    /// 将单次请求传入的 CustomFingerprintOverride 与底座 Custom 模板合并为完整 ProfileSpec
    pub fn resolve_custom_override(
        &self,
        ov: &CustomFingerprintOverride,
    ) -> Result<(String, ProfileSpec)> {
        let base_name = ov
            .base_profile
            .as_deref()
            .unwrap_or("custom_chrome_pq_macos");

        let (mut tls, mut http2, mut headers) = if base_name.trim().is_empty() {
            (
                CustomTlsSpec {
                    min_tls_version: default_min_tls(),
                    max_tls_version: default_max_tls(),
                    curves_list: None,
                    cipher_list: None,
                    sigalgs_list: None,
                    alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
                    alps_protocols: Vec::new(),
                    alps_use_new_codepoint: false,
                    session_ticket: true,
                    grease_enabled: true,
                    enable_ech_grease: false,
                    permute_extensions: false,
                    pre_shared_key: false,
                    enable_ocsp_stapling: true,
                    enable_signed_cert_timestamps: true,
                    preserve_tls13_cipher_list: None,
                    aes_hw_override: None,
                    random_aes_hw_override: None,
                    record_size_limit: None,
                    psk_skip_session_ticket: None,
                    psk_dhe_ke: None,
                    renegotiation: None,
                    delegated_credentials: None,
                    key_shares: Vec::new(),
                    cert_compressors: Vec::new(),
                    extension_permutation: Vec::new(),
                },
                None,
                None,
            )
        } else {
            match self.get(base_name) {
                Some(ProfileSpec::Custom {
                    tls,
                    http2,
                    headers,
                }) => (tls, http2, headers),
                Some(_) => {
                    return Err(anyhow!(
                        "custom_fp.base_profile must reference a kind=\"custom\" template, got preset: {base_name}"
                    ));
                }
                None => {
                    return Err(anyhow!("unknown custom_fp.base_profile: {base_name}"));
                }
            }
        };

        if let Some(patch) = &ov.tls {
            apply_tls_patch(&mut tls, patch);
        }
        if let Some(h2_patch) = &ov.http2 {
            let mut h2 = http2.unwrap_or_default();
            apply_http2_patch(&mut h2, h2_patch);
            http2 = Some(h2);
        }
        if let Some(hdrs) = &ov.default_headers {
            headers = Some(CustomHeadersSpec {
                default_headers: hdrs.clone(),
            });
        }

        let label = if base_name.is_empty() {
            "custom_inline".to_string()
        } else {
            format!("custom_inline@{base_name}")
        };
        Ok((
            label,
            ProfileSpec::Custom {
                tls,
                http2,
                headers,
            },
        ))
    }

    pub fn len(&self) -> usize {
        let guard = self.inner.read().expect("profile registry rwlock poisoned");
        guard.len()
    }

    pub fn list(&self) -> Vec<ProfileInfo> {
        let guard = self.inner.read().expect("profile registry rwlock poisoned");
        guard
            .iter()
            .map(|(name, spec)| match spec {
                ProfileSpec::Preset {
                    preset_profile,
                    preset_platform,
                    enable_http2,
                    ..
                } => ProfileInfo {
                    name: name.clone(),
                    kind: "preset".to_string(),
                    detail: format!(
                        "{preset_profile}@{preset_platform} (h2={enable_http2})"
                    ),
                },
                ProfileSpec::WeightedRandom => ProfileInfo {
                    name: name.clone(),
                    kind: "weighted_random".to_string(),
                    detail: "StatCounter market-share weighted browser emulation".to_string(),
                },
                ProfileSpec::Custom { tls, http2, .. } => ProfileInfo {
                    name: name.clone(),
                    kind: "custom".to_string(),
                    detail: format!(
                        "tls={}-{} permute={} grease={} h2={}",
                        tls.min_tls_version,
                        tls.max_tls_version,
                        tls.permute_extensions,
                        tls.grease_enabled,
                        http2.is_some()
                    ),
                },
            })
            .collect()
    }
}

fn read_profiles_file(path: &Path) -> Result<BTreeMap<String, ProfileSpec>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read profiles config: {}", path.display()))?;
    parse_profiles_toml(&raw, &path.display().to_string())
}

fn parse_profiles_toml(raw: &str, source_label: &str) -> Result<BTreeMap<String, ProfileSpec>> {
    let parsed: ProfilesConfigFile = toml::from_str(raw)
        .with_context(|| format!("failed to parse TOML profiles config: {source_label}"))?;
    Ok(parsed.profiles)
}

fn apply_tls_patch(dst: &mut CustomTlsSpec, patch: &PartialTlsSpec) {
    if let Some(v) = &patch.min_tls_version {
        dst.min_tls_version = v.clone();
    }
    if let Some(v) = &patch.max_tls_version {
        dst.max_tls_version = v.clone();
    }
    if let Some(v) = &patch.curves_list {
        dst.curves_list = Some(v.clone());
    }
    if let Some(v) = &patch.cipher_list {
        dst.cipher_list = Some(v.clone());
    }
    if let Some(v) = &patch.sigalgs_list {
        dst.sigalgs_list = Some(v.clone());
    }
    if let Some(v) = &patch.alpn_protocols {
        dst.alpn_protocols = v.clone();
    }
    if let Some(v) = &patch.alps_protocols {
        dst.alps_protocols = v.clone();
    }
    if let Some(v) = patch.alps_use_new_codepoint {
        dst.alps_use_new_codepoint = v;
    }
    if let Some(v) = patch.session_ticket {
        dst.session_ticket = v;
    }
    if let Some(v) = patch.grease_enabled {
        dst.grease_enabled = v;
    }
    if let Some(v) = patch.enable_ech_grease {
        dst.enable_ech_grease = v;
    }
    if let Some(v) = patch.permute_extensions {
        dst.permute_extensions = v;
        if v && patch.extension_permutation.is_none() {
            dst.extension_permutation.clear();
        }
    }
    if let Some(v) = patch.pre_shared_key {
        dst.pre_shared_key = v;
    }
    if let Some(v) = patch.enable_ocsp_stapling {
        dst.enable_ocsp_stapling = v;
    }
    if let Some(v) = patch.enable_signed_cert_timestamps {
        dst.enable_signed_cert_timestamps = v;
    }
    if let Some(v) = patch.preserve_tls13_cipher_list {
        dst.preserve_tls13_cipher_list = Some(v);
    }
    if let Some(v) = patch.aes_hw_override {
        dst.aes_hw_override = Some(v);
    }
    if let Some(v) = patch.random_aes_hw_override {
        dst.random_aes_hw_override = Some(v);
    }
    if let Some(v) = patch.record_size_limit {
        dst.record_size_limit = Some(v);
    }
    if let Some(v) = patch.psk_skip_session_ticket {
        dst.psk_skip_session_ticket = Some(v);
    }
    if let Some(v) = patch.psk_dhe_ke {
        dst.psk_dhe_ke = Some(v);
    }
    if let Some(v) = patch.renegotiation {
        dst.renegotiation = Some(v);
    }
    if let Some(v) = &patch.delegated_credentials {
        dst.delegated_credentials = Some(v.clone());
    }
    if let Some(v) = &patch.key_shares {
        dst.key_shares = v.clone();
    }
    if let Some(v) = &patch.cert_compressors {
        dst.cert_compressors = v.clone();
    }
    if let Some(v) = &patch.extension_permutation {
        dst.extension_permutation = v.clone();
        if !v.is_empty() && patch.permute_extensions.is_none() {
            dst.permute_extensions = false;
        }
    }
}

fn apply_http2_patch(dst: &mut CustomHttp2Spec, patch: &PartialHttp2Spec) {
    if let Some(v) = patch.header_table_size {
        dst.header_table_size = Some(v);
    }
    if let Some(v) = patch.enable_push {
        dst.enable_push = Some(v);
    }
    if let Some(v) = patch.max_concurrent_streams {
        dst.max_concurrent_streams = Some(v);
    }
    if let Some(v) = patch.initial_window_size {
        dst.initial_window_size = Some(v);
    }
    if let Some(v) = patch.max_frame_size {
        dst.max_frame_size = Some(v);
    }
    if let Some(v) = patch.max_header_list_size {
        dst.max_header_list_size = Some(v);
    }
    if let Some(v) = patch.initial_connection_window_size {
        dst.initial_connection_window_size = Some(v);
    }
    if let Some(v) = patch.enable_connect_protocol {
        dst.enable_connect_protocol = Some(v);
    }
    if let Some(v) = patch.no_rfc7540_priorities {
        dst.no_rfc7540_priorities = Some(v);
    }
    if let Some(v) = &patch.pseudo_order {
        dst.pseudo_order = v.clone();
    }
    if let Some(v) = &patch.settings_order {
        dst.settings_order = v.clone();
    }
    if let Some(v) = patch.stream_dep_id {
        dst.stream_dep_id = Some(v);
    }
    if let Some(v) = patch.stream_dep_weight {
        dst.stream_dep_weight = Some(v);
    }
    if let Some(v) = patch.stream_dep_exclusive {
        dst.stream_dep_exclusive = Some(v);
    }
}
