use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow};
use moka::future::Cache;

use crate::{
    adapter::{ClientBuildParams, UnderlyingClient, build_client},
    profiles::ProfileRegistry,
    protocol::CustomFingerprintOverride,
};

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct SessionKey {
    pub session_id: String,
    pub profile: String,
    pub custom_fp_hash: Option<u64>,
    pub proxy: Option<String>,
    pub proxy_headers: Vec<[String; 2]>,
    pub verify: bool,
    pub force_http1: bool,
    pub follow_redirects: bool,
    pub skip_default_headers: bool,
}

#[derive(Clone)]
pub struct SessionPool {
    cache: Cache<SessionKey, Arc<UnderlyingClient>>,
    registry: ProfileRegistry,
    connect_timeout: Duration,
    pool_max_idle_per_host: usize,
    pool_idle_timeout: Duration,
}

impl SessionPool {
    pub fn new(
        registry: ProfileRegistry,
        max_sessions: u64,
        idle_ttl: Duration,
        max_ttl: Duration,
        connect_timeout: Duration,
        pool_max_idle_per_host: usize,
        pool_idle_timeout: Duration,
    ) -> Self {
        let cache = Cache::builder()
            .max_capacity(max_sessions)
            .time_to_idle(idle_ttl)
            .time_to_live(max_ttl)
            .support_invalidation_closures()
            .build();

        Self {
            cache,
            registry,
            connect_timeout,
            pool_max_idle_per_host,
            pool_idle_timeout,
        }
    }

    /// 当 session_id 非空时命中或写入会话缓存（复用 CookieJar、H2 连接池和 TLS Session Ticket）；
    /// 当 session_id 为空时构造一次性 Client（确保独立全新握手）。
    /// 当 custom_fp 非空时，优先按动态定制参数构建或缓存 Client。
    pub async fn acquire(
        &self,
        session_id: &str,
        profile_name: &str,
        custom_fp: Option<&CustomFingerprintOverride>,
        proxy: Option<String>,
        proxy_headers: Vec<[String; 2]>,
        verify: bool,
        force_http1: bool,
        follow_redirects: bool,
        skip_default_headers: bool,
    ) -> Result<(String, Arc<UnderlyingClient>)> {
        let (effective_name, spec, custom_fp_hash) = if let Some(ov) = custom_fp {
            let (label, merged_spec) = self.registry.resolve_custom_override(ov)?;
            let serialized = serde_json::to_vec(ov)?;
            let mut hasher = DefaultHasher::new();
            serialized.hash(&mut hasher);
            (label, merged_spec, Some(hasher.finish()))
        } else {
            let spec = self
                .registry
                .get(profile_name)
                .ok_or_else(|| anyhow!("unknown profile: {profile_name}"))?;
            (profile_name.to_string(), spec, None)
        };

        if session_id.trim().is_empty() {
            let client = build_client(&ClientBuildParams {
                profile_name: effective_name.clone(),
                spec,
                proxy,
                proxy_headers,
                verify,
                force_http1,
                follow_redirects,
                skip_default_headers,
                enable_cookies: false,
                connect_timeout: self.connect_timeout,
                pool_max_idle_per_host: 1,
                pool_idle_timeout: Duration::from_secs(5),
            })?;
            return Ok((effective_name, Arc::new(client)));
        }

        let key = SessionKey {
            session_id: session_id.to_string(),
            profile: effective_name.clone(),
            custom_fp_hash,
            proxy: proxy.clone(),
            proxy_headers: proxy_headers.clone(),
            verify,
            force_http1,
            follow_redirects,
            skip_default_headers,
        };

        if let Some(existing) = self.cache.get(&key).await {
            return Ok((effective_name, existing));
        }

        let client = Arc::new(build_client(&ClientBuildParams {
            profile_name: effective_name.clone(),
            spec,
            proxy,
            proxy_headers,
            verify,
            force_http1,
            follow_redirects,
            skip_default_headers,
            enable_cookies: true,
            connect_timeout: self.connect_timeout,
            pool_max_idle_per_host: self.pool_max_idle_per_host,
            pool_idle_timeout: self.pool_idle_timeout,
        })?);

        self.cache.insert(key, client.clone()).await;
        Ok((effective_name, client))
    }

    pub async fn entry_count(&self) -> u64 {
        self.cache.run_pending_tasks().await;
        self.cache.entry_count()
    }

    pub async fn invalidate_all(&self) -> u64 {
        self.cache.run_pending_tasks().await;
        let count = self.cache.entry_count();
        self.cache.invalidate_all();
        self.cache.run_pending_tasks().await;
        count
    }

    pub async fn invalidate_session(&self, session_id: &str) {
        let target = session_id.to_string();
        let _ = self
            .cache
            .invalidate_entries_if(move |k, _| k.session_id == target);
        self.cache.run_pending_tasks().await;
    }
}
