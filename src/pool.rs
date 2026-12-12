use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use moka::future::Cache;
use wreq::{Uri, cookie::Jar};

use crate::{
    adapter::{ClientBuildParams, UnderlyingClient, build_client},
    profiles::ProfileRegistry,
    protocol::{CustomFingerprintOverride, SessionCookieItem},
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
}

#[derive(Clone)]
pub struct SessionPool {
    cache: Cache<SessionKey, Arc<UnderlyingClient>>,
    jars: Cache<String, Arc<Jar>>,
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
        let jars = Cache::builder()
            .max_capacity(max_sessions)
            .time_to_idle(idle_ttl)
            .time_to_live(max_ttl)
            .build();

        Self {
            cache,
            jars,
            registry,
            connect_timeout,
            pool_max_idle_per_host,
            pool_idle_timeout,
        }
    }

    pub async fn get_or_create_jar(&self, session_id: &str) -> Arc<Jar> {
        let sid = session_id.trim();
        self.jars
            .get_with(sid.to_string(), async { Arc::new(Jar::default()) })
            .await
    }

    /// 显式向指定 session_id 的托管 CookieJar 注入初始 Cookie（与服务端 Set-Cookie 自动按域合并去重）。
    pub async fn set_session_cookies(
        &self,
        session_id: &str,
        url: &str,
        cookies: &[[String; 2]],
    ) -> Result<usize> {
        let sid = session_id.trim();
        if sid.is_empty() {
            bail!("session_id cannot be empty");
        }
        let uri: Uri = url
            .parse()
            .map_err(|e| anyhow!("invalid url for session cookies: {url} ({e})"))?;
        if uri.scheme().is_none() || uri.host().is_none() {
            bail!("url must include scheme and host: {url}");
        }

        let jar = self.get_or_create_jar(sid).await;
        let mut added = 0usize;
        for [k, v] in cookies {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let raw = if v.contains(';') {
                format!("{key}={v}")
            } else {
                format!("{key}={v}; Path=/")
            };
            jar.add(raw, uri.clone());
            added += 1;
        }
        Ok(added)
    }

    /// 导出指定 session_id 的 Cookie：传入 url 时按 RFC 6265 精确匹配，不传时返回全量未过期 Cookie。
    pub async fn get_session_cookies(
        &self,
        session_id: &str,
        url: Option<&str>,
        include_http_only: bool,
    ) -> Result<(Vec<SessionCookieItem>, String)> {
        let sid = session_id.trim();
        if sid.is_empty() {
            bail!("session_id cannot be empty");
        }
        let Some(jar) = self.jars.get(sid).await else {
            return Ok((Vec::new(), String::new()));
        };

        let raw_cookies: Vec<_> = if let Some(u) = url.filter(|s| !s.trim().is_empty()) {
            let uri: Uri = u
                .parse()
                .map_err(|e| anyhow!("invalid url for cookie lookup: {u} ({e})"))?;
            if uri.scheme().is_none() || uri.host().is_none() {
                bail!("url must include scheme and host: {u}");
            }
            jar.matches(uri).collect()
        } else {
            jar.get_all().collect()
        };

        let mut items = Vec::with_capacity(raw_cookies.len());
        let mut header_parts = Vec::with_capacity(raw_cookies.len());
        for c in raw_cookies {
            if !include_http_only && c.http_only() {
                continue;
            }
            let same_site = if c.same_site_strict() {
                Some("Strict".to_string())
            } else if c.same_site_lax() {
                Some("Lax".to_string())
            } else {
                None
            };
            let name = c.name().to_string();
            let value = c.value().to_string();
            header_parts.push(format!("{name}={value}"));
            items.push(SessionCookieItem {
                name,
                value,
                domain: c.domain().map(str::to_string),
                path: c.path().map(str::to_string),
                http_only: c.http_only(),
                secure: c.secure(),
                same_site,
            });
        }

        Ok((items, header_parts.join("; ")))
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

        let sid = session_id.trim();
        if sid.is_empty() {
            let client = build_client(&ClientBuildParams {
                profile_name: effective_name.clone(),
                spec,
                proxy,
                proxy_headers,
                verify,
                force_http1,
                cookie_jar: None,
                connect_timeout: self.connect_timeout,
                pool_max_idle_per_host: 1,
                pool_idle_timeout: Duration::from_secs(5),
            })?;
            return Ok((effective_name, Arc::new(client)));
        }

        let key = SessionKey {
            session_id: sid.to_string(),
            profile: effective_name.clone(),
            custom_fp_hash,
            proxy: proxy.clone(),
            proxy_headers: proxy_headers.clone(),
            verify,
            force_http1,
        };

        if let Some(existing) = self.cache.get(&key).await {
            // 同步刷新 jars 的 idle_ttl；若 jars 因 TTL 边界先被驱逐，从 existing.cookie_jar 自动回填自愈，避免新旧 Jar 分家
            if self.jars.get(sid).await.is_none() {
                if let Some(jar) = &existing.cookie_jar {
                    self.jars.insert(sid.to_string(), jar.clone()).await;
                }
            }
            return Ok((effective_name, existing));
        }

        let jar = self.get_or_create_jar(sid).await;
        let client = Arc::new(build_client(&ClientBuildParams {
            profile_name: effective_name.clone(),
            spec,
            proxy,
            proxy_headers,
            verify,
            force_http1,
            cookie_jar: Some(jar),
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
        self.jars.invalidate_all();
        self.cache.run_pending_tasks().await;
        self.jars.run_pending_tasks().await;
        count
    }

    pub async fn invalidate_session(&self, session_id: &str) {
        let sid = session_id.trim();
        let target = sid.to_string();
        let _ = self
            .cache
            .invalidate_entries_if(move |k, _| k.session_id == target);
        self.jars.invalidate(sid).await;
        self.cache.run_pending_tasks().await;
        self.jars.run_pending_tasks().await;
    }
}
