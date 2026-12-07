mod adapter;
mod pool;
mod profiles;
mod protocol;
mod server;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const EMBEDDED_PROFILES_TOML: &str = include_str!("../config/profiles.toml");

use anyhow::{Context, Result};
use clap::Parser;
use tokio::{net::TcpListener, sync::Semaphore};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::{
    pool::SessionPool,
    profiles::ProfileRegistry,
    server::{AppState, build_router},
};

#[derive(Debug, Parser)]
#[command(name = "tls-gateway", about = "High-concurrency BoringSSL + HTTP/2 fingerprint gateway")]
struct Cli {
    /// TCP 监听地址（例如 127.0.0.1:18080）
    #[arg(long, env = "TLS_GW_LISTEN", default_value = "127.0.0.1:18080")]
    listen: String,

    /// 可选：同时监听 Unix Domain Socket 路径（例如 /tmp/tls-gw.sock），零本机 TCP 端口消耗
    #[arg(long, env = "TLS_GW_UDS")]
    uds: Option<PathBuf>,

    /// 可选：外部 Profile 配置文件路径（不传时优先加载 ./config/profiles.toml，不存在则使用内置 52 套指纹配置）
    #[arg(long, env = "TLS_GW_PROFILES")]
    profiles: Option<PathBuf>,

    /// 全局最大并发请求槽位
    #[arg(long, env = "TLS_GW_MAX_CONCURRENCY", default_value_t = 2000)]
    max_concurrency: usize,

    /// 会话池最大缓存 Client 数量
    #[arg(long, env = "TLS_GW_MAX_SESSIONS", default_value_t = 10000)]
    max_sessions: u64,

    /// 会话空闲过期时间（秒）
    #[arg(long, env = "TLS_GW_SESSION_IDLE_SECS", default_value_t = 300)]
    session_idle_secs: u64,

    /// 会话最大存活时间（秒）
    #[arg(long, env = "TLS_GW_SESSION_MAX_SECS", default_value_t = 1800)]
    session_max_secs: u64,

    /// 上游连接建立超时（秒）
    #[arg(long, env = "TLS_GW_CONNECT_TIMEOUT_SECS", default_value_t = 8)]
    connect_timeout_secs: u64,

    /// 单会话每主机最大空闲连接数
    #[arg(long, env = "TLS_GW_POOL_IDLE_PER_HOST", default_value_t = 16)]
    pool_idle_per_host: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let (registry, profile_source) = match &cli.profiles {
        Some(path) => (ProfileRegistry::load(path)?, path.display().to_string()),
        None => {
            let local_default = Path::new("config/profiles.toml");
            if local_default.is_file() {
                (
                    ProfileRegistry::load(local_default)?,
                    local_default.display().to_string(),
                )
            } else {
                (
                    ProfileRegistry::from_embedded(EMBEDDED_PROFILES_TOML)?,
                    "<embedded>".to_string(),
                )
            }
        }
    };
    info!(
        profiles = registry.len(),
        source = %profile_source,
        "loaded TLS/HTTP2 profiles"
    );

    let pool = SessionPool::new(
        registry.clone(),
        cli.max_sessions,
        Duration::from_secs(cli.session_idle_secs),
        Duration::from_secs(cli.session_max_secs),
        Duration::from_secs(cli.connect_timeout_secs),
        cli.pool_idle_per_host,
        Duration::from_secs(60),
    );

    let state = AppState {
        registry,
        pool,
        semaphore: Arc::new(Semaphore::new(cli.max_concurrency)),
        max_concurrency: cli.max_concurrency,
    };

    let app = build_router(state);

    let tcp_listener = TcpListener::bind(&cli.listen)
        .await
        .with_context(|| format!("failed to bind TCP listener on {}", cli.listen))?;
    info!(listen = %cli.listen, max_concurrency = cli.max_concurrency, "TCP listener ready");

    #[cfg(unix)]
    if let Some(uds_path) = cli.uds.clone() {
        if uds_path.exists() {
            let _ = std::fs::remove_file(&uds_path);
        }
        let uds_listener = tokio::net::UnixListener::bind(&uds_path)
            .with_context(|| format!("failed to bind UDS listener on {}", uds_path.display()))?;
        info!(uds = %uds_path.display(), "Unix Domain Socket listener ready");
        let uds_app = app.clone();
        let cleanup_path = uds_path.clone();
        tokio::spawn(async move {
            let _ = axum::serve(uds_listener, uds_app)
                .with_graceful_shutdown(shutdown_signal())
                .await;
            let _ = std::fs::remove_file(&cleanup_path);
        });
    }

    axum::serve(tcp_listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("TCP gateway server exited with error")?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received, draining connections");
}
