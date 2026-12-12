"""tls_gw: 面向 Rust BoringSSL + HTTP/2 指纹网关的 Python 库式调用封装。

用法与 requests / httpx 保持一致，同时支持同步 Session、异步 AsyncSession、
Unix Domain Socket、自动拉起网关进程以及多会话隔离复用。
"""

from .client import (
    AsyncSession,
    GatewayError,
    GatewayProcess,
    Response,
    Session,
    delete,
    ensure_gateway,
    get,
    head,
    list_profiles,
    options,
    patch,
    post,
    put,
    reload_profiles,
    request,
    resolve_gateway_binary,
)
from .custom import (
    DEFAULT_ACCEPT_LANGUAGES,
    BaseFamily,
    CustomFingerprint,
    CustomFingerprintInput,
    CustomHttp2,
    CustomTls,
    HeaderMode,
    build_browser_headers,
    random_analytics_cookies,
    random_fingerprint,
)
from .pool import (
    DEFAULT_ADAPTIVE_PROFILES,
    AdaptivePool,
    BrowserIdentity,
    IdentityPool,
    default_is_blocked,
)
from .profiles import Profile, ProfileInput, ProfileLiteral

__all__ = [
    "AdaptivePool",
    "AsyncSession",
    "BaseFamily",
    "BrowserIdentity",
    "CustomFingerprint",
    "CustomFingerprintInput",
    "CustomHttp2",
    "CustomTls",
    "DEFAULT_ACCEPT_LANGUAGES",
    "DEFAULT_ADAPTIVE_PROFILES",
    "GatewayError",
    "GatewayProcess",
    "HeaderMode",
    "IdentityPool",
    "Profile",
    "ProfileInput",
    "ProfileLiteral",
    "Response",
    "Session",
    "build_browser_headers",
    "default_is_blocked",
    "delete",
    "ensure_gateway",
    "get",
    "head",
    "list_profiles",
    "options",
    "patch",
    "post",
    "put",
    "random_analytics_cookies",
    "random_fingerprint",
    "reload_profiles",
    "request",
    "resolve_gateway_binary",
]
