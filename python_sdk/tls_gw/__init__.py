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
    BaseFamily,
    CustomFingerprint,
    CustomFingerprintInput,
    CustomHttp2,
    CustomTls,
    random_fingerprint,
)
from .profiles import Profile, ProfileInput, ProfileLiteral

__all__ = [
    "AsyncSession",
    "BaseFamily",
    "CustomFingerprint",
    "CustomFingerprintInput",
    "CustomHttp2",
    "CustomTls",
    "GatewayError",
    "GatewayProcess",
    "Profile",
    "ProfileInput",
    "ProfileLiteral",
    "Response",
    "Session",
    "delete",
    "ensure_gateway",
    "get",
    "head",
    "list_profiles",
    "options",
    "patch",
    "post",
    "put",
    "random_fingerprint",
    "reload_profiles",
    "request",
    "resolve_gateway_binary",
]
