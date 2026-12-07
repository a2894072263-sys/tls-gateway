"""全部内置与私有魔改 Profile 名称定义，提供 PyCharm / VS Code 代码自动补全提示。"""

from __future__ import annotations

from enum import Enum
from typing import Literal, Union


class Profile(str, Enum):
    """继承 str，可直接作为 profile 参数传入，支持 IDE 点号自动补全（如 tls_gw.Profile.SAFARI_26_4_MACOS）。"""

    # 1. 桌面端 Chrome（11 套）
    CHROME_149_MACOS = "chrome_149_macos"
    CHROME_149_WINDOWS = "chrome_149_windows"
    CHROME_149_LINUX = "chrome_149_linux"
    CHROME_148_MACOS = "chrome_148_macos"
    CHROME_148_WINDOWS = "chrome_148_windows"
    CHROME_147_WINDOWS = "chrome_147_windows"
    CHROME_146_MACOS = "chrome_146_macos"
    CHROME_145_WINDOWS = "chrome_145_windows"
    CHROME_144_MACOS = "chrome_144_macos"
    CHROME_140_WINDOWS = "chrome_140_windows"
    CHROME_136_MACOS = "chrome_136_macos"

    # 2. 移动端 Chrome Android（3 套）
    CHROME_149_ANDROID = "chrome_149_android"
    CHROME_148_ANDROID = "chrome_148_android"
    CHROME_145_ANDROID = "chrome_145_android"

    # 3. 桌面端 Safari macOS（8 套）
    SAFARI_26_4_MACOS = "safari_26_4_macos"
    SAFARI_26_3_MACOS = "safari_26_3_macos"
    SAFARI_26_2_MACOS = "safari_26_2_macos"
    SAFARI_26_1_MACOS = "safari_26_1_macos"
    SAFARI_26_MACOS = "safari_26_macos"
    SAFARI_18_5_MACOS = "safari_18_5_macos"
    SAFARI_18_3_1_MACOS = "safari_18_3_1_macos"
    SAFARI_17_6_MACOS = "safari_17_6_macos"

    # 4. 移动端 Safari iOS / iPadOS（6 套）
    SAFARI_IOS_26_2 = "safari_ios_26_2"
    SAFARI_IOS_26 = "safari_ios_26"
    SAFARI_IOS_18_1_1 = "safari_ios_18_1_1"
    SAFARI_IPAD_26_2 = "safari_ipad_26_2"
    SAFARI_IPAD_26 = "safari_ipad_26"
    SAFARI_IPAD_18 = "safari_ipad_18"

    # 5. 桌面端 Edge（5 套）
    EDGE_148_WINDOWS = "edge_148_windows"
    EDGE_148_MACOS = "edge_148_macos"
    EDGE_147_WINDOWS = "edge_147_windows"
    EDGE_145_WINDOWS = "edge_145_windows"
    EDGE_142_MACOS = "edge_142_macos"

    # 6. 桌面与移动端 Firefox（7 套）
    FIREFOX_151_MACOS = "firefox_151_macos"
    FIREFOX_151_WINDOWS = "firefox_151_windows"
    FIREFOX_151_LINUX = "firefox_151_linux"
    FIREFOX_150_WINDOWS = "firefox_150_windows"
    FIREFOX_148_MACOS = "firefox_148_macos"
    FIREFOX_145_WINDOWS = "firefox_145_windows"
    FIREFOX_ANDROID_135 = "firefox_android_135"

    # 7. 桌面端 Opera（3 套）
    OPERA_131_WINDOWS = "opera_131_windows"
    OPERA_131_MACOS = "opera_131_macos"
    OPERA_130_WINDOWS = "opera_130_windows"

    # 8. Android 原生 App OkHttp（3 套）
    OKHTTP_5_ANDROID = "okhttp_5_android"
    OKHTTP_4_12_ANDROID = "okhttp_4_12_android"
    OKHTTP_4_10_ANDROID = "okhttp_4_10_android"

    # 9. 按全球真实市场份额加权随机（1 套）
    RANDOM_WEIGHTED = "random_weighted"

    # 10. 深度魔改私有模板（5 套，可在 config/profiles.toml 中直接改参数热重载）
    CUSTOM_CHROME_PQ_MACOS = "custom_chrome_pq_macos"
    CUSTOM_CHROME_PQ_WINDOWS = "custom_chrome_pq_windows"
    CUSTOM_SAFARI_MACOS = "custom_safari_macos"
    CUSTOM_SAFARI_WEBKIT_MACOS = "custom_safari_webkit_macos"
    CUSTOM_FIREFOX_MACOS = "custom_firefox_macos"

    def __str__(self) -> str:
        return self.value


ProfileLiteral = Literal[
    "chrome_149_macos",
    "chrome_149_windows",
    "chrome_149_linux",
    "chrome_148_macos",
    "chrome_148_windows",
    "chrome_147_windows",
    "chrome_146_macos",
    "chrome_145_windows",
    "chrome_144_macos",
    "chrome_140_windows",
    "chrome_136_macos",
    "chrome_149_android",
    "chrome_148_android",
    "chrome_145_android",
    "safari_26_4_macos",
    "safari_26_3_macos",
    "safari_26_2_macos",
    "safari_26_1_macos",
    "safari_26_macos",
    "safari_18_5_macos",
    "safari_18_3_1_macos",
    "safari_17_6_macos",
    "safari_ios_26_2",
    "safari_ios_26",
    "safari_ios_18_1_1",
    "safari_ipad_26_2",
    "safari_ipad_26",
    "safari_ipad_18",
    "edge_148_windows",
    "edge_148_macos",
    "edge_147_windows",
    "edge_145_windows",
    "edge_142_macos",
    "firefox_151_macos",
    "firefox_151_windows",
    "firefox_151_linux",
    "firefox_150_windows",
    "firefox_148_macos",
    "firefox_145_windows",
    "firefox_android_135",
    "opera_131_windows",
    "opera_131_macos",
    "opera_130_windows",
    "okhttp_5_android",
    "okhttp_4_12_android",
    "okhttp_4_10_android",
    "random_weighted",
    "custom_chrome_pq_macos",
    "custom_chrome_pq_windows",
    "custom_safari_macos",
    "custom_safari_webkit_macos",
    "custom_firefox_macos",
]

# 允许传入字面量（触发 IDE 下拉提示）、Profile 枚举，或自定义新增的任意字符串名
ProfileInput = Union[ProfileLiteral, Profile, str]
