#!/usr/bin/env python3
"""实测案例 Demo：验证自建 Rust BoringSSL + HTTP/2 指纹网关（tls_gw）在 Zigzag 主站与 GraphQL 接口上的实际效果。

测试覆盖：
1. 主站页面 (https://zigzag.kr/catalog/products/171900742)
   - 对照组：原生 Python requests（展示被 CloudFront 403 拦截）
   - 实验组：tls_gw 内置预设 / 私有魔改模板 / 运行时局部覆写 CustomFingerprint / 随机魔改 random_fingerprint
2. GraphQL 接口 (https://api.zigzag.kr/api/2/graphql/GetCatalogProductDetailPageOption)
   - 验证 ZIGZAGUUID Cookie 对照（缺 Cookie 返回 200 0B，带随机 UUID 返回完整 ~44KB JSON）
   - 使用自定义/随机魔改指纹拉取并解析真实商品店铺、价格与 SKU 选项明细
"""

from __future__ import annotations

import json
import re
import time
import uuid

import requests as std_requests
import tls_gw as requests_
from tls_gw import CustomFingerprint, CustomHttp2, CustomTls, Profile, random_fingerprint

PRODUCT_ID = "171900742"
PAGE_URL = f"https://zigzag.kr/catalog/products/{PRODUCT_ID}"
API_URL = "https://api.zigzag.kr/api/2/graphql/GetCatalogProductDetailPageOption"

# 与浏览器抓包一致的完整 GraphQL 查询语句
OPTION_QUERY = (
    "fragment OptionItemList on PdpCatalogItem { "
    "id name price price_delta final_price item_code sales_status display_status remain_stock "
    "is_zigzin delivery_type badge_image_url zonly_badge_image_url expected_delivery_date "
    "expected_delivery_time option_type discount_info { image_url title color order } "
    "item_attribute_list { id name value value_id } wms_notification_info { active } } "
    "query GetCatalogProductDetailPageOption($catalog_product_id: ID!, $input: PdpBaseInfoInput) { "
    "pdp_option_info(catalog_product_id: $catalog_product_id, input: $input) { "
    "catalog_product { shop_id shop_name shop_main_domain id name fulfillment_type external_code "
    "minimum_order_quantity maximum_order_quantity coupon_available_status scheduled_sale_date "
    "discount_info { image_url title color } "
    "estimated_shipping_date { estimate_list { day probability } } "
    "shipping_fee { fee_type base_fee minimum_free_shipping_fee } "
    "shipping_company { return_company } "
    "managed_category_list { id category_id value key depth } "
    "meta_catalog_product_info { id is_able_to_buy pdp_url browsing_type } "
    "product_price { "
    "first_order_discount { price promotion_id discount_type discount_amount discount_rate_bp min_required_amount } "
    "coupon_discount_info_list { target_type discount_type discount_amount discount_rate_bp discount_amount_of_amount_coupon min_required_amount max_discount_amount } "
    "display_final_price { final_price { badge { text color { normal } } color { normal } } final_price_additional { badge { text } color { normal } } } "
    "product_promotion_discount_info { discount_amount } "
    "max_price_info { price } "
    "final_discount_info { discount_price } } "
    "trait_list { type } "
    "promotion_info { promotion_id promotion_type bogo_info { required_quantity discount_type discount_amount discount_rate_bp badge { image_url } } } "
    "product_image_list { url origin_url pdp_thumbnail_url pdp_static_image_url image_type } "
    "product_option_list { id order name code required option_type value_list { id code value static_url jpeg_url } } "
    "matching_catalog_product_info { id name is_able_to_buy pdp_url fulfillment_type browsing_type external_code "
    "product_price { max_price_info { price color { normal } badge { text color { normal } } } final_discount_info { discount_price } "
    "first_order_discount { price promotion_id discount_type discount_amount discount_rate_bp min_required_amount } "
    "coupon_discount_info_list { target_type discount_type discount_amount discount_rate_bp discount_amount_of_amount_coupon min_required_amount max_discount_amount } } "
    "discount_info { color title image_url order } shipping_fee { fee_type base_fee minimum_free_shipping_fee } "
    "option_list { id order name code required option_type value_list { id code value static_url jpeg_url } } } "
    "product_additional_option_list { id order name code required option_type value_list { id code value static_url jpeg_url } } "
    "custom_input_option_list { name is_required: required max_length } "
    "matched_item_list { ...OptionItemList } zigzin_item_list { ...OptionItemList } additional_item_list { ...OptionItemList } "
    "is_only_zigzin_button_visible "
    "color_image_list { is_main image_url image_width image_height webp_image_url color_list } "
    "store_deal_banner { title guide_text } category_list { category_id value } "
    "shipping_fee { fee_type base_fee minimum_free_shipping_fee additional_shipping_fee_text } "
    "minimum_order_quantity_type option_size_recommendation { option_recommend_text option_value } } "
    "flags { is_purchase_only_one_at_time is_cart_button_visible } "
    "key_color { buy_button { text { disabled enabled } background { disabled enabled } } discount_info_of_atf } } }"
)

COMMON_PAGE_HEADERS = [
    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Safari/605.1.15"),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("accept-language", "ko-KR,ko;q=0.9"),
]

API_HEADERS = [
    ("content-type", "application/json"),
    ("accept", "*/*"),
    ("sec-fetch-site", "same-site"),
    ("accept-language", "ko-KR"),
    ("sec-fetch-mode", "cors"),
    ("origin", "https://zigzag.kr"),
    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Safari/605.1.15"),
    ("referer", "https://zigzag.kr/"),
    ("sec-fetch-dest", "empty"),
]


def extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:60] if m else ""


def test_main_page() -> None:
    print("=== 1. 主站商品页实测对比 (https://zigzag.kr/catalog/products/171900742) ===")

    # 1.1 对照组：原生 Python requests（OpenSSL / urllib3 默认指纹）
    r_std = std_requests.get(PAGE_URL, headers=dict(COMMON_PAGE_HEADERS), timeout=15)
    print(
        f"  {'[对照组] 原生 requests':34s} | status={r_std.status_code} | "
        f"{len(r_std.content):7d}B | srv={str(r_std.headers.get('server')):11s} | "
        f"xc={str(r_std.headers.get('x-cache')):22s} | title={extract_title(r_std.text)!r}"
    )

    # 1.2 实验组：tls_gw 各预设、私有魔改、局部覆写与随机魔改
    cases = [
        ("预设 chrome_149_macos", {"profile": Profile.CHROME_149_MACOS}),
        ("预设 safari_26_4_macos", {"profile": Profile.SAFARI_26_4_MACOS}),
        ("预设 firefox_151_macos", {"profile": Profile.FIREFOX_151_MACOS}),
        ("魔改 custom_chrome_pq_macos", {"profile": Profile.CUSTOM_CHROME_PQ_MACOS}),
        ("魔改 custom_safari_webkit_macos", {"profile": Profile.CUSTOM_SAFARI_WEBKIT_MACOS}),
        ("魔改 custom_firefox_macos", {"profile": Profile.CUSTOM_FIREFOX_MACOS}),
        (
            "局部覆写 Chrome(关ECH_GREASE)",
            {
                "custom_fp": CustomFingerprint(
                    base_profile="custom_chrome_pq_macos",
                    tls=CustomTls(
                        enable_ech_grease=False,
                        cert_compressors=["brotli", "zlib"],
                        permute_extensions=True,
                    ),
                    http2=CustomHttp2(initial_window_size=4194304),
                ),
                "headers": COMMON_PAGE_HEADERS,
                "replace_default_headers": True,
            },
        ),
        ("随机魔改 random_fingerprint(safari)", {"custom_fp": random_fingerprint(base="safari")}),
        ("随机魔改 random_fingerprint(firefox)", {"custom_fp": random_fingerprint(base="firefox")}),
        (
            "随机魔改 random_fingerprint(chrome)",
            {
                "custom_fp": random_fingerprint(base="chrome", enable_ech_grease=False),
                "headers": COMMON_PAGE_HEADERS,
                "replace_default_headers": True,
            },
        ),
    ]

    for label, kw in cases:
        time.sleep(0.35)
        call_kw = dict(kw)
        call_kw.setdefault("headers", [("accept-language", "ko-KR,ko;q=0.9")])
        r = requests_.get(PAGE_URL, **call_kw)
        title = extract_title(r.text) if r.content else ""
        verdict = "PASS" if (r.status_code == 200 and len(r.content) > 50000 and r.headers.get("server") == "istio-envoy") else "BLOCKED"
        print(
            f"  [{verdict:7s}] {label:34s} | status={r.status_code} | {r.http_version:6s} | "
            f"{len(r.content):7d}B | srv={str(r.headers.get('server')):11s} | "
            f"xc={str(r.headers.get('x-cache')):22s} | title={title!r}"
        )


def test_graphql_api() -> None:
    print("\n=== 2. GraphQL 接口实测 (api.zigzag.kr/api/2/graphql/GetCatalogProductDetailPageOption) ===")
    gql_payload = {
        "query": OPTION_QUERY,
        "variables": {
            "catalog_product_id": PRODUCT_ID,
            "input": {"catalog_product_id": PRODUCT_ID},
        },
    }
    fresh_uuid = str(uuid.uuid4())

    api_cases = [
        ("对照组: 缺 ZIGZAGUUID (safari_26_4)", {"profile": Profile.SAFARI_26_4_MACOS}, None),
        ("带 ZIGZAGUUID + safari_26_4_macos", {"profile": Profile.SAFARI_26_4_MACOS}, {"ZIGZAGUUID": fresh_uuid}),
        ("带 ZIGZAGUUID + custom_chrome_pq", {"profile": Profile.CUSTOM_CHROME_PQ_MACOS}, {"ZIGZAGUUID": fresh_uuid}),
        ("带 ZIGZAGUUID + custom_firefox", {"profile": Profile.CUSTOM_FIREFOX_MACOS}, {"ZIGZAGUUID": fresh_uuid}),
        ("带 ZIGZAGUUID + custom_fp='random'", {"custom_fp": "random"}, {"ZIGZAGUUID": fresh_uuid}),
    ]

    parsed_sample = None
    for label, kw, cookies in api_cases:
        time.sleep(0.35)
        r = requests_.post(
            API_URL,
            headers=API_HEADERS,
            cookies=cookies,
            json=gql_payload,
            replace_default_headers=True,
            **kw,
        )
        ok = r.status_code == 200 and len(r.content) > 1000 and r.headers.get("server") == "istio-envoy"
        verdict = "PASS" if ok else "BLOCKED"
        print(
            f"  [{verdict:7s}] {label:36s} | status={r.status_code} | {r.http_version:6s} | "
            f"{len(r.content):7d}B | srv={str(r.headers.get('server')):11s} | "
            f"xc={str(r.headers.get('x-cache')):22s}"
        )
        if ok and parsed_sample is None:
            parsed_sample = r.json()

    if parsed_sample:
        cp = parsed_sample["data"]["pdp_option_info"]["catalog_product"]
        price_info = cp.get("product_price") or {}
        items = cp.get("matched_item_list") or []
        print("\n=== 3. 接口返回业务数据解析校验 ===")
        print(f"  店铺名称 : {cp.get('shop_name')} (shop_id={cp.get('shop_id')})")
        print(f"  商品名称 : {cp.get('name')} (id={cp.get('id')})")
        print(
            f"  价格信息 : 原价={price_info.get('max_price_info', {}).get('price')} KRW | "
            f"折后价={price_info.get('final_discount_info', {}).get('discount_price')} KRW"
        )
        print(f"  SKU 数量 : {len(items)} 条，前 5 条明细：")
        for it in items[:5]:
            print(
                f"    - {it.get('name')} | final_price={it.get('final_price')} KRW | "
                f"status={it.get('sales_status')} | stock={it.get('remain_stock')}"
            )


if __name__ == "__main__":
    test_main_page()
    test_graphql_api()
