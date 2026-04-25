"""
happ_routing.py — сборщик happ://routing/ ссылок для двух сценариев.

Схема гибридная:
  - geosite.dat свой (~200KB) с категориями ru-blocked/ai/meta/...
  - В ProxySites — плюс "горячий" короткий список (~100 доменов),
    обновляемый на каждый запрос подписки.
    Это даёт реактивность — можно добавить только что заблокированный
    ресурс и он сразу попадёт в ProxySites клиентов при следующем refresh.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime
from typing import Dict, List


# ============================================================
# Config
# ============================================================
#
# URL-ы собственных geosite.dat / geoip.dat.
# Замени на свой домен.
PUBLIC_BASE = "https://www.sigmalink.org"
GEOSITE_URL = f"{PUBLIC_BASE}/geo/geosite.dat"
GEOIP_URL = f"{PUBLIC_BASE}/geo/geoip.dat"


# ============================================================
# Telegram IP-диапазоны (обновлено 2026)
# ============================================================
TELEGRAM_IP_RANGES = [
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/21",
    "91.108.36.0/23",
    "91.108.38.0/23",
    "91.108.40.0/22",
    "91.108.56.0/22",
    "149.154.160.0/20",
    "91.105.192.0/23",
    "95.161.64.0/20",
    "185.76.151.0/24",
    # IPv6
    "2001:67c:4e8::/48",
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:b28:f242::/48",
    "2a0a:f280::/32",
]


PRIVATE_IP_RANGES = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255",
    "geoip:private",
]


# ============================================================
# HOT PROXY LIST
# ============================================================
# Короткий список "горячих" доменов — идёт прямо в ProxySites.
# Даёт реактивность: если завтра заблокируют что-то новое,
# добавляешь сюда и клиенты получат при следующем refresh подписки
# (в отличие от geosite.dat, который кешируется на клиенте на сутки).
#
# Держи размер ~100 доменов, не больше 200 —
# иначе base64-ссылка в headers начнёт быть слишком большой.
HOT_PROXY_DOMAINS = [
    # Самые популярные — всегда нужны сразу
    "domain:openai.com",
    "domain:chatgpt.com",
    "domain:claude.ai",
    "domain:anthropic.com",
    "domain:gemini.google.com",
    "domain:perplexity.ai",
    "domain:instagram.com",
    "domain:facebook.com",
    "domain:whatsapp.com",
    "domain:threads.net",
    "domain:twitter.com",
    "domain:x.com",
    "domain:discord.com",
    "domain:discord.gg",
    "domain:linkedin.com",
    "domain:reddit.com",
    "domain:signal.org",
    "domain:youtube.com",
    "domain:ytimg.com",
    "domain:googlevideo.com",
    "domain:bbc.com",
    "domain:bbc.co.uk",
    "domain:meduza.io",
    "domain:netflix.com",
    "domain:twitch.tv",
    "domain:patreon.com",
    "domain:notion.so",
    "domain:figma.com",
    "domain:github.com",
    "domain:huggingface.co",
    # + категория через geosite (если свой geosite есть)
    "geosite:ru-blocked",
]


# ============================================================
# Common infra
# ============================================================

def _common_dns_and_urls() -> dict:
    return {
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://cloudflare-dns.com/dns-query",
        "RemoteDNSIP": "1.1.1.1",
        "Geoipurl": GEOIP_URL,
        "Geositeurl": GEOSITE_URL,
        "LastUpdated": str(int(datetime.now().timestamp())),
    }


# ============================================================
# Блок рекламы/телеметрии
# ============================================================
ADS_BLOCK_SITES = [
    "domain:doubleclick.net",
    "domain:googleadservices.com",
    "domain:googlesyndication.com",
    "domain:googletagmanager.com",
    "domain:googletagservices.com",
    "domain:google-analytics.com",
    "domain:scorecardresearch.com",
    "domain:amazon-adsystem.com",
    "domain:adnxs.com",
    "domain:appsflyer.com",
    "domain:adjust.com",
    "domain:amplitude.com",
    "domain:mixpanel.com",
    "domain:criteo.net",
    "domain:taboola.com",
    "domain:pubmatic.com",
    "domain:rubiconproject.com",
    "domain:openx.net",
    "domain:smartadserver.com",
    "domain:adsafeprotected.com",
    "domain:doubleverify.com",
    "domain:360yield.com",
    "domain:casalemedia.com",
    "domain:adsrvr.org",
    "domain:chartboost.com",
    "domain:ironsrc.com",
    "domain:applovin.com",
    "domain:unity3d.com",
    "domain:vungle.com",
    "domain:inmobi.com",
    "domain:mintegral.net",
    "domain:pangle.io",
    "domain:smaato.net",
    "domain:supersonicads.com",
    "domain:liftoff-creatives.io",
]


# ============================================================
# DirectSites — для роутинга 1 (умный, RU-сайты напрямую)
# ============================================================
RU_DIRECT_SITES = [
    # geosite категории (в твоём dat-файле или в стандартных)
    "geosite:category-ru",
    "geosite:category-ip-geo-detect",
    "geosite:apple",
    "geosite:microsoft",
    "geosite:android",

    # IP-detection явно (защита от всего, что не попало в категорию)
    "domain:ipify.org",
    "domain:icanhazip.com",
    "domain:ifconfig.me",
    "domain:ifconfig.io",
    "domain:ifconfig.co",
    "domain:ipinfo.io",
    "domain:ip-api.com",
    "domain:ip.sb",
    "domain:myip.com",
    "domain:checkip.amazonaws.com",
    "domain:whatismyipaddress.com",
    "domain:ipapi.co",

    # Мессенджеры РФ
    "domain:max.ru",
    "domain:oneme.ru",

    # VK экосистема
    "domain:vk.com",
    "domain:vk.ru",
    "domain:userapi.com",
    "domain:vk-cdn.net",
    "domain:mycdn.me",
    "domain:vkuservideo.net",
    "domain:vkuseraudio.net",
    "domain:vkvideo.ru",

    # Mail.ru / OK
    "domain:mail.ru",
    "domain:my.com",
    "domain:ok.ru",
    "domain:okcdn.ru",
    "domain:top-fwz1.mail.ru",

    # Банки
    "domain:tbank.ru",
    "domain:tinkoff.ru",
    "domain:cdn-tinkoff.ru",
    "domain:t-bank-app.ru",
    "domain:t-static.ru",
    "domain:sberbank.ru",
    "domain:sber.ru",
    "domain:alfabank.ru",
    "domain:vtb.ru",
    "domain:raiffeisen.ru",
    "domain:gazprombank.ru",
    "domain:psbank.ru",
    "domain:sovcombank.ru",
    "domain:rshb.ru",
    "domain:pochtabank.ru",
    "domain:halvacard.ru",
    "domain:dbankcloud.ru",
    "domain:dbankcdn.ru",
    "domain:clickstream.sberbank.ru",

    # Госуслуги
    "domain:gosuslugi.ru",
    "domain:esia.gosuslugi.ru",
    "domain:gu-st.ru",
    "domain:nalog.ru",
    "domain:mos.ru",

    # Яндекс
    "domain:yandex.ru",
    "domain:yandex.net",
    "domain:yandex.com",
    "domain:ya.ru",
    "domain:mc.yandex.ru",
    "domain:mc.yandex.com",
    "domain:kinopoisk.ru",
    "domain:dzen.ru",
    "domain:dzeninfra.ru",

    # Маркетплейсы
    "domain:ozon.ru",
    "domain:ozon.tech",
    "domain:wildberries.ru",
    "domain:wb.ru",
    "domain:wbbasket.ru",
    "domain:aliexpress.ru",
    "domain:lamoda.ru",
    "domain:detmir.ru",
    "domain:goldapple.ru",
    "domain:letu.ru",
    "domain:dns-shop.ru",
    "domain:mvideo.ru",

    # Доставка
    "domain:samokat.ru",
    "domain:perekrestok.ru",
    "domain:magnit.ru",
    "domain:cdek.ru",
    "domain:x5.ru",
    "domain:taximaxim.ru",

    # Телеком
    "domain:mts.ru",
    "domain:megafon.ru",
    "domain:beeline.ru",
    "domain:t2.ru",
    "domain:yota.ru",
    "domain:rt.ru",

    # Авиа / ж/д
    "domain:aeroflot.ru",
    "domain:rzd.ru",
    "domain:aviasales.ru",
    "domain:tutu.ru",
    "domain:uralairlines.ru",

    # Медиа
    "domain:ivi.ru",
    "domain:kion.ru",
    "domain:rutube.ru",
    "domain:rbc.ru",
    "domain:lenta.ru",
    "domain:kp.ru",
    "domain:rambler.ru",

    # Классифайды
    "domain:avito.ru",
    "domain:hh.ru",
    "domain:cian.ru",
    "domain:drom.ru",
    "domain:2gis.ru",

    # Медицина
    "domain:prodoctorov.ru",
    "domain:docdoc.ru",
    "domain:invitro.ru",

    # Финансы / СБП
    "domain:nspk.ru",
    "domain:cbrpay.ru",
    "domain:mirconnect.ru",
    "domain:yookassa.ru",
    "domain:yoomoney.ru",

    # Системное
    "domain:gstatic.com",
    "domain:googleapis.com",
    "domain:google.com",
    "domain:connectivitycheck.gstatic.com",
    "domain:clients3.google.com",
    "domain:detectportal.firefox.com",

    # Пр.
    "domain:consultant.ru",
    "domain:rustore.ru",
    "domain:pochta.ru",
    "domain:servicecdn.ru",
]


# ============================================================
# Роутинг 1 — "Умный": всё через VPN, кроме RU
# ============================================================
def build_smart_routing_payload() -> dict:
    """
    Умный роутинг: через VPN идёт всё, кроме российских сайтов
    и IP-detection сервисов. Российские приложения видят
    настоящий IP пользователя.

    Подходит как дефолт для большинства пользователей.
    """
    return {
        "Name": "Умный VPN",
        "GlobalProxy": "true",
        "RouteOrder": "block-direct-proxy",
        **_common_dns_and_urls(),
        # Для умного режима используем Yandex DoH —
        # получаем правильный GeoDNS для российских сайтов
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://common.dot.dns.yandex.net/dns-query",
        "DomesticDNSIP": "77.88.8.8",
        "DnsHosts": {
            "cloudflare-dns.com": "1.1.1.1",
            "common.dot.dns.yandex.net": "77.88.8.8",
        },
        "DirectSites": list(RU_DIRECT_SITES),
        "DirectIp": list(PRIVATE_IP_RANGES) + ["geoip:ru"],
        "ProxySites": [],
        "ProxyIp": [],
        "BlockSites": list(ADS_BLOCK_SITES),
        "BlockIp": [],
        "DomainStrategy": "AsIs",
        "FakeDNS": "false",
        "UseChunkFiles": "true",
    }


# ============================================================
# Роутинг 2 — "Выборочный": VPN только для заблокированного
# ============================================================
def build_selective_routing_payload() -> dict:
    """
    Выборочный роутинг: через VPN идут только заблокированные ресурсы
    (из geosite:ru-blocked + hot proxy list) и Telegram.
    Всё остальное — напрямую.

    Плюсы:
      - Российские сервисы никогда не видят VPN-трафика.
      - Быстрее (меньше трафика через туннель).
      - Меньше расход battery/трафика.

    Минусы:
      - Если ресурс заблокирован, но не в списке, VPN не активируется.
    """
    return {
        "Name": "Выборочный VPN",
        "GlobalProxy": "false",
        "RouteOrder": "proxy-direct-block",
        **_common_dns_and_urls(),
        # В выборочном режиме direct-трафик доминирует, используем
        # нейтральный Google DoH.
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://dns.google/dns-query",
        "DomesticDNSIP": "8.8.8.8",
        "DnsHosts": {
            "cloudflare-dns.com": "1.1.1.1",
            "dns.google": "8.8.8.8",
        },
        # ProxySites = короткий hot list + ссылка на geosite категорию.
        # Hot list даёт реактивность на новые блокировки,
        # geosite — полный перечень (~500 доменов в свой dat-файл).
        "ProxySites": list(HOT_PROXY_DOMAINS),
        "ProxyIp": list(TELEGRAM_IP_RANGES),
        "DirectSites": [],
        "DirectIp": list(PRIVATE_IP_RANGES),
        "BlockSites": list(ADS_BLOCK_SITES),
        "BlockIp": [],
        "DomainStrategy": "AsIs",
        "FakeDNS": "false",
        "UseChunkFiles": "true",
    }


# ============================================================
# Генераторы happ:// ссылок
# ============================================================

def _build_happ_routing_link(
    payload: dict,
    auto_activate: bool = True,
) -> str:
    raw_json = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    encoded = base64.b64encode(raw_json.encode("utf-8")).decode("utf-8")
    action = "onadd" if auto_activate else "add"
    return f"happ://routing/{action}/{encoded}"


def build_happ_smart_routing_link(auto_activate: bool = True) -> str:
    """Умный роутинг (дефолт)."""
    return _build_happ_routing_link(
        build_smart_routing_payload(),
        auto_activate=auto_activate,
    )


def build_happ_selective_routing_link(auto_activate: bool = True) -> str:
    """Выборочный роутинг."""
    return _build_happ_routing_link(
        build_selective_routing_payload(),
        auto_activate=auto_activate,
    )


def build_happ_routing_link_by_mode(
    mode: str,
    auto_activate: bool = True,
) -> str:
    """
    Универсальный: mode = 'smart' | 'selective'.
    """
    mode = (mode or "smart").lower()
    if mode == "selective":
        return build_happ_selective_routing_link(auto_activate)
    return build_happ_smart_routing_link(auto_activate)


# ============================================================
# Debug / test
# ============================================================

if __name__ == "__main__":
    import sys

    smart_link = build_happ_smart_routing_link()
    selective_link = build_happ_selective_routing_link()

    print(f"Smart routing link length: {len(smart_link)} chars")
    print(f"Selective routing link length: {len(selective_link)} chars")
    print()
    print(f"Smart payload domains in DirectSites: {len(RU_DIRECT_SITES)}")
    print(
        f"Selective payload domains in ProxySites: "
        f"{len(HOT_PROXY_DOMAINS)}"
    )

    # Вывести сами ссылки если --print-links
    if "--print-links" in sys.argv:
        print()
        print("=== SMART ===")
        print(smart_link)
        print()
        print("=== SELECTIVE ===")
        print(selective_link)
