"""
Патч для endpoint /happ/{token} — выбор роутинга на основе user.routing_mode.

Интеграция:
  1. Добавить в модель User поле routing_mode (см. migration ниже).
  2. Импортировать build_happ_routing_link_by_mode из app.happ_routing.
  3. Заменить в happ_plain_subscription вызов build_happ_routing_link.
"""

# ============================================================
# Migration — добавить поле routing_mode в users
# ============================================================
#
# В Alembic:
#
# """add_routing_mode_to_users"""
# from alembic import op
# import sqlalchemy as sa
#
# def upgrade():
#     op.add_column(
#         "users",
#         sa.Column(
#             "routing_mode",
#             sa.String(length=16),
#             nullable=False,
#             server_default="smart",
#         )
#     )
#
# def downgrade():
#     op.drop_column("users", "routing_mode")
#
# Или через raw SQL:
# ALTER TABLE users
#   ADD COLUMN routing_mode VARCHAR(16) NOT NULL DEFAULT 'smart';


# ============================================================
# Обновлённый endpoint
# ============================================================

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.ext.asyncio import AsyncSession

# Эти импорты из твоего проекта — поменяй под свою структуру:
# from app.database import get_db
# from app.crud import get_user
# from app.subscriptions import get_user_configs, get_fallback_configs
# from app.subscriptions import build_response_headers, _prepend_happ_settings
# from app.happ_routing import build_happ_routing_link_by_mode


router = APIRouter()


HAPP_RESOLVE_DNS_DOMAIN = "https://common.dot.dns.yandex.net/dns-query"
HAPP_RESOLVE_DNS_IP = "77.88.8.8"


def _get_user_routing_mode(user) -> str:
    """
    Безопасное получение routing_mode с валидацией.
    Поддерживает:
      - smart — дефолт, всё через VPN кроме RU
      - selective — VPN только для заблокированного
    """
    mode = getattr(user, "routing_mode", None) or "smart"
    mode = mode.strip().lower()
    if mode not in ("smart", "selective"):
        mode = "smart"
    return mode


@router.get("/happ/{token}")
async def happ_plain_subscription(
    token: str,
    mode_override: str = Query(
        None,
        alias="mode",
        description="Override routing mode: smart | selective",
    ),
    # db: AsyncSession = Depends(get_db),  # раскомментировать
):
    """
    Отдаёт подписку для Happ с нужным роутингом.

    Роутинг выбирается из user.routing_mode, но может быть переопределён
    query-параметром ?mode=smart|selective.
    Переопределение полезно для testing'а — пользователь сам
    подписывается на нужный вариант без изменения настроек в БД.
    """
    try:
        user = await get_user(db, token)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")

        user_configs, count_day = await get_user_configs(user, db)
        if not user_configs:
            user_configs = get_fallback_configs()
            count_day = 0

        # Определяем режим роутинга
        if mode_override:
            routing_mode = mode_override.strip().lower()
            if routing_mode not in ("smart", "selective"):
                routing_mode = "smart"
        else:
            routing_mode = _get_user_routing_mode(user)

        # Строим routing link
        routing_link = build_happ_routing_link_by_mode(
            routing_mode,
            auto_activate=True,
        )

        # Базовые headers
        headers = await build_response_headers(
            user=user,
            user_configs=user_configs,
            format="plain",
            count_day=count_day,
        )

        # Happ-specific headers + routing
        headers.update({
            "server-address-resolve-enable": "1",
            "server-address-resolve-dns-domain": HAPP_RESOLVE_DNS_DOMAIN,
            "server-address-resolve-dns-ip": HAPP_RESOLVE_DNS_IP,

            "subscription-autoconnect": "1",
            "subscription-autoconnect-type": "lowestdelay",
            "subscription-ping-onopen-enabled": "1",
            "ping-type": "proxy",
            # При selective — check url должен быть заблокированным,
            # чтобы тест действительно шёл через VPN.
            # При smart — через cloudflare, он в VPN-outbound тоже.
            "check-url-via-proxy": (
                "https://www.youtube.com/generate_204"
                if routing_mode == "selective"
                else "https://cp.cloudflare.com/generate_204"
            ),

            "routing": routing_link,

            # Диагностика — удобно видеть в логах/отладке
            "x-routing-mode": routing_mode,

            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "*",
            "Content-Type": "text/plain; charset=utf-8",
        })

        lines = _prepend_happ_settings(
            user_configs,
            profile_title=f"VPN 💘 {user.name}",
        )

        return Response(
            content="\n".join(lines),
            media_type="text/plain; charset=utf-8",
            headers=headers,
        )

    except HTTPException:
        raise
    except Exception as e:
        print(f"Error in /happ/{{token}} endpoint: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


# ============================================================
# Отдельные endpoint'ы для каждого режима (опционально)
# ============================================================
# Можно добавить для удобства, если хочешь явные URL-ы:

@router.get("/happ/{token}/smart")
async def happ_smart(
    token: str,
    db: AsyncSession = Depends(get_db),
):
    """Явно smart-режим (умный)."""
    return await happ_plain_subscription(
        token=token,
        mode_override="smart",
        db=db,
    )


@router.get("/happ/{token}/selective")
async def happ_selective(
    token: str,
    db: AsyncSession = Depends(get_db),
):
    """Явно selective-режим (выборочный)."""
    return await happ_plain_subscription(
        token=token,
        mode_override="selective",
        db=db,
    )
