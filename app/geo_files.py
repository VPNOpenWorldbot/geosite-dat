"""
geo_files.py — FastAPI router для отдачи geosite.dat / geoip.dat.

Подключение в main:
    from app.routes.geo_files import router as geo_router
    app.include_router(geo_router, prefix="/geo")

Файлы должны лежать на диске, например:
    /srv/openworld/geo/geosite.dat
    /srv/openworld/geo/geoip.dat

Пути задаются через переменные окружения или константы ниже.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import FileResponse


# ============================================================
# Config
# ============================================================

# Пути к файлам — можно переопределить через env
GEO_DIR = Path(os.environ.get("GEO_DIR", "/srv/openworld/geo"))
GEOSITE_PATH = GEO_DIR / "geosite.dat"
GEOIP_PATH = GEO_DIR / "geoip.dat"

# Время кеша в секундах (сутки)
CACHE_MAX_AGE = 24 * 60 * 60

# Лог (опционально)
DEBUG = os.environ.get("GEO_DEBUG", "").lower() in ("1", "true", "yes")


router = APIRouter(tags=["geo"])


# ============================================================
# Helpers — ETag + Last-Modified из файла
# ============================================================

def _file_stat(path: Path) -> tuple[int, float]:
    """Возвращает (size, mtime) или бросает 404."""
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"Geo file not found")
    st = path.stat()
    return st.st_size, st.st_mtime


def _compute_etag(path: Path) -> str:
    """
    ETag на основе размера + mtime (быстро, без чтения файла).
    Формат: W/"<hex>" — weak ETag (достаточно для нашего случая).
    """
    size, mtime = _file_stat(path)
    raw = f"{size}-{int(mtime * 1e6)}".encode()
    digest = hashlib.md5(raw).hexdigest()[:16]
    return f'W/"{digest}"'


def _compute_strong_etag(path: Path) -> str:
    """
    Strong ETag — sha256 полного файла. Медленнее на первом запросе,
    но можно кешировать.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return f'"{h.hexdigest()[:32]}"'


def _last_modified_header(path: Path) -> str:
    _, mtime = _file_stat(path)
    dt = datetime.fromtimestamp(mtime, tz=timezone.utc)
    return format_datetime(dt, usegmt=True)


def _not_modified(request: Request, etag: str, last_modified: str) -> bool:
    """
    Проверяет If-None-Match / If-Modified-Since.
    """
    # If-None-Match имеет приоритет над If-Modified-Since (RFC 7232).
    if_none_match = request.headers.get("if-none-match")
    if if_none_match:
        # Сравниваем strong / weak по значению после W/
        incoming = [
            t.strip().lstrip("W/").strip('"')
            for t in if_none_match.split(",")
        ]
        our_bare = etag.lstrip("W/").strip('"')
        if our_bare in incoming or "*" in incoming:
            return True

    if_modified = request.headers.get("if-modified-since")
    if if_modified:
        try:
            client_dt = parsedate_to_datetime(if_modified)
            server_dt = parsedate_to_datetime(last_modified)
            if client_dt and server_dt and client_dt >= server_dt:
                return True
        except (TypeError, ValueError):
            pass

    return False


# ============================================================
# Общий хэндлер для .dat файлов
# ============================================================

def _serve_dat(
    path: Path,
    request: Request,
    filename: str,
) -> Response:
    """
    Отдаёт .dat файл с правильными headers:
      - ETag + Last-Modified
      - Cache-Control: public, max-age=86400
      - Content-Type: application/octet-stream
      - 304 Not Modified если клиент показал валидный ETag/If-Modified-Since
      - Поддержка Range (через FileResponse автоматически)
    """
    etag = _compute_etag(path)
    last_modified = _last_modified_header(path)

    headers = {
        "ETag": etag,
        "Last-Modified": last_modified,
        "Cache-Control": f"public, max-age={CACHE_MAX_AGE}",
        "X-Content-Type-Options": "nosniff",
    }

    if _not_modified(request, etag, last_modified):
        return Response(status_code=304, headers=headers)

    # FileResponse стримит файл чанками, поддерживает Range.
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=filename,
        headers=headers,
    )


# ============================================================
# Endpoints
# ============================================================

@router.get("/geosite.dat")
async def serve_geosite(request: Request):
    """Отдача geosite.dat."""
    return _serve_dat(GEOSITE_PATH, request, "geosite.dat")


@router.get("/geoip.dat")
async def serve_geoip(request: Request):
    """Отдача geoip.dat."""
    return _serve_dat(GEOIP_PATH, request, "geoip.dat")


@router.get("/geosite.dat.sha256")
async def serve_geosite_sha256():
    """SHA256-хэш geosite.dat — полезно для проверки целостности."""
    if not GEOSITE_PATH.is_file():
        raise HTTPException(status_code=404, detail="geosite.dat not found")
    h = hashlib.sha256()
    with open(GEOSITE_PATH, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return Response(
        content=f"{h.hexdigest()}  geosite.dat\n",
        media_type="text/plain",
        headers={
            "Cache-Control": f"public, max-age={CACHE_MAX_AGE}",
        },
    )


@router.get("/geoip.dat.sha256")
async def serve_geoip_sha256():
    """SHA256-хэш geoip.dat."""
    if not GEOIP_PATH.is_file():
        raise HTTPException(status_code=404, detail="geoip.dat not found")
    h = hashlib.sha256()
    with open(GEOIP_PATH, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return Response(
        content=f"{h.hexdigest()}  geoip.dat\n",
        media_type="text/plain",
        headers={
            "Cache-Control": f"public, max-age={CACHE_MAX_AGE}",
        },
    )


@router.get("/info")
async def geo_info():
    """
    Диагностический endpoint — размеры, mtime, sha256 превью.
    """
    def info_for(path: Path) -> dict:
        if not path.is_file():
            return {"exists": False, "path": str(path)}
        st = path.stat()
        return {
            "exists": True,
            "path": str(path),
            "size": st.st_size,
            "size_kb": round(st.st_size / 1024, 1),
            "mtime": datetime.fromtimestamp(
                st.st_mtime, tz=timezone.utc
            ).isoformat(),
            "etag": _compute_etag(path),
        }

    return {
        "geosite": info_for(GEOSITE_PATH),
        "geoip": info_for(GEOIP_PATH),
        "cache_max_age_s": CACHE_MAX_AGE,
    }
