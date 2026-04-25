#!/usr/bin/env python3
"""
update_and_deploy.py — полный цикл обновления geo-файлов.

Что делает:
  1. Подтягивает свежие списки из runetfreedom (если --sync).
  2. Собирает geosite.dat и geoip.dat.
  3. Сравнивает с предыдущей версией (по sha256).
  4. Если есть изменения — копирует в target директорию,
     откуда FastAPI отдаёт файлы.
  5. Опционально: делает curl к /geo/info для проверки.

Запуск:
    # Вручную
    python update_and_deploy.py

    # С обновлением источников
    python update_and_deploy.py --sync

    # Только проверка без деплоя
    python update_and_deploy.py --dry-run

    # Cron (через /etc/cron.d/geosite-update):
    # Раз в неделю, в воскресенье в 4:00 утра
    # 0 4 * * 0 openworld /opt/openworld/venv/bin/python \
    #   /opt/openworld/scripts/update_and_deploy.py --sync >> \
    #   /var/log/openworld/geo-update.log 2>&1
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional


# ============================================================
# Config
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name == "scripts" else SCRIPT_DIR

DATA_DIR = PROJECT_ROOT / "data"
DATA_IP_DIR = PROJECT_ROOT / "data_ip"

BUILD_GEOSITE = PROJECT_ROOT / "build_geosite.py"
BUILD_GEOIP = PROJECT_ROOT / "build_geoip.py"
SYNC_RUNET = PROJECT_ROOT / "sync_runetfreedom.py"

# Куда деплоим (то откуда FastAPI отдаёт)
DEPLOY_DIR = Path("/srv/openworld/geo")

# Локальные сгенерированные файлы
LOCAL_GEOSITE = PROJECT_ROOT / "geosite.dat"
LOCAL_GEOIP = PROJECT_ROOT / "geoip.dat"


# ============================================================
# Helpers
# ============================================================

def sha256_file(path: Path) -> str:
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list, cwd: Optional[Path] = None, check: bool = True) -> int:
    """Запуск команды с логгированием."""
    print(f"  $ {' '.join(str(c) for c in cmd)}")
    result = subprocess.run(cmd, cwd=cwd or PROJECT_ROOT)
    if check and result.returncode != 0:
        raise SystemExit(
            f"Command failed with code {result.returncode}: {cmd}"
        )
    return result.returncode


def log(msg: str, level: str = "INFO") -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {level}: {msg}")


# ============================================================
# Steps
# ============================================================

def step_sync_sources(verbose: bool = False) -> None:
    log("Syncing domain lists from runetfreedom...")
    cmd = [
        sys.executable,
        str(SYNC_RUNET),
        "--output", str(DATA_DIR),
        "--filter-mirrors",
    ]
    if verbose:
        cmd.append("--verbose")
    run(cmd)


def step_build_geosite(verbose: bool = False) -> bool:
    """Собирает geosite.dat. Возвращает True если файл изменился."""
    log("Building geosite.dat...")

    old_hash = sha256_file(LOCAL_GEOSITE)

    cmd = [
        sys.executable,
        str(BUILD_GEOSITE),
        "--input", str(DATA_DIR),
        "--output", str(LOCAL_GEOSITE),
    ]
    if verbose:
        cmd.append("--verbose")
    run(cmd)

    new_hash = sha256_file(LOCAL_GEOSITE)
    changed = old_hash != new_hash
    log(
        f"geosite.dat: {LOCAL_GEOSITE.stat().st_size / 1024:.1f} KB, "
        f"{'CHANGED' if changed else 'unchanged'}"
    )
    return changed


def step_build_geoip(verbose: bool = False) -> bool:
    log("Building geoip.dat...")

    old_hash = sha256_file(LOCAL_GEOIP)

    cmd = [
        sys.executable,
        str(BUILD_GEOIP),
        "--input", str(DATA_IP_DIR),
        "--output", str(LOCAL_GEOIP),
    ]
    if verbose:
        cmd.append("--verbose")
    run(cmd)

    new_hash = sha256_file(LOCAL_GEOIP)
    changed = old_hash != new_hash
    log(
        f"geoip.dat: {LOCAL_GEOIP.stat().st_size / 1024:.1f} KB, "
        f"{'CHANGED' if changed else 'unchanged'}"
    )
    return changed


def step_deploy(dry_run: bool = False) -> None:
    log(f"Deploying to {DEPLOY_DIR}...")

    if not DEPLOY_DIR.exists():
        if dry_run:
            log(f"Would create {DEPLOY_DIR}", "DRY")
        else:
            DEPLOY_DIR.mkdir(parents=True, exist_ok=True)

    for src in (LOCAL_GEOSITE, LOCAL_GEOIP):
        if not src.is_file():
            log(f"  missing: {src}", "WARN")
            continue

        dst = DEPLOY_DIR / src.name

        src_hash = sha256_file(src)
        dst_hash = sha256_file(dst)

        if src_hash == dst_hash:
            log(f"  {src.name}: identical, skipping")
            continue

        if dry_run:
            log(f"  would copy {src} -> {dst}", "DRY")
            continue

        # Атомарный replace: копируем в .tmp -> rename
        tmp = dst.with_suffix(dst.suffix + ".tmp")
        shutil.copy2(src, tmp)
        tmp.replace(dst)
        log(f"  deployed {src.name} ({src.stat().st_size / 1024:.1f} KB)")


def step_health_check(base_url: str = "http://127.0.0.1:8000") -> None:
    """Опционально — проверяем что FastAPI отдаёт новый файл."""
    try:
        import urllib.request
        url = f"{base_url}/geo/info"
        log(f"Health check: {url}")

        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=10) as resp:
            import json
            data = json.loads(resp.read())
            for key in ("geosite", "geoip"):
                info = data.get(key, {})
                if info.get("exists"):
                    log(
                        f"  {key}: {info.get('size_kb')} KB, "
                        f"mtime={info.get('mtime')}"
                    )
                else:
                    log(f"  {key}: NOT FOUND", "WARN")
    except Exception as e:
        log(f"Health check failed: {e}", "WARN")


# ============================================================
# Main
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(description="Update geo files end-to-end")
    parser.add_argument(
        "--sync",
        action="store_true",
        help="Sync domain lists from runetfreedom first",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Don't actually deploy, just print what would happen",
    )
    parser.add_argument(
        "--health-check",
        default=None,
        help="Base URL to check after deploy (e.g. http://127.0.0.1:8000)",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument(
        "--skip-geoip",
        action="store_true",
        help="Don't build geoip.dat (if you use external one)",
    )

    args = parser.parse_args()

    log("=== Geo update started ===")
    log(f"Project root: {PROJECT_ROOT}")
    log(f"Deploy dir: {DEPLOY_DIR}")

    try:
        if args.sync:
            step_sync_sources(verbose=args.verbose)

        site_changed = step_build_geosite(verbose=args.verbose)

        ip_changed = False
        if not args.skip_geoip:
            ip_changed = step_build_geoip(verbose=args.verbose)

        if not (site_changed or ip_changed):
            log("No changes detected, nothing to deploy")
            return 0

        step_deploy(dry_run=args.dry_run)

        if args.health_check and not args.dry_run:
            step_health_check(args.health_check)

        log("=== Geo update complete ===")
        return 0

    except SystemExit:
        raise
    except Exception as e:
        log(f"FAILED: {e}", "ERROR")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
