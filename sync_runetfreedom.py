#!/usr/bin/env python3
"""
sync_runetfreedom.py — скачивает категории доменов из внешних
источников и сохраняет их в локальные .txt файлы.

Источники:
  1. runetfreedom/russia-v2ray-rules-dat — готовый geosite.dat (~64 МБ),
     из него извлекается категория RU-BLOCKED (~75K доменов).
  2. community.antifilter.download — курированный список (~500 доменов).

Потом build_geosite.py соберёт из них свой geosite.dat.

Использование:
    # Синхронизировать всё (по умолчанию)
    python sync_runetfreedom.py

    # С кастомным target-каталогом
    python sync_runetfreedom.py --output data

    # Выбрать конкретные категории
    python sync_runetfreedom.py --categories ru-blocked-extended

    # Применить фильтры (убрать мусор)
    python sync_runetfreedom.py --filter-mirrors
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import List, Optional, Set
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


# ============================================================
# Ист��чники
# ============================================================
#
# runetfreedom/russia-v2ray-rules-dat — готовый geosite.dat, обновляется
#   каждые 6 часов. Содержит категорию RU-BLOCKED (~75K доменов) —
#   курированный refilter-список реально заблокированных сервисов.
#
# community.antifilter.download — курированный список (~500 доменов),
#   голосование в Telegram: https://t.me/+zbvV3elo99gzNzhi

RUNETFREEDOM_DAT_URL = (
    "https://github.com/runetfreedom/russia-v2ray-rules-dat"
    "/releases/latest/download/geosite.dat"
)

# Категория внутри .dat файла, которую извлекаем
RUNETFREEDOM_CATEGORY = "RU-BLOCKED"

# Текстовые источники (опционально)
DEFAULT_TEXT_SOURCES = {
    "ru-blocked-community": "https://community.antifilter.download/list/domains.lst",
}

# Всё, что синхронизируется по умолчанию:
# "output-name": ("type", "param")
#   type="dat"  → скачать .dat, извлечь категорию
#   type="text" → скачать текстовый список
DEFAULT_SOURCES = {
    "ru-blocked-extended": ("dat", RUNETFREEDOM_DAT_URL, RUNETFREEDOM_CATEGORY),
    "ru-blocked-community": ("text", DEFAULT_TEXT_SOURCES["ru-blocked-community"]),
}


# Фильтры — убирают мусор из входного списка
# Pattern → причина (для verbose-лога)
MIRROR_PATTERNS = [
    (re.compile(r"mirror", re.IGNORECASE), "contains 'mirror'"),
    (re.compile(r"-proxy\d*\."), "contains '-proxy'"),
    (re.compile(r"^\d{1,3}\.", re.IGNORECASE), "starts with digits (IP?)"),
    (re.compile(r"xn--"), "punycode IDN"),  # опционально, можно оставить
]

NON_DOMAIN_PATTERNS = [
    re.compile(r"[^\w\-.]"),  # только буквы/цифры/- /.
]


# ============================================================
# HTTP helpers
# ============================================================

def fetch_url(url: str, timeout: int = 30) -> str:
    """Скачивает URL, возвращает текст. Бросает исключение при ошибке."""
    req = Request(
        url,
        headers={
            "User-Agent": "geosite-builder/1.0 (https://github.com)",
            "Accept": "text/plain, */*",
        },
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except HTTPError as e:
        raise RuntimeError(f"HTTP {e.code} for {url}: {e.reason}") from e
    except URLError as e:
        raise RuntimeError(f"Network error for {url}: {e.reason}") from e

    return raw.decode("utf-8", errors="replace")


def fetch_bytes(url: str, timeout: int = 120) -> bytes:
    """Скачивает URL, возвращает сырые байты."""
    req = Request(
        url,
        headers={"User-Agent": "geosite-builder/1.0 (https://github.com)"},
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except HTTPError as e:
        raise RuntimeError(f"HTTP {e.code} for {url}: {e.reason}") from e
    except URLError as e:
        raise RuntimeError(f"Network error for {url}: {e.reason}") from e


# ============================================================
# Декодирование protobuf geosite.dat
# ============================================================
# Минимальный декодер — извлекает (category_name, domains) без
# зависимости от build_geosite.py.

# Domain.Type: 0=Plain(keyword), 1=Regex, 2=Domain(suffix), 3=Full
_DTYPE_PREFIX = {0: "keyword:", 1: "regex:", 2: "", 3: "full:"}


def _read_varint(data: bytes, pos: int) -> tuple:
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            return result, pos


def _read_ld(data: bytes, pos: int) -> tuple:
    """Read length-delimited field, return (payload_bytes, new_pos)."""
    length, pos = _read_varint(data, pos)
    return data[pos:pos + length], pos + length


def _skip(data: bytes, pos: int, wt: int) -> int:
    if wt == 0:
        _, pos = _read_varint(data, pos)
    elif wt == 1:
        pos += 8
    elif wt == 2:
        _, pos = _read_ld(data, pos)
    elif wt == 5:
        pos += 4
    return pos


def _decode_domain_to_str(payload: bytes) -> str:
    """Domain message → строка вида 'example.com' или 'full:x.y' или 'regex:...'."""
    dtype = 2  # default = Domain (suffix)
    value = ""
    pos = 0
    while pos < len(payload):
        tag = payload[pos]; pos += 1
        fn = tag >> 3; wt = tag & 7
        if fn == 1 and wt == 0:
            dtype, pos = _read_varint(payload, pos)
        elif fn == 2 and wt == 2:
            raw, pos = _read_ld(payload, pos)
            value = raw.decode("utf-8", errors="replace")
        else:
            pos = _skip(payload, pos, wt)
    prefix = _DTYPE_PREFIX.get(dtype, "")
    return f"{prefix}{value}"


def extract_category_from_dat(
    data: bytes, target_category: str,
) -> List[str]:
    """Извлекает домены одной категории из geosite.dat."""
    target_upper = target_category.upper()
    pos = 0
    while pos < len(data):
        tag = data[pos]; pos += 1
        fn = tag >> 3; wt = tag & 7
        if fn == 1 and wt == 2:
            entry_payload, pos = _read_ld(data, pos)
            # Парсим GeoSite: field 1 = country_code, field 2 = domain
            epos = 0
            code = ""
            domains: List[str] = []
            while epos < len(entry_payload):
                etag = entry_payload[epos]; epos += 1
                efn = etag >> 3; ewt = etag & 7
                if efn == 1 and ewt == 2:
                    raw, epos = _read_ld(entry_payload, epos)
                    code = raw.decode("utf-8")
                elif efn == 2 and ewt == 2:
                    raw, epos = _read_ld(entry_payload, epos)
                    domains.append(_decode_domain_to_str(raw))
                else:
                    epos = _skip(entry_payload, epos, ewt)
            if code.upper() == target_upper:
                return domains
        else:
            pos = _skip(data, pos, wt)
    return []


# ============================================================
# Фильтрация доменов
# ============================================================

def is_valid_domain(line: str) -> bool:
    """Простая проверка что строка похожа на домен."""
    if not line:
        return False
    if len(line) > 253:
        return False
    if "." not in line:
        return False
    if any(p.search(line) for p in NON_DOMAIN_PATTERNS):
        return False
    return True


def should_skip_mirror(line: str) -> Optional[str]:
    """Вернуть причину пропуска или None."""
    for pattern, reason in MIRROR_PATTERNS:
        if pattern.search(line):
            return reason
    return None


# ============================================================
# Парсинг/нормализация сырого списка
# ============================================================

def parse_raw_list(
    raw_text: str,
    filter_mirrors: bool = False,
    verbose: bool = False,
) -> List[str]:
    """
    Парсит сырой список (по одному домену на строку) и возвращает
    отсортированный список уникальных доменов.
    """
    seen: Set[str] = set()
    result: List[str] = []
    skipped = 0
    skipped_reasons = {}

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()

        if not line:
            continue
        if line.startswith("#"):
            continue
        if line.startswith("!"):  # adblock-style комментарии
            continue

        # Убираем префиксы типа "0.0.0.0 " или "127.0.0.1 "
        if line.startswith("0.0.0.0 ") or line.startswith("127.0.0.1 "):
            line = line.split()[-1].strip()

        # Убираем протокол
        if "://" in line:
            line = line.split("://", 1)[1]

        # Убираем путь и порт
        for sep in ("/", ":", "?", "#"):
            if sep in line:
                line = line.split(sep, 1)[0]

        line = line.lower().strip(". ")

        if not is_valid_domain(line):
            skipped += 1
            if verbose:
                reason = "invalid domain format"
                skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1
            continue

        if filter_mirrors:
            reason = should_skip_mirror(line)
            if reason:
                skipped += 1
                if verbose:
                    skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1
                continue

        if line in seen:
            continue
        seen.add(line)
        result.append(line)

    result.sort()

    if verbose:
        print(f"    parsed: {len(result)} unique, {skipped} skipped")
        for reason, count in sorted(
            skipped_reasons.items(), key=lambda x: -x[1]
        )[:5]:
            print(f"      - {reason}: {count}")

    return result


# ============================================================
# Обработка / сохранение
# ============================================================

def save_category(
    domains: List[str],
    target: Path,
    category: str,
    header_url: str,
    include_ref: Optional[str] = None,
) -> None:
    """Сохраняет список доменов в .txt файл для build_geosite.py."""
    lines = [
        f"# {target.name}",
        f"# Автосгенерировано из: {header_url}",
        f"# Категория: geosite:{category}",
        "#",
    ]

    if include_ref:
        lines.append(f"# Use 'include:{include_ref}' in other lists to reuse.")
        lines.append("")

    lines.append("")
    lines.extend(domains)
    lines.append("")

    target.write_text("\n".join(lines), encoding="utf-8")


def sync_text_source(
    category_name: str,
    url: str,
    output_dir: Path,
    filter_mirrors: bool = False,
    verbose: bool = False,
) -> int:
    """Синхронизирует текстовый список. Возвращает число доменов."""
    print(f"  [{category_name}] fetching {url}")
    try:
        raw = fetch_url(url)
    except RuntimeError as e:
        print(f"    ERROR: {e}", file=sys.stderr)
        return 0

    domains = parse_raw_list(
        raw,
        filter_mirrors=filter_mirrors,
        verbose=verbose,
    )

    if not domains:
        print(f"    WARN: no domains in {category_name}", file=sys.stderr)
        return 0

    output_file = output_dir / f"{category_name}.txt"
    save_category(
        domains,
        output_file,
        category_name,
        url,
    )

    size = output_file.stat().st_size
    print(
        f"    saved {output_file.name}: "
        f"{len(domains)} domains, {size / 1024:.1f} KB"
    )
    return len(domains)


def sync_dat_source(
    category_name: str,
    dat_url: str,
    dat_category: str,
    output_dir: Path,
    verbose: bool = False,
) -> int:
    """Скачивает geosite.dat, извлекает категорию, сохраняет как .txt."""
    print(f"  [{category_name}] downloading {dat_url}")
    try:
        dat_bytes = fetch_bytes(dat_url)
    except RuntimeError as e:
        print(f"    ERROR: {e}", file=sys.stderr)
        return 0

    print(f"    downloaded {len(dat_bytes) / 1024 / 1024:.1f} MB, "
          f"extracting category {dat_category}...")

    domains = extract_category_from_dat(dat_bytes, dat_category)
    if not domains:
        print(f"    WARN: category {dat_category!r} not found", file=sys.stderr)
        return 0

    if verbose:
        print(f"    extracted: {len(domains)} rules")

    # Сортируем для стабильного вывода
    domains.sort()

    output_file = output_dir / f"{category_name}.txt"
    save_category(
        domains,
        output_file,
        category_name,
        f"{dat_url} -> {dat_category}",
    )

    size = output_file.stat().st_size
    print(
        f"    saved {output_file.name}: "
        f"{len(domains)} rules, {size / 1024:.1f} KB"
    )
    return len(domains)


# ============================================================
# CLI
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync domain lists from runetfreedom / v2fly / etc",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("data"),
        help="Output directory (default: data/)",
    )
    parser.add_argument(
        "-c", "--categories",
        nargs="*",
        help="Specific categories to sync (default: all from DEFAULT_SOURCES)",
    )
    parser.add_argument(
        "--url",
        help="Custom URL to sync as a single category",
    )
    parser.add_argument(
        "--name",
        help="Name for the custom URL category (required with --url)",
    )
    parser.add_argument(
        "--filter-mirrors",
        action="store_true",
        help="Filter out mirror-like domains (contains 'mirror', '-proxy', etc.)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
    )

    args = parser.parse_args()

    output_dir = args.output
    output_dir.mkdir(parents=True, exist_ok=True)

    sources = {}

    if args.url:
        if not args.name:
            print("ERROR: --name is required with --url", file=sys.stderr)
            return 1
        sources[args.name] = ("text", args.url)
    elif args.categories:
        for cat in args.categories:
            if cat in DEFAULT_SOURCES:
                sources[cat] = DEFAULT_SOURCES[cat]
            else:
                print(f"WARN: unknown category {cat!r}", file=sys.stderr)
    else:
        sources = dict(DEFAULT_SOURCES)

    if not sources:
        print("No sources to sync", file=sys.stderr)
        return 1

    print(f"Syncing {len(sources)} categories to {output_dir}/...")
    total_domains = 0
    for cat_name, spec in sources.items():
        if spec[0] == "dat":
            _, dat_url, dat_category = spec
            total_domains += sync_dat_source(
                cat_name,
                dat_url,
                dat_category,
                output_dir,
                verbose=args.verbose,
            )
        else:
            _, url = spec
            total_domains += sync_text_source(
                cat_name,
                url,
                output_dir,
                filter_mirrors=args.filter_mirrors,
                verbose=args.verbose,
            )

    print(f"\nDone. Total domains synced: {total_domains}")
    print(f"Next: run `python build_geosite.py` to build geosite.dat")

    return 0


if __name__ == "__main__":
    sys.exit(main())
