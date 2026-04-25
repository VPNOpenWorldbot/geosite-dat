#!/usr/bin/env python3
# ruff: noqa: W605
r"""
build_geosite.py — собирает свой geosite.dat для Xray/v2ray/sing-box.

Формат совместим с https://github.com/v2fly/domain-list-community
и читается любым Xray/v2ray, а значит и Happ.

Использование:
    # Простая сборка (берёт data/*.txt -> geosite.dat)
    python build_geosite.py

    # С кастомными путями
    python build_geosite.py --input data --output geosite.dat

    # Валидация существующего файла
    python build_geosite.py --verify geosite.dat

    # Показать содержимое файла
    python build_geosite.py --inspect geosite.dat

    # Фильтрация при сборке (убрать домены с регэкспом)
    python build_geosite.py --no-regex

Формат входных файлов data/*.txt:
    # Комментарий
    example.com                  # => суффикс-матчинг: example.com и *.example.com
    full:api.example.com         # => точное совпадение
    regex:.+\.example\.com       # => регулярка
    keyword:blocked              # => подстрочное вхождение
    include:other-category       # => инклуд другой категории

Категории именуются по имени файла (без .txt).
В роутинге потом используешь:  "geosite:имя-файла-в-нижнем-регистре"

Пример:  data/my-blocked.txt  ->  "geosite:my-blocked"
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


# ============================================================
# Protobuf constants (geosite.proto)
# ============================================================
#
# syntax = "proto3";
# package v2ray.core.app.router;
#
# message Domain {
#     enum Type {
#         Plain = 0;
#         Regex = 1;
#         Domain = 2;   // default: суффикс-матчинг
#         Full = 3;
#     }
#     Type type = 1;
#     string value = 2;
#     repeated Attribute attribute = 3;
# }
#
# message GeoSite {
#     string country_code = 1;
#     repeated Domain domain = 2;
# }
#
# message GeoSiteList {
#     repeated GeoSite entry = 1;
# }


class DomainType(IntEnum):
    PLAIN = 0    # keyword: (подстрока)
    REGEX = 1    # regex:
    DOMAIN = 2   # default: суффикс (example.com + *.example.com)
    FULL = 3     # full: (точное совпадение)


TYPE_NAMES = {
    DomainType.PLAIN: "keyword",
    DomainType.REGEX: "regex",
    DomainType.DOMAIN: "domain",
    DomainType.FULL: "full",
}


# ============================================================
# Protobuf wire encoding (без зависимостей от google.protobuf)
# ============================================================

def _varint(n: int) -> bytes:
    """Protobuf varint encoding."""
    if n < 0:
        raise ValueError("Cannot encode negative varint")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _tag(field_number: int, wire_type: int) -> bytes:
    """Protobuf field tag."""
    return _varint((field_number << 3) | wire_type)


def _encode_string_field(field_number: int, value: str) -> bytes:
    """Encode a string field (wire type 2)."""
    data = value.encode("utf-8")
    return _tag(field_number, 2) + _varint(len(data)) + data


def _encode_varint_field(field_number: int, value: int) -> bytes:
    """Encode a varint field (wire type 0)."""
    return _tag(field_number, 0) + _varint(value)


def _encode_message_field(field_number: int, payload: bytes) -> bytes:
    """Encode a nested message field (wire type 2)."""
    return _tag(field_number, 2) + _varint(len(payload)) + payload


def _encode_domain(domain_type: DomainType, value: str) -> bytes:
    """Encode Domain message."""
    inner = b""
    # type (field 1, varint) — пропускаем если Domain (2) это default? 
    # Нет, для proto3 enum с non-zero значением всегда пишется.
    inner += _encode_varint_field(1, int(domain_type))
    inner += _encode_string_field(2, value)
    return inner


def _encode_geosite(country_code: str, domains: List[Tuple[DomainType, str]]) -> bytes:
    """Encode GeoSite message."""
    inner = _encode_string_field(1, country_code)
    for dtype, value in domains:
        domain_bytes = _encode_domain(dtype, value)
        inner += _encode_message_field(2, domain_bytes)
    return inner


def _encode_geosite_list(geosites: List[Tuple[str, List[Tuple[DomainType, str]]]]) -> bytes:
    """Encode GeoSiteList message (root)."""
    out = b""
    for country_code, domains in geosites:
        geosite_bytes = _encode_geosite(country_code, domains)
        out += _encode_message_field(1, geosite_bytes)
    return out


# ============================================================
# Protobuf decoder (для --verify / --inspect)
# ============================================================

def _read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    """Read varint, return (value, new_pos)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("Unexpected end of varint")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift >= 64:
            raise ValueError("Varint too long")


def _read_tag(data: bytes, pos: int) -> Tuple[int, int, int]:
    """Read field tag, return (field_number, wire_type, new_pos)."""
    tag, pos = _read_varint(data, pos)
    return tag >> 3, tag & 0x07, pos


def _read_length_delimited(data: bytes, pos: int) -> Tuple[bytes, int]:
    """Read length-delimited field, return (payload, new_pos)."""
    length, pos = _read_varint(data, pos)
    end = pos + length
    if end > len(data):
        raise ValueError("Length-delimited overflows")
    return data[pos:end], end


def _decode_domain(payload: bytes) -> Tuple[int, str]:
    """Decode Domain message -> (type, value)."""
    dtype = 0
    value = ""
    pos = 0
    while pos < len(payload):
        field_num, wire_type, pos = _read_tag(payload, pos)
        if field_num == 1 and wire_type == 0:
            dtype, pos = _read_varint(payload, pos)
        elif field_num == 2 and wire_type == 2:
            raw, pos = _read_length_delimited(payload, pos)
            value = raw.decode("utf-8")
        elif field_num == 3 and wire_type == 2:
            # attribute — пропускаем
            _, pos = _read_length_delimited(payload, pos)
        else:
            # unknown — пропускаем по wire type
            pos = _skip_unknown(payload, pos, wire_type)
    return dtype, value


def _decode_geosite(payload: bytes) -> Tuple[str, List[Tuple[int, str]]]:
    """Decode GeoSite message -> (country_code, domains)."""
    cc = ""
    domains = []
    pos = 0
    while pos < len(payload):
        field_num, wire_type, pos = _read_tag(payload, pos)
        if field_num == 1 and wire_type == 2:
            raw, pos = _read_length_delimited(payload, pos)
            cc = raw.decode("utf-8")
        elif field_num == 2 and wire_type == 2:
            raw, pos = _read_length_delimited(payload, pos)
            domains.append(_decode_domain(raw))
        else:
            pos = _skip_unknown(payload, pos, wire_type)
    return cc, domains


def _skip_unknown(data: bytes, pos: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = _read_varint(data, pos)
    elif wire_type == 1:
        pos += 8
    elif wire_type == 2:
        _, pos = _read_length_delimited(data, pos)
    elif wire_type == 5:
        pos += 4
    else:
        raise ValueError(f"Unknown wire type: {wire_type}")
    return pos


def decode_geosite_list(data: bytes) -> List[Tuple[str, List[Tuple[int, str]]]]:
    """Decode root GeoSiteList message -> [(country_code, domains)]."""
    out = []
    pos = 0
    while pos < len(data):
        field_num, wire_type, pos = _read_tag(data, pos)
        if field_num == 1 and wire_type == 2:
            raw, pos = _read_length_delimited(data, pos)
            out.append(_decode_geosite(raw))
        else:
            pos = _skip_unknown(data, pos, wire_type)
    return out


# ============================================================
# Parsing input .txt files
# ============================================================

# Базовая валидация домена (не строгая RFC, но ловит мусор)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?!-)[a-z0-9\-]{1,63}(?<!-)"
    r"(?:\.(?!-)[a-z0-9\-]{1,63}(?<!-))*$",
    re.IGNORECASE,
)


@dataclass
class ParsedRule:
    dtype: DomainType
    value: str
    source_file: str = ""
    line_no: int = 0


@dataclass
class Category:
    name: str  # в верхнем регистре, например "RU-BLOCKED"
    rules: List[ParsedRule] = field(default_factory=list)
    includes: List[str] = field(default_factory=list)


def parse_rule_line(
    line: str,
    strict: bool = False,
) -> Optional[Tuple[str, str]]:
    """
    Разбирает строку в (prefix, value) или None.
    Возвращает сырой prefix (строчными буквами) и value.
    """
    # Убираем комментарии
    if "#" in line:
        line = line.split("#", 1)[0]
    line = line.strip()
    if not line:
        return None

    if ":" in line:
        prefix, _, value = line.partition(":")
        prefix = prefix.strip().lower()
        value = value.strip()
    else:
        prefix = "domain"
        value = line.strip()

    if not value:
        return None

    return prefix, value


def validate_domain(value: str, dtype: DomainType) -> Optional[str]:
    """
    Возвращает сообщение об ошибке или None если всё ок.
    """
    if dtype == DomainType.REGEX:
        try:
            re.compile(value)
        except re.error as e:
            return f"invalid regex: {e}"
        return None

    if dtype == DomainType.PLAIN:
        # keyword — произвольная подстрока, только проверяем что не пустая
        if len(value) < 2:
            return "keyword too short"
        return None

    # DOMAIN / FULL — должно быть валидное имя хоста
    if not DOMAIN_RE.match(value):
        return f"invalid domain: {value!r}"
    return None


def load_category(
    file_path: Path,
    strict: bool = False,
    no_regex: bool = False,
    verbose: bool = False,
) -> Category:
    """Загружает одну категорию из .txt файла."""
    name = file_path.stem.upper()
    cat = Category(name=name)

    seen: Set[Tuple[int, str]] = set()
    errors = 0

    with open(file_path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            parsed = parse_rule_line(raw_line, strict=strict)
            if not parsed:
                continue

            prefix, value = parsed

            if prefix == "include":
                cat.includes.append(value)
                continue

            # Map prefix to DomainType
            if prefix == "domain":
                dtype = DomainType.DOMAIN
            elif prefix == "full":
                dtype = DomainType.FULL
            elif prefix == "regex":
                if no_regex:
                    continue
                dtype = DomainType.REGEX
            elif prefix == "keyword":
                dtype = DomainType.PLAIN
            else:
                if strict:
                    print(
                        f"  WARN {file_path.name}:{line_no}: "
                        f"unknown prefix {prefix!r}, treating as domain",
                        file=sys.stderr,
                    )
                dtype = DomainType.DOMAIN
                value = f"{prefix}:{value}"  # восстановить исходное

            # Валидация
            err = validate_domain(value, dtype)
            if err:
                if strict:
                    print(
                        f"  ERROR {file_path.name}:{line_no}: {err}",
                        file=sys.stderr,
                    )
                    errors += 1
                    continue
                if verbose:
                    print(
                        f"  SKIP  {file_path.name}:{line_no}: {err}",
                        file=sys.stderr,
                    )
                continue

            # Дедупликация
            key = (int(dtype), value.lower())
            if key in seen:
                continue
            seen.add(key)

            cat.rules.append(
                ParsedRule(
                    dtype=dtype,
                    value=value,
                    source_file=file_path.name,
                    line_no=line_no,
                )
            )

    if strict and errors > 0:
        raise SystemExit(f"{errors} errors in {file_path.name}, aborting")

    return cat


def load_all_categories(
    input_dir: Path,
    strict: bool = False,
    no_regex: bool = False,
    verbose: bool = False,
) -> Dict[str, Category]:
    """Загружает все .txt файлы из input_dir."""
    categories: Dict[str, Category] = {}

    files = sorted(input_dir.glob("*.txt"))
    if not files:
        raise SystemExit(f"No .txt files found in {input_dir}")

    for txt_file in files:
        cat = load_category(
            txt_file,
            strict=strict,
            no_regex=no_regex,
            verbose=verbose,
        )
        categories[cat.name] = cat

    # Резолвим include'ы (одноуровневые; не поддерживаем циклы)
    for cat in categories.values():
        resolved_rules = list(cat.rules)
        seen_in_cat: Set[Tuple[int, str]] = {
            (int(r.dtype), r.value.lower()) for r in cat.rules
        }

        for inc_name in cat.includes:
            inc_upper = inc_name.upper()
            if inc_upper not in categories:
                if strict:
                    raise SystemExit(
                        f"Category {cat.name!r} includes {inc_name!r}, "
                        f"but no such category found"
                    )
                print(
                    f"  WARN: {cat.name} includes {inc_name!r} (not found)",
                    file=sys.stderr,
                )
                continue

            for r in categories[inc_upper].rules:
                key = (int(r.dtype), r.value.lower())
                if key in seen_in_cat:
                    continue
                seen_in_cat.add(key)
                resolved_rules.append(r)

        cat.rules = resolved_rules

    return categories


# ============================================================
# Build
# ============================================================

def build_dat(
    categories: Dict[str, Category],
    output_path: Path,
    verbose: bool = False,
) -> None:
    # Сортируем категории по имени для детерминированного вывода
    items: List[Tuple[str, List[Tuple[DomainType, str]]]] = []
    for name in sorted(categories.keys()):
        cat = categories[name]
        # Сортируем правила: сначала по типу, потом по значению
        sorted_rules = sorted(
            cat.rules,
            key=lambda r: (int(r.dtype), r.value.lower()),
        )
        domains = [(r.dtype, r.value) for r in sorted_rules]
        items.append((name, domains))

        if verbose:
            print(f"  {name}: {len(domains)} rules")

    data = _encode_geosite_list(items)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(data)


# ============================================================
# Verify / Inspect
# ============================================================

def verify_dat(path: Path) -> bool:
    """Читает файл и проверяет что он декодируется корректно."""
    try:
        with open(path, "rb") as f:
            data = f.read()
        decoded = decode_geosite_list(data)
    except Exception as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return False

    total_domains = sum(len(domains) for _, domains in decoded)
    print(f"OK: {len(decoded)} categories, {total_domains} total domains")
    return True


def inspect_dat(path: Path, category: Optional[str] = None, limit: int = 50) -> None:
    with open(path, "rb") as f:
        data = f.read()
    decoded = decode_geosite_list(data)

    print(f"File: {path}")
    print(f"Size: {len(data)} bytes ({len(data) / 1024:.1f} KB)")
    print(f"Categories: {len(decoded)}")
    print()

    if category:
        category = category.upper()
        found = None
        for cc, domains in decoded:
            if cc == category:
                found = (cc, domains)
                break
        if not found:
            print(f"Category {category!r} not found")
            print("Available:", ", ".join(sorted(cc for cc, _ in decoded)))
            return

        cc, domains = found
        print(f"=== {cc} ({len(domains)} rules) ===")
        type_counts: Dict[int, int] = {}
        for dtype, _ in domains:
            type_counts[dtype] = type_counts.get(dtype, 0) + 1
        for dt, count in sorted(type_counts.items()):
            name = TYPE_NAMES.get(DomainType(dt), f"unknown({dt})")
            print(f"  {name}: {count}")
        print()

        shown = domains[:limit]
        for dtype, value in shown:
            prefix = TYPE_NAMES.get(DomainType(dtype), str(dtype))
            print(f"  {prefix}:{value}")
        if len(domains) > limit:
            print(f"  ... and {len(domains) - limit} more")
    else:
        for cc, domains in sorted(decoded, key=lambda x: x[0]):
            print(f"  {cc}: {len(domains)} rules")


# ============================================================
# CLI
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build custom geosite.dat from text lists",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-i", "--input",
        type=Path,
        default=Path("data"),
        help="Directory with .txt category files (default: data/)",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("geosite.dat"),
        help="Output geosite.dat path (default: geosite.dat)",
    )
    parser.add_argument(
        "--no-regex",
        action="store_true",
        help="Skip regex: rules (smaller & faster matching)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail on any validation error",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose output",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        metavar="FILE",
        help="Verify an existing .dat file",
    )
    parser.add_argument(
        "--inspect",
        type=Path,
        metavar="FILE",
        help="Show contents of a .dat file",
    )
    parser.add_argument(
        "--category",
        type=str,
        help="With --inspect: show only this category",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="With --inspect: limit domains shown per category",
    )

    args = parser.parse_args()

    # Verify mode
    if args.verify:
        return 0 if verify_dat(args.verify) else 1

    # Inspect mode
    if args.inspect:
        inspect_dat(args.inspect, args.category, args.limit)
        return 0

    # Build mode
    input_dir = args.input
    if not input_dir.is_dir():
        print(f"ERROR: Input directory not found: {input_dir}", file=sys.stderr)
        return 1

    print(f"Loading categories from {input_dir}/ ...")
    categories = load_all_categories(
        input_dir,
        strict=args.strict,
        no_regex=args.no_regex,
        verbose=args.verbose,
    )

    total = sum(len(c.rules) for c in categories.values())
    print(f"Loaded {len(categories)} categories, {total} unique rules")

    build_dat(categories, args.output, verbose=args.verbose)

    size = args.output.stat().st_size
    print(f"Built {args.output} ({size} bytes, {size / 1024:.1f} KB)")

    # Auto-verify after build
    if not verify_dat(args.output):
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
