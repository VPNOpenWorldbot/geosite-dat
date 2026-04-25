#!/usr/bin/env python3
"""
build_geoip.py — собирает свой geoip.dat для Xray/v2ray.

Формат:
    syntax = "proto3";
    package v2ray.core.app.router;

    message CIDR {
        bytes ip = 1;      // raw 4 bytes (IPv4) or 16 bytes (IPv6)
        uint32 prefix = 2;
    }

    message GeoIP {
        string country_code = 1;
        repeated CIDR cidr = 2;
        bool reverse_match = 3;
    }

    message GeoIPList {
        repeated GeoIP entry = 1;
    }

Использование:
    # Автоматический сбор — тянет RIR stats для RU + privates
    python build_geoip.py --auto

    # Из своих .txt файлов (по одному CIDR на строку)
    python build_geoip.py

    # Inspect
    python build_geoip.py --inspect geoip.dat

Формат входных файлов data_ip/*.txt:
    # комментарий
    192.168.0.0/16
    10.0.0.0/8
    2001:db8::/32
    # одиночные адреса — /32 и /128 автоматически
    8.8.8.8
    2001:4860:4860::8888
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from enum import IntEnum
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.error import URLError
from urllib.request import Request, urlopen


# ============================================================
# RIR data sources
# ============================================================

RIR_SOURCES = {
    "ru": [
        # RIPE — содержит RU (ЕС + Россия)
        "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
    ],
}


# ============================================================
# Protobuf wire encoding (без зависимостей)
# ============================================================

def _varint(n: int) -> bytes:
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
    return _varint((field_number << 3) | wire_type)


def _encode_string(field_number: int, value: str) -> bytes:
    data = value.encode("utf-8")
    return _tag(field_number, 2) + _varint(len(data)) + data


def _encode_bytes(field_number: int, value: bytes) -> bytes:
    return _tag(field_number, 2) + _varint(len(value)) + value


def _encode_varint_field(field_number: int, value: int) -> bytes:
    return _tag(field_number, 0) + _varint(value)


def _encode_message(field_number: int, payload: bytes) -> bytes:
    return _tag(field_number, 2) + _varint(len(payload)) + payload


def _encode_cidr(ip_bytes: bytes, prefix: int) -> bytes:
    """CIDR message."""
    inner = _encode_bytes(1, ip_bytes)
    inner += _encode_varint_field(2, prefix)
    return inner


def _encode_geoip(
    country_code: str,
    cidrs: List[Tuple[bytes, int]],
) -> bytes:
    """GeoIP message."""
    inner = _encode_string(1, country_code)
    for ip_bytes, prefix in cidrs:
        inner += _encode_message(2, _encode_cidr(ip_bytes, prefix))
    return inner


def _encode_geoip_list(
    entries: List[Tuple[str, List[Tuple[bytes, int]]]],
) -> bytes:
    """GeoIPList (root)."""
    out = b""
    for cc, cidrs in entries:
        out += _encode_message(1, _encode_geoip(cc, cidrs))
    return out


# ============================================================
# Decoder
# ============================================================

def _read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("Unexpected end")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _read_tag(data: bytes, pos: int) -> Tuple[int, int, int]:
    tag, pos = _read_varint(data, pos)
    return tag >> 3, tag & 0x07, pos


def _read_ld(data: bytes, pos: int) -> Tuple[bytes, int]:
    length, pos = _read_varint(data, pos)
    end = pos + length
    return data[pos:end], end


def _skip(data: bytes, pos: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = _read_varint(data, pos)
    elif wire_type == 1:
        pos += 8
    elif wire_type == 2:
        _, pos = _read_ld(data, pos)
    elif wire_type == 5:
        pos += 4
    return pos


def _decode_cidr(payload: bytes) -> Tuple[bytes, int]:
    ip = b""
    prefix = 0
    pos = 0
    while pos < len(payload):
        fn, wt, pos = _read_tag(payload, pos)
        if fn == 1 and wt == 2:
            ip, pos = _read_ld(payload, pos)
        elif fn == 2 and wt == 0:
            prefix, pos = _read_varint(payload, pos)
        else:
            pos = _skip(payload, pos, wt)
    return ip, prefix


def _decode_geoip(payload: bytes) -> Tuple[str, List[Tuple[bytes, int]]]:
    cc = ""
    cidrs = []
    pos = 0
    while pos < len(payload):
        fn, wt, pos = _read_tag(payload, pos)
        if fn == 1 and wt == 2:
            raw, pos = _read_ld(payload, pos)
            cc = raw.decode("utf-8")
        elif fn == 2 and wt == 2:
            raw, pos = _read_ld(payload, pos)
            cidrs.append(_decode_cidr(raw))
        else:
            pos = _skip(payload, pos, wt)
    return cc, cidrs


def decode_geoip_list(data: bytes) -> List[Tuple[str, List[Tuple[bytes, int]]]]:
    out = []
    pos = 0
    while pos < len(data):
        fn, wt, pos = _read_tag(data, pos)
        if fn == 1 and wt == 2:
            raw, pos = _read_ld(data, pos)
            out.append(_decode_geoip(raw))
        else:
            pos = _skip(data, pos, wt)
    return out


# ============================================================
# CIDR parsing
# ============================================================

def parse_cidr(line: str) -> Tuple[bytes, int]:
    """
    Парсит строку в (raw_bytes, prefix).
    Поддерживает:
        192.168.0.0/16
        10.0.0.1        -> /32
        2001:db8::/32
        2001:db8::1     -> /128
    """
    line = line.strip()
    if "/" in line:
        net = ipaddress.ip_network(line, strict=False)
    else:
        if ":" in line:
            net = ipaddress.ip_network(f"{line}/128", strict=False)
        else:
            net = ipaddress.ip_network(f"{line}/32", strict=False)

    return net.network_address.packed, net.prefixlen


def load_category_ips(file_path: Path) -> List[Tuple[bytes, int]]:
    """Загружает одну категорию из .txt файла."""
    cidrs = []
    seen = set()

    with open(file_path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue

            try:
                ip_bytes, prefix = parse_cidr(line)
            except ValueError as e:
                print(
                    f"  WARN {file_path.name}:{line_no}: {e}",
                    file=sys.stderr,
                )
                continue

            key = (ip_bytes, prefix)
            if key in seen:
                continue
            seen.add(key)
            cidrs.append(key)

    return cidrs


# ============================================================
# RIR stats downloader (auto mode)
# ============================================================

def fetch_rir_stats(url: str, timeout: int = 60) -> str:
    req = Request(
        url,
        headers={"User-Agent": "geoip-builder/1.0"},
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except URLError as e:
        raise RuntimeError(f"Failed to fetch {url}: {e}") from e


def parse_rir_line(line: str, country: str) -> List[Tuple[bytes, int]]:
    """
    Парсит строку RIR-stats для указанной страны.
    Формат:
        ripencc|RU|ipv4|213.87.0.0|262144|20050120|allocated
        ripencc|RU|ipv6|2a00:1370::|32|20080320|allocated
    Возвращает список CIDR (может быть несколько для ipv4 если count не /2^N).
    """
    parts = line.strip().split("|")
    if len(parts) < 7:
        return []

    _, cc, afi, start, count_str, _, _ = parts[:7]
    if cc.upper() != country.upper():
        return []

    try:
        count = int(count_str)
    except ValueError:
        return []

    result = []

    if afi == "ipv4":
        # IPv4: count = количество адресов (не обязательно степень 2)
        try:
            start_int = int(ipaddress.IPv4Address(start))
        except Exception:
            return []

        # Разбиваем диапазон на CIDR'ы
        end_int = start_int + count - 1
        for net in ipaddress.summarize_address_range(
            ipaddress.IPv4Address(start_int),
            ipaddress.IPv4Address(end_int),
        ):
            result.append((net.network_address.packed, net.prefixlen))

    elif afi == "ipv6":
        # IPv6: count = prefix length (количество бит)
        try:
            net = ipaddress.IPv6Network(f"{start}/{count}", strict=False)
            result.append((net.network_address.packed, net.prefixlen))
        except Exception:
            return []

    return result


def build_country_cidrs(country: str, verbose: bool = False) -> List[Tuple[bytes, int]]:
    """Автоматически собирает CIDR'ы для страны из RIR stats."""
    urls = RIR_SOURCES.get(country.lower())
    if not urls:
        raise ValueError(f"No RIR sources configured for {country}")

    all_cidrs: List[Tuple[bytes, int]] = []
    seen = set()

    for url in urls:
        if verbose:
            print(f"  fetching {url}")

        text = fetch_rir_stats(url)

        for line in text.splitlines():
            if line.startswith("#") or not line.strip():
                continue

            for ip_bytes, prefix in parse_rir_line(line, country):
                key = (ip_bytes, prefix)
                if key in seen:
                    continue
                seen.add(key)
                all_cidrs.append(key)

    if verbose:
        v4 = sum(1 for ip, _ in all_cidrs if len(ip) == 4)
        v6 = len(all_cidrs) - v4
        print(f"    {country.upper()}: {v4} ipv4 + {v6} ipv6 = {len(all_cidrs)}")

    return all_cidrs


# ============================================================
# Build
# ============================================================

def build_geoip_dat(
    categories: Dict[str, List[Tuple[bytes, int]]],
    output_path: Path,
    verbose: bool = False,
) -> None:
    entries = []
    for name in sorted(categories.keys()):
        cidrs = sorted(categories[name])
        entries.append((name, cidrs))
        if verbose:
            v4 = sum(1 for ip, _ in cidrs if len(ip) == 4)
            v6 = len(cidrs) - v4
            print(f"  {name}: {v4} ipv4 + {v6} ipv6 = {len(cidrs)}")

    data = _encode_geoip_list(entries)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(data)


def inspect_dat(path: Path, category: str = None, limit: int = 20) -> None:
    data = path.read_bytes()
    decoded = decode_geoip_list(data)

    print(f"File: {path}")
    print(f"Size: {len(data)} bytes ({len(data)/1024:.1f} KB)")
    print(f"Categories: {len(decoded)}")
    print()

    if category:
        category = category.upper()
        found = next(((c, cs) for c, cs in decoded if c == category), None)
        if not found:
            print(f"Not found: {category}")
            print("Available:", ", ".join(c for c, _ in decoded))
            return

        cc, cidrs = found
        v4 = sum(1 for ip, _ in cidrs if len(ip) == 4)
        v6 = len(cidrs) - v4
        print(f"=== {cc} ===")
        print(f"  ipv4: {v4}")
        print(f"  ipv6: {v6}")
        print()
        for ip_bytes, prefix in cidrs[:limit]:
            if len(ip_bytes) == 4:
                ip = ipaddress.IPv4Address(ip_bytes)
            else:
                ip = ipaddress.IPv6Address(ip_bytes)
            print(f"  {ip}/{prefix}")
        if len(cidrs) > limit:
            print(f"  ... and {len(cidrs) - limit} more")
    else:
        for cc, cidrs in sorted(decoded, key=lambda x: x[0]):
            v4 = sum(1 for ip, _ in cidrs if len(ip) == 4)
            v6 = len(cidrs) - v4
            print(f"  {cc}: {v4} ipv4 + {v6} ipv6")


def verify_dat(path: Path) -> bool:
    try:
        data = path.read_bytes()
        decoded = decode_geoip_list(data)
    except Exception as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return False

    total = sum(len(cs) for _, cs in decoded)
    print(f"OK: {len(decoded)} categories, {total} CIDRs")
    return True


# ============================================================
# CLI
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(description="Build custom geoip.dat")
    parser.add_argument(
        "-i", "--input",
        type=Path,
        default=Path("data_ip"),
        help="Directory with .txt category files",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("geoip.dat"),
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Auto-fetch RU from RIPE + add private ranges",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--verify", type=Path, metavar="FILE")
    parser.add_argument("--inspect", type=Path, metavar="FILE")
    parser.add_argument("--category", type=str)
    parser.add_argument("--limit", type=int, default=20)

    args = parser.parse_args()

    if args.verify:
        return 0 if verify_dat(args.verify) else 1

    if args.inspect:
        inspect_dat(args.inspect, args.category, args.limit)
        return 0

    categories: Dict[str, List[Tuple[bytes, int]]] = {}

    if args.auto:
        print("Auto-building from RIR stats...")

        # RU from RIPE
        print("  RU:")
        categories["RU"] = build_country_cidrs("ru", verbose=args.verbose)

        # PRIVATE — стандартные
        categories["PRIVATE"] = [
            parse_cidr("10.0.0.0/8"),
            parse_cidr("100.64.0.0/10"),
            parse_cidr("169.254.0.0/16"),
            parse_cidr("172.16.0.0/12"),
            parse_cidr("192.168.0.0/16"),
            parse_cidr("224.0.0.0/4"),
            parse_cidr("240.0.0.0/4"),
            parse_cidr("127.0.0.0/8"),
            parse_cidr("fc00::/7"),
            parse_cidr("fe80::/10"),
            parse_cidr("::1/128"),
        ]

    # Дополнительно — .txt файлы из data_ip/
    if args.input.is_dir():
        for txt_file in sorted(args.input.glob("*.txt")):
            name = txt_file.stem.upper()
            cidrs = load_category_ips(txt_file)
            if name in categories:
                # Мердж
                seen = set(categories[name])
                for c in cidrs:
                    if c not in seen:
                        categories[name].append(c)
                        seen.add(c)
            else:
                categories[name] = cidrs
            if args.verbose:
                print(f"  +{name} from {txt_file.name}: {len(cidrs)} CIDRs")

    if not categories:
        print("ERROR: Nothing to build. Use --auto or provide data_ip/*.txt",
              file=sys.stderr)
        return 1

    build_geoip_dat(categories, args.output, verbose=args.verbose)
    size = args.output.stat().st_size
    print(f"\nBuilt {args.output} ({size} bytes, {size/1024:.1f} KB)")

    verify_dat(args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
