"""Detect listener conflicts in an offline service port-map CSV."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO


@dataclass(frozen=True)
class Listener:
    service: str
    bind: str
    port: int
    protocol: str
    line: int


def parse_listeners(source: TextIO) -> list[Listener]:
    reader = csv.reader(source, strict=True)
    header = next(reader, [])
    normalized_names = [name.strip().lower() for name in header]
    if len(set(normalized_names)) != len(normalized_names):
        raise ValueError("CSV header contains duplicate column names")
    fields = {name: index for index, name in enumerate(normalized_names)}
    required = {"service", "bind", "port", "protocol"}
    if not required.issubset(fields):
        raise ValueError("CSV header must contain service,bind,port,protocol")
    listeners = []
    previous_line = reader.line_num
    for row in reader:
        line = previous_line + 1
        previous_line = reader.line_num
        if not row:
            continue
        if len(row) > len(header):
            raise ValueError(f"line {line}: too many CSV fields")
        value = lambda name: row[fields[name]] if fields[name] < len(row) else ""
        service = value("service").strip()
        bind = value("bind").strip()
        protocol = value("protocol").strip().lower()
        try:
            port = int(value("port").strip())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError as exc:
            raise ValueError(f"line {line}: port must be an integer from 1 to 65535") from exc
        if not service:
            raise ValueError(f"line {line}: service is empty")
        if protocol not in {"tcp", "udp"}:
            raise ValueError(f"line {line}: protocol must be tcp or udp")
        if bind != "*":
            try:
                ipaddress.ip_address(bind)
            except ValueError as exc:
                raise ValueError(f"line {line}: bind must be an IP address or '*'") from exc
        listeners.append(Listener(service, bind, port, protocol, line))
    return listeners


def _overlaps(left: Listener, right: Listener) -> bool:
    if left.protocol != right.protocol or left.port != right.port:
        return False
    if left.bind == "*" or right.bind == "*":
        return True
    left_ip, right_ip = ipaddress.ip_address(left.bind), ipaddress.ip_address(right.bind)
    if left_ip.version != right_ip.version:
        return False
    zero = ipaddress.ip_address("0.0.0.0" if left_ip.version == 4 else "::")
    return left_ip == right_ip or left_ip == zero or right_ip == zero


def conflicts(listeners: list[Listener]) -> list[dict[str, object]]:
    result = []
    for index, left in enumerate(listeners):
        for right in listeners[index + 1:]:
            if _overlaps(left, right):
                result.append({"first": {"service": left.service, "bind": left.bind, "port": left.port, "protocol": left.protocol, "line": left.line},
                               "second": {"service": right.service, "bind": right.bind, "port": right.port, "protocol": right.protocol, "line": right.line}})
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Find declared listener endpoint conflicts from CSV without opening sockets")
    parser.add_argument("csv_file", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.csv_file.open("r", encoding="utf-8-sig", newline="") as source:
            listeners = parse_listeners(source)
    except (OSError, UnicodeError, csv.Error, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    found = conflicts(listeners)
    print(json.dumps({"listener_count": len(listeners), "conflicts": found}, ensure_ascii=False, indent=2))
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
