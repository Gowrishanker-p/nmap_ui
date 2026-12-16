#!/usr/bin/env python3
"""Simple TCP port scanner reporting only OPEN/CLOSED port status."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import socket
import sys

DEFAULT_PORTS = "1-1024"


def _validate_port(port: int) -> int:
    if not 1 <= port <= 65535:
        raise ValueError(f"Port out of range (1-65535): {port}")
    return port


def parse_ports(port_spec: str) -> list[int]:
    """Parse a port specification like '22,80,443,8000-8010' into sorted unique ports."""
    ports: set[int] = set()
    for part in port_spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            bounds = token.split("-")
            if len(bounds) != 2:
                raise ValueError(f"Invalid port range: {token!r}")
            start, end = int(bounds[0]), int(bounds[1])
            if start > end:
                raise ValueError(f"Port range start exceeds end: {token!r}")
            for port in range(start, end + 1):
                ports.add(_validate_port(port))
        else:
            ports.add(_validate_port(int(token)))

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def resolve_target(target: str) -> tuple[int, str]:
    """Resolve hostname or IP into (address_family, ip_address)."""
    infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    if not infos:
        raise socket.gaierror(f"Could not resolve target: {target}")
    family, _, _, _, sockaddr = infos[0]
    return family, sockaddr[0]


def check_port(family: int, ip: str, port: int, timeout: float) -> tuple[int, bool]:
    """Return (port, is_open) using a TCP connect scan."""
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        is_open = sock.connect_ex((ip, port)) == 0
    return port, is_open


def scan_resolved(
    family: int,
    ip: str,
    ports: list[int],
    timeout: float = 0.5,
    workers: int = 100,
) -> list[tuple[int, bool]]:
    """Scan all requested ports on a resolved target and return sorted (port, is_open) tuples."""
    max_workers = max(1, min(workers, len(ports)))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = list(
            executor.map(lambda p: check_port(family, ip, p, timeout), ports)
        )
    return sorted(results, key=lambda item: item[0])


def scan_ports(
    target: str,
    ports: list[int],
    timeout: float = 0.5,
    workers: int = 100,
) -> list[tuple[int, bool]]:
    """Resolve target and scan all requested ports."""
    family, ip = resolve_target(target)
    return scan_resolved(family, ip, ports, timeout=timeout, workers=workers)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Simple nmap-like TCP port scanner (open/closed status only)."
    )
    parser.add_argument("target", help="Target hostname or IP address.")
    parser.add_argument(
        "-p",
        "--ports",
        default=DEFAULT_PORTS,
        help=f"Ports or ranges (e.g. 22,80,443,8000-8010). Default: {DEFAULT_PORTS}.",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.5,
        help="Connection timeout per port in seconds. Default: 0.5.",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="Maximum concurrent threads. Default: 100.",
    )
    parser.add_argument(
        "--open-only",
        action="store_true",
        help="Print only open ports.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print("Error: --timeout must be greater than 0.", file=sys.stderr)
        return 1
    if args.workers <= 0:
        print("Error: --workers must be greater than 0.", file=sys.stderr)
        return 1

    try:
        ports = parse_ports(args.ports)
        family, ip = resolve_target(args.target)
    except (ValueError, socket.gaierror) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Scanning {args.target} ({ip})...")
    results = scan_resolved(family, ip, ports, timeout=args.timeout, workers=args.workers)

    open_count = 0
    for port, is_open in results:
        if is_open:
            open_count += 1
        if args.open_only and not is_open:
            continue
        status = "OPEN" if is_open else "CLOSED"
        print(f"Port {port:<5} : {status}")

    closed_count = len(results) - open_count
    print(f"Done: {open_count} open, {closed_count} closed ({len(results)} scanned).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
