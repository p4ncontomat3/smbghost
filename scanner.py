#!/usr/bin/env python3

import argparse
import ipaddress
import re
import socket
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import IO

# SMBv3 negotiate request that triggers CVE-2020-0796
SMB_PKT = b'\x00\x00\x00\xc0\xfeSMB@\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00$\x00\x08\x00\x01\x00\x00\x00\x7f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00\x02\x00\x00\x00\x02\x02\x10\x02"\x02$\x02\x00\x03\x02\x03\x10\x03\x11\x03\x00\x00\x00\x00\x01\x00&\x00\x00\x00\x00\x00\x01\x00 \x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\n\x00\x00\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00'

RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
GREY   = "\033[90m"
RESET  = "\033[0m"

_print_lock = threading.Lock()
_output_file: "IO[str] | None" = None
_progress_total: int = 0
_progress_done: int = 0

ANSI_STRIP = re.compile(r"\033\[[0-9;]*m")
_BAR_WIDTH = 25


def _draw_progress() -> None:
    if _progress_total == 0:
        return
    filled = _BAR_WIDTH * _progress_done // _progress_total
    bar = "█" * filled + "░" * (_BAR_WIDTH - filled)
    pct = _progress_done * 100 // _progress_total
    sys.stderr.write(f"\r[{bar}] {_progress_done}/{_progress_total} hosts: {pct}%   ")
    sys.stderr.flush()


def _clear_progress() -> None:
    if _progress_total > 0:
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()


def safe_print(msg: str) -> None:
    with _print_lock:
        _clear_progress()
        print(msg, flush=True)
        if _output_file is not None:
            _output_file.write(ANSI_STRIP.sub("", msg) + "\n")
            _output_file.flush()
        _draw_progress()


def _tick() -> None:
    global _progress_done
    with _print_lock:
        _progress_done += 1
        _draw_progress()


def is_port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def _recvall(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def check_smbghost(host: str, timeout: float) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, 445))
        sock.sendall(SMB_PKT)

        raw_len = _recvall(sock, 4)
        if len(raw_len) < 4:
            raise ValueError("Truncated NetBIOS length header")

        (nb,) = struct.unpack(">I", raw_len)
        res = _recvall(sock, nb)

        if len(res) < 72:
            raise ValueError(f"Response too short ({len(res)} bytes)")

        if res[68:70] == b"\x11\x03" and res[70:72] == b"\x02\x00":
            return "vulnerable"
        return "safe"


def scan_host(host: str, timeout: float, verbose: bool) -> None:
    host = host.strip()
    if not host or host.startswith("#"):
        return

    try:
        socket.getaddrinfo(host, 445, socket.AF_INET)
    except socket.gaierror as exc:
        if verbose:
            safe_print(f"{YELLOW}[ERROR]{RESET}  {host:<22} Cannot resolve: {exc}")
        return

    try:
        result = check_smbghost(host, timeout)
    except socket.timeout:
        if verbose:
            safe_print(f"{YELLOW}[TIMEOUT]{RESET} {host:<22} SMB negotiation timed out")
        return
    except ConnectionRefusedError:
        if verbose:
            safe_print(f"{YELLOW}[ERROR]{RESET}  {host:<22} Connection refused during probe")
        return
    except (OSError, struct.error, ValueError) as exc:
        if verbose:
            safe_print(f"{YELLOW}[ERROR]{RESET}  {host:<22} {exc}")
        return

    if result == "vulnerable":
        safe_print(f"{RED}[VULN]{RESET}   {host:<22} CVE-2020-0796 SMBGhost")
    elif verbose:
        safe_print(f"{GREEN}[SAFE]{RESET}   {host:<22} Not vulnerable")


def resolve_targets(args: argparse.Namespace) -> list[str]:
    if args.host:
        return [args.host]

    if args.list:
        path = Path(args.list)
        if not path.is_file():
            print(f"[!] Host list not found: {args.list}", file=sys.stderr)
            sys.exit(1)
        lines = path.read_text(encoding="utf-8").splitlines()
        return [l.strip() for l in lines if l.strip() and not l.startswith("#")]

    if args.segment:
        try:
            network = ipaddress.ip_network(args.segment, strict=False)
        except ValueError as exc:
            print(f"[!] Invalid CIDR notation: {exc}", file=sys.stderr)
            sys.exit(1)
        return [str(ip) for ip in network.hosts()]

    return []


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="SMBGhost (CVE-2020-0796) — SMBv3 compression vulnerability scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  scanner.py -H 10.0.0.5
  scanner.py -l targets.txt -t 30
  scanner.py -s 192.168.1.0/24 -t 50 -T 2 -v
        """,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-H", dest="host",    metavar="HOST", help="Single target host or IP")
    group.add_argument("-l", dest="list",    metavar="FILE", help="File with one host/IP per line")
    group.add_argument("-s", dest="segment", metavar="CIDR", help="Network segment (e.g. 10.0.0.0/24)")

    parser.add_argument("-t", dest="threads", type=int,   default=10,  metavar="N",   help="Concurrent threads (default: 10)")
    parser.add_argument("-T", dest="timeout", type=float, default=3.0, metavar="SEC", help="Socket timeout in seconds (default: 3)")
    parser.add_argument("-v", dest="verbose", action="store_true",                    help="Show hosts with port 445 closed")
    parser.add_argument("-o", dest="output",  metavar="FILE",                         help="Save results to file (no ANSI colors)")

    return parser


def main() -> None:
    global _output_file, _progress_total

    parser = build_parser()
    args = parser.parse_args()

    targets = resolve_targets(args)
    if not targets:
        print("[!] No targets to scan.", file=sys.stderr)
        sys.exit(1)

    _progress_total = len(targets)

    if args.output:
        try:
            _output_file = open(args.output, "w", encoding="utf-8")
        except OSError as exc:
            print(f"[!] Cannot open output file: {exc}", file=sys.stderr)
            sys.exit(1)

    print(f"[*] SMBGhost Scanner (CVE-2020-0796)")
    print(f"[*] Targets: {len(targets)}  |  Threads: {args.threads}  |  Timeout: {args.timeout}s")
    if args.output:
        print(f"[*] Output:  {args.output}")
    print()

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futures = {
                pool.submit(scan_host, host, args.timeout, args.verbose): host
                for host in targets
            }
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception as exc:
                    safe_print(f"{YELLOW}[ERROR]{RESET}  {futures[fut]:<22} Unexpected: {exc}")
                _tick()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.", file=sys.stderr)
    finally:
        _clear_progress()
        print()
        print("[*] Scan finished.")
        if _output_file is not None:
            _output_file.close()


if __name__ == "__main__":
    main()
