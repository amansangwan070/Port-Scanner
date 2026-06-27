#!/usr/bin/env python3
"""
╔══════════════════════════════════════════╗
║     PROFESSIONAL PORT SCANNER v1.0       ║
║     Single-File | All-in-One Edition     ║
╚══════════════════════════════════════════╝

Usage:
  python port_scanner.py scanme.nmap.org
  python port_scanner.py 192.168.1.1 -p 1-1024
  python port_scanner.py 10.0.0.1 -p 22,80,443,3306 -t 200
  python port_scanner.py example.com --export report.txt

LEGAL WARNING: Only scan systems you own or have
explicit written permission to test.
"""

# ─────────────────────────────────────────
# IMPORTS
# ─────────────────────────────────────────
import argparse
import datetime
import json
import socket
import sys
import threading
import time
from dataclasses import dataclass
from queue import Queue
from typing import Optional

# ─────────────────────────────────────────
# SECTION 1: DATA MODEL
# ─────────────────────────────────────────

@dataclass
class PortResult:
    port:    int
    state:   str   # "open" | "closed" | "filtered"
    service: str = ""
    banner:  str = ""


# ─────────────────────────────────────────
# SECTION 2: SERVICE DETECTION
# ─────────────────────────────────────────

SERVICE_MAP: dict[int, str] = {
    21:    "FTP",
    22:    "SSH",
    23:    "Telnet",
    25:    "SMTP",
    53:    "DNS",
    80:    "HTTP",
    110:   "POP3",
    135:   "MS-RPC",
    139:   "NetBIOS",
    143:   "IMAP",
    443:   "HTTPS",
    445:   "SMB",
    993:   "IMAPS",
    995:   "POP3S",
    1723:  "PPTP",
    3306:  "MySQL",
    3389:  "RDP",
    5900:  "VNC",
    6379:  "Redis",
    8080:  "HTTP-Alt",
    8443:  "HTTPS-Alt",
    8888:  "HTTP-Dev",
    27017: "MongoDB",
}

def identify_service(port: int, banner: str = "") -> str:
    """Return service name from port map, refined by banner content."""
    name = SERVICE_MAP.get(port, "unknown")
    if banner:
        b = banner.lower()
        if "ssh"  in b: name = "SSH"
        elif "http" in b and name == "unknown": name = "HTTP"
        elif "ftp"  in b and name == "unknown": name = "FTP"
        elif "smtp" in b and name == "unknown": name = "SMTP"
    return name


# ─────────────────────────────────────────
# SECTION 3: CORE SCANNER ENGINE
# ─────────────────────────────────────────

class PortScanner:
    """Thread-safe TCP port scanner with banner grabbing."""

    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
        443, 445, 993, 995, 1723, 3306, 3389, 5900,
        6379, 8080, 8443, 8888, 27017
    ]

    def __init__(self, target: str, timeout: float = 1.0, threads: int = 100):
        self.target  = target
        self.timeout = timeout
        self.threads = threads
        self._results: list[PortResult] = []
        self._lock  = threading.Lock()
        self._queue: Queue = Queue()

    def resolve_target(self) -> str:
        """Resolve hostname → IP address."""
        try:
            return socket.gethostbyname(self.target)
        except socket.gaierror as e:
            raise ValueError(f"Cannot resolve host '{self.target}': {e}")

    def _grab_banner(self, sock: socket.socket) -> str:
        """Try to read a service banner from an open socket."""
        try:
            sock.settimeout(2.0)
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            return banner[:200]
        except Exception:
            return ""

    def scan_port(self, ip: str, port: int) -> PortResult:
        """Attempt a TCP connect to determine port state."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            result = sock.connect_ex((ip, port))
            if result == 0:
                banner = self._grab_banner(sock)
                return PortResult(port=port, state="open", banner=banner)
            else:
                return PortResult(port=port, state="closed")
        except socket.timeout:
            return PortResult(port=port, state="filtered")
        except (socket.error, OSError):
            return PortResult(port=port, state="closed")
        finally:
            sock.close()

    def _worker(self, ip: str):
        """Thread worker — pulls ports from queue and scans."""
        while True:
            port = self._queue.get()
            if port is None:
                break
            result = self.scan_port(ip, port)
            if result.state == "open":
                with self._lock:
                    self._results.append(result)
            self._queue.task_done()

    def run(self, ports: Optional[list[int]] = None) -> list[PortResult]:
        """Execute scan. Returns sorted list of open PortResult objects."""
        ports = ports or self.COMMON_PORTS
        ip    = self.resolve_target()

        for port in ports:
            self._queue.put(port)
        for _ in range(self.threads):
            self._queue.put(None)  # Sentinel to stop workers

        workers = []
        for _ in range(min(self.threads, len(ports))):
            t = threading.Thread(target=self._worker, args=(ip,), daemon=True)
            t.start()
            workers.append(t)

        for t in workers:
            t.join()

        self._results.sort(key=lambda r: r.port)
        return self._results


# ─────────────────────────────────────────
# SECTION 4: REPORTER / OUTPUT
# ─────────────────────────────────────────

# ANSI color codes (no external lib needed)
class C:
    CYAN   = "\033[96m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def _supports_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

def clr(text: str, code: str) -> str:
    return f"{code}{text}{C.RESET}" if _supports_color() else text

def print_banner(target: str, ip: str):
    print()
    print(clr("╔══════════════════════════════════════════╗", C.CYAN))
    print(clr("║       PROFESSIONAL PORT SCANNER v1.0     ║", C.CYAN + C.BOLD))
    print(clr("╚══════════════════════════════════════════╝", C.CYAN))
    print()
    print(f"  {clr('Target :', C.BOLD)}  {target}")
    print(f"  {clr('IP     :', C.BOLD)}  {ip}")
    print(f"  {clr('Started:', C.BOLD)}  {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()

def print_results(results: list[PortResult], total_scanned: int, elapsed: float):
    if not results:
        print(clr("  No open ports found.", C.YELLOW))
        return

    # Table header
    header  = f"  {'PORT':<8}{'STATE':<12}{'SERVICE':<16}BANNER"
    divider = "  " + "─" * 70

    print(clr(f"\n  Scan Results — {len(results)} open port(s) of {total_scanned} scanned\n", C.BOLD))
    print(clr(header, C.BOLD))
    print(clr(divider, C.DIM))

    for r in results:
        service = identify_service(r.port, r.banner)
        r.service = service  # Attach for export use

        port_col    = clr(f"{r.port}/tcp", C.CYAN)
        state_col   = clr("OPEN", C.GREEN + C.BOLD)
        service_col = clr(service, C.BOLD)
        banner_col  = clr(r.banner[:45] if r.banner else "—", C.DIM)

        print(f"  {port_col:<20}{state_col:<20}{service_col:<24}{banner_col}")

    print(clr(divider, C.DIM))
    print(clr(f"\n  Scan completed in {elapsed:.2f}s\n", C.DIM))

def export_txt(results: list[PortResult], target: str, filepath: str):
    """Save results to a plain-text file."""
    with open(filepath, "w") as f:
        f.write("Port Scan Report\n")
        f.write(f"Target : {target}\n")
        f.write(f"Date   : {datetime.datetime.now()}\n")
        f.write("=" * 55 + "\n\n")
        for r in results:
            f.write(f"  {r.port:<6}/tcp  OPEN  {r.service:<14}  {r.banner}\n")
    print(clr(f"  ✓ Report saved → {filepath}\n", C.GREEN))

def export_json(results: list[PortResult], target: str, filepath: str):
    """Save results to a JSON file."""
    data = {
        "target": target,
        "scanned_at": str(datetime.datetime.now()),
        "open_ports": [
            {"port": r.port, "service": r.service, "banner": r.banner}
            for r in results
        ]
    }
    with open(filepath, "w") as f:
        json.dump(data, f, indent=2)
    print(clr(f"  ✓ JSON saved → {filepath}\n", C.GREEN))


# ─────────────────────────────────────────
# SECTION 5: CLI & ARGUMENT PARSER
# ─────────────────────────────────────────

def parse_ports(port_str: str) -> list[int]:
    """
    Parse port expression into a list of ints.
    Supports: '80', '22,80,443', '1-1024', '22,80,1000-2000'
    """
    ports = []
    for segment in port_str.split(","):
        segment = segment.strip()
        if "-" in segment:
            start, end = segment.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(segment))
    return sorted(set(ports))


def main():
    parser = argparse.ArgumentParser(
        prog="port_scanner.py",
        description="Professional Single-File TCP Port Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py scanme.nmap.org
  python port_scanner.py 192.168.1.1 -p 1-1024
  python port_scanner.py 10.0.0.1 -p 22,80,443,3306,3389 -t 200
  python port_scanner.py example.com --export report.txt
  python port_scanner.py example.com --export-json results.json

⚠  Only scan systems you own or have explicit written permission to test.
        """
    )

    parser.add_argument("target",
        help="Hostname or IP address to scan")
    parser.add_argument("-p", "--ports",
        help="Ports to scan: '80', '1-1024', or '22,80,443'")
    parser.add_argument("-t", "--threads",
        type=int, default=100,
        help="Number of threads (default: 100)")
    parser.add_argument("--timeout",
        type=float, default=1.0,
        help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--export",
        metavar="FILE",
        help="Export results to a .txt file")
    parser.add_argument("--export-json",
        metavar="FILE",
        help="Export results to a .json file")

    args = parser.parse_args()

    # ── Resolve port list ──
    if args.ports:
        try:
            ports = parse_ports(args.ports)
        except ValueError:
            print(f"[ERROR] Invalid port specification: {args.ports}")
            sys.exit(1)
    else:
        ports = None  # Will use COMMON_PORTS

    # ── Resolve IP for display ──
    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[ERROR] Cannot resolve host: {args.target}")
        sys.exit(1)

    print_banner(args.target, ip)

    # ── Run scan ──
    scanner     = PortScanner(target=args.target, timeout=args.timeout, threads=args.threads)
    total_ports = len(ports) if ports else len(PortScanner.COMMON_PORTS)

    print(clr(f"  Scanning {total_ports} port(s) with {args.threads} threads...\n", C.DIM))

    start = time.time()
    try:
        results = scanner.run(ports=ports)
    except ValueError as e:
        print(f"[ERROR] {e}")
        sys.exit(1)
    elapsed = time.time() - start

    # ── Display results ──
    print_results(results, total_ports, elapsed)

    # ── Exports ──
    if results:
        if args.export:
            export_txt(results, args.target, args.export)
        if args.export_json:
            export_json(results, args.target, args.export_json)


# ─────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────

if __name__ == "__main__":
    main()