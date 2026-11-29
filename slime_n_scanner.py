#!/usr/bin/env python3
# ============================================================
#   SLIME N SCANNER - Accuracy-First Network Recon & CVE Scanner
#   Developed by magician slime
#   GitHub : https://github.com/magicianKaif
# ============================================================

from __future__ import annotations

import argparse
from contextlib import closing
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import datetime, timezone
import errno
import html
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse


# ─────────────────────────────────────────────
#  DEPENDENCY CHECK — import-safe; fatal only at the CLI entry point
# ─────────────────────────────────────────────

def _check_dependencies() -> List[str]:
    missing = []
    if requests is None:
        missing.append("requests")
    if not HAS_RICH:
        missing.append("rich")
    return missing


try:
    import requests
except ImportError:
    requests = None

try:
    from rich import box
    from rich.console import Console
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
    from rich.table import Table
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    box = None
    Table = None
    Progress = SpinnerColumn = BarColumn = TextColumn = TimeElapsedColumn = None

    class Console:  # type: ignore[no-redef]
        """Import-safe fallback: the CLI exits before any rich feature is reached."""

        def print(self, *parts, **kwargs):
            print(*(re.sub(r"\[/?[^\]]*\]", "", str(p)) for p in parts))

        def rule(self, title=""):
            print(str(title))


try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


# ─────────────────────────────────────────────
#  CONSTANTS & CONFIGURATION
# ─────────────────────────────────────────────

SCANNER_NAME = "SLIME N SCANNER"
SCANNER_VERSION = "2.0.0"
REPORT_SCHEMA_VERSION = "2.0"
SCANNER_USER_AGENT = "SLIME-N-SCANNER/2.0 (Authorized Security Assessment)"

console = Console()
logger = logging.getLogger("slime_n_scanner")

# Port state classifications
PORT_OPEN = "OPEN"
PORT_CLOSED = "CLOSED"
PORT_FILTERED = "FILTERED_OR_NO_RESPONSE"
PORT_UNREACHABLE = "UNREACHABLE"
PORT_UNKNOWN = "UNKNOWN"
PORT_ERROR = "ERROR"

# Vulnerability assessment statuses
VULN_CONFIRMED = "CONFIRMED VULNERABLE"
VULN_POTENTIAL = "POTENTIALLY AFFECTED"
VULN_NEEDS_VERIFICATION = "NEEDS VERIFICATION"
VULN_NOT_MATCHED = "NOT MATCHED"
VULN_LOOKUP_FAILED = "LOOKUP FAILED"
VULN_PARTIAL = "PARTIAL RESULTS"

# Confidence levels (qualitative only — never invented percentages)
CONF_HIGH = "HIGH"
CONF_MEDIUM = "MEDIUM"
CONF_LOW = "LOW"
CONF_UNKNOWN = "UNKNOWN"

BANNER = r"""
  ███████╗██╗     ██╗███╗   ███╗███████╗    ███╗   ██╗    ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
  ██╔════╝██║     ██║████╗ ████║██╔════╝    ████╗  ██║    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
  ███████╗██║     ██║██╔████╔██║█████╗      ██╔██╗ ██║    ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
  ╚════██║██║     ██║██║╚██╔╝██║██╔══╝      ██║╚██╗██║    ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
  ███████║███████╗██║██║ ╚═╝ ██║███████╗    ██║ ╚████║    ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
  ╚══════╝╚══════╝╚═╝╚═╝     ╚═╝╚══════╝    ╚═╝  ╚═══╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
"""

COMMON_HIGH_VALUE_PORTS: List[int] = sorted(set([
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    636, 993, 995, 1080, 1194, 1433, 1434, 1521, 1723, 1883, 2049, 2082,
    2083, 2086, 2087, 2095, 2096, 2121, 2181, 2222, 2375, 2376, 3000,
    3001, 3128, 3268, 3269, 3306, 3307, 3389, 4000, 4001, 4444, 4848,
    5000, 5001, 5432, 5601, 5672, 5900, 5901, 6000, 6001, 6379, 6443,
    6667, 7001, 7002, 7070, 7443, 7474, 7777, 8000, 8001, 8008, 8009,
    8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090,
    8161, 8443, 8444, 8500, 8888, 8983, 9000, 9001, 9042, 9090, 9091,
    9092, 9200, 9300, 9418, 9443, 9999, 10000, 10250, 10255, 11211,
    15672, 16379, 27017, 27018, 28017, 50000, 50070, 61616,
]))

def _build_top_ports(limit: int = 1000) -> List[int]:
    """High-value ports first, then fill with the lowest remaining ports.

    The old sorted-union-then-slice dropped every high-value port above 1000
    (3306, 8080, 27017, ...), so the default profile was just 1..1000.
    """
    selected = list(COMMON_HIGH_VALUE_PORTS)
    seen = set(selected)
    for port in range(1, 65536):
        if len(selected) >= limit:
            break
        if port not in seen:
            selected.append(port)
            seen.add(port)
    return sorted(selected)


TOP_1000_PORTS: List[int] = _build_top_ports(1000)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def configure_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def print_banner() -> None:
    console.print(BANNER, style="bold green")
    console.print("  ╔══════════════════════════════════════════════════════════════╗", style="bold cyan")
    console.print("  ║    Accuracy-First Network Recon & Vulnerability Scanner      ║", style="bold cyan")
    console.print("  ║        Evidence-Driven  •  Port Scan  •  CVE Assessment      ║", style="bold cyan")
    console.print("  ╚══════════════════════════════════════════════════════════════╝", style="bold cyan")
    console.print()


def print_footer() -> None:
    console.print()
    console.print("  ╔══════════════════════════════════════════════════════════════╗", style="bold green")
    console.print("  ║                                                              ║", style="bold green")
    console.print("  ║          Developed by  magician slime                        ║", style="bold green")
    console.print("  ║          GitHub : https://github.com/magicianKaif           ║", style="bold green")
    console.print("  ║                                                              ║", style="bold green")
    console.print("  ╚══════════════════════════════════════════════════════════════╝", style="bold green")
    console.print()


# ─────────────────────────────────────────────
#  INPUT & PARAMETER VALIDATION
# ─────────────────────────────────────────────

def parse_port_spec(port_spec: str) -> List[int]:
    """Validate and expand port selection ('common', 'top1000', 'full', or '22,80,8000-8010')."""
    spec = (port_spec or "").strip().lower()
    if spec == "common":
        return list(COMMON_HIGH_VALUE_PORTS)
    if spec == "top1000":
        return list(TOP_1000_PORTS)
    if spec == "full":
        return list(range(1, 65536))

    ports: Set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Empty port specification in '{port_spec}'")
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2:
                raise ValueError(f"Invalid port range '{part}'")
            try:
                start, end = int(pieces[0]), int(pieces[1])
            except ValueError:
                raise ValueError(f"Invalid port range '{part}'") from None
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Port range out of bounds (1-65535): '{part}'")
            ports.update(range(start, end + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                raise ValueError(f"Invalid port specification '{part}'") from None
            if p < 1 or p > 65535:
                raise ValueError(f"Port out of bounds (1-65535): {p}")
            ports.add(p)

    if not ports:
        raise ValueError("No valid ports specified")
    return sorted(ports)


def validate_scan_config(
    timeout: float,
    threads: int,
    retries: int,
    delay: float,
    cache_ttl: int,
) -> None:
    if timeout <= 0 or timeout > 120:
        raise ValueError(f"Timeout must be > 0 and <= 120 seconds (got {timeout})")
    if threads < 1 or threads > 500:
        raise ValueError(f"Threads must be between 1 and 500 (got {threads})")
    if retries < 0 or retries > 10:
        raise ValueError(f"Retries must be between 0 and 10 (got {retries})")
    if delay < 0 or delay > 10:
        raise ValueError(f"Delay must be between 0 and 10 seconds (got {delay})")
    if cache_ttl < 0:
        raise ValueError(f"Cache TTL must be >= 0 seconds (got {cache_ttl})")


# ─────────────────────────────────────────────
#  PHASE 1 — DNS & TARGET RESOLUTION / RECON
# ─────────────────────────────────────────────

def _safe_whois_attr(w: Any, *attr_names: str) -> str:
    val = None
    for name in attr_names:
        val = getattr(w, name, None)
        if val is None and hasattr(w, "get"):
            try:
                val = w.get(name)
            except Exception:
                pass
        if val is not None:
            break

    if val is None:
        return "N/A"
    if isinstance(val, list):
        val = val[0] if val else None
    if val is None:
        return "N/A"
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val).strip() or "N/A"


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def resolve_target(target: str, prefer_ipv6: bool = False) -> Dict[str, Any]:
    """
    Resolve target hostname or validate direct IP (IPv4/IPv6).
    Distinguishes temporary DNS failures from NXDOMAIN / nonexistent records.
    Records resolution timestamp, all A/AAAA records, and exact scanned IP.
    """
    cleaned = target.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]

    res: Dict[str, Any] = {
        "target": target,
        "hostname": None,
        "target_type": "unknown",
        "resolution_timestamp_utc": utc_now_iso(),
        "dns_status": "UNKNOWN",
        "ipv4_addresses": [],
        "ipv6_addresses": [],
        "resolved_addresses": [],
        "scanned_ip": None,
        "dns_records": {},
        "dns_errors": [],
        "warnings": [],
    }

    if is_ip_address(cleaned):
        ip_obj = ipaddress.ip_address(cleaned)
        canonical_ip = str(ip_obj)
        res["target_type"] = f"ipv{ip_obj.version}"
        res["dns_status"] = "DIRECT_IP"
        if ip_obj.version == 4:
            res["ipv4_addresses"] = [canonical_ip]
        else:
            res["ipv6_addresses"] = [canonical_ip]
        res["resolved_addresses"] = [canonical_ip]
        res["scanned_ip"] = canonical_ip
        return res

    # Validate hostname characters (reject URLs or whitespace)
    if not cleaned or any(c.isspace() for c in cleaned) or "://" in cleaned or "/" in cleaned:
        res["dns_status"] = "INVALID_TARGET"
        res["dns_errors"].append(
            f"Invalid target '{target}': provide a hostname or IP address without scheme or path."
        )
        return res

    res["target_type"] = "hostname"
    res["hostname"] = cleaned

    ipv4_seen: List[str] = []
    ipv6_seen: List[str] = []

    # 1. dnspython for explicit A / AAAA / MX / NS / TXT / CNAME
    nxdomain_hit = False
    temp_failure_hit = False
    try:
        import dns.exception
        import dns.resolver

        found_records: Dict[str, List[str]] = {}
        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
            try:
                answers = dns.resolver.resolve(cleaned, rtype, raise_on_no_answer=False)
                records = [str(r) for r in answers]
                if records:
                    found_records[rtype] = records
                    if rtype == "A":
                        for rec in records:
                            if is_ip_address(rec) and rec not in ipv4_seen:
                                ipv4_seen.append(rec)
                    elif rtype == "AAAA":
                        for rec in records:
                            if is_ip_address(rec) and rec not in ipv6_seen:
                                ipv6_seen.append(rec)
            except dns.resolver.NXDOMAIN:
                nxdomain_hit = True
                res["dns_errors"].append(f"DNS {rtype}: NXDOMAIN (domain does not exist)")
            except dns.exception.Timeout:
                temp_failure_hit = True
                res["dns_errors"].append(f"DNS {rtype}: query timed out (temporary failure)")
            except dns.resolver.NoNameservers as exc:
                temp_failure_hit = True
                res["dns_errors"].append(f"DNS {rtype}: no nameservers available ({exc})")
            except dns.resolver.NoAnswer:
                pass
            except Exception as exc:
                res["dns_errors"].append(f"DNS {rtype}: {type(exc).__name__}: {exc}")
        res["dns_records"] = found_records
    except ImportError:
        res["warnings"].append("dnspython not installed; using OS resolver only.")

    # 2. OS getaddrinfo for A/AAAA fallback & validation
    try:
        addrinfo = socket.getaddrinfo(cleaned, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for family, _, _, _, sockaddr in addrinfo:
            ip_str = sockaddr[0].split("%")[0]
            if family == socket.AF_INET and ip_str not in ipv4_seen:
                ipv4_seen.append(ip_str)
            elif family == socket.AF_INET6 and ip_str not in ipv6_seen:
                ipv6_seen.append(ip_str)
    except socket.gaierror as exc:
        eai_again = getattr(socket, "EAI_AGAIN", -3)
        eai_noname = getattr(socket, "EAI_NONAME", -2)
        eai_nodata = getattr(socket, "EAI_NODATA", -5)
        if exc.errno == eai_again:
            temp_failure_hit = True
            res["dns_errors"].append(f"System DNS temporary failure (EAI_AGAIN): {exc}")
        elif exc.errno in (eai_noname, eai_nodata):
            nxdomain_hit = True
            res["dns_errors"].append(f"System DNS no host/record found: {exc}")
        else:
            res["dns_errors"].append(f"System DNS resolution error (errno={exc.errno}): {exc}")
    except Exception as exc:
        res["dns_errors"].append(f"System DNS unexpected error: {exc}")

    res["ipv4_addresses"] = ipv4_seen
    res["ipv6_addresses"] = ipv6_seen
    all_ips = ipv4_seen + ipv6_seen
    res["resolved_addresses"] = all_ips

    if all_ips:
        res["dns_status"] = "RESOLVED"
        if prefer_ipv6 and ipv6_seen:
            res["scanned_ip"] = ipv6_seen[0]
        elif ipv4_seen:
            res["scanned_ip"] = ipv4_seen[0]
        else:
            res["scanned_ip"] = ipv6_seen[0]
        if len(all_ips) > 1:
            res["warnings"].append(
                f"Multiple IP addresses resolved ({', '.join(all_ips)}); "
                f"scanning selected authorized address {res['scanned_ip']} only."
            )
    elif temp_failure_hit:
        res["dns_status"] = "TEMPORARY_FAILURE"
    elif nxdomain_hit:
        res["dns_status"] = "NXDOMAIN"
    else:
        res["dns_status"] = "NO_RECORDS"

    return res


def run_recon(target: str, prefer_ipv6: bool = False) -> Optional[Dict[str, Any]]:
    console.rule("[bold cyan]  PHASE 1 — RECONNAISSANCE  ")
    console.print()

    resolution = resolve_target(target, prefer_ipv6=prefer_ipv6)
    recon_data: Dict[str, Any] = {
        "target": target,
        "hostname": resolution["hostname"],
        "target_type": resolution["target_type"],
        "resolution_timestamp_utc": resolution["resolution_timestamp_utc"],
        "dns_status": resolution["dns_status"],
        "ipv4_addresses": resolution["ipv4_addresses"],
        "ipv6_addresses": resolution["ipv6_addresses"],
        "resolved_addresses": resolution["resolved_addresses"],
        "ip": resolution["scanned_ip"],
        "scanned_ip": resolution["scanned_ip"],
        "dns_records": resolution["dns_records"],
        "dns_errors": resolution["dns_errors"],
        "warnings": list(resolution["warnings"]),
        "reverse_dns": "N/A",
        "asn": "N/A",
        "ip_range": "N/A",
        "org": "N/A",
        "country": "N/A",
        "registrar": "N/A",
        "created": "N/A",
        "expires": "N/A",
    }

    ip = resolution["scanned_ip"]
    if not ip:
        status = resolution["dns_status"]
        console.print(
            f"  [bold red][-][/bold red] Target resolution failed ([bold]{status}[/bold]) for [bold white]{target}[/bold white]."
        )
        for err in resolution["dns_errors"]:
            console.print(f"      [red]{err}[/red]")
        return None

    if resolution["hostname"]:
        console.print(
            f"  [bold green][+][/bold green] Resolved Target   : [bold white]{target}[/bold white]"
            f" -> [bold yellow]{ip}[/bold yellow] (all: {', '.join(resolution['resolved_addresses'])})"
        )
    else:
        console.print(f"  [bold green][+][/bold green] Direct IP Target  : [bold yellow]{ip}[/bold yellow]")

    for warn in recon_data["warnings"]:
        console.print(f"  [yellow][!][/yellow] {warn}")

    # Reverse DNS
    try:
        reverse = socket.gethostbyaddr(ip)[0]
        recon_data["reverse_dns"] = reverse
        console.print(f"  [bold green][+][/bold green] Reverse DNS       : [cyan]{reverse}[/cyan]")
    except (socket.herror, socket.gaierror, OSError):
        console.print("  [yellow][~][/yellow] Reverse DNS       : Not available")

    if recon_data["dns_records"]:
        console.print(f"  [bold green][+][/bold green] DNS Records       : {', '.join(recon_data['dns_records'].keys())}")

    # ASN / IP Range / Org (informational only — never auto-scanned)
    try:
        from ipwhois import IPWhois
        # ipwhois takes `timeout` on the constructor, not on lookup_rdap().
        result = IPWhois(ip, timeout=5).lookup_rdap(depth=1)
        asn = result.get("asn", "N/A")
        asn_desc = result.get("asn_description", "N/A")
        asn_cidr = result.get("asn_cidr", "N/A")
        country = result.get("asn_country_code", "N/A")
        net_name = result.get("network", {}).get("name", "N/A")
        recon_data.update({
            "asn": f"AS{asn} ({asn_desc})",
            "ip_range": asn_cidr,
            "org": net_name,
            "country": country,
        })
        console.print(f"  [bold green][+][/bold green] ASN               : [magenta]AS{asn}[/magenta] — {asn_desc}")
        console.print(f"  [bold green][+][/bold green] IP Range (CIDR)   : [bold yellow]{asn_cidr}[/bold yellow] (informational only)")
        console.print(f"  [bold green][+][/bold green] Organisation      : [cyan]{net_name}[/cyan]")
        console.print(f"  [bold green][+][/bold green] Country           : [cyan]{country}[/cyan]")
    except ImportError:
        console.print("  [yellow][~][/yellow] ipwhois not installed — skipping ASN lookup")
    except Exception as exc:
        recon_data["warnings"].append(f"ASN lookup failed: {exc}")
        console.print(f"  [yellow][~][/yellow] ASN Lookup failed : {exc}")

    # WHOIS
    try:
        import whois as _whois_lib
        w = _whois_lib.whois(target)
        if w is not None:
            registrar = _safe_whois_attr(w, "registrar")
            creation = _safe_whois_attr(w, "creation_date", "created")
            expiry = _safe_whois_attr(w, "expiration_date", "expires", "expiry_date")
            recon_data.update({"registrar": registrar, "created": creation, "expires": expiry})
            if registrar != "N/A":
                console.print(f"  [bold green][+][/bold green] Registrar         : [cyan]{registrar}[/cyan]")
            if creation != "N/A":
                console.print(f"  [bold green][+][/bold green] Domain Created    : [cyan]{creation}[/cyan]")
            if expiry != "N/A":
                console.print(f"  [bold green][+][/bold green] Domain Expires    : [cyan]{expiry}[/cyan]")
    except ImportError:
        console.print("  [yellow][~][/yellow] python-whois not installed — skipping WHOIS")
    except Exception as exc:
        recon_data["warnings"].append(f"WHOIS lookup failed: {exc}")
        console.print(f"  [yellow][~][/yellow] WHOIS error : {exc}")

    console.print()
    return recon_data


# ─────────────────────────────────────────────
#  PHASE 2 — ACCURACY-FIRST PORT SCANNER
# ─────────────────────────────────────────────

def _classify_errno(err_code: Optional[int]) -> Tuple[str, str]:
    if err_code is None or err_code == 0:
        return PORT_OPEN, "TCP handshake succeeded"

    err_name = errno.errorcode.get(err_code, f"ERRNO_{err_code}")
    if err_code == errno.ECONNREFUSED:
        return PORT_CLOSED, f"Connection refused ({err_name})"
    if err_code in (errno.ETIMEDOUT,):
        return PORT_FILTERED, f"Connection timed out ({err_name})"
    if err_code in (
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        getattr(errno, "ENETDOWN", -1),
        getattr(errno, "EHOSTDOWN", -1),
    ):
        return PORT_UNREACHABLE, f"Network/host unreachable ({err_name})"
    if err_code in (errno.ECONNRESET, errno.ECONNABORTED, errno.EPIPE):
        return PORT_UNKNOWN, f"Connection interrupted/reset ({err_name})"
    if err_code in (
        errno.EACCES,
        errno.EPERM,
        errno.EINVAL,
        errno.EMFILE,
        errno.ENFILE,
        errno.EAFNOSUPPORT,
        errno.EPROTONOSUPPORT,
    ):
        return PORT_ERROR, f"System/socket error ({err_name})"
    return PORT_UNKNOWN, f"Unclassified socket error ({err_name})"


def _single_connect_attempt(ip: str, port: int, timeout: float) -> Dict[str, Any]:
    ip_obj = ipaddress.ip_address(ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    addr: Tuple[Any, ...] = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)

    s: Optional[socket.socket] = None
    t0 = time.monotonic()
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(timeout)
        rc = s.connect_ex(addr)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if rc == 0:
            return {
                "state": PORT_OPEN,
                "errno": 0,
                "error_name": "OK",
                "reason": "TCP 3-way handshake completed",
                "rtt_ms": rtt_ms,
            }
        state, reason = _classify_errno(rc)
        return {
            "state": state,
            "errno": rc,
            "error_name": errno.errorcode.get(rc, f"ERRNO_{rc}"),
            "reason": reason,
            "rtt_ms": rtt_ms,
        }
    except socket.timeout:
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "state": PORT_FILTERED,
            "errno": errno.ETIMEDOUT,
            "error_name": "ETIMEDOUT",
            "reason": f"Socket timed out after {timeout:.2f}s without SYN-ACK or RST",
            "rtt_ms": rtt_ms,
        }
    except OSError as exc:
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        state, reason = _classify_errno(exc.errno)
        return {
            "state": state,
            "errno": exc.errno,
            "error_name": errno.errorcode.get(exc.errno, type(exc).__name__) if exc.errno else type(exc).__name__,
            "reason": f"{reason}: {exc}",
            "rtt_ms": rtt_ms,
        }
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def scan_port(
    ip: str,
    port: int,
    timeout: float = 3.0,
    retries: int = 2,
    delay: float = 0.0,
) -> Dict[str, Any]:
    """
    Probe a single TCP port with controlled retries for ambiguous/inconsistent states.
    Never treats timeouts as CLOSED or swallows socket errors.
    """
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid TCP port: {port}")

    attempts: List[Dict[str, Any]] = []
    max_attempts = 1 + max(0, retries)

    for idx in range(max_attempts):
        if delay > 0 and idx > 0:
            time.sleep(delay)
        attempt = _single_connect_attempt(ip, port, timeout)
        attempt["attempt"] = idx + 1
        attempts.append(attempt)

        # Definitive CLOSED or UNREACHABLE on first attempt doesn't need retries,
        # unless we want to confirm OPEN (confirm OPEN once if retries > 0 to detect flapping)
        if attempt["state"] in (PORT_CLOSED, PORT_UNREACHABLE, PORT_ERROR):
            break
        if attempt["state"] == PORT_OPEN:
            # Verify consistency if retries > 0, with 1 confirmation probe
            if idx == 0 and retries > 0:
                continue
            break
        # For FILTERED_OR_NO_RESPONSE or UNKNOWN (e.g. ECONNRESET), retry up to max_attempts

    states = [a["state"] for a in attempts]
    unique_states = set(states)
    consistent = len(unique_states) == 1

    if consistent:
        final_state = states[0]
        reason = attempts[-1]["reason"]
        if len(attempts) > 1:
            reason = f"{reason} (confirmed across {len(attempts)} attempts)"
    else:
        open_count = states.count(PORT_OPEN)
        if open_count > 0:
            # One OPEN out of two probes is flapping, not a confirmed open port.
            final_state = PORT_UNKNOWN if open_count * 2 <= len(states) else PORT_OPEN
            reason = (
                f"Inconsistent responses across {len(attempts)} attempts: "
                + ", ".join(states)
            )
        else:
            final_state = PORT_UNKNOWN
            reason = (
                f"Ambiguous/inconsistent non-open responses across {len(attempts)} attempts: "
                + ", ".join(states)
            )

    return {
        "port": port,
        "state": final_state,
        "consistent": consistent,
        "attempts": attempts,
        "reason": reason,
    }


def run_port_scan(
    ip: str,
    ports: Any = "top1000",
    timeout: float = 3.0,
    threads: int = 25,
    retries: int = 2,
    delay: float = 0.0,
) -> Dict[str, Any]:
    """
    Bounded-submission TCP connect scanner.
    Returns structured summary with all port states and open_ports list.
    """
    console.rule("[bold cyan]  PHASE 2 — PORT SCANNING  ")
    console.print()

    validate_scan_config(timeout=timeout, threads=threads, retries=retries, delay=delay, cache_ttl=0)
    if isinstance(ports, str):
        port_list = parse_port_spec(ports)
        label = "all 65,535" if ports == "full" else f"{len(port_list)} ({ports})"
    else:
        port_list = sorted(set(int(p) for p in ports))
        for p in port_list:
            if p < 1 or p > 65535:
                raise ValueError(f"Invalid port: {p}")
        label = f"{len(port_list)} custom"

    console.print(
        f"  [bold yellow][*][/bold yellow] Scanning {label} TCP ports on [bold white]{ip}[/bold white]"
        f" (workers={threads}, timeout={timeout}s, retries={retries}) ..."
    )

    port_results: Dict[int, Dict[str, Any]] = {}
    state_counts: Dict[str, int] = {
        PORT_OPEN: 0,
        PORT_CLOSED: 0,
        PORT_FILTERED: 0,
        PORT_UNREACHABLE: 0,
        PORT_UNKNOWN: 0,
        PORT_ERROR: 0,
    }
    max_in_flight = max(threads * 2, threads)

    with Progress(
        SpinnerColumn(style="bold green"),
        TextColumn("  [bold cyan]Scanning ports..."),
        BarColumn(bar_width=40),
        TextColumn("[bold white]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("scan", total=len(port_list))
        port_iter = iter(port_list)
        in_flight: Dict[Future, int] = {}

        with ThreadPoolExecutor(max_workers=threads) as executor:
            for _ in range(min(max_in_flight, len(port_list))):
                p = next(port_iter, None)
                if p is None:
                    break
                in_flight[executor.submit(scan_port, ip, p, timeout, retries, delay)] = p

            while in_flight:
                done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                for fut in done:
                    p = in_flight.pop(fut)
                    try:
                        res = fut.result()
                    except Exception as exc:
                        res = {
                            "port": p,
                            "state": PORT_ERROR,
                            "consistent": False,
                            "attempts": [],
                            "reason": f"Worker exception: {exc}",
                        }
                    port_results[p] = res
                    state_counts[res["state"]] = state_counts.get(res["state"], 0) + 1
                    progress.update(task, advance=1)

                    next_p = next(port_iter, None)
                    if next_p is not None:
                        if delay > 0:
                            time.sleep(delay)
                        in_flight[executor.submit(scan_port, ip, next_p, timeout, retries, delay)] = next_p

    open_ports = sorted(p for p, r in port_results.items() if r["state"] == PORT_OPEN)
    inconsistent_ports = sorted(p for p, r in port_results.items() if not r["consistent"])

    if open_ports:
        console.print(
            f"  [bold green][+][/bold green] OPEN ({len(open_ports)}): "
            f"[bold yellow]{', '.join(map(str, open_ports))}[/bold yellow]"
        )
    else:
        console.print("  [yellow][~][/yellow] No OPEN ports observed.")

    console.print(
        "  [dim]State breakdown — "
        f"OPEN: {state_counts[PORT_OPEN]}, "
        f"CLOSED: {state_counts[PORT_CLOSED]}, "
        f"FILTERED_OR_NO_RESPONSE: {state_counts[PORT_FILTERED]}, "
        f"UNREACHABLE: {state_counts[PORT_UNREACHABLE]}, "
        f"UNKNOWN: {state_counts[PORT_UNKNOWN]}, "
        f"ERROR: {state_counts[PORT_ERROR]}[/dim]"
    )
    if inconsistent_ports:
        console.print(
            f"  [yellow][!][/yellow] Inconsistent responses on ports: {', '.join(map(str, inconsistent_ports))}"
        )
    console.print()

    return {
        "scanned_ip": ip,
        "total_scanned": len(port_list),
        "open_ports": open_ports,
        "state_counts": state_counts,
        "inconsistent_ports": inconsistent_ports,
        "ports": port_results,
    }


# ─────────────────────────────────────────────
#  PHASE 3 — TLS INSPECTION & OS HEURISTIC
# ─────────────────────────────────────────────

def _match_hostname_pattern(pattern: str, hostname: str) -> bool:
    """RFC 6125-style single-label wildcard matching."""
    pattern = pattern.lower().strip()
    hostname = hostname.lower().strip()
    if pattern == hostname:
        return True
    if pattern.startswith("*.") and pattern.count("*") == 1:
        suffix = pattern[1:]  # '.example.com'
        if hostname.endswith(suffix) and hostname.count(".") == pattern.count("."):
            prefix = hostname[: -len(suffix)]
            return bool(prefix) and "." not in prefix
    return False


def _extract_cert_with_cryptography(der_bytes: bytes, hostname: Optional[str], ip: str) -> Dict[str, Any]:
    cert = x509.load_der_x509_certificate(der_bytes)
    def _oid_label(oid):
        return getattr(oid, "_name", None) or oid.dotted_string

    subject_attrs = [f"{_oid_label(a.oid)}={a.value}" for a in cert.subject]
    issuer_attrs = [f"{_oid_label(a.oid)}={a.value}" for a in cert.issuer]

    not_before_dt = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after_dt = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    now_dt = datetime.now(timezone.utc)
    is_expired = now_dt > not_after_dt or now_dt < not_before_dt

    sans: List[str] = []
    dns_sans: List[str] = []
    ip_sans: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in san_ext:
            if isinstance(name, x509.DNSName):
                sans.append(f"DNS:{name.value}")
                dns_sans.append(name.value)
            elif isinstance(name, x509.IPAddress):
                ip_str = str(name.value)
                sans.append(f"IP Address:{ip_str}")
                ip_sans.append(ip_str)
    except x509.ExtensionNotFound:
        pass

    self_signed = cert.issuer == cert.subject
    if self_signed:
        try:
            pub = cert.public_key()
            if isinstance(pub, rsa.RSAPublicKey):
                pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        except Exception:
            # Issuer == Subject even if signature check uses unsupported algorithm
            pass

    hostname_matched: Optional[bool] = None
    if hostname:
        hostname_matched = any(_match_hostname_pattern(pat, hostname) for pat in dns_sans)
        if not hostname_matched and not sans:
            cn_vals = [attr.value for attr in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
            hostname_matched = any(_match_hostname_pattern(cn, hostname) for cn in cn_vals)
    else:
        # Direct IP target: check IP SANs if present
        hostname_matched = ip in ip_sans if ip_sans else None

    return {
        "subject": ", ".join(subject_attrs) if subject_attrs else "N/A",
        "issuer": ", ".join(issuer_attrs) if issuer_attrs else "N/A",
        "not_before": not_before_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "is_expired": is_expired,
        "sans": sans,
        "self_signed": self_signed,
        "hostname_matched": hostname_matched,
    }


def inspect_tls(
    ip: str,
    port: int,
    timeout: float = 3.0,
    hostname: Optional[str] = None,
    cafile: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspect TLS handshake, cipher suite, certificate metadata, and trust chain separately.
    Does NOT confuse collecting certificate metadata with trusting the certificate.
    """
    ip_obj = ipaddress.ip_address(ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    addr: Tuple[Any, ...] = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    sni = hostname if hostname and not is_ip_address(hostname) else None

    result: Dict[str, Any] = {
        "tls_detected": False,
        "sni_used": sni,
        "tls_version": None,
        "cipher": None,
        "cipher_bits": None,
        "trust_verified": False,
        "trust_status": "NOT_TESTED",
        "trust_error": None,
        "hostname_matched": None,
        "is_expired": None,
        "self_signed": None,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "sans": [],
        "limitations": [],
    }

    # Step 1: Attempt strict trust-chain validation
    verify_ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    verify_ctx.check_hostname = bool(sni)
    verify_ctx.verify_mode = ssl.CERT_REQUIRED
    if not sni:
        result["limitations"].append("Target is an IP address without hostname; SNI and hostname matching are limited.")

    s_ver: Optional[ssl.SSLSocket] = None
    raw: Optional[socket.socket] = None
    try:
        raw = socket.socket(family, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.connect(addr)
        s_ver = verify_ctx.wrap_socket(raw, server_hostname=sni)
        raw = None  # ownership transferred to the TLS socket
        result["tls_detected"] = True
        result["tls_version"] = s_ver.version()
        c_info = s_ver.cipher()
        if c_info:
            result["cipher"] = c_info[0]
            result["cipher_bits"] = c_info[2]
        result["trust_verified"] = True
        result["trust_status"] = "TRUSTED" if sni else "TRUSTED_CHAIN_NO_HOSTNAME_CHECK"
        der_bytes = s_ver.getpeercert(binary_form=True)
        if der_bytes and HAS_CRYPTOGRAPHY:
            result.update(_extract_cert_with_cryptography(der_bytes, sni, ip))
        elif s_ver.getpeercert():
            cert_dict = s_ver.getpeercert()
            result["not_after"] = cert_dict.get("notAfter")
            result["not_before"] = cert_dict.get("notBefore")
            result["sans"] = [f"{t}:{v}" for t, v in cert_dict.get("subjectAltName", [])]
            result["hostname_matched"] = True if sni else None
        return result
    except ssl.SSLCertVerificationError as exc:
        result["tls_detected"] = True
        result["trust_verified"] = False
        result["trust_status"] = "UNTRUSTED"
        result["trust_error"] = str(exc)
    except ssl.SSLError as exc:
        result["trust_status"] = "HANDSHAKE_FAILED"
        result["trust_error"] = f"SSL handshake failed: {exc}"
        return result
    except (socket.timeout, OSError) as exc:
        result["trust_status"] = "CONNECTION_FAILED"
        result["trust_error"] = f"Connection failed during TLS probe: {exc}"
        return result
    finally:
        if s_ver is not None:
            try:
                s_ver.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass

    # Step 2: Verification failed (e.g. self-signed, expired, hostname mismatch) —
    # connect with CERT_NONE solely to extract DER certificate metadata for inspection.
    noverify_ctx = ssl.create_default_context()
    noverify_ctx.check_hostname = False
    noverify_ctx.verify_mode = ssl.CERT_NONE
    s_meta: Optional[ssl.SSLSocket] = None
    raw_meta: Optional[socket.socket] = None
    try:
        raw_meta = socket.socket(family, socket.SOCK_STREAM)
        raw_meta.settimeout(timeout)
        raw_meta.connect(addr)
        s_meta = noverify_ctx.wrap_socket(raw_meta, server_hostname=sni)
        raw_meta = None  # ownership transferred to the TLS socket
        result["tls_detected"] = True
        result["tls_version"] = s_meta.version()
        c_info = s_meta.cipher()
        if c_info:
            result["cipher"] = c_info[0]
            result["cipher_bits"] = c_info[2]
        der_bytes = s_meta.getpeercert(binary_form=True)
        if der_bytes and HAS_CRYPTOGRAPHY:
            result.update(_extract_cert_with_cryptography(der_bytes, sni, ip))
        elif der_bytes:
            result["limitations"].append("cryptography library not installed; unable to parse untrusted DER certificate.")
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        result["limitations"].append(f"Metadata extraction failed after untrusted handshake: {exc}")
    finally:
        if s_meta is not None:
            try:
                s_meta.close()
            except OSError:
                pass
        if raw_meta is not None:
            try:
                raw_meta.close()
            except OSError:
                pass

    return result


def _icmp_checksum(data: bytes) -> int:
    s = 0
    n = len(data) % 2
    for i in range(0, len(data) - n, 2):
        s = (s + ((data[i] << 8) + data[i + 1])) & 0xFFFF
    if n:
        s = (s + (data[-1] << 8)) & 0xFFFF
    s = (s >> 16) + (s & 0xFFFF)
    s += (s >> 16)
    return ~s & 0xFFFF


def _classify_ttl(ttl: int, method: str) -> Dict[str, Any]:
    if ttl <= 64:
        family = "Linux/Unix-like (typical initial TTL 64)"
    elif ttl <= 128:
        family = "Windows-like (typical initial TTL 128)"
    else:
        family = "Network/Embedded-like (typical initial TTL 255)"
    return {
        "observed_ttl": ttl,
        "method": method,
        "candidate_family": family,
        "confidence": CONF_LOW,
        "caveat": (
            "TTL is a weak heuristic only: network hops decrement TTL and NAT, "
            "firewalls, or custom sysctl settings can alter it. Cannot definitively identify OS."
        ),
    }


def fingerprint_os(ip: str) -> Dict[str, Any]:
    """TTL-based OS heuristic with explicit uncertainty and confidence."""
    ip_obj = ipaddress.ip_address(ip)
    if ip_obj.version == 4:
        s: Optional[socket.socket] = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            s.settimeout(3.0)
            icmp_id = os.getpid() & 0xFFFF
            payload = b"slimescanner-ttlcheck"
            header = struct.pack("bbHHH", 8, 0, 0, icmp_id, 1)
            checksum = _icmp_checksum(header + payload)
            packet = struct.pack("bbHHH", 8, 0, checksum, icmp_id, 1) + payload
            s.sendto(packet, (ip, 0))
            recv, _ = s.recvfrom(1024)
            if len(recv) >= 9:
                ttl = struct.unpack("B", recv[8:9])[0]
                return _classify_ttl(ttl, "icmp_raw")
        except (PermissionError, OSError):
            pass
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    try:
        ping_bin = "ping6" if ip_obj.version == 6 and platform.system() != "Windows" else "ping"
        cmd = [ping_bin, "-n" if platform.system() == "Windows" else "-c", "1", ip]
        raw = subprocess.check_output(cmd, timeout=5, stderr=subprocess.DEVNULL)
        out = raw.decode("utf-8", errors="replace")
        m = re.search(r"(?:ttl|hlim)[=:\s]+(\d+)", out, re.IGNORECASE)
        if m:
            return _classify_ttl(int(m.group(1)), "ping_subprocess")
    except Exception:
        pass

    return {
        "observed_ttl": None,
        "method": "unavailable",
        "candidate_family": "UNKNOWN",
        "confidence": CONF_UNKNOWN,
        "caveat": "No ICMP/ping TTL observation available (raw sockets may require elevated privileges or ICMP may be filtered).",
    }


# ─────────────────────────────────────────────
#  PHASE 3 — PROTOCOL-DRIVEN FINGERPRINTING
# ─────────────────────────────────────────────

PORT_SERVICE_MAP: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-TLS",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    1883: "MQTT", 2181: "Zookeeper", 2375: "Docker", 2376: "Docker-TLS",
    3000: "Grafana", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5601: "Kibana", 5672: "RabbitMQ", 5900: "VNC", 6379: "Redis",
    7001: "WebLogic", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "Jupyter",
    9000: "Portainer", 9090: "Prometheus", 9200: "Elasticsearch",
    9300: "Elastic-Transport", 10250: "Kubelet", 11211: "Memcached",
    15672: "RabbitMQ-Mgmt", 27017: "MongoDB", 50070: "Hadoop", 61616: "ActiveMQ",
}

TLS_LIKELY_PORTS: Set[int] = {443, 465, 636, 993, 995, 2376, 6443, 7443, 8443, 9443}


def _recv_some(sock: socket.socket, max_bytes: int = 4096) -> bytes:
    chunks: List[bytes] = []
    total = 0
    for _ in range(6):
        try:
            chunk = sock.recv(1024)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total >= max_bytes:
                break
        except socket.timeout:
            break
        except OSError:
            break
    return b"".join(chunks)


def _send_probe(
    ip: str,
    port: int,
    timeout: float,
    probe: bytes,
    use_tls: bool = False,
    sni: Optional[str] = None,
) -> bytes:
    ip_obj = ipaddress.ip_address(ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    addr: Tuple[Any, ...] = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)

    s: Optional[socket.socket] = None
    raw: Optional[socket.socket] = None
    try:
        raw = socket.socket(family, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.connect(addr)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(raw, server_hostname=sni)
        else:
            s = raw
        raw = None  # ownership transferred to s (or to the failed wrap attempt)
        if probe:
            s.sendall(probe)
        return _recv_some(s)
    except (ssl.SSLError, socket.timeout, OSError):
        return b""
    finally:
        for sock in (s, raw):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def _parse_mysql_handshake(raw: bytes) -> Optional[Tuple[str, str]]:
    """Parse MySQL/MariaDB initial handshake packet (protocol v10)."""
    if len(raw) < 7:
        return None
    pkt_len = int.from_bytes(raw[0:3], "little")
    seq_id = raw[3]
    proto_ver = raw[4]
    if seq_id != 0 or proto_ver != 10 or pkt_len < 10:
        return None
    end_idx = raw.find(b"\x00", 5)
    if end_idx == -1:
        return None
    ver_str = raw[5:end_idx].decode("utf-8", errors="ignore").strip()
    if not ver_str or not re.match(r"^\d+\.\d+", ver_str):
        return None
    if "mariadb" in ver_str.lower():
        m = re.match(r"^([\d.]+)-MariaDB", ver_str, re.IGNORECASE)
        return ("MariaDB", m.group(1) if m else ver_str)
    m = re.match(r"^([\d.]+)", ver_str)
    return ("MySQL", m.group(1) if m else ver_str)


def parse_service_response(
    raw: bytes,
    probe_name: str,
    is_tls: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Protocol-specific response parser. Never guesses versions from unrelated text
    or port numbers. Returns structured evidence dict or None if unrecognized.
    """
    if not raw:
        return None

    # Binary MySQL handshake check before UTF-8 decode
    if probe_name == "passive_banner" and not is_tls:
        mysql_res = _parse_mysql_handshake(raw)
        if mysql_res:
            prod, ver = mysql_res
            return {
                "observed_protocol": "MySQL",
                "identified_product": prod,
                "detected_version": ver,
                "detection_method": "protocol_parser",
                "confidence": CONF_HIGH,
                "raw_evidence": repr(raw[:120]),
            }

    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return None

    # 1. SSH (RFC 4253: must start with SSH-<protoversion>-)
    m_ssh = re.match(r"^SSH-(\d+\.\d+)-([^\r\n\s]+)", text)
    if m_ssh:
        sw = m_ssh.group(2)
        prod, ver, conf = None, None, CONF_HIGH
        m_openssh = re.match(r"^OpenSSH_([\d.p]+)", sw)
        if m_openssh:
            prod = "OpenSSH"
            ver = m_openssh.group(1)
        elif sw.lower().startswith("dropbear_"):
            prod = "Dropbear SSH"
            ver = sw.split("_", 1)[1]
        return {
            "observed_protocol": "SSH",
            "identified_product": prod,
            "detected_version": ver,
            "detection_method": "protocol_parser",
            "confidence": conf,
            "raw_evidence": text[:200],
        }

    # 2. HTTP / HTTPS (must start with HTTP/<ver> <3-digit code>)
    m_http = re.match(r"^HTTP/(\d\.\d)\s+(\d{3})\b", text)
    if m_http:
        proto = "HTTPS" if is_tls else "HTTP"
        headers_part, _, body_part = text.partition("\r\n\r\n")
        if not body_part and "\n\n" in text:
            headers_part, _, body_part = text.partition("\n\n")

        server_hdr = ""
        powered_hdr = ""
        content_type = ""
        for line in headers_part.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                if kl == "server":
                    server_hdr = v.strip()
                elif kl == "x-powered-by":
                    powered_hdr = v.strip()
                elif kl == "content-type":
                    content_type = v.strip().lower()

        prod = None
        ver = None
        conf = CONF_MEDIUM

        http_server_patterns = [
            (r"^nginx/([\d.]+)", "nginx"),
            (r"^Apache/([\d.]+)", "Apache httpd"),
            (r"^Apache-Coyote/([\d.]+)", "Apache Tomcat"),
            (r"^Tomcat/([\d.]+)", "Apache Tomcat"),
            (r"^Microsoft-IIS/([\d.]+)", "Microsoft IIS"),
            (r"^lighttpd/([\d.]+)", "lighttpd"),
            (r"^LiteSpeed(?:/([\d.]+))?", "LiteSpeed"),
        ]
        for pat, name in http_server_patterns:
            ms = re.search(pat, server_hdr, re.IGNORECASE)
            if ms:
                prod = name
                ver = ms.group(1) if ms.lastindex and ms.group(1) else None
                conf = CONF_HIGH if ver else CONF_MEDIUM
                break

        if not prod and server_hdr:
            # Generic Server header without known parser match
            if server_hdr.lower().startswith("apache"):
                prod = "Apache httpd"
                conf = CONF_LOW
            elif server_hdr.lower().startswith("nginx"):
                prod = "nginx"
                conf = CONF_LOW

        # Check Elasticsearch only when JSON response contains explicit Elasticsearch markers
        if not prod and "json" in content_type and "You Know, for Search" in body_part:
            me = re.search(r'"number"\s*:\s*"([\d.]+)"', body_part)
            if me:
                prod = "Elasticsearch"
                ver = me.group(1)
                conf = CONF_HIGH

        # PHP X-Powered-By fallback if no server product/version was found
        if not prod and powered_hdr:
            mp = re.search(r"^PHP/([\d.]+)", powered_hdr, re.IGNORECASE)
            if mp:
                prod = "PHP"
                ver = mp.group(1)
                conf = CONF_HIGH

        return {
            "observed_protocol": proto,
            "identified_product": prod,
            "detected_version": ver,
            "detection_method": "protocol_parser",
            "confidence": conf,
            "raw_evidence": headers_part[:240],
        }

    # 3. FTP / SMTP (220 greeting)
    if re.match(r"^220[- ]", text):
        is_smtp = probe_name == "smtp_ehlo" or "ESMTP" in text.upper() or "SMTP" in text.upper()
        proto = "SMTPS" if (is_smtp and is_tls) else ("SMTP" if is_smtp else "FTP")
        ftp_smtp_patterns = [
            (r"\bvsftpd\s+([\d.]+)", "vsftpd"),
            (r"\bProFTPD\s+([\d.]+)", "ProFTPD"),
            (r"\bFileZilla\s+Server\s+([\d.]+)", "FileZilla Server"),
            (r"\bPure-FTPd\b(?:\s+([\d.]+))?", "Pure-FTPd"),
            (r"\bPostfix\b", "Postfix"),
            (r"\bExim\s+([\d.]+)", "Exim"),
        ]
        prod, ver = None, None
        for pat, name in ftp_smtp_patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                prod = name
                ver = m.group(1) if m.lastindex and m.group(1) else None
                break
        return {
            "observed_protocol": proto,
            "identified_product": prod,
            "detected_version": ver,
            "detection_method": "protocol_parser",
            "confidence": CONF_HIGH if prod else CONF_MEDIUM,
            "raw_evidence": text[:200],
        }

    # 4. POP3 (+OK) / IMAP (* OK)
    if text.startswith("+OK"):
        prod = "Dovecot" if "dovecot" in text.lower() else None
        return {
            "observed_protocol": "POP3S" if is_tls else "POP3",
            "identified_product": prod,
            "detected_version": None,
            "detection_method": "protocol_parser",
            "confidence": CONF_MEDIUM if prod else CONF_LOW,
            "raw_evidence": text[:200],
        }
    if text.startswith("* OK"):
        prod = "Dovecot" if "dovecot" in text.lower() else None
        return {
            "observed_protocol": "IMAPS" if is_tls else "IMAP",
            "identified_product": prod,
            "detected_version": None,
            "detection_method": "protocol_parser",
            "confidence": CONF_MEDIUM if prod else CONF_LOW,
            "raw_evidence": text[:200],
        }

    # 5. Redis (only when Redis probe was sent and RESP markers match)
    if probe_name == "redis_info":
        m_redis = re.search(r"redis_version:([\d.]+)", text)
        if m_redis:
            return {
                "observed_protocol": "Redis",
                "identified_product": "Redis",
                "detected_version": m_redis.group(1),
                "detection_method": "protocol_parser",
                "confidence": CONF_HIGH,
                "raw_evidence": text[:200],
            }
        if text.startswith("-NOAUTH") or text.startswith("-ERR"):
            return {
                "observed_protocol": "Redis",
                "identified_product": "Redis",
                "detected_version": None,
                "detection_method": "protocol_parser",
                "confidence": CONF_MEDIUM,
                "raw_evidence": text[:200],
            }

    # 6. Memcached (only on memcached_version probe AND anchored ^VERSION <ver>$)
    if probe_name == "memcached_version":
        m_mc = re.match(r"^VERSION\s+([\d.]+)\s*$", text)
        if m_mc:
            return {
                "observed_protocol": "Memcached",
                "identified_product": "Memcached",
                "detected_version": m_mc.group(1),
                "detection_method": "protocol_parser",
                "confidence": CONF_HIGH,
                "raw_evidence": text[:100],
            }

    return None


# ─────────────────────────────────────────────
#  BANNER-DERIVED OS HINTS
# ─────────────────────────────────────────────

# Deliberately narrow: only high-signal markers commonly exposed in service
# banners / HTTP Server headers. IIS is an application, not an OS, but it is
# only shipped with Windows, so it is treated as a Windows indicator here.
_BANNER_OS_INDICATORS: Tuple[Tuple[str, str], ...] = (
    ("debian", "Debian"),
    ("ubuntu", "Ubuntu"),
    ("red hat", "Red Hat"),
    ("red-hat", "Red Hat"),
    ("redhat", "Red Hat"),
    ("centos", "CentOS"),
    ("iis", "Windows"),
    ("windows", "Windows"),
)


def _extract_os_from_banner(service_info: Dict[str, Any]) -> Optional[str]:
    """Return a coarse OS family hint from ``service_info['raw_evidence']``.

    Banners are attacker-controlled, so this is only a hint used to resolve
    OS-specific NVD ``cpeMatch`` requirements. Unknown banners yield ``None``
    (indeterminate) rather than a guess based on the listening port. When
    several markers appear, the earliest one in the banner wins.
    """
    banner = service_info.get("raw_evidence")
    if not isinstance(banner, str) or not banner:
        return None

    text = banner.lower()
    hits: List[Tuple[int, str]] = []
    for marker, os_name in _BANNER_OS_INDICATORS:
        # Non-alphanumeric boundaries prevent e.g. "ubuntu" inside another word.
        pattern = r"(?<![a-z0-9])" + re.escape(marker) + r"(?![a-z0-9])"
        match = re.search(pattern, text)
        if match:
            hits.append((match.start(), os_name))

    if not hits:
        return None
    hits.sort(key=lambda item: item[0])
    return hits[0][1]


def fingerprint_service(
    ip: str,
    port: int,
    timeout: float = 3.0,
    hostname: Optional[str] = None,
    os_fp: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Identify service and version from actual protocol evidence.
    Supports TLS and plaintext detection regardless of port number.
    """
    host_hdr = hostname or ip
    sni = hostname if hostname and not is_ip_address(hostname) else None
    expected_svc = PORT_SERVICE_MAP.get(port, "unknown")

    http_probe = (
        f"GET / HTTP/1.0\r\n"
        f"Host: {host_hdr}\r\n"
        f"User-Agent: {SCANNER_USER_AGENT}\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    tls_info: Dict[str, Any] = {}
    parsed: Optional[Dict[str, Any]] = None
    probe_used = "none"

    # Try TLS first on TLS-likely ports; fall back to plaintext if TLS fails
    try_tls_first = port in TLS_LIKELY_PORTS
    if try_tls_first:
        tls_info = inspect_tls(ip, port, timeout=timeout, hostname=hostname)
        if tls_info.get("tls_detected"):
            probe_used = "tls_http_get"
            raw = _send_probe(ip, port, timeout, http_probe, use_tls=True, sni=sni)
            parsed = parse_service_response(raw, "http_get", is_tls=True)
            if not parsed:
                raw_passive = _send_probe(ip, port, timeout, b"", use_tls=True, sni=sni)
                parsed = parse_service_response(raw_passive, "passive_banner", is_tls=True)
                if parsed:
                    probe_used = "tls_passive_banner"

    # Plaintext probing sequence (protocol-driven, not strictly port-locked)
    if not parsed and not tls_info.get("tls_detected"):
        probe_sequence: List[Tuple[str, bytes]] = [("passive_banner", b"")]
        if port in (25, 587):
            probe_sequence.append(("smtp_ehlo", b"EHLO slime-scanner.local\r\n"))
            probe_sequence.append(("http_get", http_probe))
        elif port == 6379:
            probe_sequence.append(("redis_info", b"INFO server\r\n"))
        elif port == 11211:
            probe_sequence.append(("memcached_version", b"version\r\n"))
        else:
            probe_sequence.append(("http_get", http_probe))
            if port not in (80, 8080, 8000, 8008, 8443):
                probe_sequence.append(("smtp_ehlo", b"EHLO slime-scanner.local\r\n"))
                probe_sequence.append(("redis_info", b"INFO server\r\n"))
                probe_sequence.append(("memcached_version", b"version\r\n"))

        for p_name, p_bytes in probe_sequence:
            raw = _send_probe(ip, port, timeout, p_bytes, use_tls=False)
            # Detect TLS ServerHello / Alert if server expects TLS on non-standard port
            if raw and len(raw) >= 3 and raw[0] in (0x15, 0x16) and raw[1] == 0x03:
                tls_info = inspect_tls(ip, port, timeout=timeout, hostname=hostname)
                if tls_info.get("tls_detected"):
                    probe_used = "tls_http_get"
                    raw_tls = _send_probe(ip, port, timeout, http_probe, use_tls=True, sni=sni)
                    parsed = parse_service_response(raw_tls, "http_get", is_tls=True)
                    break
            candidate = parse_service_response(raw, p_name, is_tls=False)
            if candidate:
                parsed = candidate
                probe_used = p_name
                break

        # If plaintext yielded nothing on an unknown/alt port, check if TLS is spoken
        if not parsed and not tls_info.get("tls_detected") and not try_tls_first:
            tls_probe = inspect_tls(ip, port, timeout=timeout, hostname=hostname)
            if tls_probe.get("tls_detected"):
                tls_info = tls_probe
                probe_used = "tls_http_get"
                raw_tls = _send_probe(ip, port, timeout, http_probe, use_tls=True, sni=sni)
                parsed = parse_service_response(raw_tls, "http_get", is_tls=True)

    if parsed:
        observed_protocol = parsed["observed_protocol"]
        identified_product = parsed["identified_product"]
        detected_version = parsed["detected_version"]
        raw_evidence = parsed["raw_evidence"]
        detection_method = parsed["detection_method"]
        confidence = parsed["confidence"]
    elif tls_info.get("tls_detected"):
        observed_protocol = "TLS"
        identified_product = None
        detected_version = None
        raw_evidence = f"TLS handshake ({tls_info.get('tls_version')}, {tls_info.get('cipher')})"
        detection_method = "tls_handshake"
        confidence = CONF_LOW
    else:
        observed_protocol = "UNKNOWN"
        identified_product = None
        detected_version = None
        raw_evidence = ""
        detection_method = "unknown"
        confidence = CONF_UNKNOWN

    display_service = identified_product or (observed_protocol if observed_protocol != "UNKNOWN" else "UNKNOWN")
    return {
        "port": port,
        "expected_service_by_port": expected_svc,
        "observed_protocol": observed_protocol,
        "identified_product": identified_product,
        "detected_version": detected_version,
        "service": display_service,
        "version": detected_version or "",
        "raw_evidence": raw_evidence,
        "probe_used": probe_used,
        "detection_method": detection_method,
        "confidence": confidence,
        "banner": raw_evidence[:200],
        "tls_info": tls_info,
        "os_fingerprint": os_fp or {},
    }


def run_service_detection(
    ip: str,
    open_ports: Sequence[int],
    timeout: float = 3.0,
    hostname: Optional[str] = None,
) -> Dict[int, Dict[str, Any]]:
    console.rule("[bold cyan]  PHASE 3 — SERVICE & VERSION DETECTION  ")
    console.print()

    if not open_ports:
        console.print("  [yellow][~][/yellow] No open ports to probe.")
        console.print()
        return {}

    os_fp = fingerprint_os(ip)
    console.print(
        f"  [bold green][+][/bold green] OS Heuristic         : [bold magenta]{os_fp['candidate_family']}[/bold magenta]"
        f" (TTL={os_fp['observed_ttl']}, confidence={os_fp['confidence']})"
    )
    console.print(f"      [dim]{os_fp['caveat']}[/dim]")
    console.print()

    services: Dict[int, Dict[str, Any]] = {}
    for port in open_ports:
        svc_info = fingerprint_service(ip, port, timeout=timeout, hostname=hostname, os_fp=os_fp)
        # Banner-derived OS hint (may legitimately be None when no OS marker is exposed).
        svc_info["detected_os"] = _extract_os_from_banner(svc_info)
        services[port] = svc_info

        ver_str = f"[bold white]{svc_info['detected_version']}[/bold white]" if svc_info["detected_version"] else "[dim]version unknown[/dim]"
        tls_info = svc_info.get("tls_info") or {}
        tls_str = ""
        if tls_info.get("tls_detected"):
            tls_str = f" [dim][TLS: {tls_info.get('tls_version', '?')}, trust={tls_info.get('trust_status')}][/dim]"
        os_str = f" [dim][OS hint: {svc_info['detected_os']}][/dim]" if svc_info["detected_os"] else ""

        console.print(
            f"  [bold green][+][/bold green] Port [bold yellow]{port:<6}[/bold yellow] -> "
            f"[bold cyan]{svc_info['observed_protocol']}[/bold cyan] / "
            f"[bold white]{svc_info['identified_product'] or 'unidentified'}[/bold white] "
            f"{ver_str} [dim](conf={svc_info['confidence']}, via {svc_info['probe_used']})[/dim]{tls_str}{os_str}"
        )
        if tls_info.get("tls_detected") and tls_info.get("not_after"):
            console.print(
                f"      [dim]Cert Subject: {tls_info.get('subject')} | Expires: {tls_info.get('not_after')} | "
                f"Expired: {tls_info.get('is_expired')} | Self-signed: {tls_info.get('self_signed')}[/dim]"
            )

    console.print()
    return services


# ─────────────────────────────────────────────
#  PHASE 4 — EVIDENCE-BASED CVE ENGINE & CACHE
# ─────────────────────────────────────────────

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve_cache.db")

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "UNKNOWN": 0}
SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "bold yellow",
    "LOW": "yellow",
    "NONE": "dim",
    "UNKNOWN": "dim",
}

CPE_MAP: Dict[str, Tuple[str, str]] = {
    "openssh": ("openbsd", "openssh"),
    "dropbear ssh": ("dropbear_ssh_project", "dropbear_ssh"),
    "nginx": ("f5", "nginx"),
    "apache httpd": ("apache", "http_server"),
    "apache tomcat": ("apache", "tomcat"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "litespeed": ("litespeedtech", "litespeed_web_server"),
    "php": ("php", "php"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "mongodb": ("mongodb", "mongodb"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "memcached": ("memcached", "memcached"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "filezilla server": ("filezilla-project", "filezilla_server"),
    "pure-ftpd": ("pureftpd", "pure-ftpd"),
    "exim": ("exim", "exim"),
    "postfix": ("postfix", "postfix"),
    "dovecot": ("dovecot", "dovecot"),
    "openssl": ("openssl", "openssl"),
}

_nvd_request_times: List[float] = []
_nvd_rate_lock = threading.Lock()


def escape_cpe_component(val: str) -> str:
    """Escape special characters in a CPE 2.3 formatted string component per NISTIR 7695."""
    special = set(r'\!*?"#$%&\'()+,/:;<=>@[]^`{|}~')
    out: List[str] = []
    for ch in val:
        if ch in special:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def build_cpe_23(vendor: str, product: str, version: str) -> str:
    v_esc = escape_cpe_component(vendor.lower())
    p_esc = escape_cpe_component(product.lower())
    ver_esc = escape_cpe_component(version.lower()) if version else "*"
    return f"cpe:2.3:a:{v_esc}:{p_esc}:{ver_esc}:*:*:*:*:*:*:*"


# Pre-release markers rank BELOW the final release; other alpha suffixes (OpenSSH 'p')
# rank ABOVE it. NVD ranges such as "before 1.0.0" depend on this ordering.
_PRERELEASE_TAGS = {"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "test", "a", "b"}


def normalize_version_tokens(version: str) -> List[Tuple[int, Any]]:
    """Tokenize a version into (rank, value): -1 prerelease, 0 numeric, 1 patch tag."""
    cleaned = version.strip().lower()
    parts = re.findall(r"\d+|[a-z]+", cleaned)
    tokens: List[Tuple[int, Any]] = []
    for part in parts:
        if part.isdigit():
            tokens.append((0, int(part)))
        elif part in _PRERELEASE_TAGS:
            tokens.append((-1, part))
        else:
            tokens.append((1, part))
    return tokens


def compare_versions(v1: str, v2: str) -> int:
    """Return -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2."""
    t1 = normalize_version_tokens(v1)
    t2 = normalize_version_tokens(v2)
    max_len = max(len(t1), len(t2))
    for i in range(max_len):
        a = t1[i] if i < len(t1) else (0, 0)
        b = t2[i] if i < len(t2) else (0, 0)
        if a[0] != b[0]:
            return -1 if a[0] < b[0] else 1
        if a[1] != b[1]:
            return -1 if a[1] < b[1] else 1
    return 0


def _parse_cpe_23_uri(cpe_uri: str) -> Optional[Tuple[str, str, str]]:
    """Extract (vendor, product, version) from a CPE 2.3 string."""
    parts = re.split(r"(?<!\\):", cpe_uri)
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return parts[3].lower(), parts[4].lower(), parts[5].lower()


# Internal reason tags: human-readable in reports, machine-checkable when
# deciding whether an applicability result is positive, negative or uncertain.
_REASON_POSITIVE = "MATCHED:"
_REASON_EXCLUSION_NOT_APPLICABLE = "EXCLUSION-NOT-APPLICABLE:"
_REASON_EXCLUSION_APPLIES = "EXCLUSION-APPLIES:"
_REASON_EXCLUSION_UNVERIFIED = "EXCLUSION-UNVERIFIED:"

# Canonical banner OS hint -> CPE 2.3 vendor/product aliases (OS part only).
# Versions are intentionally not compared: a banner reveals the OS family,
# not whether a vendor backport has been installed.
_OS_CPE_ALIASES: Dict[str, Set[str]] = {
    "ubuntu": {"canonical", "ubuntu", "ubuntu_linux"},
    "debian": {"debian", "debian_linux"},
    "red hat": {"redhat", "red_hat", "red_hat_enterprise_linux", "rhel"},
    "centos": {"centos", "centos_linux"},
    "windows": {"microsoft", "windows", "internet_information_services"},
}


def _normalize_os_hint(value: str) -> str:
    """Normalize an OS hint for alias lookup ('Ubuntu Linux' -> 'ubuntu linux')."""
    return " ".join(re.sub(r"[_/\-]+", " ", value).lower().split())


def _os_matches_cpe(detected_os: Optional[str], cpe_uri: str) -> Optional[bool]:
    """Decide an NVD OS (``part='o'``) CPE from a banner-derived OS hint.

    Returns True/False when the CPE is an OS requirement decidable from the
    hint, and None when the CPE is not an OS requirement or the hint is
    unknown. Unknown hints stay indeterminate rather than causing a guess.
    """
    if not detected_os:
        return None
    parts = re.split(r"(?<!\\):", cpe_uri)
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3" or parts[2].lower() != "o":
        return None

    hint = _normalize_os_hint(str(detected_os))
    os_key = next((key for key in _OS_CPE_ALIASES if key in hint), None)
    if os_key is None:
        return None

    vendor, product = parts[3].lower(), parts[4].lower()
    aliases = _OS_CPE_ALIASES[os_key]
    if vendor in aliases or product in aliases:
        return True
    if any(product.startswith(alias) for alias in aliases if len(alias) >= 5):
        return True
    return False


def _match_cpe_criteria(
    cpe_match: Dict[str, Any],
    target_vendor: str,
    target_product: str,
    target_version: str,
    detected_os: Optional[str] = None,
) -> Tuple[Optional[bool], str]:
    """Evaluate one cpeMatch. None means 'not remotely verifiable', not 'not affected'.

    NVD AND-nodes routinely pair the product CPE with an OS/platform CPE. A
    banner-derived OS hint can decide those OS requirements; without one they
    stay indeterminate instead of collapsing a matching product into a false
    negative.

    ``vulnerable=False`` entries are exclusions: they can only *remove* a
    target from the affected set. An exclusion that does not match is never
    counted as positive evidence that the CVE applies.
    """
    vulnerable = bool(cpe_match.get("vulnerable", True))
    criteria = str(cpe_match.get("criteria", ""))
    parsed = _parse_cpe_23_uri(criteria)
    if not parsed:
        tag = _REASON_EXCLUSION_UNVERIFIED if not vulnerable else ""
        return None, f"{tag} Invalid CPE 2.3 criteria".strip()

    c_vendor, c_product, c_version = parsed

    # A banner-derived OS hint can decide OS (part='o') requirements directly.
    os_result = _os_matches_cpe(detected_os, criteria)
    if os_result is not None:
        outcome = (not os_result) if not vulnerable else os_result
        if not vulnerable:
            tag = _REASON_EXCLUSION_APPLIES if os_result else _REASON_EXCLUSION_NOT_APPLICABLE
        else:
            tag = _REASON_POSITIVE if os_result else ""
        label = "OS exclusion CPE" if not vulnerable else "OS requirement"
        return outcome, (
            f"{tag} {label} ({c_vendor}:{c_product}) "
            f"{'matches' if os_result else 'does not match'} detected OS {detected_os}"
        ).strip()

    vendor_aliases = {target_vendor.lower()}
    if target_vendor.lower() == "f5" and target_product.lower() == "nginx":
        vendor_aliases.add("nginx")
    elif target_vendor.lower() == "nginx" and target_product.lower() == "nginx":
        vendor_aliases.add("f5")

    if c_vendor not in vendor_aliases or c_product != target_product.lower():
        if not vulnerable:
            return None, (
                f"{_REASON_EXCLUSION_UNVERIFIED} Exclusion CPE ({c_vendor}:{c_product}) "
                "cannot be verified remotely"
            )
        return None, f"Non-target platform CPE ({c_vendor}:{c_product}) — not remotely verifiable"

    has_bounds = any(
        k in cpe_match
        for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
    )

    if not has_bounds:
        if c_version in ("*", "-"):
            matched, reason = True, f"All versions of {c_vendor}:{c_product} marked affected"
        elif compare_versions(target_version, c_version) == 0:
            matched, reason = True, f"Exact version match ({target_version} == {c_version})"
        else:
            matched, reason = False, f"Version {target_version} != {c_version}"
    else:
        cond_parts: List[str] = []
        matched, reason = True, "unbounded"
        for key, fails_operator, label in (
            ("versionStartIncluding", "<", ">="),
            ("versionStartExcluding", "<=", ">"),
            ("versionEndIncluding", ">", "<="),
            ("versionEndExcluding", ">=", "<"),
        ):
            if key not in cpe_match:
                continue
            bound = cpe_match[key]
            cond_parts.append(f"{label}{bound}")
            delta = compare_versions(target_version, bound)
            if (
                (fails_operator == "<" and delta < 0)
                or (fails_operator == "<=" and delta <= 0)
                or (fails_operator == ">" and delta > 0)
                or (fails_operator == ">=" and delta >= 0)
            ):
                matched = False
                reason = f"{target_version} fails {label}{bound}"
                break
        else:
            reason = f"Version {target_version} within affected range ({' '.join(cond_parts)})"

    if not vulnerable:
        # Exclusion matched => target explicitly excluded (not vulnerable).
        # Exclusion not matched => target is not excluded, but that alone is
        # not evidence of vulnerability.
        tag = _REASON_EXCLUSION_APPLIES if matched else _REASON_EXCLUSION_NOT_APPLICABLE
        return (not matched), f"{tag} Exclusion CPE ({c_vendor}:{c_product}): {reason}"
    return matched, (f"{_REASON_POSITIVE} " if matched else "") + reason


def _evaluate_config_node(
    node: Dict[str, Any],
    target_vendor: str,
    target_product: str,
    target_version: str,
    detected_os: Optional[str] = None,
) -> Tuple[Optional[bool], List[str]]:
    """
    Evaluate an NVD configuration node (supports AND, OR, negate, nested nodes).
    Returns (True/False/None if indeterminate, list of condition descriptions).
    An OS hint from the service banner is propagated to every cpeMatch.
    """
    op = node.get("operator", "OR").upper()
    negate = bool(node.get("negate", False))
    results: List[Optional[bool]] = []
    reasons: List[str] = []
    exclusion_applies = False

    for cm in node.get("cpeMatch", []):
        matched, reason = _match_cpe_criteria(
            cm, target_vendor, target_product, target_version, detected_os
        )
        # vulnerable=False CPEs remove targets. One matching exclusion is
        # enough to make this node non-applicable, even in an OR node.
        if not bool(cm.get("vulnerable", True)) and matched is False:
            exclusion_applies = True
        results.append(matched)
        if matched is not False:
            reasons.append(reason)

    for child in node.get("nodes", []):
        c_res, c_reasons = _evaluate_config_node(
            child, target_vendor, target_product, target_version, detected_os
        )
        results.append(c_res)
        reasons.extend(c_reasons)

    if not results:
        return None, reasons

    if op == "AND":
        # OS requirements are decidable only when a banner supplied an OS hint;
        # otherwise they remain indeterminate instead of failing the node.
        if all(r is True for r in results):
            out: Optional[bool] = True
        elif any(r is False for r in results):
            # A confirmed OS mismatch or out-of-range version makes the node false.
            out = False
        else:
            out = None
    else:  # OR
        if any(r is True for r in results):
            out = True
        elif all(r is False for r in results):
            out = False
        else:
            out = None

    if exclusion_applies and not negate:
        out = False
        reasons.append(f"{_REASON_EXCLUSION_APPLIES} Target matches an excluded (non-vulnerable) CPE")
    elif negate and out is not None:
        out = not out
        if out is True:
            # A satisfied negated node is itself positive applicability evidence.
            reasons.append(f"{_REASON_POSITIVE} Negated node condition satisfied")

    return out, reasons


def evaluate_cve_applicability(
    cve_item: Dict[str, Any],
    product_name: str,
    vendor: Optional[str],
    cpe_product: Optional[str],
    version: str,
    query_method: str,
    banner_evidence: str = "",
    detected_os: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Assess a single NVD CVE object against observed product/version evidence.

    ``detected_os`` is an optional banner-derived OS hint. It can verify (or
    explicitly rule out) OS requirements in NVD cpeMatch nodes, but it never
    proves patch/backport state: a successful match is therefore reported as
    ``POTENTIALLY AFFECTED``, never ``CONFIRMED VULNERABLE``.
    Keyword-only matches are never promoted without CPE verification.
    """
    cve = cve_item.get("cve", {})
    cve_id = cve.get("id", "N/A")
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "No description.")
    last_mod = cve.get("lastModified", "N/A")

    metrics = cve.get("metrics", {})
    score: Any = None
    severity = "UNKNOWN"
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m_data = metrics[key][0]
            cvss_d = m_data.get("cvssData", {})
            score = cvss_d.get("baseScore")
            severity = str(m_data.get("baseSeverity", cvss_d.get("baseSeverity", "UNKNOWN"))).upper()
            break

    refs = cve.get("references", [])
    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    vendor_refs = [
        r.get("url")
        for r in refs
        if r.get("url") and any(t in r.get("tags", []) for t in ("Vendor Advisory", "Patch", "Third Party Advisory"))
    ]

    configurations = cve.get("configurations", [])
    cpe_used = build_cpe_23(vendor, cpe_product, version) if (vendor and cpe_product) else None

    status = VULN_NEEDS_VERIFICATION
    matched_conditions: List[str] = []
    uncertainty_reason = ""

    if vendor and cpe_product and version and configurations:
        cfg_outcomes: List[Optional[bool]] = []
        for cfg in configurations:
            op = cfg.get("operator", "OR").upper()
            node_outcomes: List[Optional[bool]] = []
            for node in cfg.get("nodes", []):
                n_res, n_reasons = _evaluate_config_node(
                    node, vendor, cpe_product, version, detected_os
                )
                node_outcomes.append(n_res)
                matched_conditions.extend(n_reasons)
            if node_outcomes:
                # Three-valued combination: an uncheckable OS must not collapse a
                # matching product into NOT MATCHED.
                if op == "AND":
                    if any(x is False for x in node_outcomes):
                        cfg_outcomes.append(False)
                    elif all(x is True for x in node_outcomes):
                        cfg_outcomes.append(True)
                    else:
                        cfg_outcomes.append(None)
                else:
                    if any(x is True for x in node_outcomes):
                        cfg_outcomes.append(True)
                    elif all(x is False for x in node_outcomes):
                        cfg_outcomes.append(False)
                    else:
                        cfg_outcomes.append(None)

        # Exclusion CPEs must not be mistaken for positive applicability evidence.
        has_positive_evidence = any(r.startswith(_REASON_POSITIVE) for r in matched_conditions)
        has_unverifiable_exclusion = any(
            r.startswith(_REASON_EXCLUSION_UNVERIFIED) for r in matched_conditions
        )

        if any(x is True for x in cfg_outcomes):
            if not has_positive_evidence:
                # Only exclusion CPEs "matched" (i.e. did not exclude the target).
                status = VULN_NOT_MATCHED
                uncertainty_reason = (
                    "No affected product/OS CPE matched; only exclusion CPEs were evaluated, "
                    "so NVD applicability does not mark the target as vulnerable."
                )
            elif has_unverifiable_exclusion:
                # A confirmed product match is not enough while an exclusion
                # (e.g. a vendor-fixed build) cannot be checked remotely.
                status = VULN_NEEDS_VERIFICATION
                uncertainty_reason = (
                    "Product version matches an affected CPE, but an exclusion CPE could not "
                    "be verified remotely; manual verification is required."
                )
            else:
                status = VULN_POTENTIAL
                uncertainty_reason = (
                    "Remote banner and OS hint match the NVD affected version/OS range, but "
                    "OS vendor backport patches and build configuration cannot be verified remotely."
                )
        elif cfg_outcomes and all(x is False for x in cfg_outcomes):
            status = VULN_NOT_MATCHED
            uncertainty_reason = "Observed product/version does not match NVD CPE applicability conditions."
        else:
            status = VULN_NEEDS_VERIFICATION
            uncertainty_reason = "NVD applicability configuration could not be conclusively evaluated."
    elif query_method == "keyword":
        status = VULN_NEEDS_VERIFICATION
        uncertainty_reason = (
            "Discovered via keyword fallback without verified CPE applicability match; requires manual verification."
        )
    else:
        status = VULN_NEEDS_VERIFICATION
        uncertainty_reason = "Missing NVD applicability configurations or exact CPE product mapping."

    return {
        "id": cve_id,
        "product": product_name,
        "detected_version": version,
        "cpe_used": cpe_used,
        "affected_condition": "; ".join(matched_conditions) if matched_conditions else "Unverified / None matched",
        "matching_evidence": banner_evidence[:160],
        "applicability_checked": bool(vendor and cpe_product and configurations),
        "cvss_score": score if score is not None else "N/A",
        "severity": severity,
        "nvd_reference": nvd_url,
        "vendor_advisory_reference": vendor_refs[0] if vendor_refs else None,
        "reference": vendor_refs[0] if vendor_refs else nvd_url,
        "data_source": "NIST NVD API v2.0",
        "last_modified": last_mod,
        "status": status,
        "uncertainty_reason": uncertainty_reason,
        "description": desc[:240] + ("..." if len(desc) > 240 else ""),
    }


class CVECache:
    """SQLite cache storing only complete, successful NVD responses with TTL and corruption handling."""

    def __init__(self, db_path: str = DB_PATH, ttl_seconds: int = 86400) -> None:
        self.db_path = db_path
        self.ttl_seconds = ttl_seconds
        self._init_db()

    def _init_db(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS cve_cache_v2 ("
                "cache_key TEXT PRIMARY KEY, "
                "data TEXT NOT NULL, "
                "ts INTEGER NOT NULL, "
                "complete INTEGER NOT NULL, "
                "total_results INTEGER NOT NULL)"
            )
            conn.commit()

    def get(self, cache_key: str) -> Optional[Dict[str, Any]]:
        if self.ttl_seconds <= 0:
            return None
        try:
            with closing(sqlite3.connect(self.db_path)) as conn, conn:
                row = conn.execute(
                    "SELECT data, ts, complete, total_results FROM cve_cache_v2 WHERE cache_key=?",
                    (cache_key,),
                ).fetchone()
            if not row:
                return None
            raw_data, ts, complete, total_results = row
            age = time.time() - ts
            if not complete:
                return None
            if age > self.ttl_seconds:
                return None
            parsed = json.loads(raw_data)
            if not isinstance(parsed, list):
                raise ValueError("Corrupted cache payload type")
            return {
                "items": parsed,
                "cached_at_utc": datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "age_seconds": int(age),
                "total_results": total_results,
            }
        except (sqlite3.DatabaseError, json.JSONDecodeError, ValueError) as exc:
            logger.warning("Corrupted cache entry for %s removed: %s", cache_key, exc)
            try:
                with closing(sqlite3.connect(self.db_path)) as conn, conn:
                    conn.execute("DELETE FROM cve_cache_v2 WHERE cache_key=?", (cache_key,))
                    conn.commit()
            except sqlite3.DatabaseError:
                pass
            return None

    def set(self, cache_key: str, items: List[Dict[str, Any]], complete: bool, total_results: int) -> None:
        if not complete or self.ttl_seconds <= 0:
            return
        try:
            with closing(sqlite3.connect(self.db_path)) as conn, conn:
                conn.execute(
                    "INSERT OR REPLACE INTO cve_cache_v2 (cache_key, data, ts, complete, total_results) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (cache_key, json.dumps(items), int(time.time()), 1, total_results),
                )
                conn.commit()
        except sqlite3.DatabaseError as exc:
            logger.warning("Failed to write cache entry %s: %s", cache_key, exc)


def _nvd_rate_wait(api_key: Optional[str] = None) -> None:
    limit = 50 if api_key else 5
    window = 30.0
    while True:
        with _nvd_rate_lock:
            now = time.time()
            _nvd_request_times[:] = [t for t in _nvd_request_times if now - t < window]
            if len(_nvd_request_times) < limit:
                _nvd_request_times.append(now)
                return
            wait_secs = window - (now - _nvd_request_times[0]) + 0.3
        time.sleep(max(0.1, wait_secs))


def query_nvd_cves(
    params: Dict[str, Any],
    cache: CVECache,
    cache_key: str,
    api_key: Optional[str] = None,
    max_pages: int = 5,
    results_per_page: int = 100,
) -> Dict[str, Any]:
    """
    Query NIST NVD CVE API v2.0 with pagination, exponential backoff, and explicit error tracking.
    Never caches API failures or incomplete pagination as clean results.
    """
    cached = cache.get(cache_key)
    if cached is not None:
        return {
            "status": "OK",
            "from_cache": True,
            "cache_age_seconds": cached["age_seconds"],
            "vulnerabilities": cached["items"],
            "total_results": cached["total_results"],
            "complete": True,
            "error": None,
        }

    headers = {"User-Agent": SCANNER_USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key

    all_vulns: List[Dict[str, Any]] = []
    start_index = 0
    total_results = 0
    complete = False

    for page in range(max_pages):
        req_params = dict(params)
        req_params["startIndex"] = start_index
        req_params["resultsPerPage"] = results_per_page

        resp = None
        last_err: Optional[str] = None
        for attempt in range(3):
            try:
                _nvd_rate_wait(api_key)
                resp = requests.get(NVD_API, params=req_params, headers=headers, timeout=20)
                if resp.status_code == 403:
                    return {
                        "status": VULN_LOOKUP_FAILED,
                        "from_cache": False,
                        "vulnerabilities": all_vulns,
                        "total_results": total_results,
                        "complete": False,
                        "error": "NVD API returned HTTP 403 Forbidden (check API key or access policy).",
                    }
                if resp.status_code == 429:
                    backoff = 32.0 * (attempt + 1)
                    last_err = f"NVD API rate limit (HTTP 429) on attempt {attempt + 1}"
                    time.sleep(backoff)
                    continue
                if resp.status_code >= 500:
                    backoff = 2.0 ** (attempt + 1)
                    last_err = f"NVD API server error HTTP {resp.status_code}"
                    time.sleep(backoff)
                    continue
                resp.raise_for_status()
                last_err = None
                break
            except requests.exceptions.Timeout:
                last_err = "NVD API request timed out"
                time.sleep(2.0 ** (attempt + 1))
            except requests.exceptions.ConnectionError as exc:
                last_err = f"NVD API connection error: {exc}"
                time.sleep(2.0 ** (attempt + 1))
            except requests.exceptions.RequestException as exc:
                return {
                    "status": VULN_LOOKUP_FAILED,
                    "from_cache": False,
                    "vulnerabilities": all_vulns,
                    "total_results": total_results,
                    "complete": False,
                    "error": f"NVD API request failed: {exc}",
                }

        if last_err is not None or resp is None:
            return {
                "status": VULN_PARTIAL if all_vulns else VULN_LOOKUP_FAILED,
                "from_cache": False,
                "vulnerabilities": all_vulns,
                "total_results": total_results,
                "complete": False,
                "error": last_err or "NVD API request failed after retries",
            }

        try:
            payload = resp.json()
        except ValueError as exc:
            return {
                "status": VULN_PARTIAL if all_vulns else VULN_LOOKUP_FAILED,
                "from_cache": False,
                "vulnerabilities": all_vulns,
                "total_results": total_results,
                "complete": False,
                "error": f"Invalid JSON from NVD API: {exc}",
            }

        total_results = int(payload.get("totalResults", 0))
        batch = payload.get("vulnerabilities", [])
        all_vulns.extend(batch)
        start_index += len(batch)

        if start_index >= total_results or not batch:
            complete = True
            break

    if complete:
        cache.set(cache_key, all_vulns, complete=True, total_results=total_results)
        return {
            "status": "OK",
            "from_cache": False,
            "cache_age_seconds": 0,
            "vulnerabilities": all_vulns,
            "total_results": total_results,
            "complete": True,
            "error": None,
        }

    return {
        "status": VULN_PARTIAL,
        "from_cache": False,
        "vulnerabilities": all_vulns,
        "total_results": total_results,
        "complete": False,
        "error": f"Pagination cap reached ({len(all_vulns)} of {total_results} NVD records evaluated).",
    }


def _resolve_nvd_api_key(
    cli_key: Optional[str] = None,
    env_file: Optional[str] = None,
) -> Optional[str]:
    """
    Resolve NVD API key securely without hardcoding secrets in source code.
    Order: --api-key CLI argument -> NVD_API_KEY env var -> local .env file.
    Strips accidental whitespace and surrounding quotes.
    """
    if cli_key is not None:
        cleaned = cli_key.strip().strip('"').strip("'").strip()
        if cleaned:
            return cleaned

    env_val = os.environ.get("NVD_API_KEY")
    if env_val is not None:
        cleaned = env_val.strip().strip('"').strip("'").strip()
        if cleaned:
            return cleaned

    dotenv_path = env_file or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.isfile(dotenv_path):
        try:
            with open(dotenv_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or "=" not in stripped:
                        continue
                    k, v = stripped.split("=", 1)
                    if k.strip() == "NVD_API_KEY":
                        cleaned = v.strip().strip('"').strip("'").strip()
                        if cleaned:
                            return cleaned
        except OSError:
            pass
    return None


def run_cve_lookup(
    services: Dict[int, Dict[str, Any]],
    severity: str = "all",
    api_key: Optional[str] = None,
    cache_ttl: int = 86400,
    db_path: str = DB_PATH,
) -> Dict[str, Any]:
    console.rule("[bold cyan]  PHASE 4 — EVIDENCE-BASED CVE ASSESSMENT  ")
    console.print()

    effective_key = _resolve_nvd_api_key(api_key)
    cache = CVECache(db_path=db_path, ttl_seconds=cache_ttl)
    min_level = SEV_ORDER.get(severity.upper(), 0) if severity != "all" else 0

    if effective_key:
        console.print("  [bold green][+][/bold green] NVD API key configured (50 req/30s limit)")
    else:
        console.print("  [yellow][~][/yellow] No NVD API key (5 req/30s limit — set NVD_API_KEY, .env, or --api-key)")
    console.print()

    by_port: Dict[int, List[Dict[str, Any]]] = {}
    lookup_status: Dict[int, Dict[str, Any]] = {}
    skipped_ports: List[Dict[str, Any]] = []

    for port, info in sorted(services.items()):
        product = info.get("identified_product")
        version = info.get("detected_version")

        if not product or not version:
            reason = "No identified product" if not product else "No detected version"
            skipped_ports.append({"port": port, "service": info.get("service", "UNKNOWN"), "reason": reason})
            lookup_status[port] = {"status": "SKIPPED", "reason": reason}
            console.print(f"  [dim][~] Port {port} — {reason}; CVE lookup skipped[/dim]")
            continue

        prod_key = product.lower()
        cpe_pair = CPE_MAP.get(prod_key)
        raw_evidence = info.get("raw_evidence", "")
        detected_os: Optional[str] = info.get("detected_os")
        os_hint = f" [dim](OS hint: {detected_os})[/dim]" if detected_os else ""

        console.print(
            f"  [bold yellow][*][/bold yellow] Checking [bold cyan]{product} {version}[/bold cyan] "
            f"(port {port}){os_hint} ..."
        )

        assessments: List[Dict[str, Any]] = []
        port_api_status = "OK"
        port_api_err: Optional[str] = None

        if cpe_pair:
            vendor, cpe_prod = cpe_pair
            cpe_str = build_cpe_23(vendor, cpe_prod, version)
            # Query by virtualMatchString (vendor:product:*) or cpeName; using cpeName for exact version
            # and evaluating full applicability configurations
            resp = query_nvd_cves(
                params={"cpeName": cpe_str},
                cache=cache,
                cache_key=f"cpe23:{cpe_str}",
                api_key=effective_key,
            )
            port_api_status = resp["status"]
            port_api_err = resp["error"]
            for item in resp["vulnerabilities"]:
                ev = evaluate_cve_applicability(
                    item, product, vendor, cpe_prod, version, "cpe", raw_evidence, detected_os
                )
                if ev["status"] != VULN_NOT_MATCHED:
                    assessments.append(ev)
        else:
            kw = f"{product} {version}"
            resp = query_nvd_cves(
                params={"keywordSearch": kw},
                cache=cache,
                cache_key=f"kw:{kw.lower()}",
                api_key=effective_key,
            )
            port_api_status = resp["status"]
            port_api_err = resp["error"]
            for item in resp["vulnerabilities"]:
                ev = evaluate_cve_applicability(
                    item, product, None, None, version, "keyword", raw_evidence, detected_os
                )
                assessments.append(ev)

        filtered = [a for a in assessments if SEV_ORDER.get(a["severity"], 0) >= min_level]
        filtered.sort(
            key=lambda c: float(c["cvss_score"]) if str(c["cvss_score"]).replace(".", "").isdigit() else 0.0,
            reverse=True,
        )

        by_port[port] = filtered
        lookup_status[port] = {
            "status": port_api_status,
            "error": port_api_err,
            "from_cache": resp.get("from_cache", False),
            "total_nvd_results": resp.get("total_results", 0),
        }

        if port_api_status in (VULN_LOOKUP_FAILED, VULN_PARTIAL):
            console.print(f"    [bold red][!][/bold red] {port_api_status}: {port_api_err}")
        elif filtered:
            for cve in filtered[:10]:
                color = SEV_COLOR.get(cve["severity"], "white")
                console.print(
                    f"    [{color}]• {cve['id']:<18} CVSS {str(cve['cvss_score']):<5} "
                    f"[{cve['severity']}] -> {cve['status']}[/{color}]"
                )
                console.print(f"      [dim]{cve['uncertainty_reason']}[/dim]")
            if len(filtered) > 10:
                console.print(f"    [dim]... and {len(filtered) - 10} more in report[/dim]")
        else:
            console.print(
                f"    [green][~][/green] 0 matching NVD CVEs returned for {product} {version} "
                "(does not guarantee absence of vulnerabilities)"
            )
        console.print()

    return {
        "by_port": by_port,
        "lookup_status": lookup_status,
        "skipped": skipped_ports,
    }


# ─────────────────────────────────────────────
#  PHASE 5 — REPORTING (TERMINAL, JSON, HTML)
# ─────────────────────────────────────────────

def _safe_http_url(url: Optional[str]) -> str:
    if not url:
        return ""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
        return url.strip()
    return ""


def build_json_report(
    recon_data: Dict[str, Any],
    port_scan_data: Dict[str, Any],
    services: Dict[int, Dict[str, Any]],
    cve_data: Dict[str, Any],
    scan_config: Dict[str, Any],
) -> Dict[str, Any]:
    warnings: List[str] = list(recon_data.get("warnings", []))
    errors: List[str] = list(recon_data.get("dns_errors", []))

    for p, st in cve_data.get("lookup_status", {}).items():
        if st.get("status") in (VULN_LOOKUP_FAILED, VULN_PARTIAL) and st.get("error"):
            errors.append(f"Port {p} CVE lookup ({st['status']}): {st['error']}")

    os_fp = next((v.get("os_fingerprint", {}) for v in services.values()), {})
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "scanner": SCANNER_NAME,
        "scanner_version": SCANNER_VERSION,
        "scan_timestamp_utc": utc_now_iso(),
        "target_hostname": recon_data.get("hostname"),
        "target": recon_data.get("target"),
        "resolved_addresses": recon_data.get("resolved_addresses", []),
        "scanned_ip": recon_data.get("scanned_ip"),
        "scan_configuration": scan_config,
        "recon": recon_data,
        "port_scan": {
            "total_scanned": port_scan_data.get("total_scanned", 0),
            "state_counts": port_scan_data.get("state_counts", {}),
            "open_ports": port_scan_data.get("open_ports", []),
            "inconsistent_ports": port_scan_data.get("inconsistent_ports", []),
            "ports": {str(k): v for k, v in port_scan_data.get("ports", {}).items()},
        },
        "services": {str(k): v for k, v in services.items()},
        "os_fingerprint": os_fp,
        "vulnerabilities": {str(k): v for k, v in cve_data.get("by_port", {}).items()},
        "api_lookup_status": {str(k): v for k, v in cve_data.get("lookup_status", {}).items()},
        "skipped_checks": cve_data.get("skipped", []),
        "warnings": warnings,
        "errors": errors,
    }


def _html_report(report: Dict[str, Any]) -> str:
    e = html.escape
    recon = report.get("recon", {})
    services = report.get("services", {})
    vulns = report.get("vulnerabilities", {})
    api_status = report.get("api_lookup_status", {})
    state_counts = report.get("port_scan", {}).get("state_counts", {})

    sev_color = {
        "CRITICAL": "#ff4444",
        "HIGH": "#ff8800",
        "MEDIUM": "#ffcc00",
        "LOW": "#44aaff",
        "NONE": "#888888",
        "UNKNOWN": "#888888",
    }

    svc_rows = []
    for p_str in sorted(services.keys(), key=lambda x: int(x)):
        info = services[p_str]
        pcves = vulns.get(p_str, [])
        st = api_status.get(p_str, {}).get("status", "UNKNOWN")
        if st in (VULN_LOOKUP_FAILED, VULN_PARTIAL):
            cve_badge = f"<span style='color:#ff8800'>{e(st)}</span>"
        elif st == "SKIPPED":
            cve_badge = "<span style='color:#888888'>NEEDS VERIFICATION (no version)</span>"
        elif pcves:
            cve_badge = f"<span style='color:#ffcc00'>{len(pcves)} candidate(s)</span>"
        else:
            cve_badge = "<span style='color:#aaaaaa'>0 NVD matches (not proven secure)</span>"

        tls = info.get("tls_info") or {}
        tls_cell = e(f"{tls.get('tls_version')} ({tls.get('trust_status')})") if tls.get("tls_detected") else "—"
        svc_rows.append(
            "<tr>"
            f"<td>{e(p_str)}</td>"
            f"<td>{e(str(info.get('expected_service_by_port', 'unknown')))}</td>"
            f"<td>{e(str(info.get('observed_protocol', 'UNKNOWN')))}</td>"
            f"<td>{e(str(info.get('identified_product') or '—'))}</td>"
            f"<td>{e(str(info.get('detected_version') or '—'))}</td>"
            f"<td>{e(str(info.get('confidence', 'UNKNOWN')))}</td>"
            f"<td>{tls_cell}</td>"
            f"<td>{cve_badge}</td>"
            "</tr>"
        )
    svc_html = "".join(svc_rows) or "<tr><td colspan='8'>No open services observed</td></tr>"

    cve_rows = []
    for p_str in sorted(vulns.keys(), key=lambda x: int(x)):
        for c in vulns[p_str]:
            col = sev_color.get(c.get("severity", "UNKNOWN"), "#888888")
            safe_url = _safe_http_url(c.get("reference"))
            link_html = f"<a href='{e(safe_url, quote=True)}' target='_blank' rel='noopener noreferrer'>Reference</a>" if safe_url else "N/A"
            cve_rows.append(
                "<tr>"
                f"<td>{e(p_str)}</td>"
                f"<td>{e(str(c.get('id', 'N/A')))}</td>"
                f"<td>{e(str(c.get('status', 'NEEDS VERIFICATION')))}</td>"
                f"<td>{e(str(c.get('cvss_score', 'N/A')))}</td>"
                f"<td style='color:{col}'>{e(str(c.get('severity', 'UNKNOWN')))}</td>"
                f"<td>{e(str(c.get('affected_condition', '')))}</td>"
                f"<td>{e(str(c.get('uncertainty_reason', '')))}</td>"
                f"<td>{link_html}</td>"
                "</tr>"
            )
    cve_html = "".join(cve_rows) or "<tr><td colspan='8'>No CVE candidates returned</td></tr>"

    warn_items = "".join(f"<li>{e(str(w))}</li>" for w in report.get("warnings", [])) or "<li>None</li>"
    err_items = "".join(f"<li>{e(str(err))}</li>" for err in report.get("errors", [])) or "<li>None</li>"

    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
        "<title>SLIME N SCANNER - Accuracy Report</title>"
        "<style>"
        "body{background:#0d0d0d;color:#eee;font-family:monospace;padding:2rem;max-width:1440px;margin:0 auto}"
        "h1{color:#00ff88}h2{color:#00ccff;border-bottom:1px solid #333;padding-bottom:.4rem;margin-top:2rem}"
        "table{width:100%;border-collapse:collapse;margin-bottom:1.5rem}"
        "th{background:#1a1a2e;color:#00ccff;padding:.6rem;text-align:left;border:1px solid #333}"
        "td{padding:.5rem;border:1px solid #222;vertical-align:top}"
        "a{color:#00ccff}"
        "</style></head><body>"
        f"<h1>{e(SCANNER_NAME)} v{e(SCANNER_VERSION)} — Assessment Report</h1>"
        f"<p>UTC Timestamp: {e(str(report.get('scan_timestamp_utc')))} | "
        f"Target: {e(str(report.get('target')))} | "
        f"Scanned IP: {e(str(report.get('scanned_ip')))}</p>"
        "<h2>Port Scan Summary</h2>"
        f"<p>OPEN: {e(str(state_counts.get(PORT_OPEN, 0)))} | "
        f"CLOSED: {e(str(state_counts.get(PORT_CLOSED, 0)))} | "
        f"FILTERED_OR_NO_RESPONSE: {e(str(state_counts.get(PORT_FILTERED, 0)))} | "
        f"UNREACHABLE: {e(str(state_counts.get(PORT_UNREACHABLE, 0)))} | "
        f"UNKNOWN: {e(str(state_counts.get(PORT_UNKNOWN, 0)))} | "
        f"ERROR: {e(str(state_counts.get(PORT_ERROR, 0)))}</p>"
        "<h2>Observed Services &amp; Fingerprinting Evidence</h2>"
        "<table><tr><th>Port</th><th>Expected (Port)</th><th>Observed Protocol</th><th>Product</th>"
        "<th>Version</th><th>Confidence</th><th>TLS</th><th>CVE Status</th></tr>"
        f"{svc_html}</table>"
        "<h2>CVE Assessment Results</h2>"
        "<table><tr><th>Port</th><th>CVE ID</th><th>Assessment Status</th><th>CVSS</th>"
        "<th>Severity</th><th>Condition</th><th>Uncertainty / Evidence Note</th><th>Ref</th></tr>"
        f"{cve_html}</table>"
        "<h2>Warnings &amp; Errors</h2>"
        f"<p><strong>Warnings:</strong></p><ul>{warn_items}</ul>"
        f"<p><strong>Errors:</strong></p><ul>{err_items}</ul>"
        f"<p><strong>Recon ASN (informational):</strong> {e(str(recon.get('asn', 'N/A')))}</p>"
        "</body></html>"
    )


def export_report(path: str, report: Dict[str, Any]) -> None:
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext == ".json":
            with open(path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            console.print(f"  [bold green][+][/bold green] JSON report saved -> [bold white]{path}[/bold white]")
        elif ext == ".html":
            with open(path, "w", encoding="utf-8") as f:
                f.write(_html_report(report))
            console.print(f"  [bold green][+][/bold green] HTML report saved -> [bold white]{path}[/bold white]")
        else:
            out_path = path + ".json"
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            console.print(f"  [yellow][~][/yellow] Unknown extension '{ext}' — saved JSON -> [bold white]{out_path}[/bold white]")
    except OSError as exc:
        console.print(f"  [bold red][-][/bold red] Could not save report: {exc}")


def print_final_report(
    recon_data: Dict[str, Any],
    port_scan_data: Dict[str, Any],
    services: Dict[int, Dict[str, Any]],
    cve_data: Dict[str, Any],
    scan_config: Dict[str, Any],
    output_file: Optional[str] = None,
) -> Dict[str, Any]:
    console.rule("[bold cyan]  FINAL REPORT — SLIME N SCANNER  ")
    console.print()

    report = build_json_report(recon_data, port_scan_data, services, cve_data, scan_config)

    if services:
        tbl = Table(box=box.ROUNDED, header_style="bold cyan", border_style="cyan", title="Open Ports & Fingerprints")
        tbl.add_column("PORT", style="bold yellow", width=7)
        tbl.add_column("PROTOCOL", style="bold cyan", width=12)
        tbl.add_column("PRODUCT / VERSION", style="bold white", width=24)
        tbl.add_column("CONF", width=8)
        tbl.add_column("TLS", width=18)
        tbl.add_column("CVE ASSESSMENT", width=32)

        for port, info in sorted(services.items()):
            pcves = cve_data.get("by_port", {}).get(port, [])
            st = cve_data.get("lookup_status", {}).get(port, {}).get("status", "UNKNOWN")
            if st in (VULN_LOOKUP_FAILED, VULN_PARTIAL):
                cve_cell = f"[red]{st}[/red]"
            elif st == "SKIPPED":
                cve_cell = "[dim]NEEDS VERIFICATION (no version)[/dim]"
            elif pcves:
                cve_cell = f"[yellow]{len(pcves)} candidate(s) ({pcves[0]['status']})[/yellow]"
            else:
                cve_cell = "[dim]0 NVD matches (unverified)[/dim]"

            tls = info.get("tls_info") or {}
            tls_cell = f"{tls.get('tls_version')} ({tls.get('trust_status')})" if tls.get("tls_detected") else "—"
            pv = f"{info.get('identified_product') or '—'} {info.get('detected_version') or ''}".strip()
            tbl.add_row(str(port), info.get("observed_protocol", "UNKNOWN"), pv, info.get("confidence", "UNKNOWN"), tls_cell, cve_cell)

        console.print(tbl)
        console.print()

    if output_file:
        export_report(output_file, report)

    return report


# ─────────────────────────────────────────────
#  BUILT-IN REGRESSION CHECKS
# ─────────────────────────────────────────────

def run_self_test() -> bool:
    """Exercise every fixed defect without needing a network or third-party services."""
    checks: List[Tuple[str, bool]] = []

    def check(name: str, condition: bool) -> None:
        checks.append((name, bool(condition)))

    def rejects(spec: str) -> bool:
        try:
            parse_port_spec(spec)
            return False
        except ValueError:
            return True

    check("top1000 keeps high-value ports", all(p in TOP_1000_PORTS for p in (3306, 8080, 27017)))
    check("top1000 is 1000 unique ports", len(TOP_1000_PORTS) == 1000 and len(set(TOP_1000_PORTS)) == 1000)
    check("prerelease sorts below release", compare_versions("1.0.0-rc1", "1.0.0") < 0)
    check("OpenSSH patch sorts above base", compare_versions("8.2p1", "8.2") > 0)
    check("numeric version ordering", compare_versions("2.4.54", "2.4.55") < 0)
    check("malformed port range rejected", rejects("-1"))
    check("malformed port token rejected", rejects("abc"))

    try:
        import inspect
        from ipwhois import IPWhois
        lookup_params = inspect.signature(IPWhois.lookup_rdap).parameters
        init_params = inspect.signature(IPWhois.__init__).parameters
        check("ASN timeout goes on constructor, not lookup_rdap",
              "timeout" not in lookup_params and "timeout" in init_params)
    except ImportError:
        pass

    check("banner OS detection: Ubuntu",
          _extract_os_from_banner({"raw_evidence": "Server: Apache/2.4.54 (Ubuntu)"}) == "Ubuntu")
    check("banner OS detection: IIS implies Windows",
          _extract_os_from_banner({"raw_evidence": "Server: Microsoft-IIS/10.0"}) == "Windows")
    check("banner OS detection: Red Hat",
          _extract_os_from_banner({"raw_evidence": "220 Ready (Red Hat Enterprise Linux)"}) == "Red Hat")
    check("banner OS detection: no marker stays unknown",
          _extract_os_from_banner({"raw_evidence": "SSH-2.0-OpenSSH_8.2p1"}) is None)

    and_node = {
        "operator": "AND",
        "nodes": [
            {"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.54:*:*:*:*:*:*:*"},
            ]},
            {"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*"},
            ]},
        ],
    }
    cve_item = {"cve": {
        "id": "CVE-SELFTEST",
        "descriptions": [{"lang": "en", "value": "self test"}],
        "metrics": {},
        "configurations": [{"nodes": [and_node]}],
    }}

    def assess_and_node(os_hint: Optional[str]) -> Dict[str, Any]:
        return evaluate_cve_applicability(
            cve_item, "Apache httpd", "apache", "http_server", "2.4.54", "cpe",
            "Server: Apache/2.4.54 (Ubuntu)", os_hint,
        )

    outcome = assess_and_node(None)
    check("AND node with uncheckable OS stays indeterminate",
          outcome["status"] == VULN_NEEDS_VERIFICATION)

    ubuntu_outcome = assess_and_node("Ubuntu")
    check("AND node with matching OS upgrades to potential",
          ubuntu_outcome["status"] == VULN_POTENTIAL)
    check("matching OS recorded in applicability evidence",
          "OS requirement" in ubuntu_outcome["affected_condition"])

    windows_outcome = assess_and_node("Windows")
    check("AND node with mismatched OS is not matched",
          windows_outcome["status"] == VULN_NOT_MATCHED)

    # Exclusion CPEs (vulnerable=False) can only remove targets; they are never
    # positive evidence of vulnerability by themselves.
    ex_applies, ex_reason = _match_cpe_criteria(
        {"vulnerable": False, "criteria": "cpe:2.3:a:apache:http_server:2.4.54:*:*:*:*:*:*:*"},
        "apache", "http_server", "2.4.54",
    )
    check("exclusion CPE matching target means not vulnerable",
          ex_applies is False and ex_reason.startswith(_REASON_EXCLUSION_APPLIES))

    ex_other, ex_other_reason = _match_cpe_criteria(
        {"vulnerable": False, "criteria": "cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*"},
        "apache", "http_server", "2.4.54",
    )
    check("non-matching exclusion is not positive evidence",
          ex_other is True and ex_other_reason.startswith(_REASON_EXCLUSION_NOT_APPLICABLE))

    exclusion_only_cve = {"cve": {
        "id": "CVE-SELFTEST-EXCLUSION-ONLY",
        "descriptions": [{"lang": "en", "value": "self test"}],
        "metrics": {},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": False, "criteria": "cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*"},
        ]}]}],
    }}
    excl_outcome = evaluate_cve_applicability(
        exclusion_only_cve, "Apache httpd", "apache", "http_server", "2.4.54", "cpe"
    )
    check("exclusion-only node is not vulnerable",
          excl_outcome["status"] == VULN_NOT_MATCHED)

    mixed_exclusion_cve = {"cve": {
        "id": "CVE-SELFTEST-EXCLUSION-MIXED",
        "descriptions": [{"lang": "en", "value": "self test"}],
        "metrics": {},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.54:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:a:apache:http_server:2.4.54:*:*:*:*:*:*:*"},
        ]}]}],
    }}
    mixed_outcome = evaluate_cve_applicability(
        mixed_exclusion_cve, "Apache httpd", "apache", "http_server", "2.4.54", "cpe"
    )
    check("matching exclusion overrides a product match",
          mixed_outcome["status"] == VULN_NOT_MATCHED)

    unverifiable_exclusion_cve = {"cve": {
        "id": "CVE-SELFTEST-EXCLUSION-UNKNOWN-OS",
        "descriptions": [{"lang": "en", "value": "self test"}],
        "metrics": {},
        "configurations": [
            {"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.54:*:*:*:*:*:*:*"},
            ]}]},
            {"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": False, "criteria": "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*"},
            ]}]},
        ],
    }}
    unverifiable_outcome = evaluate_cve_applicability(
        unverifiable_exclusion_cve, "Apache httpd", "apache", "http_server", "2.4.54", "cpe"
    )
    check("unverifiable exclusion downgrades to needs verification",
          unverifiable_outcome["status"] == VULN_NEEDS_VERIFICATION)

    passed = True
    for name, result in checks:
        console.print(f"  [{'green' if result else 'red'}][{'PASS' if result else 'FAIL'}] {name}")
        passed = passed and result
    return passed


# ─────────────────────────────────────────────
#  MAIN CLI
# ─────────────────────────────────────────────

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SLIME N SCANNER - Accuracy-First Network Recon & Vulnerability Scanner",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("target", nargs="?", help="Target domain or IP address (IPv4/IPv6)")
    parser.add_argument(
        "--ports",
        default="top1000",
        help="Port selection: top1000 (default, 1000 ports), common (111 ports), full (1-65535), or e.g. 22,80,8000-8010",
    )
    parser.add_argument("--timeout", type=float, default=3.0, help="Socket timeout in seconds (default: 3.0)")
    parser.add_argument("--threads", type=int, default=25, help="Concurrent scan workers, 1-500 (default: 25)")
    parser.add_argument("--retries", type=int, default=2, help="Retries for ambiguous/timed-out ports (default: 2)")
    parser.add_argument("--delay", type=float, default=0.0, help="Pacing delay between probes in seconds (default: 0.0)")
    parser.add_argument("--ipv6", action="store_true", help="Prefer IPv6 when both A and AAAA records exist")
    parser.add_argument("--output", metavar="FILE", help="Save report as FILE.json or FILE.html")
    parser.add_argument(
        "--severity",
        choices=["all", "critical", "high", "medium", "low", "none"],
        default="all",
        help="Minimum CVE severity to show (default: all)",
    )
    parser.add_argument("--no-cve", action="store_true", help="Skip CVE lookup entirely")
    parser.add_argument("--api-key", metavar="KEY", default=None, help="NVD API key (or set NVD_API_KEY env var)")
    parser.add_argument("--cache-ttl", type=int, default=86400, help="CVE SQLite cache TTL in seconds (default: 86400)")
    parser.add_argument("--verbose", action="store_true", help="Enable diagnostic logging")
    parser.add_argument("--self-test", action="store_true", help="Run built-in regression checks and exit")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    configure_logging(args.verbose)

    missing = _check_dependencies()
    if missing:
        print("\n  [!] MISSING REQUIRED LIBRARIES: " + ", ".join(missing))
        print("  [!] Run:  pip install " + " ".join(missing))
        return 1

    if args.self_test:
        return 0 if run_self_test() else 1

    if not args.target:
        parser.error("target is required unless --self-test is used")

    try:
        validate_scan_config(args.timeout, args.threads, args.retries, args.delay, args.cache_ttl)
        parse_port_spec(args.ports)
    except ValueError as exc:
        console.print(f"  [bold red][-][/bold red] Invalid configuration: {exc}")
        return 2

    print_banner()

    recon_data = run_recon(args.target, prefer_ipv6=args.ipv6)
    if not recon_data:
        print_footer()
        return 1

    port_scan_data = run_port_scan(
        recon_data["scanned_ip"],
        ports=args.ports,
        timeout=args.timeout,
        threads=args.threads,
        retries=args.retries,
        delay=args.delay,
    )

    services = run_service_detection(
        recon_data["scanned_ip"],
        port_scan_data["open_ports"],
        timeout=args.timeout,
        hostname=recon_data.get("hostname"),
    )

    if args.no_cve:
        cve_data: Dict[str, Any] = {"by_port": {}, "lookup_status": {}, "skipped": []}
    else:
        cve_data = run_cve_lookup(
            services,
            severity=args.severity,
            api_key=args.api_key,
            cache_ttl=args.cache_ttl,
        )

    scan_config = {
        "ports": args.ports,
        "timeout": args.timeout,
        "threads": args.threads,
        "retries": args.retries,
        "delay": args.delay,
        "severity": args.severity,
        "no_cve": args.no_cve,
        "cache_ttl": args.cache_ttl,
        "prefer_ipv6": args.ipv6,
    }

    print_final_report(recon_data, port_scan_data, services, cve_data, scan_config, args.output)
    print_footer()
    return 0


if __name__ == "__main__":
    sys.exit(main())