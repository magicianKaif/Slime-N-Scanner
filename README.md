# 🟢 SLIME N SCANNER (v2.0 — Accuracy-First)

&lt;p align=&quot;center&quot;&gt;
  &lt;img src=&quot;https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&amp;logo=python&quot;/&gt;
  &lt;img src=&quot;https://img.shields.io/badge/License-MIT-green?style=for-the-badge&quot;/&gt;
  &lt;img src=&quot;https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=for-the-badge&quot;/&gt;
  &lt;img src=&quot;https://www.google.com/search?q=https://img.shields.io/badge/NVD-CVE%25202.0-red%3Fstyle%3Dfor-the-badge&quot;/&gt;
&lt;/p&gt;

&lt;p align=&quot;center&quot;&gt;
  &lt;b&gt;Evidence-Driven Network Reconnaissance &amp;amp; Vulnerability Assessment Scanner&lt;/b&gt;&lt;br/&gt;
  DNS Resolution • Port-State Classification • Protocol Fingerprinting • TLS Inspection • NVD CVE Applicability
&lt;/p&gt;

## Design Philosophy

SLIME N SCANNER v2.0 prioritizes **detection accuracy, honest uncertainty reporting, and low false positives** over raw speed:

- **Explicit TCP Port States**: Distinguishes `OPEN`, `CLOSED`, `FILTERED_OR_NO_RESPONSE`, `UNREACHABLE`, `UNKNOWN`, and `ERROR` using socket error codes and controlled retries — timeouts are never reported as `CLOSED`.
- **Protocol-Driven Fingerprinting**: Identifies protocols and versions from actual responses (SSH, HTTP/HTTPS, FTP, SMTP, POP3/IMAP, Redis, Memcached, MySQL/MariaDB binary handshake) instead of trusting port numbers or loose regexes.
- **Separated TLS Inspection & Trust Validation**: Validates certificate chains and hostname matching separately from extracting X.509 metadata (`subject`, `issuer`, `notBefore`, `notAfter`, `SANs`, `self_signed`, `is_expired`).
- **Honest OS Heuristic**: Reports observed TTL with `LOW` or `UNKNOWN` confidence and explicitly notes hop-count/NAT caveats.
- **Standards-Aware CVE Assessment**: Evaluates NIST NVD CVE API v2.0 `configurations` (`AND`/`OR`/`negate`, CPE 2.3 escaping, version range boundaries) with full pagination, rate-limit backoff, and explicit status classification (`CONFIRMED VULNERABLE`, `POTENTIALLY AFFECTED`, `NEEDS VERIFICATION`, `NOT MATCHED`, `LOOKUP FAILED`, `PARTIAL RESULTS`). Remote banner matches are never promoted to `CONFIRMED VULNERABLE` because OS vendor backports cannot be verified remotely.
- **No Stealth / Evasion**: Uses a consistent, identifiable `User-Agent` (`SLIME-N-SCANNER/2.0 (Authorized Security Assessment)`).

---

## Installation

```bash
git clone https://github.com/magicianKaif/Slime-N-Scanner.git
cd Slime-N-Scanner
pip install -r requirements.txt
```

> **Python 3.8 or higher** is required.

### Requirements

```
rich>=13.0.0
requests>=2.28.0
cryptography>=38.0.0
dnspython>=2.3.0
ipwhois>=1.2.0
python-whois>=0.8.0
```

---

## Usage

```bash
python3 slime_n_scanner.py <target> [options]
```

### Examples

```bash
# Default scan (1000 common ports, 25 workers, 3s timeout, 2 retries)
python3 slime_n_scanner.py example.com

# Direct IPv4 or IPv6 target with custom port list and JSON export
python3 slime_n_scanner.py 127.0.0.1 --ports 22,80,443,8000-8010 --output report.json

# Full 65,535-port scan with HTML report and NVD API key
export NVD_API_KEY="your-nvd-api-key"
python3 slime_n_scanner.py example.com --ports full --output report.html

# Skip CVE lookup
python3 slime_n_scanner.py example.com --ports common --no-cve
```

### CLI Options

| Flag | Description | Default |
|------|-------------|---------|
| `target` | Target hostname or IPv4/IPv6 address | **required** |
| `--ports` | `top1000` (1000 ports), `common` (111 high-value ports), `full` (1–65535), or list/ranges (`22,80,8000-8010`) | `top1000` |
| `--timeout N` | Socket timeout per attempt in seconds (`0 < N <= 120`) | `3.0` |
| `--threads N` | Bounded concurrent workers (`1–500`) | `25` |
| `--retries N` | Retries for ambiguous/timed-out ports (`0–10`) | `2` |
| `--delay N` | Pacing delay between probes in seconds (`0–10`) | `0.0` |
| `--ipv6` | Prefer IPv6 when both A and AAAA records resolve | `false` |
| `--output FILE` | Save versioned JSON (`schema_version: 2.0`) or HTML-escaped report | — |
| `--severity` | Minimum CVE severity (`all`, `critical`, `high`, `medium`) | `all` |
| `--no-cve` | Skip NVD CVE lookup phase | `false` |
| `--api-key KEY` | NVD API key (or set `NVD_API_KEY` environment variable) | — |
| `--cache-ttl N` | SQLite CVE cache expiry in seconds | `86400` |
| `--verbose` | Enable diagnostic logging | `false` |

---

## Running Automated Tests

The test suite uses mocked NVD/DNS responses and local test servers (no public internet scans):

```bash
python3 test_slime_n_scanner.py
```

---

## Known Limitations

- **Remote Patch / Backport Visibility**: Remote service banners (e.g., `OpenSSH_8.2p1`) do not prove whether an OS vendor (Debian, Ubuntu, Red Hat, Alpine) has applied a backported security fix; matching CVEs are classified as `POTENTIALLY AFFECTED` rather than `CONFIRMED VULNERABLE`.
- **TCP Connect Only**: Uses unprivileged TCP `connect()` rather than raw SYN/UDP scanning; `FILTERED_OR_NO_RESPONSE` cannot distinguish a silent firewall drop from severe packet loss.
- **Unprobed Protocols**: Binary protocols without implemented parsers (e.g., SMB, RDP, DNS over TCP, PostgreSQL startup auth) fall back to `UNKNOWN` rather than guessing from the port number.
- **ICMP Privileges**: Raw ICMP TTL checks may require elevated privileges on some systems; falls back to system `ping` or `UNKNOWN` when ICMP is blocked.

---

## Disclaimer

> **This tool is for authorized security testing and educational purposes only.**
> Always obtain explicit written permission before scanning any system you do not own.
