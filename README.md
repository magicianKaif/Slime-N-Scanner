# 🟢 SLIME N SCANNER (v2.0 — Accuracy-First)

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT License"/>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=for-the-badge" alt="Supported Platforms"/>
  <img src="https://img.shields.io/badge/NVD-CVE%202.0-red?style=for-the-badge" alt="NVD CVE 2.0"/>
</p>

<p align="center">
  <strong>Evidence-Driven Network Reconnaissance &amp; Vulnerability Assessment Scanner</strong><br/>
  DNS Resolution • Port-State Classification • Protocol Fingerprinting • TLS Inspection • Banner OS Hints • NVD CVE Applicability
</p>

---

## Design Philosophy

SLIME N SCANNER v2.0 prioritizes **detection accuracy, honest uncertainty reporting, and low false positives** over raw speed:

- **Explicit TCP Port States**: Distinguishes `OPEN`, `CLOSED`, `FILTERED_OR_NO_RESPONSE`, `UNREACHABLE`, `UNKNOWN`, and `ERROR` using socket error codes and controlled retries — timeouts are never reported as `CLOSED`.
- **Protocol-Driven Fingerprinting**: Identifies protocols and versions from actual responses (SSH, HTTP/HTTPS, FTP, SMTP, POP3/IMAP, Redis, Memcached, MySQL/MariaDB binary handshake) instead of trusting port numbers or loose regexes.
- **Separated TLS Inspection & Trust Validation**: Validates certificate chains and hostname matching separately from extracting X.509 metadata (`subject`, `issuer`, `notBefore`, `notAfter`, `SANs`, `self_signed`, `is_expired`).
- **Honest OS Heuristic**: Reports observed TTL with `LOW` or `UNKNOWN` confidence and explicitly notes hop-count/NAT caveats. Separately, service banners can supply a coarse OS *hint* (`detected_os`) used only to resolve OS-specific NVD CPE requirements.
- **Standards-Aware CVE Assessment**: Evaluates NIST NVD CVE API v2.0 `configurations` (`AND`/`OR`/`negate`, CPE 2.3 escaping, version range boundaries) with full pagination, rate-limit backoff, and explicit status classification (`CONFIRMED VULNERABLE`, `POTENTIALLY AFFECTED`, `NEEDS VERIFICATION`, `NOT MATCHED`, `LOOKUP FAILED`, `PARTIAL RESULTS`). OS requirements in `cpeMatch` nodes are verified from banner OS hints when possible; unobservable OS requirements and unverifiable `vulnerable=false` exclusion CPEs keep the result conservative. Remote banner matches are never promoted to `CONFIRMED VULNERABLE` because OS vendor backports cannot be verified remotely.
- **No Stealth / Evasion**: Uses a consistent, identifiable `User-Agent` (`SLIME-N-SCANNER/2.0 (Authorized Security Assessment)`).

---

## Banner OS Hints & CVE Applicability

Each fingerprinted service stores a coarse OS hint in `detected_os`, taken **only** from observed banner evidence (`raw_evidence`) — never from the listening port. The marker list is intentionally small to avoid guessing an OS from generic version strings.

| Banner marker (case-insensitive) | Stored `detected_os` | Verifiable NVD OS CPE family |
|---|---|---|
| `debian` | `Debian` | `cpe:2.3:o:debian:*` |
| `ubuntu` | `Ubuntu` | `cpe:2.3:o:canonical:ubuntu_linux:*` |
| `red hat`, `red-hat`, `redhat` | `Red Hat` | `cpe:2.3:o:redhat:red_hat_enterprise_linux:*` / `cpe:2.3:o:redhat:rhel:*` |
| `centos` | `CentOS` | `cpe:2.3:o:centos:*` |
| `iis`, `windows` | `Windows` | `cpe:2.3:o:microsoft:windows*:*` (IIS only ships with Windows) |

Effect on vulnerability status:

- **OS requirement matches the hint**: an OS CPE in an NVD `AND` node is treated as verified, so a matching product/version can move from `NEEDS VERIFICATION` to `POTENTIALLY AFFECTED`.
- **OS requirement conflicts with the hint**: the node is treated as mismatched (`False`), so CVEs for unrelated platforms are reported as `NOT MATCHED` instead of speculative positives.
- **No marker or unknown hint**: OS applicability stays indeterminate — the original conservative `NEEDS VERIFICATION` behavior is preserved.
- **Exclusion CPE (`vulnerable=false`)**: a matching exclusion marks the target not affected (`NOT MATCHED`); a non-matching exclusion is never counted as proof that the CVE applies. If an exclusion cannot be verified remotely (for example, an OS-only exclusion with no banner hint), a product-only match is downgraded from `POTENTIALLY AFFECTED` back to `NEEDS VERIFICATION`.

> Banners are untrusted and can be changed by administrators or attackers. `detected_os` is a hint, not proof: it verifies the OS *family* only, never the OS version, installed backports, or build configuration. No CVE is promoted to `CONFIRMED VULNERABLE` from a banner alone.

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

Per-port entries in the terminal table and in exported reports include `detected_os` (`null` when the banner exposes no OS marker), alongside product, version, TLS, and CVE status.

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

Built-in regression checks (no network) cover version ordering, port parsing, banner OS extraction, OS-aware AND nodes, and exclusion-CPE downgrades:

```bash
python3 slime_n_scanner.py --self-test
```

The optional extended suite uses mocked NVD/DNS responses and local test servers (no public internet scans):

```bash
python3 test_slime_n_scanner.py
```

---

## Known Limitations

- **Remote Patch / Backport Visibility**: Remote service banners (e.g., `OpenSSH_8.2p1`) do not prove whether an OS vendor (Debian, Ubuntu, Red Hat, Alpine) has applied a backported security fix. `detected_os` verifies only the OS family from a banner; OS version, patch state, and build flags remain unverifiable, so matching CVEs are classified as `POTENTIALLY AFFECTED` rather than `CONFIRMED VULNERABLE`. Banners may also be spoofed or deliberately altered.
- **TCP Connect Only**: Uses unprivileged TCP `connect()` rather than raw SYN/UDP scanning; `FILTERED_OR_NO_RESPONSE` cannot distinguish a silent firewall drop from severe packet loss.
- **Unprobed Protocols**: Binary protocols without implemented parsers (e.g., SMB, RDP, DNS over TCP, PostgreSQL startup auth) fall back to `UNKNOWN` rather than guessing from the port number.
- **ICMP Privileges**: Raw ICMP TTL checks may require elevated privileges on some systems; falls back to system `ping` or `UNKNOWN` when ICMP is blocked.

---

## Disclaimer

> **This tool is for authorized security testing and educational purposes only.**
> Always obtain explicit written permission before scanning any system you do not own.
