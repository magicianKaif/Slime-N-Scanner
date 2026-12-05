# 🟢 SLIME N SCANNER (v2.0 — Accuracy-First)

&lt;p align=&quot;center&quot;&gt;
  &lt;img src=&quot;https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&amp;logo=python&quot; alt=&quot;Python 3.8+&quot;/&gt;
  &lt;img src=&quot;https://img.shields.io/badge/License-MIT-green?style=for-the-badge&quot; alt=&quot;MIT License&quot;/&gt;
  &lt;img src=&quot;https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=for-the-badge&quot; alt=&quot;Supported Platforms&quot;/&gt;
  &lt;img src=&quot;https://img.shields.io/badge/NVD-CVE%202.0-red?style=for-the-badge&quot; alt=&quot;NVD CVE 2.0&quot;/&gt;
&lt;/p&gt;

&lt;p align=&quot;center&quot;&gt;
  &lt;strong&gt;Evidence-Driven Network Reconnaissance &amp;amp; Vulnerability Assessment Scanner&lt;/strong&gt;&lt;br/&gt;
  DNS Resolution • Port-State Classification • Protocol Fingerprinting • TLS Inspection • Banner OS Hints • NVD CVE Applicability
&lt;/p&gt;

---

## Design Philosophy

SLIME N SCANNER v2.0 prioritizes **detection accuracy, honest uncertainty reporting, and low false positives** over raw speed:

- **Explicit TCP Port States**: Distinguishes `OPEN`, `CLOSED`, `FILTERED_OR_NO_RESPONSE`, `UNREACHABLE`, `UNKNOWN`, and `ERROR` using socket error codes and controlled retries — timeouts are never reported as `CLOSED`.
- **Protocol-Driven Fingerprinting**: Identifies protocols and versions from actual responses (SSH, HTTP/HTTPS, FTP, SMTP, POP3/IMAP, Redis, Memcached, MySQL/MariaDB binary handshake) instead of trusting port numbers or loose regexes. Ambiguous greetings like a bare `220 Service ready` remain `GENERIC_220` (`CONF_UNKNOWN`) until validated by protocol-specific responses (such as SMTP `EHLO` `250-` or explicit FTP/SMTP signatures).
- **Separated TLS Inspection & Trust Validation**: Validates certificate chains and hostname matching separately from extracting X.509 metadata (`subject`, `issuer`, `not_before`, `not_after`, `SANs`). Separates `is_expired`, `not_yet_valid`, and `currently_valid`, and distinguishes `self_issued` (`issuer == subject`) from cryptographically verified `self_signed` (`True`, `False`, or `UNKNOWN` across RSA PKCS1v15/PSS, ECDSA, DSA, Ed25519, and Ed448).
- **Honest OS Heuristic**: Reports observed TTL with `LOW` or `UNKNOWN` confidence and explicitly notes hop-count/NAT caveats. Service banners can also supply a coarse OS *hint* (`detected_os`) preserved as supporting evidence only.
- **Standards-Aware NVD CPE Applicability**: Evaluates NIST NVD CVE API v2.0 `configurations` using three-valued logic (`TRUE`, `FALSE`, `UNKNOWN`) across `AND`, `OR`, `negate`, nested nodes, CPE 2.3 escaped separators, `*` (`ANY`) vs `-` (`N/A`), and range boundaries (`versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`). Separates `condition_match` from `vulnerable` (`true`/`false`), treating `vulnerable: false` entries as environmental/platform requirements rather than automatic exclusions.
- **Trustworthy NVD Pagination & Caching**: Validates HTTP status, JSON structure, `startIndex`, `resultsPerPage`, `totalResults` stability, and duplicate records. Unexpected empty batches, changing totals, errors, or pagination caps return `PARTIAL RESULTS` or `LOOKUP FAILED` and are never cached; legitimate zero-result responses are cached as complete empty results.
- **No Stealth / Evasion**: Uses a consistent, identifiable `User-Agent` (`SLIME-N-SCANNER/2.0 (Authorized Security Assessment)`).

---

## Banner OS Hints & CVE Applicability

Each fingerprinted service stores a coarse OS hint in `detected_os`, taken **only** from observed banner evidence (`raw_evidence`) — never from the listening port.

| Banner marker (case-insensitive) | Stored `detected_os` | Notes |
|---|---|---|
| `debian` | `Debian` | Supporting hint only; does not verify OS version or patches |
| `ubuntu` | `Ubuntu` | Supporting hint only; does not verify OS version or patches |
| `red hat`, `red-hat`, `redhat` | `Red Hat` | Supporting hint only; does not verify OS version or patches |
| `centos` | `CentOS` | Supporting hint only; does not verify OS version or patches |
| `iis`, `windows` | `Windows` | Supporting hint only (`IIS` indicates Windows, not patch state) |

Effect on vulnerability status:

- **Environmental/OS requirements (`part='o'`)**: Banner-derived OS hints are **not** authoritative host inventory. A matching or conflicting banner OS hint preserves `UNKNOWN` for OS CPE conditions (`TRUE AND UNKNOWN = UNKNOWN` -> `NEEDS VERIFICATION`), preventing both false `NOT MATCHED` exclusions and unverified `POTENTIALLY AFFECTED` promotions.
- **`vulnerable: false` components**: Treated as environmental/platform prerequisites rather than automatic negative exclusions. A configuration satisfied solely by `vulnerable: false` components never becomes a vulnerability finding (`NOT MATCHED`).
- **Unsupported or distro-packaged versions**: Distribution revisions (e.g., `~deb11u2`, `.el8`, epochs like `1:2.4.54`) and unrecognized version formats evaluate to `UNKNOWN` (`NEEDS VERIFICATION`) rather than forcing a match or non-match.
- **Status definitions**:
  - `POTENTIALLY AFFECTED`: Available evidence supports an applicable affected-product configuration (`vulnerable: true` satisfied), though OS/vendor backports cannot be verified remotely.
  - `NEEDS VERIFICATION`: One or more required applicability conditions are `UNKNOWN` or unsupported.
  - `NOT MATCHED`: Available reliable evidence conclusively establishes that the evaluated applicability statement does not match (or no `vulnerable: true` component matched).
  - `LOOKUP FAILED` / `PARTIAL RESULTS`: NVD could not be queried completely; never displayed as a clean security result.
  - `CONFIRMED VULNERABLE`: Reserved only for direct, sufficiently reliable evidence (never produced from a remote version banner alone).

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
requests>=2.31.0
rich>=13.0.0
cryptography>=38.0.4
dnspython>=2.4.0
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

Per-port entries in the terminal table and exported reports include `detected_os` (`null` when the banner exposes no OS marker), alongside product, version, TLS classification, logical applicability expression, satisfied/unresolved conditions, and uncertainty notes.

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
| `--severity` | Minimum CVE severity (`all`, `critical`, `high`, `medium`, `low`, `none`) | `all` |
| `--no-cve` | Skip NVD CVE lookup phase | `false` |
| `--api-key KEY` | NVD API key (or set `NVD_API_KEY` environment variable) | — |
| `--cache-ttl N` | SQLite CVE cache expiry in seconds | `86400` |
| `--verbose` | Enable diagnostic logging | `false` |
| `--self-test` | Run built-in regression checks and exit | `false` |

---

## Running Automated Tests

Built-in regression checks (no network) cover version ordering, port parsing, banner OS hints, three-valued AND/OR applicability, and non-vulnerable environmental CPE semantics:

```bash
python3 slime_n_scanner.py --self-test
```

The extended `unittest` suite uses synthetic NVD JSON fixtures, mocked HTTP responses, generated local X.509 certificates, and local TCP protocol servers (no public internet scans):

```bash
python3 -m unittest test_slime_n_scanner.py -v
```

---

## Known Limitations

- **Remote Patch / Backport & OS Visibility**: Remote service banners (e.g., `OpenSSH_8.2p1`) do not prove OS identity, OS version, installed vendor backports, or build flags. Without authoritative host inventory, OS CPEs (`part='o'`) and extra CPE attributes (`edition`, `target_sw`, `target_hw`) remain `UNKNOWN` (`NEEDS VERIFICATION`), and matching CVEs are never promoted to `CONFIRMED VULNERABLE`.
- **TCP Connect Only**: Uses unprivileged TCP `connect()` rather than raw SYN/UDP scanning; `FILTERED_OR_NO_RESPONSE` cannot distinguish a silent firewall drop from severe packet loss.
- **Unprobed Protocols**: Binary protocols without implemented parsers (e.g., SMB, RDP, DNS over TCP, PostgreSQL startup auth) or ambiguous `220` banners without protocol-specific markers fall back to `UNKNOWN` or `GENERIC_220` rather than guessing from the port number.
- **ICMP Privileges**: Raw ICMP TTL checks may require elevated privileges on some systems; falls back to system `ping` or `UNKNOWN` when ICMP is blocked.

---

## Disclaimer

> **This tool is for authorized security testing and educational purposes only.**
> Always obtain explicit written permission before scanning any system you do not own.
