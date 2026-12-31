# SLIME N SCANNER

SLIME N SCANNER is an evidence-driven TCP network scanner and vulnerability-assessment tool. The primary implementation in this repository is written in Blood. The original Python scanner is also kept as a reference implementation.

It resolves a hostname, checks selected TCP ports, classifies connection results, probes common services, inspects TLS, optionally enriches results with RDAP, and writes JSON or HTML reports. CVE checks query the NVD API and evaluate returned CPE configurations conservatively. Remote banners alone never confirm that a host is vulnerable.

Use the scanner only on systems you own or are explicitly authorized to assess.

## Features

- TCP connect scans with bounded concurrency and explicit port states.
- Protocol and version fingerprinting from service responses rather than port numbers alone.
- TLS inspection with certificate-chain and hostname status where supported.
- NVD CVE candidate lookup using virtual CPE matching and nested three-valued applicability logic.
- JSON and HTML report export with HTML escaping.
- Best-effort DNS and RDAP enrichment.
- Input validation for ports and finite timeout/delay values.

## Blood edition

### Requirements

- Blood compiler/runtime **0.0.28 or compatible**.
- Network access for first-time dependency fetches, scans of remote hosts, RDAP, and NVD requests.
- An NVD API key is optional. Without one, NVD applies its lower anonymous request limit. Set `NVD_API_KEY` for CVE lookups, or pass `--api-key` directly.

The pinned Blood package dependencies are listed in `package.blood` and `package.lock`; no Python packages are needed to build the Blood edition.

### Install and build

```bash
git clone https://github.com/magicianKaif/Slime-N-Scanner.git
cd Slime-N-Scanner
blood pkg fetch --frozen
blood check --frozen
blood build main.blood
```

The build creates the local executable `./main`. It is ignored by Git and should be rebuilt on each platform.

### Use

```bash
# See all Blood CLI options
./main --help

# Scan common ports and save both report formats
./main example.com --ports common --json report.json --html report.html

# Scan a specific range and skip CVE lookups
./main example.com --ports 22,80,443,8000-8010 --no-cve --json report.json

# Set the NVD key in the environment, then scan
export NVD_API_KEY="your-nvd-api-key"
./main example.com --ports common --json report.json

# Run the scanner's built-in self-test
./main --self-test
```

`common` checks 111 high-value ports. `top1000` checks a larger selection, and `full` checks TCP ports 1 through 65535. A port list can contain comma-separated ports and ranges, such as `22,80,8000-8010`.

Important options:

| Option | Purpose | Default |
| --- | --- | --- |
| `--ports SPEC` | `common`, `top1000`, `full`, or a list/range | `common` |
| `--timeout SECONDS` | Per-connection timeout, greater than 0 and at most 120 | `2` |
| `--threads N` | Bounded parallel workers, 1–500 | `50` |
| `--retries N` | Retries for connection attempts, 0–10 | `1` |
| `--delay SECONDS` | Delay between port probes, 0–10 | `0` |
| `--cache-ttl SECONDS` | NVD response cache lifetime | `86400` |
| `--severity LEVEL` | Minimum displayed severity: LOW, MEDIUM, HIGH, CRITICAL | `LOW` |
| `--no-cve` | Skip NVD lookups | off |
| `--api-key KEY` | NVD API key; environment variable is preferred for shell history | unset |
| `--json PATH` | Write a JSON report | none |
| `--html PATH` | Write an HTML report | none |
| `--cafile PATH` | Custom CA bundle for TLS verification | system roots |
| `--verbose` | Print diagnostic details | off |

### Blood checks

```bash
blood check --frozen
blood test --frozen
blood lint --frozen
```

## Python reference edition

`slime_n_scanner.py` is the original Python implementation. Its optional integrations include NVD requests, rich terminal output, certificate parsing, DNS resolution, RDAP, and WHOIS. Use the separate dependency list in `requirements.txt`.

### Requirements and install

- Python **3.8 or newer**.
- pip and network access to install packages.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Use

```bash
python3 slime_n_scanner.py --help
python3 slime_n_scanner.py example.com --ports common --output report.json
python3 slime_n_scanner.py example.com --ports 22,80,443 --no-cve
python3 slime_n_scanner.py --self-test
```

The Python CLI uses `--output` for a single JSON or HTML report. Its options and defaults are separate from the Blood CLI.

## NVD result interpretation

NVD matches are candidate CVEs, not proof of a vulnerability. A service version, operating system, vendor backport, or other applicability condition may not be verifiable from a remote scan. Such results are labeled `NEEDS VERIFICATION` or `POTENTIALLY AFFECTED`; failed or incomplete lookups are reported as such and are not presented as a clean result.

## Limitations

- Scanning uses TCP connect checks; it does not perform raw SYN or UDP scans.
- Silent timeouts are reported as filtered or no response and cannot distinguish a firewall drop from packet loss.
- Some services do not expose enough banner data for reliable product or version identification.
- OS hints are supporting evidence from service banners, not authoritative host inventory.
- TLS 1.2 certificate metadata may be extracted without the same verification guarantees as the TLS 1.3 handshake path.
- RDAP and NVD checks depend on external service availability and rate limits.

## License

See [LICENSE](LICENSE).
