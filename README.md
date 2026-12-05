# Dynamic Recon Bot

An asynchronous reconnaissance and OSINT tool written in Python. It enumerates subdomains, resolves them, and checks the resulting IPs for open ports and known vulnerabilities.

## Features

- Accepts a domain, a single IP, or a CIDR block (up to `/24`).
- Passive subdomain enumeration from crt.sh, HackerTarget, AlienVault OTX and the Wayback Machine.
- Wildcard DNS detection and concurrent DNS resolution.
- Port, service and CVE lookup via the Shodan API.
- Optional active TCP port scan (`--active`) when Shodan is unavailable or fails.
- Export to JSON, CSV, TXT or HTML.

## Installation

```bash
git clone https://github.com/bilgehancelik/dynamic-recon-bot.git
cd dynamic-recon-bot
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and add your API keys:

```env
SHODAN_API_KEY=your_shodan_api_key_here
ALIENVAULT_API_KEY=your_alienvault_api_key_here
```

| Key | Source | Required |
|---|---|---|
| `SHODAN_API_KEY` | [account.shodan.io](https://account.shodan.io) | For Shodan scans |
| `ALIENVAULT_API_KEY` | [otx.alienvault.com](https://otx.alienvault.com) | Optional, reduces rate limiting |

## Usage

Interactive mode:

```bash
python recon.py
```

Non-interactive mode:

```bash
python recon.py -t example.com -o report.html -f html
```

| Option | Description |
|---|---|
| `-t, --target` | Domain, IP address or CIDR block |
| `-o, --output` | Output file path |
| `-f, --format` | `json`, `csv`, `txt` or `html` (inferred from the file extension if omitted) |
| `--no-shodan` | Skip Shodan scanning |
| `--active` | Run the active TCP scanner directly, or as a fallback for IPs where Shodan fails |

For domains, the full pipeline runs. For IPs and CIDR blocks, enumeration and DNS resolution are skipped.

## Legal Disclaimer

This tool is for educational use and authorized security assessments only. Do not scan targets without explicit permission from their owner.

## License

MIT. See [LICENSE](LICENSE).
