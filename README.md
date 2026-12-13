# ReconAI

**AI-powered automated reconnaissance assistant for authorized security assessments.**

ReconAI runs a full passive and active recon pipeline against a target domain or IP, then uses a RAG (Retrieval-Augmented Generation) knowledge base to analyze the findings, correlate data, assess risk, and generate a professional HTML + PDF report — all from a Flask web UI.

> **For authorized use only.** Only run against targets you own or have explicit written permission to test.

---

## What it does

```
Target domain/IP
       │
       ▼
┌──────────────────────────────────────────┐
│          Scanner Pipeline                │
│  WHOIS → DNS → Subdomain Enum → Nmap    │
└──────────────────────────────────────────┘
       │
       ▼
┌──────────────────────────────────────────┐
│          AI Analysis Layer               │
│  Parse → Risk Score → Correlate          │
│  → Tech Profile → RAG Q&A               │
└──────────────────────────────────────────┘
       │
       ▼
┌──────────────────────────────────────────┐
│          Report Generator                │
│  HTML report + PDF report                │
└──────────────────────────────────────────┘
```

---

## Features

- **Automated recon pipeline** — WHOIS, DNS (dig + nslookup), subdomain enumeration (Subfinder + Amass), Nmap service/version scan
- **Risk assessor** — scores every open port/service on a 0–100 scale based on service type, port sensitivity and exposure
- **Correlation engine** — links findings across WHOIS, DNS, subdomains and open ports (domain expiry warnings, exposed service combos)
- **Technology profiler** — identifies server stack from Nmap banners and DNS records
- **RAG Q&A** — a knowledge base (ports, OWASP, DNS records, subdomain attacks, common vulns) is embedded and retrieved to answer analyst queries in context
- **Report generator** — produces a full HTML and PDF report with every finding, structured into sections
- **Flask web UI** — scan a target from the browser, monitor progress in real time, and open the report when done

---

## Project structure

```
ai-recon-bot-2/
├── main.py                  # CLI scan entry point
├── scanner/
│   ├── runner.py            # Runs WHOIS, DNS, Subfinder, Amass, Nmap
│   ├── dns_lookup.py        # DNS queries
│   ├── nmap_scan.py         # Nmap wrapper
│   ├── parse_nmap.py        # XML → JSON parser
│   ├── parse_dns.py         # DNS cleaner
│   ├── parse_whois.py       # WHOIS cleaner
│   ├── subdomain_enum.py    # Subfinder + Amass wrapper
│   └── watcher.py           # File-flag based pipeline coordinator
├── ai/
│   ├── assistant.py         # RAG-powered Q&A over recon files
│   ├── risk_assessor.py     # Port/service risk scoring
│   ├── correlation_engine.py# Cross-source finding correlation
│   ├── tech_profiler.py     # Technology stack identification
│   └── report_generator.py  # HTML + PDF report builder
├── rag/
│   ├── embed.py             # Embed KB chunks into vector store
│   └── retrieve.py          # Similarity search over embeddings
├── kb/                      # Knowledge base text files
│   ├── ports.txt            # Port reference
│   ├── owasp.txt            # OWASP Top 10 notes
│   ├── dns_records.txt      # DNS record types
│   ├── nmap_reference.txt   # Nmap flags reference
│   ├── common_vulns.txt     # Common vulnerability patterns
│   ├── subdomain_attacks.txt# Subdomain takeover notes
│   ├── recon_methods.txt    # Recon methodology notes
│   ├── whois_fields.txt     # WHOIS field meanings
│   └── findings_examples.txt# Example findings for RAG context
├── frontend/
│   ├── app.py               # Flask web app (scan + status + report UI)
│   ├── templates/           # HTML templates
│   └── static/              # CSS / JS
└── results/                 # Scan outputs per target (gitignored)
```

---

## Setup

**Requirements:** Python 3.10+, Windows or Linux

```bash
git clone https://github.com/riyann-eh/ai-recon-bot-2.git
cd ai-recon-bot-2
python -m venv venv
venv\Scripts\activate      # Windows
# source venv/bin/activate  # Linux/macOS
pip install -r requirements.txt
```

**External tools** (must be installed and accessible):
| Tool | Used for | Install |
|---|---|---|
| Nmap | Port + service scan | https://nmap.org/download.html |
| Subfinder | Subdomain enumeration | https://github.com/projectdiscovery/subfinder |
| Amass | Subdomain enumeration | https://github.com/owasp-amass/amass |
| whois | WHOIS lookup | Built-in on Linux; `winget install WHOIS` on Windows |

Update the tool paths in `scanner/runner.py` if they differ from the defaults.

---

## Usage

### Web UI (recommended)

```bash
python frontend/app.py
```

Open http://localhost:3000, enter a target domain, click **Start Scan**, wait for the scan to finish, then click **Start Analysis** to trigger the AI pipeline. The report opens in the browser when done.

### CLI

```bash
python main.py
# Enter target when prompted
```

Results are saved to `results/<target>/`.

---

## How the RAG works

The `kb/` folder contains text files covering ports, OWASP, DNS, subdomain attacks and more. At startup, `rag/embed.py` splits them into chunks and stores TF-IDF style embeddings. When the assistant answers a query, `rag/retrieve.py` returns the top-k most relevant chunks and injects them into the response alongside the actual recon data.

---

## Risk scoring

Each open port gets a score from 0–100:

| Factor | Points |
|---|---|
| Port is open | +30 |
| High-risk service (FTP, Telnet, Redis, RDP, MySQL…) | +50 |
| Medium-risk service (HTTP, SSH, DNS, LDAP…) | +25 |
| Known sensitive port number | +5 |

Ports are sorted by score so the most critical ones are always at the top of the report.

---

## Disclaimer

This tool is intended for **authorized penetration testing and security research only**. Using it against systems you do not own or have explicit permission to test is illegal and unethical. The author is not responsible for any misuse.
