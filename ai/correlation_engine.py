# ai/correlation_engine.py

"""
Correlation Engine (FINAL FIXED VERSION)
----------------------------------------
This version correctly:
- Reads DNS, WHOIS, Nmap, Subdomains (from your ACTUAL file structure)
- Extracts ONLY the real Expiry Date
- Avoids mixing Creation Date with Expiry
- Generates clean correlation findings
"""

from pathlib import Path
import json
from datetime import datetime

RESULTS_DIR = Path.cwd() / "results"


def safe_read(path: Path):
    if not path.exists():
        return None
    return path.read_text(encoding="utf-8", errors="ignore")


def extract_expiry(whois_text: str):
    """
    Extract ONLY real expiry/expiration date.
    Wrong: creation date was matched earlier.
    """
    if not whois_text:
        return None

    lines = whois_text.splitlines()
    keywords = ["expiry date", "expiration date", "registry expiry date"]

    for line in lines:
        l = line.lower()
        for kw in keywords:
            if kw in l:
                parts = line.split(":", 1)
                if len(parts) > 1:
                    return parts[1].strip()
    return None


def extract_subdomain_count(subdomains_text: str):
    if not subdomains_text:
        return 0
    return len([l.strip() for l in subdomains_text.splitlines() if l.strip()])


def extract_open_ports(nmap_json_path: Path):
    if not nmap_json_path.exists():
        return []

    data = json.loads(nmap_json_path.read_text(encoding="utf-8"))
    ports = []

    for host in data.get("hosts", []):
        for p in host.get("ports", []):
            if p.get("state") == "open":
                ports.append(p.get("port"))

    return ports


def correlate_target(target: str):
    tdir = RESULTS_DIR / target

    dns_summary = safe_read(tdir / "dns_summary.txt")
    dns_cleaned = safe_read(tdir / "dns_cleaned.txt")
    whois_cleaned = safe_read(tdir / "whois_cleaned.txt")
    subdomains_cleaned = safe_read(tdir / "subdomains_cleaned.txt")
    nmap_json_path = tdir / "nmap_parsed.json"

    findings = []
    json_out = {"target": target, "timestamp": datetime.utcnow().isoformat() + "Z"}

    # -------------------------------
    # WHOIS Expiry
    # -------------------------------
    expiry = extract_expiry(whois_cleaned)
    json_out["whois_expiry"] = expiry

    if expiry:
        findings.append(f"Domain expiry date: {expiry}")

        try:
            expiry_date = datetime.fromisoformat(expiry.replace("Z", ""))
            days_left = (expiry_date - datetime.utcnow()).days
            findings.append(f"Days until expiry: {days_left} days")

            if days_left < 0:
                findings.append("⚠ ALERT: Domain is expired.")
            elif days_left < 40:
                findings.append("⚠ WARNING: Domain expires soon.")
        except Exception:
            findings.append("Could not parse expiry date.")
    else:
        findings.append("WHOIS expiry date not found.")

    # -------------------------------
    # Subdomains
    # -------------------------------
    sub_count = extract_subdomain_count(subdomains_cleaned)
    json_out["subdomain_count"] = sub_count

    if sub_count > 0:
        findings.append(f"Subdomains discovered: {sub_count}")
    else:
        findings.append("No subdomains detected.")

    # -------------------------------
    # Open ports
    # -------------------------------
    open_ports = extract_open_ports(nmap_json_path)
    json_out["open_ports"] = open_ports

    if open_ports:
        findings.append(f"Open ports detected: {open_ports}")
    else:
        findings.append("No open ports detected.")

    # -------------------------------
    # Save results
    # -------------------------------
    txt_path = tdir / "correlation_findings.txt"
    json_path = tdir / "correlation_findings.json"

    txt_path.write_text("\n".join(findings), encoding="utf-8")
    json_path.write_text(json.dumps(json_out, indent=2), encoding="utf-8")

    return "\n".join(findings), json_out
