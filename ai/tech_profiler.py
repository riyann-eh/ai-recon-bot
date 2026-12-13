# ai/tech_profiler.py
"""
Technology Fingerprinting Engine (Target Profile Engine)
- Safe, offline-only
- Detects:
    - Web server types (Apache/Nginx/IIS)
    - Programming language hints
    - CMS/framework detection
    - Cloud & CDN clues
    - Email provider from MX
    - Registrar/infrastructure clues from WHOIS
    - Port-based inference
"""

from pathlib import Path
import json
from datetime import datetime
import re


RESULTS_DIR = Path.cwd() / "results"

# Heuristic patterns
SERVER_HINTS = {
    "apache": ["apache", "httpd"],
    "nginx": ["nginx"],
    "iis": ["iis", "microsoft-httpapi"],
    "liteSpeed": ["litespeed"],
}

LANG_HINTS = {
    "php": ["php", ".php"],
    "python": ["django", "flask", "python"],
    "node.js": ["node", "express"],
    "java": ["jsp", "servlet", "tomcat"],
    "ruby": ["rails"],
}

CMS_HINTS = {
    "wordpress": ["wp-content", "wp-json", "wordpress"],
    "joomla": ["joomla"],
    "drupal": ["drupal"],
    "magento": ["magento"],
    "ghost": ["ghost"],
}

CLOUD_HINTS = {
    "aws": ["amazonaws.com", "s3.amazonaws.com", "cloudfront.net"],
    "cloudflare": ["cloudflare", "cdn.cloudflare.net"],
    "azure": ["windows.net", "azurewebsites.net"],
    "gcp": ["googleusercontent.com", "pages.dev"],
    "digitalocean": ["digitaloceanspaces.com"],
    "netlify": ["netlify.app"],
    "vercel": ["vercel.app"],
}

EMAIL_HINTS = {
    "google workspace": ["aspmx.l.google.com", "alt1.aspmx.l.google.com"],
    "microsoft outlook": ["outlook.com", "protection.outlook.com"],
    "zoho mail": ["zoho.com", "zohomail.com"],
    "icloud mail": ["icloud.com"],
    "yahoo": ["yahoodns.net"],
}

PORT_HINTS = {
    80: "Web server (HTTP)",
    443: "Web server (HTTPS)",
    8080: "Tomcat/Proxy/Web API",
    8443: "Alternative HTTPS",
    22: "SSH",
    21: "FTP",
    25: "SMTP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    11211: "Memcached",
}


def read_file(path: Path):
    if path.exists():
        return path.read_text(encoding="utf-8", errors="ignore")
    return ""


def detect_patterns(text, patterns_dict):
    findings = []
    lower = text.lower()
    for label, patterns in patterns_dict.items():
        for p in patterns:
            if p in lower:
                findings.append(label)
                break
    return list(set(findings))


def detect_ports(port_file_text):
    ports = set()
    for line in port_file_text.splitlines():
        m = re.search(r"(\d{1,5})/(tcp|udp).*open", line, flags=re.IGNORECASE)
        if m:
            ports.add(int(m.group(1)))
    return ports


def tech_profile(target: str):
    tdir = RESULTS_DIR / target
    if not tdir.exists():
        raise FileNotFoundError(f"No such target: {tdir}")

    # Load files
    whois_text = read_file(tdir / "whois_cleaned.txt")
    dns_text = read_file(tdir / "dns_summary.txt")
    ports_text = read_file(tdir / "nmap_summary.txt")
    nmap_json = read_file(tdir / "nmap_parsed.json")
    subd_text = read_file(tdir / "subdomains_cleaned.txt")

    # Build profile
    profile = {
        "target": target,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "web_server": [],
        "language_framework": [],
        "cms": [],
        "cloud_provider": [],
        "email_provider": [],
        "infrastructure_hints": [],
        "port_based_hints": [],
        "subdomain_based_hints": [],
        "whois_based_hints": []
    }

    # Web server detection from subdomains, nmap, dns
    combined_text = "\n".join([dns_text, ports_text, whois_text, subd_text])
    profile["web_server"] = detect_patterns(combined_text, SERVER_HINTS)

    # Programming languages / frameworks
    profile["language_framework"] = detect_patterns(combined_text, LANG_HINTS)

    # CMS detection
    profile["cms"] = detect_patterns(combined_text, CMS_HINTS)

    # Cloud / CDN detection
    profile["cloud_provider"] = detect_patterns(combined_text, CLOUD_HINTS)

    # Email provider (MX analysis)
    profile["email_provider"] = detect_patterns(dns_text, EMAIL_HINTS)

    # WHOIS infrastructure hints
    profile["whois_based_hints"] = detect_patterns(whois_text, CLOUD_HINTS)

    # Ports
    open_ports = detect_ports(ports_text)
    for p in open_ports:
        if p in PORT_HINTS:
            profile["port_based_hints"].append(f"{p} → {PORT_HINTS[p]}")

    # Subdomain hints
    for kw in ["admin", "dev", "staging", "test"]:
        if kw in subd_text.lower():
            profile["subdomain_based_hints"].append(f"Subdomain contains '{kw}' → likely {kw} environment")

    # Save output
    out_txt = tdir / "target_profile.txt"
    out_json = tdir / "target_profile.json"

    # Human-readable
    lines = []
    header = f"Technology Profile for {target} — generated {profile['generated_at']}"
    lines.append(header)
    lines.append("=" * len(header))
    lines.append("")

    def section(title, values):
        lines.append(f"{title}:")
        if not values:
            lines.append("  - None detected")
        else:
            for v in values:
                lines.append(f"  - {v}")
        lines.append("")

    section("Web Server", profile["web_server"])
    section("Language / Framework", profile["language_framework"])
    section("CMS", profile["cms"])
    section("Cloud Provider", profile["cloud_provider"])
    section("Email Provider", profile["email_provider"])
    section("Port-Based Hints", profile["port_based_hints"])
    section("Subdomain-Based Hints", profile["subdomain_based_hints"])
    section("WHOIS Hints", profile["whois_based_hints"])

    out_txt.write_text("\n".join(lines), encoding="utf-8")
    out_json.write_text(json.dumps(profile, indent=2), encoding="utf-8")

    return str(out_txt), str(out_json)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python ai/tech_profiler.py <target>")
    else:
        tgt = sys.argv[1]
        print(tech_profile(tgt))
