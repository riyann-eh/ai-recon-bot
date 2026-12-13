# ai/risk_assessor.py

"""
Final Risk Assessor for ReconAI
Compatible with YOUR nmap_parsed.json format.

- Reads results/<target>/nmap_parsed.json
- Extracts ports from your exact parser structure:
      { "port": 80, "proto": "tcp", "state": "open", "service": "http" }
- Scores risks with simple, accurate heuristics
- Outputs:
      risk_report.txt
      risk_report.json
"""

from pathlib import Path
import json
from datetime import datetime

RESULTS_DIR = Path.cwd() / "results"

# Risk scoring constants
BASE_OPEN = 30
HIGH_RISK = 50
MEDIUM_RISK = 25
SENSITIVE_PORT = 5
MAX_SCORE = 100

HIGH_RISK_SERVICES = [
    "ftp", "telnet", "vnc", "mysql", "rdp", "redis",
    "mongodb", "mssql", "smtp", "pop3", "imap"
]

MEDIUM_RISK_SERVICES = [
    "http", "https", "ssh", "domain", "dns", "ldap",
    "smb", "rpc", "proxy", "nginx", "apache"
]


def assess_target(target: str):
    tdir = RESULTS_DIR / target
    if not tdir.exists():
        raise FileNotFoundError(f"Target not found: {tdir}")

    nmap_json = tdir / "nmap_parsed.json"
    if not nmap_json.exists():
        return write_empty_report(tdir, target)

    data = json.loads(nmap_json.read_text(encoding="utf-8"))

    ports = []
    for host in data.get("hosts", []):
        for p in host.get("ports", []):
            # p is already your structure: {"port":53,"proto":"tcp","state":"open","service":"domain"}
            ports.append({
                "port": p.get("port"),
                "protocol": p.get("proto"),
                "state": p.get("state"),
                "service": p.get("service"),
            })

    if not ports:
        return write_empty_report(tdir, target)

    scored = []
    for p in ports:
        score, reasons = score_port(p)
        scored.append({
            "port": p["port"],
            "protocol": p["protocol"],
            "state": p["state"],
            "service": p["service"],
            "score": score,
            "reasons": reasons
        })

    scored = sorted(scored, key=lambda x: x["score"], reverse=True)

    avg_score = sum([s["score"] for s in scored]) / len(scored)

    # TXT output
    lines = []
    lines.append(f"Risk Report for {target}")
    lines.append("=" * 40)
    lines.append(f"Generated: {datetime.utcnow().isoformat()}Z\n")

    for s in scored:
        lines.append(f"Port {s['port']}/{s['protocol']}  State: {s['state']}  Service: {s['service']}")
        lines.append(f"Risk Score: {s['score']}/100")
        lines.append("Reasons:")
        for r in s["reasons"]:
            lines.append(f"  - {r}")
        lines.append("")

    lines.append(f"Average Risk Score: {avg_score:.1f}/100\n")

    txt_path = tdir / "risk_report.txt"
    txt_path.write_text("\n".join(lines), encoding="utf-8")

    # JSON output
    json_obj = {
        "target": target,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "average_score": avg_score,
        "scores": scored
    }
    json_path = tdir / "risk_report.json"
    json_path.write_text(json.dumps(json_obj, indent=2), encoding="utf-8")

    return str(json_path), str(txt_path)


def score_port(p):
    service = (p.get("service") or "").lower()
    port = p.get("port")
    state = (p.get("state") or "").lower()
    reasons = []
    score = 0

    # Open ports add base risk
    if state == "open":
        score += BASE_OPEN
        reasons.append("Port is open")

    # Medium-risk services
    for s in HIGH_RISK_SERVICES:
        if s in service:
            score += HIGH_RISK
            reasons.append(f"High-risk service detected: {service}")
            break

    # Medium risk
    for s in MEDIUM_RISK_SERVICES:
        if s in service:
            score += MEDIUM_RISK
            reasons.append(f"Medium-risk service detected: {service}")
            break

    # Sensitive ports (e.g., 53, 80, 443)
    if port in [21,22,23,25,53,80,110,139,143,389,443,445,3306,3389]:
        score += SENSITIVE_PORT
        reasons.append(f"Sensitive / common attack port: {port}")

    return min(score, MAX_SCORE), reasons


def write_empty_report(tdir, target):
    txt = "No nmap data available. Cannot score risks.\n"
    (tdir / "risk_report.txt").write_text(txt, encoding="utf-8")

    obj = {
        "target": target,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "notice": "No nmap data available"
    }
    (tdir / "risk_report.json").write_text(json.dumps(obj, indent=2), encoding="utf-8")

    return str(tdir / "risk_report.json"), str(tdir / "risk_report.txt")
