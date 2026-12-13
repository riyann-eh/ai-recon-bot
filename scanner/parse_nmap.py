# scanner/parse_nmap.py

from pathlib import Path
import xml.etree.ElementTree as ET
import json
from datetime import datetime

def parse_nmap_xml(xml_path: Path):
    """
    Parse nmap XML and return a structured dict:
    {
      "hosts": [
         {"ip": "1.2.3.4", "hostnames": [...], "ports": [{"port":22,"proto":"tcp","state":"open","service":"ssh"} ...]}
      ],
      "scantime": "...."
    }
    """
    root = ET.parse(str(xml_path)).getroot()
    out = {"hosts": [], "scantime": None}

    # attempt to grab scan time
    if "startstr" in root.attrib:
        out["scantime"] = root.attrib.get("startstr")
    else:
        out["scantime"] = datetime.utcnow().isoformat() + "Z"

    for host in root.findall("host"):
        host_entry = {"ip": None, "hostnames": [], "ports": []}

        # addresses
        for addr in host.findall("address"):
            addr_type = addr.attrib.get("addrtype")
            if addr_type in ("ipv4", "ipv6"):
                host_entry["ip"] = addr.attrib.get("addr")

        # hostnames
        hn = host.find("hostnames")
        if hn is not None:
            for h in hn.findall("hostname"):
                name = h.attrib.get("name")
                if name:
                    host_entry["hostnames"].append(name)

        # ports
        ports = host.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                portnum = p.attrib.get("portid")
                proto = p.attrib.get("protocol")
                state = None
                service = None
                st = p.find("state")
                if st is not None:
                    state = st.attrib.get("state")
                sv = p.find("service")
                if sv is not None:
                    service = sv.attrib.get("name")
                host_entry["ports"].append({
                    "port": int(portnum) if portnum and portnum.isdigit() else None,
                    "proto": proto,
                    "state": state,
                    "service": service
                })

        out["hosts"].append(host_entry)

    return out


def write_outputs(target_dir: Path, parsed: dict):
    """
    Writes:
      - nmap_parsed.json
      - nmap_ports_summary.txt
    Returns (json_path, txt_path)
    """
    json_path = target_dir / "nmap_parsed.json"
    txt_path = target_dir / "nmap_ports_summary.txt"

    json_path.write_text(json.dumps(parsed, indent=2), encoding="utf-8")

    # human-friendly summary
    lines = []
    lines.append(f"Nmap Summary for {target_dir.name}")
    lines.append("=" * (len(lines[0])))
    lines.append("")

    for h in parsed.get("hosts", []):
        lines.append(f"Host: {h.get('ip') or 'unknown'}")
        if h.get("hostnames"):
            lines.append(f"Hostnames: {', '.join(h.get('hostnames'))}")
        if h.get("ports"):
            lines.append("Open/Filtered Ports:")
            for p in h["ports"]:
                port = p.get("port") or "?"
                proto = p.get("proto") or ""
                state = p.get("state") or ""
                service = p.get("service") or ""
                lines.append(f"  - {port}/{proto} {state} {service}".strip())
        else:
            lines.append("  - No ports found")
        lines.append("")

    txt_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, txt_path
