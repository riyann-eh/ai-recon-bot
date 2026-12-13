# scanner/parse_dns.py

from pathlib import Path
import re

# Robust IPv4 and IPv6 regexes
IPv4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
IPv6_RE = re.compile(r"\b([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")

def parse_dns_file_text(text: str):
    """
    Extract common DNS records from arbitrary 'dig' / 'nslookup' style output.
    Returns dict with lists for A, AAAA, CNAME, MX, NS, TXT.
    """
    results = {"A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []}

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]

    for line in lines:
        low = line.lower()

        # patterns like: example.com internet address = 1.2.3.4
        m = re.search(r"internet address\s*=\s*([0-9\.]+)", line, re.I)
        if m:
            results["A"].append((None, m.group(1)))
            continue

        m6 = re.search(r"aaaa ipv6 address\s*=\s*([\da-fA-F:]+)", line, re.I)
        if m6:
            results["AAAA"].append((None, m6.group(1)))
            continue

        # direct IPv4/IPv6 addresses on a line
        for ip in IPv4_RE.findall(line):
            results["A"].append((None, ip))
        for ip6 in IPv6_RE.findall(line):
            # IPv6 findall returns partial groups, attempt full match with finditer
            pass

        # CNAME
        m = re.search(r"\bCNAME\b[:\s]*([\S]+)", line, re.I)
        if m:
            results["CNAME"].append((None, m.group(1)))
            continue

        # MX: priority hostname OR "MX preference = 10, mail exchanger = mx.example.com"
        m = re.search(r"\bMX\b.*?(\d+).*?([\w\.\-]+)", line, re.I)
        if m:
            results["MX"].append((m.group(1), m.group(2)))
            continue

        # NS
        m = re.search(r"\b(NS|name server|nserver)\b[:\s]*([\w\.\-]+)", line, re.I)
        if m:
            results["NS"].append((None, m.group(2)))
            continue

        # TXT
        m = re.search(r'\bTXT\b[:\s]*"?(.+?)"?$', line, re.I)
        if m:
            results["TXT"].append((None, m.group(1)))
            continue

    # Additional pass to capture IPv6 addresses with finditer
    for m in re.finditer(r"([0-9a-fA-F:]{2,}:[0-9a-fA-F:]{2,})", text):
        addr = m.group(1)
        # basic heuristic: if contains letters or ":" it's IPv6
        if ":" in addr:
            results["AAAA"].append((None, addr))

    # Normalize duplicate entries and strip
    for k in results:
        norm = []
        seen = set()
        for entry in results[k]:
            if isinstance(entry, tuple):
                entry = tuple([e.strip() if isinstance(e, str) else e for e in entry])
            else:
                entry = entry.strip()
            if entry not in seen:
                norm.append(entry)
                seen.add(entry)
        results[k] = norm

    return results


def write_dns_outputs(target_dir: Path, src_file: Path):
    """
    Writes dns_cleaned.txt and dns_summary.txt
    """
    raw = src_file.read_text(encoding="utf-8", errors="ignore")
    # cleaned: remove repeated blank lines and keep order
    cleaned_lines = [l.strip() for l in raw.splitlines() if l.strip()]
    cleaned_text = "\n".join(cleaned_lines) + "\n"
    cleaned_path = target_dir / "dns_cleaned.txt"
    cleaned_path.write_text(cleaned_text, encoding="utf-8")

    # extract records
    records = parse_dns_file_text(cleaned_text)

    # write summary
    summary_path = target_dir / "dns_summary.txt"
    with summary_path.open("w", encoding="utf-8") as f:
        f.write("DNS Summary\n")
        f.write("===========\n\n")
        # A
        f.write("A records:\n")
        if records["A"]:
            for e in records["A"]:
                if e[1]:
                    f.write(f"  - {e[1]}\n")
        else:
            f.write("  - None found\n")
        f.write("\n")
        # AAAA
        f.write("AAAA records:\n")
        if records["AAAA"]:
            for e in records["AAAA"]:
                if e[1]:
                    f.write(f"  - {e[1]}\n")
        else:
            f.write("  - None found\n")
        f.write("\n")
        # CNAME
        f.write("CNAME records:\n")
        if records["CNAME"]:
            for e in records["CNAME"]:
                if e[1]:
                    f.write(f"  - {e[1]}\n")
        else:
            f.write("  - None found\n")
        f.write("\n")
        # MX
        f.write("MX records:\n")
        if records["MX"]:
            for e in records["MX"]:
                if e[0]:
                    f.write(f"  - priority {e[0]} -> {e[1]}\n")
                else:
                    f.write(f"  - {e[1]}\n")
        else:
            f.write("  - None found\n")
        f.write("\n")
        # NS
        f.write("NS records:\n")
        if records["NS"]:
            for e in records["NS"]:
                f.write(f"  - {e[1]}\n")
        else:
            f.write("  - None found\n")
        f.write("\n")
        # TXT
        f.write("TXT records:\n")
        if records["TXT"]:
            for e in records["TXT"]:
                f.write(f"  - {e[1]}\n")
        else:
            f.write("  - None found\n")
        f.write("\n")

    return cleaned_path, summary_path
