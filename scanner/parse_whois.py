# scanner/parse_whois.py

"""
Parses whois.txt and produces:
 - results/<target>/whois_cleaned.txt
This does NOT run whois. It only parses local text files.
"""

from pathlib import Path
import re

def parse_whois_file(whois_path: Path):
    raw = whois_path.read_text(encoding="utf-8", errors="ignore")
    lines = raw.splitlines()

    # Improved regex patterns
    patterns = {
        "Domain Name": r"domain name:\s*(.*)",
        "Registrar": r"registrar:\s*(.*)",
        "Creation Date": r"(creation date|created on):\s*(.*)",
        "Updated Date": r"(updated date|last updated):\s*(.*)",
        # robust expiry-date matching
        "Expiry Date": r"(registry expiry date|registrar registration expiration date|expiration date|expiry date):\s*(.*)",
        "Nameserver": r"(name server|nserver):\s*(.*)",
        "Status": r"status:\s*(.*)"
    }

    extracted = {
        "Domain Name": None,
        "Registrar": None,
        "Creation Date": None,
        "Updated Date": None,
        "Expiry Date": None,
        "Nameservers": [],
        "Status": []
    }

    for line in lines:
        for key, pat in patterns.items():
            m = re.search(pat, line, re.I)
            if m:
                if key == "Nameserver":
                    extracted["Nameservers"].append(m.group(2).strip())
                elif key == "Status":
                    extracted["Status"].append(m.group(1).strip())
                elif key == "Expiry Date":
                    extracted["Expiry Date"] = m.group(2).strip()
                elif key in ["Creation Date", "Updated Date"]:
                    extracted[key] = m.group(2).strip()
                else:
                    extracted[key] = m.group(1).strip()

    # Build cleaned summary
    summary = []
    summary.append("WHOIS Parsed Summary")
    summary.append("====================\n")

    for key, val in extracted.items():
        if key == "Nameservers":
            summary.append("Nameservers:")
            for ns in val:
                summary.append(f"  - {ns}")
            summary.append("")
        elif key == "Status":
            summary.append("Status:")
            for st in val:
                summary.append(f"  - {st}")
            summary.append("")
        else:
            if val:
                summary.append(f"{key}: {val}\n")

    return "\n".join(summary).strip() + "\n"


def write_cleaned_output(whois_path: Path):
    target_dir = whois_path.parent
    out_path = target_dir / "whois_cleaned.txt"

    cleaned_text = parse_whois_file(whois_path)
    out_path.write_text(cleaned_text, encoding="utf-8")

    return out_path


if __name__ == "__main__":
    test_file = Path("results/testsite/whois.txt")
    if test_file.exists():
        out = write_cleaned_output(test_file)
        print("Wrote:", out)
    else:
        print("Test file not found.")
