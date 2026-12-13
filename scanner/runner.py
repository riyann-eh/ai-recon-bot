# scanner/runner.py
"""
FINAL Recon Runner (Windows-Stable)
---------------------------------------------------
Runs:
- WHOIS
- DNS (nslookup + dig if available)
- Subfinder
- Amass
- Nmap (clean Windows mode)

Writes all raw files into:
results/<target>/
"""

from pathlib import Path
import subprocess
import shutil
import os


RESULTS_DIR = Path.cwd() / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# -------------------------------------------
# FIXED TOOL PATHS (your system)
# -------------------------------------------
SUBFINDER = Path(r"C:\Tools\subfinder\subfinder.exe")
AMASS = Path(r"C:\Tools\amass\amass.exe")

# Search nmap in both common folders
NMAP_PATHS = [
    Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
    Path(r"C:\Program Files\Nmap\nmap.exe")
]


def ensure_tdir(target: str):
    tdir = RESULTS_DIR / target
    tdir.mkdir(parents=True, exist_ok=True)
    return tdir


def find_nmap():
    for p in NMAP_PATHS:
        if p.exists():
            return str(p)
    return shutil.which("nmap")


def run_cmd(cmd_list, out_path: Path, timeout=600):
    """
    Run a system command and ALWAYS write output (even if empty)
    """
    try:
        proc = subprocess.run(
            cmd_list,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        text = ""
        if proc.stdout:
            text += proc.stdout
        if proc.stderr:
            text += "\n\n[stderr]\n" + proc.stderr

        out_path.write_text(text, encoding="utf-8")
        return True, str(out_path)

    except FileNotFoundError:
        return False, f"BINARY NOT FOUND: {cmd_list[0]}"
    except subprocess.TimeoutExpired:
        return False, f"TIMEOUT: {' '.join(cmd_list)}"
    except Exception as e:
        return False, f"Error running command: {e}"


# --------------------------------------------------
# 1. WHOIS
# --------------------------------------------------
def run_whois(target: str):
    tdir = ensure_tdir(target)
    out = tdir / "whois.txt"

    if shutil.which("whois"):
        return run_cmd(["whois", target], out)
    else:
        return False, "WHOIS not installed"


# --------------------------------------------------
# 2. DNS (DIG + NSLOOKUP)
# --------------------------------------------------
def run_dns(target: str):
    tdir = ensure_tdir(target)
    dig_out = tdir / "dns.txt"
    ns_out = tdir / "dns_nslookup.txt"

    results = []

    # DIG
    dig_path = shutil.which("dig") or shutil.which("dig.exe")
    if dig_path:
        ok, msg = run_cmd(
            [dig_path, target, "ANY", "+noall", "+answer"],
            dig_out
        )
        results.append((ok, msg))
    else:
        results.append((False, "DIG not installed"))

    # NSLOOKUP
    ns_path = shutil.which("nslookup") or shutil.which("nslookup.exe")
    if ns_path:
        ok, msg = run_cmd(
            [ns_path, "-type=any", target],
            ns_out
        )
        results.append((ok, msg))
    else:
        results.append((False, "NSLOOKUP not installed"))

    success = any(r[0] for r in results)
    return success, "; ".join([r[1] for r in results])


# --------------------------------------------------
# 3. SUBDOMAIN ENUM (subfinder + amass)
# --------------------------------------------------
def run_subdomain_enum(target: str):
    tdir = ensure_tdir(target)
    out_sf = tdir / "subdomains_subfinder.txt"
    out_am = tdir / "subdomains_amass.txt"

    results = []

    # Subfinder
    if SUBFINDER.exists():
        ok, msg = run_cmd(
            [str(SUBFINDER), "-d", target, "-o", str(out_sf)],
            out_sf,
            timeout=300
        )
        results.append((ok, msg))
    else:
        results.append((False, "subfinder not installed"))

    # Amass
    if AMASS.exists():
        ok, msg = run_cmd(
            [str(AMASS), "enum", "-d", target, "-o", str(out_am)],
            out_am,
            timeout=900
        )
        results.append((ok, msg))
    else:
        results.append((False, "amass not installed"))

    success = any(r[0] for r in results)
    return success, "; ".join([r[1] for r in results])


# --------------------------------------------------
# 4. NMAP
# --------------------------------------------------
def run_nmap(target: str):
    tdir = ensure_tdir(target)
    xml = tdir / "nmap.xml"
    raw = tdir / "nmap_raw.txt"

    exe = find_nmap()
    if not exe:
        return False, "Nmap not installed"

    # WINDOWS SAFE SCAN
    cmd = [
        exe,
        "-Pn",          # no ping (fixes host unreachable)
        "-sV",          # version detection
        target,
        "-oX", str(xml) # XML output
    ]

    return run_cmd(cmd, raw, timeout=1200)
