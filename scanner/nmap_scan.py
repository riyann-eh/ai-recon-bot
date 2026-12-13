# scanner/nmap_scan.py
from pathlib import Path
import ipaddress
import re
from datetime import datetime

RESULTS_DIR = Path.cwd() / "results"

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")

def is_valid_target(target: str) -> bool:
    target = target.strip()
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return bool(DOMAIN_RE.match(target))

def build_nmap_command(target: str) -> str:
    # conservative, commonly used flags (we only build string, do not run)
    return f"nmap -sV -sC -O {target}"

def save_command_preview(target: str, command: str):
    tdir = RESULTS_DIR / target
    tdir.mkdir(parents=True, exist_ok=True)
    path = tdir / "nmap_command.txt"
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"# {datetime.utcnow().isoformat()}Z\n{command}\n\n")
    return path

# Example helper to use from main/test (does NOT run system commands)
def prepare_nmap(target: str):
    if not is_valid_target(target):
        raise ValueError("Invalid target format.")
    cmd = build_nmap_command(target)
    return save_command_preview(target, cmd)
