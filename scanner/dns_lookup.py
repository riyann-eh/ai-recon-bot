# scanner/dns_lookup.py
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

def build_dig_command(target: str) -> str:
    # dig is common; we only build the command string
    return f"dig {target} ANY +noall +answer"

def build_nslookup_command(target: str) -> str:
    return f"nslookup -type=any {target}"

def save_command_preview(target: str, command: str, name="dns_command.txt"):
    tdir = RESULTS_DIR / target
    tdir.mkdir(parents=True, exist_ok=True)
    path = tdir / name
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"# {datetime.utcnow().isoformat()}Z\n{command}\n\n")
    return path

def prepare_dns_queries(target: str):
    if not is_valid_target(target):
        raise ValueError("Invalid target format.")
    cmds = [build_dig_command(target), build_nslookup_command(target)]
    paths = []
    for i, cmd in enumerate(cmds, start=1):
        paths.append(save_command_preview(target, cmd, name=f"dns_command_{i}.txt"))
    return paths
