# scanner/subdomain_enum.py
"""
Subdomain Cleaner & Normalizer
------------------------------
This module provides a single function:

    write_subdomain_outputs(target)

It:
 - Loads subfinder and amass outputs (if present)
 - Combines them
 - Removes duplicates
 - Cleans empty lines
 - Saves: results/<target>/subdomains_cleaned.txt
"""

from pathlib import Path

RESULTS_DIR = Path.cwd() / "results"


def write_subdomain_outputs(target: str):
    """Combine & clean subdomain lists for final analysis."""

    tdir = RESULTS_DIR / target
    if not tdir.exists():
        raise FileNotFoundError(f"Target folder does not exist: {tdir}")

    out_clean = tdir / "subdomains_cleaned.txt"

    # Raw files
    raw_sf = tdir / "subdomains_subfinder.txt"
    raw_am = tdir / "subdomains_amass.txt"

    lines = []

    # Read subfinder
    if raw_sf.exists():
        try:
            lines.extend(raw_sf.read_text(encoding="utf-8", errors="ignore").splitlines())
        except Exception:
            pass

    # Read amass
    if raw_am.exists():
        try:
            lines.extend(raw_am.read_text(encoding="utf-8", errors="ignore").splitlines())
        except Exception:
            pass

    # Clean
    clean = [l.strip() for l in lines if l.strip()]
    clean = sorted(set(clean))

    out_clean.write_text("\n".join(clean), encoding="utf-8")

    return str(out_clean)
