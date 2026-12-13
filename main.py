# main.py
"""
Main controller for ReconAI
------------------------------------
Phase 1: Run recon tools (WHOIS, DNS, Nmap, Subdomain enum)
Phase 2: User clicks "Start Analysis" → creates analysis_start.flag
Watcher handles the rest.

This file:
- Takes the target input
- Runs ALL raw recon tools
- Creates scan_complete.flag
"""

from scanner.runner import run_whois, run_dns, run_nmap, run_subdomain_enum
from pathlib import Path
import time

RESULTS_DIR = Path.cwd() / "results"


def run_full_scan(target: str):
    print("\n====================================")
    print("        Running RAW Recon")
    print("====================================\n")

    success = {}

    print("[1] WHOIS...")
    ok, msg = run_whois(target)
    success["whois"] = ok
    print("   →", msg)

    print("\n[2] DNS Lookup...")
    ok, msg = run_dns(target)
    success["dns"] = ok
    print("   →", msg)

    print("\n[3] Subdomain Enumeration...")
    ok, msg = run_subdomain_enum(target)
    success["subdomains"] = ok
    print("   →", msg)

    print("\n[4] Nmap Scan...")
    ok, msg = run_nmap(target)
    success["nmap"] = ok
    print("   →", msg)

    print("\n====================================")
    print("       RAW Recon Complete")
    print("====================================")

    # Create scan_complete flag
    tdir = RESULTS_DIR / target
    (tdir / "scan_complete.flag").write_text("done")

    return success


if __name__ == "__main__":
    print("\n==============================")
    print("      ReconAI — SCAN MODE")
    print("==============================")

    target = input("Enter target (domain/IP): ").strip()
    if not target:
        print("No target provided. Exiting.")
        exit(0)

    # Run raw scans
    run_full_scan(target)

    print("\n====================================================")
    print("Recon completed.")
    print("====================================================")

    # 👇 NEW LINE ADDED HERE
    input("\nPress ENTER to start analysis...")

    print("\n(Watcher will now begin reading the recon files.)")

    print("\nScan results stored in:", RESULTS_DIR / target)
    print("Ready for analysis.\n")
