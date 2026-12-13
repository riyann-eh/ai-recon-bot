# scanner/watcher.py
"""
Watcher (waits for scan_complete.flag, then waits for analysis_start.flag,
then runs analysis, saves history, and writes analysis_complete.flag)

This file is fully compatible with the ReconAI unified frontend.
"""

import time
from pathlib import Path
import shutil
from datetime import datetime
import traceback

# Parsers / analysis functions
from scanner.parse_nmap import parse_nmap_xml, write_outputs as write_nmap
from scanner.parse_dns import write_dns_outputs
from scanner.parse_whois import write_cleaned_output
from scanner.subdomain_enum import write_subdomain_outputs

from ai.risk_assessor import assess_target
from ai.correlation_engine import correlate_target
from ai.tech_profiler import tech_profile
from ai.assistant import ReconAssistant
from ai.report_generator import generate_reports_for

# Root paths
ROOT = Path.cwd()
RESULTS_DIR = ROOT / "results"
HISTORY_DIR = ROOT / "history"


# -------------------------------------------------
# Helper Functions
# -------------------------------------------------

def find_latest_target():
    if not RESULTS_DIR.exists():
        return None
    dirs = [d for d in RESULTS_DIR.iterdir() if d.is_dir()]
    if not dirs:
        return None
    return max(dirs, key=lambda x: x.stat().st_mtime).name


def wait_for_file(path: Path, poll_interval: float = 1.0, timeout: float = None):
    """Block until a file exists."""
    start = time.time()
    while True:
        if path.exists():
            return True
        if timeout and (time.time() - start) > timeout:
            return False
        time.sleep(poll_interval)


# -------------------------------------------------
# MAIN ANALYSIS FUNCTION (Runs AFTER Start Analysis)
# -------------------------------------------------

def run_analysis(target: str):
    """
    Executes all analysis stages:
    - Nmap parse
    - DNS parse
    - WHOIS parse
    - Subdomain filtering cleanup
    - Risk Assessor
    - Correlation Engine
    - Tech Profiler
    - AI Auto Analysis
    - HTML + PDF Report generation
    - Writes analysis_complete.flag
    """
    tdir = RESULTS_DIR / target

    print("\n==============================")
    print(f"    ANALYSIS STARTED for {target}")
    print("==============================\n")

    # -----------------------------
    # NMAP PARSE
    # -----------------------------
    try:
        xml = tdir / "nmap.xml"
        if xml.exists():
            parsed = parse_nmap_xml(xml)
            write_nmap(tdir, parsed)
            print("[✓] Nmap parsed.")
        else:
            print("[!] nmap.xml missing. Skipping Nmap parse.")
    except Exception as e:
        print("[!] Nmap parse error:", e)
        traceback.print_exc()

    # -----------------------------
    # DNS PARSE
    # -----------------------------
    try:
        dns_files = [tdir / "dns.txt", tdir / "dns_nslookup.txt"]
        chosen = next((f for f in dns_files if f.exists()), None)
        if chosen:
            write_dns_outputs(tdir, chosen)
            print("[✓] DNS parsed.")
        else:
            print("[!] No DNS files found. Skipping DNS parse.")
    except Exception as e:
        print("[!] DNS parse failure:", e)
        traceback.print_exc()

    # -----------------------------
    # WHOIS PARSE
    # -----------------------------
    try:
        whois_raw = tdir / "whois.txt"
        if whois_raw.exists():
            write_cleaned_output(whois_raw)
            print("[✓] WHOIS parsed.")
        else:
            print("[!] whois.txt missing. Skipping WHOIS parse.")
    except Exception as e:
        print("[!] WHOIS parse error:", e)
        traceback.print_exc()

    # -----------------------------
    # SUBDOMAIN PROCESSING
    # -----------------------------
    try:
        write_subdomain_outputs(target)
        print("[✓] Subdomains cleaned.")
    except Exception as e:
        print("[!] Subdomain cleaning error:", e)
        traceback.print_exc()

    # -----------------------------
    # RISK ASSESSOR
    # -----------------------------
    try:
        assess_target(target)
        print("[✓] Risk assessment complete.")
    except Exception as e:
        print("[!] Risk assessor failed:", e)
        traceback.print_exc()

    # -----------------------------
    # CORRELATION ENGINE
    # -----------------------------
    try:
        correlate_target(target)
        print("[✓] Correlation engine complete.")
    except Exception as e:
        print("[!] Correlation failed:", e)
        traceback.print_exc()

    # -----------------------------
    # TECH PROFILE
    # -----------------------------
    try:
        tech_profile(target)
        print("[✓] Technology profile complete.")
    except Exception as e:
        print("[!] Tech profiler error:", e)
        traceback.print_exc()

    # -----------------------------
    # AI AUTO ANALYSIS
    # -----------------------------
    try:
        assistant = ReconAssistant()
        summary = assistant.answer(
            f"Provide an automated analysis summary for {target}",
            target
        )
        (tdir / "auto_analysis.txt").write_text(summary, encoding="utf-8")
        print("[✓] AI auto-analysis generated.")
    except Exception as e:
        print("[!] AI auto-analysis failed:", e)
        traceback.print_exc()

    # -----------------------------
    # REPORT GENERATION
    # -----------------------------
    try:
        generate_reports_for(target)
        print("[✓] HTML + PDF reports generated.")
    except Exception as e:
        print("[!] Report generator error:", e)
        traceback.print_exc()

    # -----------------------------
    # WRITE COMPLETION FLAG
    # -----------------------------
    try:
        (tdir / "analysis_complete.flag").write_text("done", encoding="utf-8")
        print("\n[Watcher] analysis_complete.flag written.")
        print("[Watcher] Analysis fully completed.\n")
    except Exception as e:
        print("[Watcher] Failed to write analysis_complete.flag:", e)
        traceback.print_exc()


# -------------------------------------------------
# SAVE HISTORY COPY (Optional, but working)
# -------------------------------------------------

def save_history_copy(target: str):
    """Save a timestamped copy of results/<target> into history/."""
    try:
        src = RESULTS_DIR / target
        if not src.exists():
            print(f"[Watcher] No results folder for {target}")
            return

        HISTORY_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        dest = HISTORY_DIR / f"{target}_{timestamp}"

        shutil.copytree(src, dest)
        print(f"[Watcher] History saved at: {dest}")
    except Exception as e:
        print("[Watcher ERROR] Failed to save history:", e)
        traceback.print_exc()


# -------------------------------------------------
# MAIN WATCHER LOOP
# -------------------------------------------------

if __name__ == "__main__":
    print("[Watcher] Starting watcher...\n")

    target = find_latest_target()
    if not target:
        print("[Watcher] No target folder found in results/. Exiting.")
        exit(0)

    print(f"[Watcher] Monitoring target: {target}")
    target_folder = RESULTS_DIR / target

    # Wait for scan_complete.flag
    scan_flag = target_folder / "scan_complete.flag"
    print("[Watcher] Waiting for scan_complete.flag ...")
    wait_for_file(scan_flag)
    print("[Watcher] Scan finished.")

    # Wait for Start Analysis button (analysis_start.flag)
    analysis_flag = target_folder / "analysis_start.flag"
    print("[Watcher] Waiting for analysis_start.flag ...")
    wait_for_file(analysis_flag)
    print("[Watcher] analysis_start.flag detected. Running analysis...")

    # Run analysis
    try:
        run_analysis(target)
    except Exception as e:
        print("[Watcher ERROR] run_analysis exception:", e)
        traceback.print_exc()

    # Save history
    save_history_copy(target)

    print("[Watcher] Finished all tasks. Exiting watcher.")
