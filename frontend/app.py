# frontend/app.py
"""
Unified Frontend Orchestrator (corrected for Option A)
- Runs full scan (main.run_full_scan) in background
- After scan finishes, frontend creates scan_complete.flag and stops
- Watcher (scanner.watcher) is responsible for waiting for analysis_start.flag and running analysis
- Exposes status API for frontend polling
- Serves generated report files
Run:
    python frontend/app.py
"""

from flask import Flask, render_template, request, redirect, url_for, jsonify, send_file, abort
from pathlib import Path
import threading
import sys
import time
import json
import traceback
import io
import contextlib

# AUTO-START WATCHER (runs silently in background)
import subprocess

def start_watcher():
    try:
        subprocess.Popen(
            [sys.executable, "-m", "scanner.watcher"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        print("[Frontend] Watcher started automatically.")
    except Exception as e:
        print("[Frontend] Failed to start watcher:", e)

def ensure_watcher_alive():
    """Restart watcher if not running."""
    try:
        # Check if any python process running watcher exists
        import psutil
        for p in psutil.process_iter(['cmdline']):
            try:
                if p.info['cmdline'] and "scanner.watcher" in " ".join(p.info['cmdline']):
                    return True  # watcher is alive
            except:
                pass

        # If not found → start watcher
        start_watcher()
        return False
    except Exception:
        # If psutil not installed, fallback to always restart
        start_watcher()
        return False


# Start watcher in background thread
threading.Thread(target=start_watcher, daemon=True).start()

# -------------------------
# Make project root importable
# -------------------------
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# -------------------------
# Try to import backend functions
# -------------------------
try:
    from main import run_full_scan
    BACKEND_AVAILABLE = True
except Exception as e:
    BACKEND_AVAILABLE = False
    def run_full_scan(target):
        raise RuntimeError("Backend main.run_full_scan not available: " + str(e))

# -------------------------
# Flask app
# -------------------------
app = Flask(__name__, template_folder="templates", static_folder="static")
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(exist_ok=True)

# In-memory tracker for currently running jobs: target -> status
# status fields: scan_running (bool), analysis_running (bool), finished (bool), error (str or None), started_at, finished_at, logs (list)
jobs = {}
jobs_lock = threading.Lock()

# Helper: paths
def target_dir(target: str) -> Path:
    return RESULTS_DIR / target

def status_file(target: str) -> Path:
    return target_dir(target) / "frontend_status.json"

def log_file(target: str) -> Path:
    return target_dir(target) / "frontend_log.txt"

# Helper: persist status
def persist_status(target: str, status: dict):
    try:
        sf = status_file(target)
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(json.dumps(status, indent=2), encoding="utf-8")
    except Exception:
        pass

# Helper: append log and persist
def append_log(target: str, line: str):
    try:
        lf = log_file(target)
        lf.parent.mkdir(parents=True, exist_ok=True)
        with lf.open("a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {line}\n")
    except Exception:
        pass
    with jobs_lock:
        st = jobs.get(target)
        if st:
            st_logs = st.setdefault("logs", [])
            st_logs.append(f"{time.strftime('%H:%M:%S')} {line}")
            if len(st_logs) > 500:
                st_logs[:] = st_logs[-500:]

# Core background worker (SCAN ONLY) — does NOT run analysis
def run_pipeline(target: str, preset: str = "quick"):
    """
    Runs:
      - run_full_scan(target)
    After scan finishes, creates scan_complete.flag so watcher can continue when user clicks Start Analysis.
    """
    with jobs_lock:
        jobs[target] = {
            "scan_running": True,
            "analysis_running": False,
            "finished": False,
            "error": None,
            "started_at": time.time(),
            "finished_at": None,
            "logs": []
        }
    append_log(target, f"Pipeline (scan-only) started (preset={preset})")

    td = target_dir(target)
    td.mkdir(parents=True, exist_ok=True)

    # Capture stdout & stderr from backend functions to our log file and status
    sbuf = io.StringIO()
    try:
        append_log(target, "Starting raw recon (WHOIS, DNS, Subdomain, Nmap)...")
        with contextlib.redirect_stdout(sbuf), contextlib.redirect_stderr(sbuf):
            scan_res = run_full_scan(target)
        out = sbuf.getvalue()
        if out:
            for ln in out.splitlines():
                append_log(target, ln)
        append_log(target, f"Raw recon finished. return: {scan_res}")
    except Exception as e:
        tb = traceback.format_exc()
        append_log(target, f"[ERROR] Raw recon failed: {e}")
        append_log(target, tb)
        with jobs_lock:
            jobs[target]["scan_running"] = False
            jobs[target]["analysis_running"] = False
            jobs[target]["finished"] = True
            jobs[target]["error"] = f"scan_error: {str(e)}"
            jobs[target]["finished_at"] = time.time()
        persist_status(target, jobs[target])
        return

    # mark scan done in-memory
    with jobs_lock:
        jobs[target]["scan_running"] = False
        jobs[target]["analysis_running"] = False
    append_log(target, "Raw recon completed. Creating scan_complete.flag for watcher.")

    # Ensure scan_complete.flag is created so watcher can proceed when user clicks Start Analysis
    try:
        flag_path = td / "scan_complete.flag"
        flag_path.write_text("done", encoding="utf-8")
        append_log(target, "scan_complete.flag created.")
    except Exception as e:
        append_log(target, f"[ERROR] could not create scan_complete.flag: {e}")

    # persist status
    persist_status(target, jobs[target])

# -- Routes --

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/start_scan", methods=["POST"])
def start_scan():
    target = request.form.get("target", "").strip()
    preset = request.form.get("preset", "quick")
    if not target:
        return redirect(url_for("home"))

    # if a job for the same target is running, return to status
    with jobs_lock:
        existing = jobs.get(target)
        if existing and (existing.get("scan_running") or existing.get("analysis_running")):
            append_log(target, "Start requested but pipeline already running")
            return redirect(url_for("analysis_status", target=target))

    # ensure result dir exists
    td = target_dir(target)
    td.mkdir(parents=True, exist_ok=True)

    # clear old logs/status
    try:
        if status_file(target).exists():
            status_file(target).unlink()
    except Exception:
        pass
    try:
        if log_file(target).exists():
            log_file(target).unlink()
    except Exception:
        pass

    # start background thread (SCAN ONLY)
    t = threading.Thread(target=run_pipeline, args=(target, preset), daemon=True)
    t.start()
    append_log(target, "User initiated scan pipeline via web UI")

    return redirect(url_for("analysis_status", target=target))

@app.route("/start_analysis/<target>", methods=["POST"])
def start_analysis_route(target):
    """
    Creates analysis_start.flag and ensures watcher is running.
    """
    try:
        td = target_dir(target)
        td.mkdir(parents=True, exist_ok=True)

        # Ensure watcher is running
        ensure_watcher_alive()

        # Write flag
        flag = td / "analysis_start.flag"
        flag.write_text("start", encoding="utf-8")

        append_log(target, f"analysis_start.flag created for {target}")

        return redirect(url_for("analysis_status", target=target))

    except Exception as e:
        append_log(target, f"[Frontend ERROR] Failed to create analysis_start.flag: {e}")
        return "Error creating analysis_start.flag", 500


@app.route("/status/<target>")
def analysis_status(target):
    """
    Shows scan status + analysis status.
    Controls frontend logic for:
      - Waiting for scan
      - Showing Start Analysis button
      - Showing analysis progress
      - Showing report-ready state
    """
    td = target_dir(target)
    td.mkdir(parents=True, exist_ok=True)

    scan_flag = td / "scan_complete.flag"
    analysis_start_flag = td / "analysis_start.flag"
    analysis_complete_flag = td / "analysis_complete.flag"

    scan_done = scan_flag.exists()
    analysis_started = analysis_start_flag.exists()
    analysis_done = analysis_complete_flag.exists()

    # If scan not done yet, show scan_status template
    if not scan_done:
        return render_template("scan_status.html", target=target, scan_done=False)

    # If scan done but analysis not started -> show Start Analysis button
    if scan_done and not analysis_started:
        return render_template("analysis_status.html", target=target,
                               analysis_started=False, analysis_complete=False)

    # If analysis started but not complete -> show loading state
    if analysis_started and not analysis_done:
        return render_template("analysis_status.html", target=target,
                               analysis_started=True, analysis_complete=False)

    # If analysis complete -> show report
    if analysis_done:
        return render_template("analysis_status.html", target=target,
                               analysis_started=True, analysis_complete=True)

    # Fallback
    return "Unexpected state in analysis flow.", 500

@app.route("/api/status/<target>")
def api_status(target):
    # provide machine-readable status
    td = target_dir(target)
    status = {
        "exists": td.exists(),
        "scan_running": False,
        "analysis_running": False,
        "finished": False,
        "error": None,
        "logs": [],
        "files": []
    }
    # merge in memory job if exists
    with jobs_lock:
        job = jobs.get(target)
        if job:
            status.update({
                "scan_running": bool(job.get("scan_running")),
                "analysis_running": bool(job.get("analysis_running")),
                "finished": bool(job.get("finished")),
                "error": job.get("error"),
                "logs": job.get("logs", [])[-200:]
            })
    # also try to read persisted status file (if job restarted)
    try:
        sf = status_file(target)
        if sf.exists():
            pdata = json.loads(sf.read_text(encoding="utf-8"))
            for k in ("scan_running","analysis_running","finished","error"):
                if not status[k] and pdata.get(k) is not None:
                    status[k] = pdata.get(k)
    except Exception:
        pass

    # read last lines of frontend log for convenience
    try:
        lf = log_file(target)
        if lf.exists():
            lines = lf.read_text(encoding="utf-8", errors="ignore").splitlines()[-200:]
            status["logs"] = [l for l in lines]
    except Exception:
        pass

    if td.exists():
        status["files"] = [p.name for p in sorted(td.iterdir()) if p.is_file()]

    return jsonify(status)

@app.route("/report/<target>")
def report_view(target):
    td = target_dir(target)
    rep = td / "report.html"
    if rep.exists():
        return send_file(str(rep))
    else:
        return render_template("report.html", target=target, report_exists=False)

@app.route("/results/<target>/<path:filename>")
def serve_results_file(target, filename):
    td = target_dir(target)
    f = td / filename
    if f.exists():
        return send_file(str(f))
    abort(404)

# Start server
if __name__ == "__main__":
    print("Starting ReconAI frontend (unified mode).")
    if not BACKEND_AVAILABLE:
        print("WARNING: Could not import backend modules. Ensure you can import 'main'.")
    app.run(host="0.0.0.0", port=3000, debug=True)
