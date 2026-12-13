# ai/report_generator.py
"""
Robust Report Generator for ReconAI (fallback-aware)
- Reads parsed/cleaned recon files from results/<target>/
- Writes results/<target>/report.html and report.pdf
- Uses reportlab for PDF generation (pip install reportlab)
- Safe: reads local files only
"""

from pathlib import Path
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
import html
import json

RESULTS_DIR = Path.cwd() / "results"


def read_if_exists(path: Path):
    if path and path.exists():
        try:
            return path.read_text(encoding="utf-8", errors="ignore").strip()
        except Exception:
            return ""
    return ""


def collect_target_data(target: str):
    td = RESULTS_DIR / target
    if not td.exists():
        raise FileNotFoundError(f"Target folder not found: {td}")

    data = {}
    # Primary expected files (use robust fallbacks)
    data['auto_analysis'] = read_if_exists(td / "auto_analysis.txt")

    # Risk: prefer TXT, fall back to JSON -> formatted text
    risk_txt = read_if_exists(td / "risk_report.txt")
    if not risk_txt and (td / "risk_report.json").exists():
        try:
            rj = json.loads((td / "risk_report.json").read_text(encoding="utf-8"))
            # Pretty-format JSON into readable text
            lines = []
            lines.append(f"Risk Report (generated {rj.get('timestamp','')})")
            lines.append("")
            if "scores" in rj:
                for s in rj.get("scores", []):
                    lines.append(f"Port {s.get('port')}/{s.get('protocol')} - {s.get('service')} - score {s.get('score')}")
                    for r in s.get("reasons", []):
                        lines.append(f"  - {r}")
                    lines.append("")
            if "notice" in rj:
                lines.append(rj.get("notice"))
            risk_txt = "\n".join(lines)
        except Exception:
            risk_txt = ""
    data['risk_report_txt'] = risk_txt
    data['risk_report_json'] = read_if_exists(td / "risk_report.json")

    # Nmap: prefer human summary file, then alternative name, then generate from JSON
    nmap_summary = read_if_exists(td / "nmap_summary.txt")
    if not nmap_summary:
        nmap_summary = read_if_exists(td / "nmap_ports_summary.txt")
    if not nmap_summary and (td / "nmap_parsed.json").exists():
        try:
            parsed = json.loads((td / "nmap_parsed.json").read_text(encoding="utf-8"))
            parts = []
            for h in parsed.get("hosts", []):
                parts.append(f"Host: {h.get('ip') or 'unknown'}")
                if h.get("hostnames"):
                    parts.append(f"Hostnames: {', '.join(h.get('hostnames'))}")
                if h.get("ports"):
                    parts.append("Open/Filtered Ports:")
                    for p in h.get("ports", []):
                        parts.append(f"  - {p.get('port')}/{p.get('proto')} {p.get('state')} {p.get('service') or ''}".strip())
                else:
                    parts.append("  - No ports found")
                parts.append("")
            nmap_summary = "\n".join(parts)
        except Exception:
            nmap_summary = ""
    data['nmap_summary'] = nmap_summary
    data['nmap_parsed'] = read_if_exists(td / "nmap_parsed.json")

    # DNS cleaned & summary
    data['dns_summary'] = read_if_exists(td / "dns_summary.txt")
    # fallback: maybe user stored raw dns output in dns.txt or dns_output.txt
    if not data['dns_summary']:
        data['dns_summary'] = read_if_exists(td / "dns.txt") or read_if_exists(td / "dns_output.txt")
    data['dns_cleaned'] = read_if_exists(td / "dns_cleaned.txt")

    # WHOIS
    data['whois_cleaned'] = read_if_exists(td / "whois_cleaned.txt")
    data['whois_raw'] = read_if_exists(td / "whois.txt")

    # Subdomains
    data['subdomains_cleaned'] = read_if_exists(td / "subdomains_cleaned.txt")
    data['subdomains_raw'] = read_if_exists(td / "subdomains.txt")

    # Correlation
    data['correlation_txt'] = read_if_exists(td / "correlation_findings.txt")
    if not data['correlation_txt'] and (td / "correlation_findings.json").exists():
        try:
            cj = json.loads((td / "correlation_findings.json").read_text(encoding="utf-8"))
            # simple pretty format
            parts = []
            if cj.get("generated_at"):
                parts.append(f"Generated: {cj.get('generated_at')}\n")
            if "findings" in cj:
                for f in cj["findings"]:
                    parts.append(f"- {f.get('type','finding')}: {f.get('evidence')}")
                    if f.get("note"):
                        parts.append(f"    Note: {f.get('note')}")
                    parts.append("")
            data['correlation_txt'] = "\n".join(parts)
        except Exception:
            data['correlation_txt'] = ""
    data['correlation_json'] = read_if_exists(td / "correlation_findings.json")

    # Target/profile
    data['target_profile_txt'] = read_if_exists(td / "target_profile.txt")
    data['target_profile_json'] = read_if_exists(td / "target_profile.json")

    # Other cleaned files
    other = {}
    for f in td.glob("*_cleaned.txt"):
        other[f.name] = read_if_exists(f)
    data['other_files'] = other

    # KB highlights optional
    data['kb_highlights'] = read_if_exists(td / "kb_matches.txt")

    # meta
    data['meta'] = {
        "target": target,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "report_files": [p.name for p in sorted(td.iterdir()) if p.is_file()]
    }
    return data


# Build HTML report with robust content detection
def generate_html_report(target: str, out_path: Path = None):
    data = collect_target_data(target)
    td = RESULTS_DIR / target
    if out_path is None:
        out_path = td / "report.html"

    title = f"ReconAI Report — {html.escape(target)}"
    gen_time = data['meta']['generated_at']

    parts = []
    parts.append(f"<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>")
    parts.append("<style>body{font-family:Arial,Helvetica,sans-serif;margin:22px;color:#111}h1{color:#0b3d91}h2{color:#1f6f4d}pre{background:#f6f6f6;padding:12px;border-radius:6px;overflow:auto}section{margin-bottom:18px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:8px}</style>")
    parts.append("</head><body>")
    parts.append(f"<h1>{title}</h1>")
    parts.append(f"<p><strong>Generated:</strong> {gen_time}</p>")
    parts.append("<hr>")

    def add_section(name, content, always_pre=False):
        parts.append(f"<section><h2>{html.escape(name)}</h2>")
        if content:
            if always_pre or len(content) > 800 or "\n" in content:
                parts.append(f"<pre>{html.escape(content)}</pre>")
            else:
                parts.append(f"<p>{html.escape(content)}</p>")
        else:
            parts.append("<p><em>No data available.</em></p>")
        parts.append("</section>")

    add_section("Automated AI Summary", data.get('auto_analysis'))
    add_section("Technology Profile", data.get('target_profile_txt'), always_pre=True)
    add_section("Correlation Findings", data.get('correlation_txt'), always_pre=True)
    add_section("Risk Assessment (text)", data.get('risk_report_txt'), always_pre=True)
    add_section("Nmap Summary", data.get('nmap_summary'), always_pre=True)
    add_section("DNS Summary", data.get('dns_summary'), always_pre=True)
    add_section("WHOIS Summary", data.get('whois_cleaned'), always_pre=True)
    add_section("Subdomains", data.get('subdomains_cleaned'), always_pre=True)

    if data['other_files']:
        for name, content in data['other_files'].items():
            add_section(f"Other: {name}", content, always_pre=True)

    if data['kb_highlights']:
        add_section("KB Highlights", data['kb_highlights'], always_pre=True)

    parts.append("<hr>")
    parts.append("<p style='font-size:0.9em;color:#666'>Generated by ReconAI — for authorized testing only.</p>")
    parts.append("</body></html>")

    html_text = "\n".join(parts)
    out_path.write_text(html_text, encoding="utf-8")
    return out_path


# PDF generation (uses the same data)
def _make_paragraphs_from_text(text: str, style_pre):
    if not text:
        return []
    lines = text.strip().splitlines()
    chunks = []
    cur = []
    for ln in lines:
        if ln.strip() == "" and cur:
            chunks.append("\n".join(cur))
            cur = []
        else:
            cur.append(ln)
    if cur:
        chunks.append("\n".join(cur))
    paras = []
    for chunk in chunks:
        paras.append(Paragraph("<pre>%s</pre>" % html.escape(chunk), style_pre))
        paras.append(Spacer(1, 6))
    return paras


def generate_pdf_report(target: str, out_path: Path = None):
    data = collect_target_data(target)
    td = RESULTS_DIR / target
    if out_path is None:
        out_path = td / "report.pdf"

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=50,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    style_title = ParagraphStyle(
        name="Title",
        parent=styles['Heading1'],
        alignment=TA_CENTER,
        fontSize=20,
        leading=24,
        textColor="#0ef",
    )

    style_h2 = ParagraphStyle(
        name="H2",
        parent=styles['Heading2'],
        alignment=TA_LEFT,
        fontSize=14,
        leading=18,
        spaceBefore=18,
        textColor="#0ef",
    )

    style_normal = ParagraphStyle(
        name="Normal",
        parent=styles['BodyText'],
        alignment=TA_LEFT,
        fontSize=10,
        leading=14
    )

    style_pre = ParagraphStyle(
        name="Preformatted",
        parent=styles['Code'],
        fontName='Courier',
        fontSize=9,
        leading=11,
        leftIndent=4,
    )

    elements = []

    # ---- Header ----
    elements.append(Paragraph(f"ReconAI Report — {data['meta']['target']}", style_title))
    elements.append(Spacer(1, 16))
    elements.append(Paragraph(f"<b>Generated:</b> {data['meta']['generated_at']}", style_normal))
    elements.append(Spacer(1, 10))

    # A clean divider
    elements.append(Paragraph("<br/><hr/><br/>", style_normal))

    # Helper for sections
    def add_block(title, content):
        elements.append(Paragraph(title, style_h2))
        elements.append(Spacer(1, 6))

        if content:
            paras = _make_paragraphs_from_text(content, style_pre)
            if paras:
                elements.extend(paras)
            else:
                elements.append(Paragraph("<i>No detailed content available.</i>", style_normal))
        else:
            elements.append(Paragraph("<i>No data available.</i>", style_normal))

        elements.append(Spacer(1, 6))
        elements.append(Paragraph("<hr/>", style_normal))

    # ---- Sections ----
    add_block("Automated AI Summary", data.get('auto_analysis'))
    add_block("Technology Profile", data.get('target_profile_txt'))
    add_block("Correlation Findings", data.get('correlation_txt'))
    add_block("Risk Assessment", data.get('risk_report_txt'))
    add_block("Nmap Summary", data.get('nmap_summary'))
    add_block("DNS Summary", data.get('dns_summary'))
    add_block("WHOIS Summary", data.get('whois_cleaned'))
    add_block("Subdomains", data.get('subdomains_cleaned'))

    for name, content in data['other_files'].items():
        add_block(f"Other: {name}", content)

    if data['kb_highlights']:
        add_block("KB Highlights", data['kb_highlights'])

    # ---- Footer ----
    elements.append(Spacer(1, 16))
    elements.append(Paragraph(
        "<i>Generated by ReconAI — for authorized testing only.</i>",
        style_normal
    ))

    doc.build(elements)
    return out_path



# CLI helper
def generate_reports_for(target: str):
    td = RESULTS_DIR / target
    if not td.exists():
        raise FileNotFoundError(f"No such target: {td}")
    html_path = generate_html_report(target)
    pdf_path = generate_pdf_report(target)
    return str(html_path), str(pdf_path)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python ai/report_generator.py <target>")
    else:
        tgt = sys.argv[1]
        print("Generating reports for:", tgt)
        htmlp, pdfp = generate_reports_for(tgt)
        print("Wrote:", htmlp, pdfp)
