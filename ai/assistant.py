# ai/assistant.py

from pathlib import Path
from rag.retrieve import Retriever


class ReconAssistant:
    def __init__(self):
        self.kb_path = Path.cwd() / "kb"
        self.retriever = Retriever()
        self.retriever.load_kb(self.kb_path)

    # -------------------------------------------------------------
    # Load ALL recon results for a target
    # -------------------------------------------------------------
    def load_recon(self, target: str):
        target_dir = Path.cwd() / "results" / target
        if not target_dir.exists():
            return []

        texts = []
        seen = set()

        for file in target_dir.glob("*.*"):
            if "auto_analysis" in file.name.lower():
                continue
            if file.suffix.lower() in [".txt", ".log", ".json"]:
                try:
                    content = file.read_text(encoding="utf-8", errors="ignore").strip()
                    if content and content not in seen:
                        texts.append((file.name, content))
                        seen.add(content)
                except:
                    pass

        return texts

    # -------------------------------------------------------------
    # Extract important recon information for clean formatting
    # -------------------------------------------------------------
    def extract_summary(self, recon_files):
        """
        recon_files is list of (filename, content)
        This extracts:
        - Ports
        - Services
        - DNS
        - WHOIS
        - Subdomains
        """

        ports = []
        dns = []
        whois = []
        subd = []
        risk = []
        misc = []

        for fname, data in recon_files:

            # Ports & Services
            if "nmap_summary" in fname or "nmap_parsed" in fname or "nmap" in fname:
                ports.append((fname, data))

            # DNS
            elif "dns" in fname:
                dns.append((fname, data))

            # WHOIS
            elif "whois" in fname:
                whois.append((fname, data))

            # Subdomains
            elif "subdomain" in fname:
                subd.append((fname, data))

            # Risk Report
            elif "risk_report" in fname:
                risk.append((fname, data))

            # Other misc info
            else:
                misc.append((fname, data))

        return {
            "ports": ports,
            "dns": dns,
            "whois": whois,
            "subdomains": subd,
            "risk": risk,
            "misc": misc
        }

    # -------------------------------------------------------------
    # Main AI answer builder
    # -------------------------------------------------------------
    def answer(self, query: str, target: str = None):

        # Step 1 — get relevant KB data
        kb_hits = self.retriever.search(query, top_k=3)

        # Step 2 — get recon data
        recon = []
        if target:
            recon = self.load_recon(target)

        summary = self.extract_summary(recon)

        # Step 3 — build structured AI output
        out = []

        # ---------------------------------------------------------
        # SECTION 1 — Query Understanding
        # ---------------------------------------------------------
        out.append("## 🔎 Query Understanding")
        out.append(query)
        out.append("")

        # ---------------------------------------------------------
        # SECTION 2 — Relevant Knowledge Base Notes
        # ---------------------------------------------------------
        out.append("## 📚 Relevant Knowledge Base Notes")
        if kb_hits:
            for i, chunk in enumerate(kb_hits, start=1):
                out.append(f"**KB Match {i}:**\n```\n{chunk}\n```")
        else:
            out.append("_No KB information found._")
        out.append("")

        # ---------------------------------------------------------
        # SECTION 3 — Recon Findings (Structured)
        # ---------------------------------------------------------
        out.append("## 📄 Recon Findings for Target")
        if not summary["ports"] and not summary["dns"] and not summary["whois"] and not summary["subdomains"]:
            out.append("_No recon data detected yet._")
        else:
            # Ports
            if summary["ports"]:
                out.append("### 🔌 Open Ports & Services")
                for fname, text in summary["ports"]:
                    out.append(f"**From {fname}:**\n```\n{text}\n```")

            # DNS
            if summary["dns"]:
                out.append("### 🌐 DNS Records")
                for fname, text in summary["dns"]:
                    out.append(f"**From {fname}:**\n```\n{text}\n```")

            # WHOIS
            if summary["whois"]:
                out.append("### 🏷 WHOIS Information")
                for fname, text in summary["whois"]:
                    out.append(f"**From {fname}:**\n```\n{text}\n```")

            # Subdomains
            if summary["subdomains"]:
                out.append("### 📡 Subdomains")
                for fname, text in summary["subdomains"]:
                    out.append(f"**From {fname}:**\n```\n{text}\n```")

            # Risk
            if summary["risk"]:
                out.append("### ⚠️ Risk Analysis Summary")
                for fname, text in summary["risk"]:
                    out.append(f"**From {fname}:**\n```\n{text}\n```")

        out.append("")

        # ---------------------------------------------------------
        # SECTION 4 — Risks & Implications
        # ---------------------------------------------------------
        out.append("## ⚠️ Risks & Implications (Based on Recon Data)")
        if summary["risk"]:
            out.append(
                "The risk assessor identified the above risks. Services with scores closer to **100/100** indicate higher exploitation potential."
            )
        else:
            out.append("_No risk report generated yet._")
        out.append("")

        # ---------------------------------------------------------
        # SECTION 5 — Recommended Next Steps
        # ---------------------------------------------------------
        out.append("## 🛠 Recommended Next Steps")
        out.append("- Investigate high-risk services first (score >70).")
        out.append("- Check for outdated software or version leakage.")
        out.append("- Ensure HTTP → HTTPS redirection is enforced.")
        out.append("- Review DNS & WHOIS for inconsistencies.")
        out.append("- Run vulnerability scans only with authorization.")
        out.append("")

        # Convert to single text
        return "\n".join(out)
