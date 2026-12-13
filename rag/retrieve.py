# rag/retrieve.py

"""
Simple but powerful Retrieval System for ReconAI
- Loads all KB files from /kb
- Splits them into chunks
- Performs relevance scoring for a given query
- Used by the AI Assistant to add high-quality context

No embeddings (offline-friendly). Uses:
- Keyword overlap scoring
- TF-like scoring
- Heuristic weighting for cyber keywords
"""


from pathlib import Path
import re
import math


class Retriever:
    def __init__(self):
        self.kb_chunks = []     # list of dicts: {"source": filename, "text": chunk}
        self.stopwords = set(["the", "a", "and", "or", "if", "to", "is", "of", "for", "in", "at", "on", "as"])

    # ---------------------------------------------------------
    # Load KB
    # ---------------------------------------------------------
    def load_kb(self, kb_path: Path):
        if not kb_path.exists():
            return

        for file in kb_path.glob("*.txt"):
            text = file.read_text(encoding="utf-8", errors="ignore").strip()
            if not text:
                continue

            chunks = self.split_into_chunks(text)

            for ch in chunks:
                self.kb_chunks.append({
                    "source": file.name,
                    "text": ch
                })

    # ---------------------------------------------------------
    # Split long text into manageable blocks
    # ---------------------------------------------------------
    def split_into_chunks(self, text: str, size: int = 300):
        lines = text.strip().splitlines()
        chunks = []
        cur = []

        for ln in lines:
            ln = ln.strip()
            if not ln:
                if cur:
                    chunks.append("\n".join(cur))
                    cur = []
            else:
                cur.append(ln)
                # if chunk gets large, flush it
                if len("\n".join(cur)) > size:
                    chunks.append("\n".join(cur))
                    cur = []

        if cur:
            chunks.append("\n".join(cur))

        return chunks

    # ---------------------------------------------------------
    # Tokenizer
    # ---------------------------------------------------------
    def tokenize(self, text: str):
        words = re.findall(r"[a-zA-Z0-9\-]+", text.lower())
        return [w for w in words if w not in self.stopwords]

    # ---------------------------------------------------------
    # Score a chunk
    # ---------------------------------------------------------
    def score_chunk(self, query_tokens, chunk_text):
        chunk_tokens = self.tokenize(chunk_text)

        if not chunk_tokens:
            return 0

        score = 0

        # Keyword overlap
        overlap = set(query_tokens) & set(chunk_tokens)
        score += len(overlap) * 2

        # Frequency weighting
        for qt in query_tokens:
            score += chunk_tokens.count(qt)

        # Heuristic boosting for cyber terms
        cyber_keywords = [
            "port", "vulnerability", "service", "cve", "exploit", "risk",
            "tls", "http", "dns", "whois", "nmap", "subdomain", "misconfig"
        ]
        for cw in cyber_keywords:
            if cw in chunk_tokens:
                score += 3

        # Additional boost if chunk contains words like "critical", "high risk"
        if "critical" in chunk_tokens or "high" in chunk_tokens:
            score += 2

        return score

    # ---------------------------------------------------------
    # Search KB
    # ---------------------------------------------------------
    def search(self, query: str, top_k: int = 3):
        if not self.kb_chunks:
            return ["Knowledge Base is empty."]

        query_tokens = self.tokenize(query)
        scored = []

        for ch in self.kb_chunks:
            s = self.score_chunk(query_tokens, ch["text"])
            if s > 0:
                scored.append((s, ch["text"]))

        if not scored:
            return ["No relevant KB information found."]

        scored.sort(key=lambda x: x[0], reverse=True)
        return [t for _, t in scored[:top_k]]
