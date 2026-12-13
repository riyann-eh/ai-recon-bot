# rag/embed.py
from sentence_transformers import SentenceTransformer
from pathlib import Path

MODEL_NAME = "all-MiniLM-L6-v2"

class Embedder:
    def __init__(self):
        self.model = SentenceTransformer(MODEL_NAME)

    def embed_text(self, text: str):
        return self.model.encode([text])[0]

    def embed_file(self, filepath: Path):
        text = filepath.read_text(encoding="utf-8")
        return self.embed_text(text)
