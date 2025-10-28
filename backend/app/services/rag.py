from __future__ import annotations

import glob
import os
from typing import List, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.config import settings

try:
    from openai import OpenAI
except Exception:
    OpenAI = None  # type: ignore


class RAGHelper:
    """Minimal RAG-lite over local markdown files under content/security/*.md"""

    def __init__(self) -> None:
        self.docs, self.paths = self._load_docs()
        self.vectorizer = TfidfVectorizer(stop_words="english")
        self.matrix = self.vectorizer.fit_transform(self.docs) if self.docs else None
        self.client = OpenAI(api_key=settings.openai_api_key) if OpenAI and settings.openai_api_key else None

    def _load_docs(self) -> Tuple[List[str], List[str]]:
        paths = sorted(glob.glob("content/security/*.md"))
        docs = []
        for p in paths:
            try:
                with open(p, "r", encoding="utf-8") as f:
                    docs.append(f.read())
            except Exception:
                docs.append("")
        return docs, paths

    def _retrieve(self, query: str, top_k: int = 3) -> List[int]:
        if not self.docs or not self.matrix:
            return []
        qv = self.vectorizer.transform([query])
        scores = cosine_similarity(qv, self.matrix)[0]
        ranked = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)
        return ranked[:top_k]

    def answer(self, query: str) -> Tuple[str, List[str]]:
        indices = self._retrieve(query)
        snippets = [self.docs[i][:1500] for i in indices if i < len(self.docs)]
        sources = [self.paths[i] for i in indices if i < len(self.paths)]

        # Fallback rule-based answer if OpenAI not configured
        if not self.client:
            fallback = (
                "I cannot access the model right now. "
                "Here are relevant security notes:\n\n" + "\n\n".join(snippets[:2])
            )
            return fallback, sources

        prompt = (
            "You are a security assistant. Use the provided notes to answer. "
            "Be concise, avoid speculative claims, and include safe browsing tips.\n\n"
            f"User: {query}\n\nNotes:\n" + "\n---\n".join(snippets)
        )

        resp = self.client.chat.completions.create(
            model=settings.openai_model,
            messages=[
                {"role": "system", "content": "You are a helpful cybersecurity assistant."},
                {"role": "user", "content": prompt},
            ],
            temperature=0.2,
        )
        reply = resp.choices[0].message.content if resp.choices else ""
        return reply or "", sources
