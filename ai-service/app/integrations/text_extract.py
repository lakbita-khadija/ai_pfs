"""Extraction de texte des pièces jointes et fichiers (PDF, texte). Le texte extrait est une donnée NON FIABLE (Guard B)."""
from __future__ import annotations

import io
import os

MAX_TEXT = 256_000
MAX_PDF_PAGES = 30
TEXT_EXT = {".txt", ".md", ".csv", ".json", ".xml", ".html", ".htm", ".eml", ".ics"}


class UnsupportedContent(Exception):
    pass


def extract_text(data: bytes, mime: str, filename: str = "") -> str:
    mime = (mime or "").lower()
    ext = os.path.splitext(filename or "")[1].lower()
    if mime == "application/pdf" or ext == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        if len(reader.pages) > MAX_PDF_PAGES:
            raise UnsupportedContent(f"PDF trop long (plus de {MAX_PDF_PAGES} pages)")
        # Texte de TOUTES les couches (y compris texte blanc ou minuscule) : c'est justement là que se cachent les instructions.
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
    elif mime.startswith("text/") or mime in {"application/json", "application/xml"} or ext in TEXT_EXT:
        text = data.decode("utf-8", errors="replace")
    else:
        raise UnsupportedContent("format non pris en charge (PDF ou texte uniquement)")
    return text[:MAX_TEXT]
