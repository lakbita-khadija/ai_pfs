"""Extraction de texte des pièces jointes et fichiers (PDF, Word .docx, Excel .xlsx, texte).

Le texte extrait est une donnée NON FIABLE (Guard B). Les formats Office sont lus avec la bibliothèque standard
(zip + XML), sans macro ni ressource externe, avec des limites contre les bombes zip et les entités XML.
"""
from __future__ import annotations

import io
import os
import re
import zipfile
from xml.etree import ElementTree

MAX_TEXT = 256_000
MAX_PDF_PAGES = 30
TEXT_EXT = {".txt", ".md", ".csv", ".json", ".xml", ".html", ".htm", ".eml", ".ics"}
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
MAX_UNZIPPED = 20 * 1024 * 1024  # bombe zip : taille décompressée totale lue au plus
MAX_ZIP_ENTRIES = 2000
MAX_SHEETS = 20
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
S = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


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
    elif mime == DOCX or ext == ".docx":
        text = _docx(data)
    elif mime == XLSX or ext == ".xlsx":
        text = _xlsx(data)
    elif mime.startswith("text/") or mime in {"application/json", "application/xml"} or ext in TEXT_EXT:
        text = data.decode("utf-8", errors="replace")
    else:
        raise UnsupportedContent("format non pris en charge (PDF, Word .docx, Excel .xlsx ou texte uniquement)")
    return text[:MAX_TEXT]


class _Zip:
    """Lecture bornée d'une archive Office : nombre d'entrées et taille décompressée totale limités."""

    def __init__(self, data: bytes) -> None:
        try:
            self.zip = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise UnsupportedContent("fichier Office invalide") from exc
        if len(self.zip.infolist()) > MAX_ZIP_ENTRIES:
            raise UnsupportedContent("fichier Office invalide (trop d'entrées)")
        self.budget = MAX_UNZIPPED

    def names(self) -> list[str]:
        return self.zip.namelist()

    def xml(self, name: str) -> ElementTree.Element | None:
        try:
            info = self.zip.getinfo(name)
        except KeyError:
            return None
        if info.file_size > self.budget:
            raise UnsupportedContent("fichier Office trop volumineux une fois décompressé")
        with self.zip.open(info) as handle:
            raw = handle.read(self.budget + 1)
        if len(raw) > self.budget:
            raise UnsupportedContent("fichier Office trop volumineux une fois décompressé")
        self.budget -= len(raw)
        if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:  # aucune DTD : ni entité externe, ni expansion exponentielle
            raise UnsupportedContent("fichier Office invalide (DTD interdite)")
        try:
            return ElementTree.fromstring(raw)
        except ElementTree.ParseError as exc:
            raise UnsupportedContent("fichier Office invalide (XML)") from exc


def _docx(data: bytes) -> str:
    z = _Zip(data)
    # Corps, puis en-têtes, pieds de page, notes et commentaires : une instruction peut s'y cacher.
    parts = ["word/document.xml"] + sorted(n for n in z.names() if re.fullmatch(r"word/(header|footer)\d*\.xml|word/(footnotes|endnotes|comments)\.xml", n))
    lines: list[str] = []
    for name in parts:
        root = z.xml(name)
        if root is None:
            continue
        for para in root.iter(f"{W}p"):
            line = "".join(t.text or "" for t in para.iter(f"{W}t"))
            if line.strip():
                lines.append(line)
    if not lines and z.xml("word/document.xml") is None:
        raise UnsupportedContent("fichier Word invalide")
    return "\n".join(lines)


def _xlsx(data: bytes) -> str:
    z = _Zip(data)
    shared: list[str] = []
    strings = z.xml("xl/sharedStrings.xml")
    if strings is not None:
        shared = ["".join(t.text or "" for t in si.iter(f"{S}t")) for si in strings.iter(f"{S}si")]
    sheets = sorted((n for n in z.names() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)), key=lambda n: int(re.findall(r"\d+", n)[-1]))
    if not sheets:
        raise UnsupportedContent("fichier Excel invalide")
    out: list[str] = []
    for index, name in enumerate(sheets[:MAX_SHEETS], 1):
        root = z.xml(name)
        if root is None:
            continue
        out.append(f"# Feuille {index}")
        for row in root.iter(f"{S}row"):
            cells = []
            for c in row.iter(f"{S}c"):
                kind, v = c.get("t"), c.find(f"{S}v")
                if kind == "s" and v is not None and (v.text or "").isdigit() and int(v.text) < len(shared):
                    cells.append(shared[int(v.text)])
                elif kind == "inlineStr":
                    cells.append("".join(t.text or "" for t in c.iter(f"{S}t")))
                elif v is not None:
                    cells.append(v.text or "")  # nombres et résultats de formules (jamais la formule elle-même)
            if any(x.strip() for x in cells):
                out.append(",".join(cells))
    return "\n".join(out)
