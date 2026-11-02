from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

from onboarding_verification_worker import _document_signals


def test_searchable_pdf_uses_embedded_text_without_rasterizing_or_ocr(monkeypatch):
    class Page:
        rect = SimpleNamespace(width=612, height=792)

        def get_text(self, mode):
            assert mode == "text"
            return "ACME LIMITED\nRegistration No: C.123/456"

        def get_pixmap(self, **kwargs):
            raise AssertionError("Searchable PDF pages should not be rasterized.")

    class Document:
        page_count = 1
        metadata = {"producer": "Registry"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def __iter__(self):
            return iter([Page()])

    fitz = ModuleType("fitz")
    fitz.open = lambda **kwargs: Document()
    fitz.Matrix = lambda *args: object()
    pil = ModuleType("PIL")
    pil.Image = SimpleNamespace()
    pil.ExifTags = SimpleNamespace()
    pytesseract = ModuleType("pytesseract")
    pytesseract.image_to_string = lambda *args, **kwargs: (_ for _ in ()).throw(
        AssertionError("Embedded PDF text should not need OCR.")
    )

    monkeypatch.setitem(sys.modules, "fitz", fitz)
    monkeypatch.setitem(sys.modules, "PIL", pil)
    monkeypatch.setitem(sys.modules, "pytesseract", pytesseract)

    metadata, text = _document_signals(b"%PDF-1.7", "application/pdf")

    assert metadata["producer"] == "Registry"
    assert text == "ACME LIMITED\nRegistration No: C.123/456"


def test_development_image_installs_tesseract_for_scanned_documents():
    dockerfile = Path(__file__).resolve().parents[1] / "infra" / "docker" / "Dockerfile.development"

    assert "apt-get install -y --no-install-recommends tesseract-ocr" in (
        dockerfile.read_text(encoding="utf-8")
    )
