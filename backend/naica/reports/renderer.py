"""
Rendu HTML/PDF des rapports NAICA.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

_TEMPLATES = Path(__file__).parent.parent / "ui" / "templates" / "reports"


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html"]),
    )


def render_weekly_html(data: Dict[str, Any]) -> str:
    tpl = _env().get_template("weekly_activity_report.html")
    return tpl.render(**data)


def render_audience_html(projected: Dict[str, Any]) -> str:
    """Rendu d'un rapport par public (modèle partagé, gabarit unique, sections selon `audience`)."""
    tpl = _env().get_template("audience_report.html")
    return tpl.render(**projected)


import io
import re

_FORBIDDEN_PDF_TAGS = re.compile(
    r"<\s*(script|iframe|object|embed|link|meta|base|form|input|button)\b[^>]*>.*?</\s*\1\s*>|"
    r"<\s*(script|iframe|object|embed|link|meta|base|form|input|button)\b[^>]*/?\s*>",
    re.IGNORECASE | re.DOTALL,
)
_FORBIDDEN_CSS_URL = re.compile(r"@import\b[^;]*;?|url\s*\([^)]*\)", re.IGNORECASE)
_FORBIDDEN_IMG_SRC = re.compile(
    r"(<img\b[^>]*?\bsrc\s*=\s*)(['\"]?)(?!data:image/(?:png|jpeg|gif|webp);base64,)[^'\"\s>]+(\2)",
    re.IGNORECASE,
)


def sanitize_html_for_pdf(html: str) -> str:
    """Assainit le HTML avant rendu PDF afin d'empêcher tout SSRF ou LFI (file://, http://, @import)."""
    clean = _FORBIDDEN_PDF_TAGS.sub("", html or "")
    clean = _FORBIDDEN_CSS_URL.sub("", clean)
    clean = _FORBIDDEN_IMG_SRC.sub(r"\1\2\3", clean)
    return clean


def _deny_pdf_links(uri: str, rel: str) -> str:
    """Callback xhtml2pdf fail-closed : interdit toute lecture de fichier local ou requête réseau."""
    raise ValueError(f"Résolution de ressource externe/locale interdite lors du rendu PDF: {uri!r}")


def render_weekly_pdf(html: str) -> Optional[bytes]:
    """Convertit le HTML en PDF via xhtml2pdf (optionnel, sandboxé contre SSRF/LFI)."""
    try:
        from xhtml2pdf import pisa
        buf = io.BytesIO()
        safe_html = sanitize_html_for_pdf(html)
        result = pisa.CreatePDF(
            safe_html,
            dest=buf,
            encoding="utf-8",
            link_callback=_deny_pdf_links,
        )
        if result.err:
            return None
        return buf.getvalue()
    except ImportError:
        return None
    except Exception as e:
        print(f"[REPORT] PDF generation failed: {e}")
        return None