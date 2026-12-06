"""One-page PDF analysis report (ReportLab) - suitable as an appendix of the thesis."""
from __future__ import annotations

import io
import re
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from .features import FEATURE_LABELS

INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#64748b")
LINE = colors.HexColor("#e2e8f0")
RED = colors.HexColor("#dc2626")
GREEN = colors.HexColor("#16a34a")
AMBER = colors.HexColor("#d97706")
ACCENT = colors.HexColor("#4f46e5")


def _styles():
    ss = getSampleStyleSheet()
    return {
        "h1": ParagraphStyle("h1", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=16,
                             textColor=INK, alignment=TA_LEFT, spaceAfter=2),
        "sub": ParagraphStyle("sub", parent=ss["Normal"], fontSize=8.5, textColor=MUTED, spaceAfter=10),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=10.5,
                             textColor=INK, spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("body", parent=ss["Normal"], fontSize=9, textColor=INK, leading=12.5),
        "small": ParagraphStyle("small", parent=ss["Normal"], fontSize=8, textColor=MUTED, leading=10.5),
        "mono": ParagraphStyle("mono", parent=ss["Normal"], fontName="Courier", fontSize=8.5,
                               textColor=INK, leading=11),
    }


def _esc(t: str) -> str:
    return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _clean(html_text: str) -> str:
    return re.sub(r"</?b>", "", html_text)


def build_pdf(report: dict, model_info: dict | None = None) -> bytes:
    """`report` is the dict produced by phishlens.report.build()."""
    st = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=14 * mm,
                            title="PhishLens report", author="PhishLens")
    story = []
    p = report["probability"]
    verdict = report["risk"]["verdict"]
    vcol = RED if verdict == "Phishing" else GREEN

    story.append(Paragraph("PhishLens — URL analysis report", st["h1"]))
    story.append(Paragraph(
        f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} · method SSA-CSA "
        f"(Segment-wise Structural Analysis + Counterfactual Structural Augmentation) · "
        f"analysis is based on the URL string only", st["sub"]))

    verdict_tbl = Table([[
        Paragraph(f'<font size="20" color="{vcol.hexval()}"><b>{verdict}</b></font><br/>'
                  f'<font size="9" color="#64748b">{_esc(report["risk"]["label"])}</font>', st["body"]),
        Paragraph(f'<font size="18"><b>{p * 100:.2f}%</b></font><br/>'
                  f'<font size="7.5" color="#64748b">phishing probability (threshold 50%)</font>', st["body"]),
        Paragraph(f'<font size="9">Structural view (LightGBM): <b>{report["struct_prob"] * 100:.1f}%</b><br/>'
                  f'Lexical view (char n-grams): <b>{report["ngram_prob"] * 100:.1f}%</b></font>', st["body"]),
    ]], colWidths=[52 * mm, 45 * mm, 77 * mm])
    verdict_tbl.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.8, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.4, LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 11),
        ("LINEABOVE", (0, 0), (-1, 0), 3, vcol),
    ]))
    story.append(verdict_tbl)
    story.append(Spacer(1, 6))
    story.append(Paragraph("Analysed URL", st["h2"]))
    story.append(Paragraph(_esc(report["url"]), st["mono"]))

    seg = report["segments"]
    rows = [["Scheme", seg.get("scheme") or "—"],
            ["Subdomain", seg.get("subdomain") or "—"],
            ["Registered domain", seg.get("registered_domain") or "—"],
            ["Public suffix", (seg.get("suffix") or "—") + (" (shared platform)" if seg.get("suffix_private") else "")],
            ["Path", seg.get("path") or "—"],
            ["Query", seg.get("query") or "—"]]
    if seg.get("idn_unicode"):
        rows.insert(3, ["Unicode (IDN) form", seg["idn_unicode"]])
    story.append(Paragraph("Structural segmentation (Public Suffix List)", st["h2"]))
    t = Table([[Paragraph(f"<b>{k}</b>", st["small"]), Paragraph(_esc(v)[:160], st["mono"])] for k, v in rows],
              colWidths=[42 * mm, 132 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                           ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    story.append(t)

    story.append(Paragraph("Findings", st["h2"]))
    fc = {"bad": RED, "warn": AMBER, "info": ACCENT, "good": GREEN}
    frows = []
    for f in report["findings"]:
        frows.append([Paragraph(f'<font color="{fc[f["level"]].hexval()}"><b>{_esc(f["title"])}</b></font><br/>'
                                f'<font size="8">{_clean(f["detail"])}</font>', st["body"])])
    ft = Table(frows, colWidths=[174 * mm])
    ft.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    story.append(ft)

    contrib = report.get("contributions", [])[:10]
    if contrib:
        story.append(Paragraph("Model explanation — top feature contributions (TreeSHAP, log-odds)", st["h2"]))
        crows = [[Paragraph("<b>Feature</b>", st["small"]), Paragraph("<b>Value</b>", st["small"]),
                  Paragraph("<b>Contribution</b>", st["small"]), Paragraph("<b>Direction</b>", st["small"])]]
        for c in contrib:
            col = RED if c["contribution"] > 0 else GREEN
            arrow = "→ phishing" if c["contribution"] > 0 else "→ legitimate"
            val = c["value"]
            crows.append([
                Paragraph(f'{_esc(c["label"])}<br/><font size="7" color="#64748b" face="Courier">{c["feature"]}</font>', st["small"]),
                Paragraph(f'{val:.3g}', st["small"]),
                Paragraph(f'<font color="{col.hexval()}"><b>{c["contribution"]:+.2f}</b></font>', st["small"]),
                Paragraph(f'<font color="{col.hexval()}">{arrow}</font>', st["small"])])
        ct = Table(crows, colWidths=[86 * mm, 20 * mm, 30 * mm, 38 * mm], repeatRows=1)
        ct.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, LINE),
                                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f8fafc")),
                                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        story.append(ct)

    f = report["features"]
    keys = ["url_len", "n_subdomains", "label_len", "suffix_private", "abused_service", "is_ip",
            "bpi_score", "kw_score", "snm_label_mean", "snm_sub_peak", "snm_path_mean", "skel_random_tokens"]
    story.append(Paragraph("Selected structural features", st["h2"]))
    vals = [[Paragraph(f'<font size="7.5">{_esc(FEATURE_LABELS.get(k, k))}: <b>{f.get(k, 0):.3g}</b></font>', st["small"])
             for k in keys[i:i + 4]] for i in range(0, len(keys), 4)]
    vt = Table(vals, colWidths=[43.5 * mm] * 4)
    vt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    story.append(vt)

    info = model_info or {}
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        f"Model: SSA-CSA, trained on {info.get('n_train_urls', '—')} URLs "
        f"({info.get('n_train_with_csa', '—')} after counterfactual augmentation), {info.get('trained', '')}. "
        f"No page download, DNS/WHOIS lookup or blacklist was used. "
        f"This report is produced by a research prototype and is not a substitute for a full security assessment.",
        st["small"]))
    doc.build(story)
    return buf.getvalue()
