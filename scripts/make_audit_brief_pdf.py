"""Render AUDIT-BRIEF.md to a sendable PDF.

The brief is canonical Markdown in the repository; this script renders a print-ready copy with ReportLab (no network, no
external converter). It handles the subset of Markdown the brief uses: headings, paragraphs, bullets, numbered lists,
tables, fenced code, bold/italic/inline code. A small glyph map converts symbols the built-in fonts lack (Greek letters,
angle brackets, arrows) to readable ASCII, because a print copy must not show replacement boxes.

Usage:
    python scripts/make_audit_brief_pdf.py [--output AUDIT-BRIEF.pdf]
"""

from __future__ import annotations

import argparse
import pathlib
import re

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Frame,
    ListFlowable,
    ListItem,
    PageTemplate,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

REPO = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_INPUT = REPO / "AUDIT-BRIEF.md"
DEFAULT_OUTPUT = REPO / "AUDIT-BRIEF.pdf"

GLYPHS = {
    "\u039b": "L",       # Lambda
    "\u22a5": "\u2191",  # perpendicular -> up arrow (falls back to 'sup' below if needed)
    "\u27e8": "<",
    "\u27e9": ">",
    "\u03b1": "alpha",
    "\u03b9": "iota",
    "\u03b5": "epsilon",
    "\u2248": "~",
    "\u00d7": "x",
    "\u00b1": "+/-",
    "\u2013": "-",
    "\u2014": " - ",
    "\u2192": "->",
    "\u2190": "<-",
    "\u2261": "=",
    "\u2265": ">=",
    "\u2264": "<=",
    "\u2026": "...",
    "\u2016": " || ",   # double vertical bar (note/data separator)
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
}


def glyphs(text: str) -> str:
    for source, target in GLYPHS.items():
        text = text.replace(source, target)
    return text


def esc(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def inline(text: str, base_size: float) -> str:
    """Markdown inline -> ReportLab Paragraph markup."""
    text = glyphs(text)
    text = esc(text)
    # Links: [label](target) -> label (http links become real links, repo paths stay plain text).
    text = re.sub(
        r"\[([^\]]+)\]\(([^)]+)\)",
        lambda match: (
            f'<link href="{esc(match.group(2))}">{match.group(1)}</link>'
            if match.group(2).startswith("http")
            else match.group(1)
        ),
        text,
    )
    # Protect code spans so formatting characters inside them cannot corrupt the markup.
    codes: list[str] = []

    def stash(match: re.Match[str]) -> str:
        codes.append(match.group(1))
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`]+)`", stash, text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    # Italics only when the opening '*' is not preceded by a word character (so 'c*·b_iota' is left alone) and the
    # closing one is not followed by a word character.
    text = re.sub(r"(?<![\w*])\*([^*\s][^*]*?)\*(?![\w*])", r"<i>\1</i>", text)
    text = re.sub(r"~~([^~]+)~~", r"<strike>\1</strike>", text)
    for index, code in enumerate(codes):
        text = text.replace(f"\x00{index}\x00", f'<font face="Courier" size="{base_size - 1}">{code}</font>')
    return text


def split_row(line: str) -> list[str]:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    return cells


def build(path: pathlib.Path, output: pathlib.Path) -> None:
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.6, leading=13.2,
                          spaceAfter=4.5, alignment=TA_LEFT)
    title = ParagraphStyle("title", parent=body, fontName="Helvetica-Bold", fontSize=17, leading=21, spaceAfter=8)
    h2 = ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=12.5, leading=16, spaceBefore=10,
                        spaceAfter=4)
    h3 = ParagraphStyle("h3", parent=body, fontName="Helvetica-Bold", fontSize=10.6, leading=14, spaceBefore=7,
                        spaceAfter=3)
    bullet = ParagraphStyle("bullet", parent=body, leftIndent=10, bulletIndent=0, spaceAfter=2.6)
    quote = ParagraphStyle("quote", parent=body, leftIndent=12, textColor=colors.HexColor("#444444"),
                           borderPadding=4, spaceAfter=6)
    code = ParagraphStyle("code", parent=body, fontName="Courier", fontSize=8.2, leading=10.4, spaceAfter=0,
                          leftIndent=6)
    code_wrap = ParagraphStyle("codewrap", parent=code)

    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    flow: list = []
    index = 0
    paragraph: list[str] = []

    def flush_paragraph() -> None:
        nonlocal paragraph
        if paragraph:
            merged = " ".join(part.strip() for part in paragraph)
            flow.append(Paragraph(inline(merged, 9.6), body))
            paragraph = []

    while index < len(lines):
        line = lines[index]
        if line.startswith("```"):
            flush_paragraph()
            index += 1
            block: list[str] = []
            while index < len(lines) and not lines[index].startswith("```"):
                block.append(glyphs(lines[index]))
                index += 1
            if index < len(lines) and lines[index].startswith("```"):
                index += 1  # consume the closing fence
            flow.append(Preformatted("\n".join(block), code, maxLineLength=110))
            flow.append(Spacer(1, 5))
        elif line.startswith("|"):
            flush_paragraph()
            rows: list[list[str]] = []
            while index < len(lines) and lines[index].startswith("|"):
                raw = lines[index]
                if not re.match(r"^\|[\s:\-|]+\|$", raw):
                    rows.append([inline(cell, 8.4) for cell in split_row(raw)])
                index += 1
            if rows:
                header, *body_rows = rows
                table_data = [[Paragraph(f"<b>{cell}</b>", ParagraphStyle("th", parent=body, fontSize=8.1,
                                                                           leading=10.2)) for cell in header]]
                for row in body_rows:
                    while len(row) < len(header):
                        row.append("")
                    table_data.append([Paragraph(cell or " ", ParagraphStyle("td", parent=body, fontSize=8.1,
                                                                              leading=10.0)) for cell in row])
                widths = [A4[0] - 36 * mm] * 1
                if len(header) > 1:
                    fraction = 1.0 / len(header)
                    widths = [(A4[0] - 36 * mm) * fraction] * len(header)
                table = Table(table_data, colWidths=widths, repeatRows=1)
                table.setStyle(
                    TableStyle(
                        [
                            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#999999")),
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEEEEE")),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 3),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                            ("TOPPADDING", (0, 0), (-1, -1), 2),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                        ]
                    )
                )
                flow.append(table)
                flow.append(Spacer(1, 6))
        elif line.startswith("# "):
            flush_paragraph()
            flow.append(Paragraph(inline(line[2:], 17), title))
            index += 1
        elif line.startswith("## "):
            flush_paragraph()
            flow.append(Paragraph(inline(line[3:], 12.5), h2))
            index += 1
        elif line.startswith("### "):
            flush_paragraph()
            flow.append(Paragraph(inline(line[4:], 10.6), h3))
            index += 1
        elif line.strip() == "---":
            flush_paragraph()
            flow.append(Spacer(1, 3))
            index += 1
        elif re.match(r"^\s*[-*]\s+", line):
            flush_paragraph()
            items = []
            while index < len(lines) and re.match(r"^\s*[-*]\s+", lines[index]):
                parts = [re.sub(r"^\s*[-*]\s+", "", lines[index]).strip()]
                index += 1
                while (
                    index < len(lines)
                    and lines[index].startswith("  ")
                    and lines[index].strip()
                    and not re.match(r"^\s*[-*]\s+", lines[index])
                ):
                    parts.append(lines[index].strip())
                    index += 1
                items.append(
                    ListItem(Paragraph(inline(" ".join(parts), 9.6), bullet), leftIndent=12)
                )
            flow.append(ListFlowable(items, bulletType="bullet", start="-", leftIndent=14, bulletFontSize=8))
            flow.append(Spacer(1, 2))
        elif re.match(r"^\d+\.\s+", line):
            flush_paragraph()
            items = []
            while index < len(lines) and re.match(r"^\d+\.\s+", lines[index]):
                parts = [re.sub(r"^\d+\.\s+", "", lines[index]).strip()]
                index += 1
                while index < len(lines) and lines[index].startswith("   ") and lines[index].strip():
                    parts.append(lines[index].strip())
                    index += 1
                items.append(
                    ListItem(Paragraph(inline(" ".join(parts), 9.6), bullet), leftIndent=12)
                )
            flow.append(ListFlowable(items, bulletType="1", leftIndent=16, bulletFontSize=9))
            flow.append(Spacer(1, 2))
        elif line.startswith("> "):
            flush_paragraph()
            flow.append(Paragraph(inline(line[2:], 9.6), quote))
            index += 1
        elif not line.strip():
            flush_paragraph()
            index += 1
        else:
            paragraph.append(line)
            index += 1
    flush_paragraph()

    doc = SimpleDocTemplate(
        str(output),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="Audit brief: Gram",
        author="Gram project",
        subject="Independent cryptographic audit scope and evidence",
    )
    doc.build(flow)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=pathlib.Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=pathlib.Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    build(args.input, args.output)
    size = args.output.stat().st_size
    header = args.output.read_bytes()[:5]
    print(f"wrote {args.output} ({size:,} bytes, starts with {header!r})")
    if header != b"%PDF-":
        raise SystemExit("output is not a PDF")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
