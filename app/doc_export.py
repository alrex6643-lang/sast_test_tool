# -*- coding: utf-8 -*-
"""산출물 내보내기 도우미 (v3.0) — 외부 라이브러리 없이 PDF(Qt)·DOCX(OOXML 직접 작성)를 만든다.

  html_to_pdf(html, path, title)  : QTextDocument → QPdfWriter (A4, 머리글·쪽번호). GUI 스레드/QGuiApplication 필요
  Docx(...).save(path)            : 제목·문단·표·목록만으로 된 단순 Word 문서(word/document.xml 을 직접 생성)
  ensure_gui_app()                : 콘솔(CLI)에서도 PDF 를 만들 수 있게 offscreen QGuiApplication 을 준비

모든 처리는 로컬 파일만 쓰며 네트워크를 쓰지 않는다.
"""
from __future__ import annotations

import datetime as _dt
import html as _html
import os
import sys
import zipfile
from pathlib import Path
from typing import List, Optional, Sequence

from . import config, logger


# ---------------------------------------------------------------- Qt 준비
def ensure_gui_app():
    """QGuiApplication 이 없으면(콘솔 실행) offscreen 으로 하나 만든다. 이미 있으면 그것을 돌려준다."""
    from PySide6.QtGui import QGuiApplication
    app = QGuiApplication.instance()
    if app is None:
        config.qt_offscreen()
        app = QGuiApplication(sys.argv[:1] or ["scanner"])
    return app


# ---------------------------------------------------------------- PDF
def html_to_pdf(html_body: str, out_path: Path, title: str, subtitle: str = "") -> Path:
    """HTML 본문(<body> 안쪽)을 A4 PDF 로 저장한다. 머리글에 프로그램명·제목, 바닥글에 저작권·쪽번호."""
    from PySide6.QtCore import QMarginsF, QRectF, QSizeF, Qt
    from PySide6.QtGui import QColor, QFont, QPageLayout, QPageSize, QPainter, QPdfWriter, QPen, QTextDocument
    ensure_gui_app()
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    writer = QPdfWriter(str(out_path))
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(16, 14, 16, 14), QPageLayout.Unit.Millimeter)
    writer.setResolution(96)
    writer.setTitle(title)
    writer.setCreator(f"{config.APP_NAME} v{config.APP_VERSION}")
    page = writer.pageLayout().paintRectPixels(96)
    W, H = float(page.width()), float(page.height())
    HEAD, FOOT = 24.0, 22.0
    body_h = H - HEAD - FOOT
    doc = QTextDocument()
    doc.setDocumentMargin(0)
    f = QFont("Malgun Gothic", 9)
    f.setStyleHint(QFont.StyleHint.SansSerif)
    doc.setDefaultFont(f)
    doc.setHtml(html_body)
    doc.setPageSize(QSizeF(W, body_h))
    n_pages = max(1, doc.pageCount())
    # 책갈피용: 제목 블록(h1~h3)의 쪽 번호
    heads: List[tuple] = []
    try:
        lay = doc.documentLayout()
        blk = doc.begin()
        while blk.isValid():
            lvl = blk.blockFormat().headingLevel()
            if lvl and blk.text().strip():
                heads.append((lvl, blk.text().strip(), int(lay.blockBoundingRect(blk).top() // body_h)))
            blk = blk.next()
    except Exception as exc:                        # noqa: BLE001
        logger.quiet("doc_export.heads", exc)
    painter = QPainter(writer)
    try:
        for i in range(n_pages):
            if i:
                writer.newPage()
            painter.save()
            painter.setPen(QPen(QColor("#5d6d7e")))
            painter.setFont(QFont("Malgun Gothic", 7))
            painter.drawText(QRectF(0, 0, W * 0.7, HEAD - 6), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                             f"{config.APP_NAME}  ·  {title}")
            painter.drawText(QRectF(W * 0.7, 0, W * 0.3, HEAD - 6), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, subtitle)
            painter.setPen(QPen(QColor("#cfd8dc")))
            painter.drawLine(0, int(HEAD - 4), int(W), int(HEAD - 4))
            painter.drawLine(0, int(H - FOOT + 3), int(W), int(H - FOOT + 3))
            painter.setPen(QPen(QColor("#5d6d7e")))
            painter.drawText(QRectF(0, H - FOOT + 5, W * 0.75, FOOT - 5), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                             f"{config.copyright_text()}   ·   생성 {_dt.datetime.now():%Y-%m-%d %H:%M}")
            painter.drawText(QRectF(W * 0.75, H - FOOT + 5, W * 0.25, FOOT - 5), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                             f"{i + 1} / {n_pages}")
            painter.restore()
            painter.save()
            painter.setClipRect(QRectF(0, HEAD, W, body_h))
            painter.translate(0, HEAD - i * body_h)
            doc.drawContents(painter, QRectF(0, i * body_h, W, body_h))
            painter.restore()
    finally:
        painter.end()
    add_outline(out_path, heads, n_pages)
    return out_path


def add_outline(pdf_path: Path, heads: Sequence[tuple], n_pages: int) -> None:
    """(level, 제목, 0-based 쪽) 목록으로 PDF 책갈피를 넣고, 열자마자 책갈피 창이 보이게(/PageMode /UseOutlines) 한다."""
    if not heads:
        return
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from pypdf import PdfReader, PdfWriter
        reader = PdfReader(str(pdf_path))
        writer = PdfWriter()
        writer.append(reader)
        parents: dict = {}
        for lvl, title, pg in heads:
            if not (0 <= pg < n_pages):
                continue
            parent = parents.get(lvl - 1) if lvl > 1 else None
            item = writer.add_outline_item(title[:120], pg, parent=parent, is_open=True)
            parents[lvl] = item
            for deeper in [k for k in parents if k > lvl]:
                parents.pop(deeper, None)
        writer.page_mode = "/UseOutlines"
        writer.page_layout = "/SinglePage"
        with open(pdf_path, "wb") as fp:
            writer.write(fp)
    except Exception as exc:                        # noqa: BLE001
        logger.info("doc_export.outline", f"책갈피 없이 저장: {exc}")


# ---------------------------------------------------------------- DOCX
def _x(s) -> str:
    return _html.escape(str(s if s is not None else ""), quote=True)


class Docx:
    """제목·문단·표·글머리표만으로 Word 문서를 만든다(OOXML 최소 구성). 한글 글꼴은 맑은 고딕."""

    FONT = "Malgun Gothic"

    def __init__(self, title: str, subtitle: str = "") -> None:
        self.parts: List[str] = []
        self.title = title
        self.h(title, 0)
        if subtitle:
            self.p(subtitle, color="5D6D7E")

    # 블록 --------------------------------------------------------
    def _run(self, text: str, bold=False, color="", size=None) -> str:
        rpr = f"<w:rFonts w:ascii=\"{self.FONT}\" w:hAnsi=\"{self.FONT}\" w:eastAsia=\"{self.FONT}\"/>"
        if bold:
            rpr += "<w:b/>"
        if color:
            rpr += f"<w:color w:val=\"{color}\"/>"
        if size:
            rpr += f"<w:sz w:val=\"{int(size * 2)}\"/>"
        out = []
        for k, line in enumerate(str(text).split("\n")):
            if k:
                out.append("<w:r><w:br/></w:r>")
            out.append(f"<w:r><w:rPr>{rpr}</w:rPr><w:t xml:space=\"preserve\">{_x(line)}</w:t></w:r>")
        return "".join(out)

    def h(self, text: str, level: int = 1) -> None:
        size = {0: 20, 1: 15, 2: 12.5, 3: 11}.get(level, 11)
        color = {0: "17324D", 1: "17324D", 2: "1F4E79", 3: "2C3E50"}.get(level, "2C3E50")
        self.parts.append(f"<w:p><w:pPr><w:spacing w:before=\"{240 if level else 0}\" w:after=\"120\"/><w:keepNext/></w:pPr>{self._run(text, True, color, size)}</w:p>")

    def p(self, text: str, color: str = "", bold: bool = False, size: float = 10) -> None:
        self.parts.append(f"<w:p><w:pPr><w:spacing w:after=\"100\"/></w:pPr>{self._run(text, bold, color, size)}</w:p>")

    def bullet(self, text: str) -> None:
        self.parts.append(f"<w:p><w:pPr><w:ind w:left=\"360\" w:hanging=\"200\"/><w:spacing w:after=\"60\"/></w:pPr>{self._run('• ' + text, False, '', 10)}</w:p>")

    def table(self, head: Sequence[str], rows: Sequence[Sequence], widths: Optional[Sequence[float]] = None, size: float = 8.5) -> None:
        n = len(head)
        widths = list(widths or [1.0] * n)
        total = sum(widths) or 1
        tw = 9600                                            # twips (A4 여백 제외 폭)
        cols = [int(tw * w / total) for w in widths]
        border = "".join(f"<w:{s} w:val=\"single\" w:sz=\"4\" w:color=\"CFD8DC\"/>" for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
        grid = "".join(f"<w:gridCol w:w=\"{c}\"/>" for c in cols)

        def cell(text, w, head_=False):
            shade = "<w:shd w:val=\"clear\" w:fill=\"EAF0F6\"/>" if head_ else ""
            return (f"<w:tc><w:tcPr><w:tcW w:w=\"{w}\" w:type=\"dxa\"/>{shade}</w:tcPr>"
                    f"<w:p><w:pPr><w:spacing w:after=\"0\"/></w:pPr>{self._run(text, head_, '17324D' if head_ else '', size)}</w:p></w:tc>")
        trs = ["<w:tr><w:trPr><w:tblHeader/></w:trPr>" + "".join(cell(h, cols[i], True) for i, h in enumerate(head)) + "</w:tr>"]
        for r in rows:
            r = list(r) + [""] * (n - len(r))
            trs.append("<w:tr>" + "".join(cell(r[i], cols[i]) for i in range(n)) + "</w:tr>")
        self.parts.append(f"<w:tbl><w:tblPr><w:tblW w:w=\"{tw}\" w:type=\"dxa\"/><w:tblBorders>{border}</w:tblBorders>"
                          f"<w:tblLayout w:type=\"fixed\"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>{''.join(trs)}</w:tbl>"
                          "<w:p><w:pPr><w:spacing w:after=\"60\"/></w:pPr></w:p>")

    def page_break(self) -> None:
        self.parts.append("<w:p><w:r><w:br w:type=\"page\"/></w:r></w:p>")

    # 저장 --------------------------------------------------------
    def save(self, path: Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        body = "".join(self.parts)
        footer_text = _x(f"{config.copyright_text()}")
        document = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" "
            "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">"
            f"<w:body>{body}<w:sectPr><w:footerReference w:type=\"default\" r:id=\"rIdFooter\"/>"
            "<w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1134\" w:right=\"1134\" w:bottom=\"1134\" w:left=\"1134\" w:header=\"567\" w:footer=\"567\"/>"
            "</w:sectPr></w:body></w:document>")
        footer = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<w:ftr xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
            f"<w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii=\"{self.FONT}\" w:hAnsi=\"{self.FONT}\" w:eastAsia=\"{self.FONT}\"/>"
            f"<w:color w:val=\"5D6D7E\"/><w:sz w:val=\"16\"/></w:rPr><w:t xml:space=\"preserve\">{footer_text}   ·   </w:t></w:r>"
            "<w:r><w:rPr><w:sz w:val=\"16\"/></w:rPr><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:rPr><w:sz w:val=\"16\"/></w:rPr><w:instrText xml:space=\"preserve\"> PAGE </w:instrText></w:r>"
            "<w:r><w:rPr><w:sz w:val=\"16\"/></w:rPr><w:fldChar w:fldCharType=\"end\"/></w:r></w:p></w:ftr>")
        styles = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
            f"<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"{self.FONT}\" w:hAnsi=\"{self.FONT}\" w:eastAsia=\"{self.FONT}\"/>"
            "<w:sz w:val=\"20\"/><w:lang w:val=\"ko-KR\" w:eastAsia=\"ko-KR\"/></w:rPr></w:rPrDefault>"
            "<w:pPrDefault><w:pPr><w:spacing w:after=\"100\" w:line=\"276\" w:lineRule=\"auto\"/></w:pPr></w:pPrDefault></w:docDefaults>"
            "<w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/></w:style></w:styles>")
        content_types = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
            "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
            "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
            "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
            "<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>"
            "<Override PartName=\"/word/footer1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml\"/>"
            "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>"
            "<Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>"
            "</Types>")
        rels = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
            "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
            "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/>"
            "<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"docProps/app.xml\"/>"
            "</Relationships>")
        doc_rels = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
            "<Relationship Id=\"rIdStyles\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
            "<Relationship Id=\"rIdFooter\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer\" Target=\"footer1.xml\"/>"
            "</Relationships>")
        now = _dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
        core = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" "
            "xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\" "
            "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">"
            f"<dc:title>{_x(self.title)}</dc:title><dc:creator>{_x(config.APP_NAME)} v{_x(config.APP_VERSION)}</dc:creator>"
            f"<dcterms:created xsi:type=\"dcterms:W3CDTF\">{now}</dcterms:created><dcterms:modified xsi:type=\"dcterms:W3CDTF\">{now}</dcterms:modified>"
            "</cp:coreProperties>")
        app_xml = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\">"
            f"<Application>{_x(config.APP_NAME)}</Application><AppVersion>{_x(config.APP_VERSION)}</AppVersion></Properties>")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", content_types)
            z.writestr("_rels/.rels", rels)
            z.writestr("word/document.xml", document)
            z.writestr("word/styles.xml", styles)
            z.writestr("word/footer1.xml", footer)
            z.writestr("word/_rels/document.xml.rels", doc_rels)
            z.writestr("docProps/core.xml", core)
            z.writestr("docProps/app.xml", app_xml)
        return path
