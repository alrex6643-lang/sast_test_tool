# -*- coding: utf-8 -*-
"""스타일시트 (v6.1.1 — 디자인 기준 v3 '사이버틱 + 식별 최적화').

v2(kream 미니멀 흰 화면)가 "너무 희어서 잘 안 보인다" 는 의견 → v3 : 남색 그라데이션 머리글 밴드 + 시안 알약 메뉴(선택 항목이 한눈에),
본문은 연회색(#EEF2F7) 바탕 위 흰 카드(뚜렷한 테두리 #C9D3E0), 글자는 진하게(#0B1220 · 보조 #4E5D70, 대비 7:1 이상), 기본 글꼴 14px,
주 버튼 파랑(#0B6FD1) 채움 · 보조 버튼 흰 바탕 진한 테두리 · 위험 버튼 빨강 테두리, 입력 칸 높이 36px 이상, 표 머리글 연남색 띠 + 교차 행.
위험도 높음 #DC2626 · 중간 #F59E0B · 낮음 #2563EB · 정보 #6B7280 · 확정 #059669 · 검토 #9CA3AF 는 보고서와 동일.
"""

BASE_FONT_PT = 10

# ---- 디자인 토큰 (v3) --------------------------------------------------------------------------
BG = "#EEF2F7"
CARD = "#FFFFFF"
BG2 = "#F5F8FC"
BG3 = "#E7EDF5"
LINE = "#C9D3E0"
LINE2 = "#A9B7C9"
TEXT = "#0B1220"
MUTED = "#4E5D70"
DISABLED = "#9AA7B8"
NAVY = "#0B1E3A"
NAVY2 = "#123A6B"
CYAN = "#22D3EE"
PRIMARY = "#0B6FD1"
PRIMARY_DARK = "#0A5CB0"
PRIMARY_LIGHT = "#E3F0FF"
RED = "#DC2626"
ORANGE = "#F59E0B"
GREEN = "#059669"
GRAY = "#6B7280"
PURPLE = "#7C3AED"
BLUE = "#2563EB"
BLACK = NAVY
ACCENT = PRIMARY

QSS = f"""
* {{ font-family: 'Pretendard', 'Malgun Gothic', '맑은 고딕', 'Noto Sans KR', 'Segoe UI', sans-serif; }}
QMainWindow {{ background: {BG}; }}
QWidget {{ color: {TEXT}; font-size: 14px; }}
QDialog, QMessageBox, QFileDialog, QInputDialog {{ background: {CARD}; }}
QWidget#Content {{ background: {BG}; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QAbstractScrollArea::corner {{ background: transparent; }}

QLabel {{ font-size: 14px; color: {TEXT}; background: transparent; }}
QLabel:disabled {{ color: {DISABLED}; }}
QLabel#Title {{ font-size: 19px; font-weight: 800; color: #ffffff; }}
QLabel#SubTitle {{ font-size: 12px; color: #B7CCE8; }}
QLabel#SectionTitle {{ font-size: 15px; font-weight: bold; color: {NAVY}; padding: 4px 0 2px 0; }}
QLabel#Banner {{ font-size: 13px; color: {TEXT}; background: {CARD}; border: 1px solid {LINE}; border-left: 5px solid {PRIMARY};
                border-radius: 8px; padding: 9px 12px; }}
QLabel#Hint {{ font-size: 12.5px; color: {MUTED}; }}
QLabel#Logo {{ background: transparent; }}

/* 상단 밴드(로고·제품명·메뉴) — 남색 그라데이션, 흰 반전 로고, 흰 테두리 버튼 */
QFrame#TopBand {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {NAVY}, stop:0.7 {NAVY2}, stop:1 #164C8C); border: none; border-bottom: 3px solid {CYAN}; }}
QPushButton#TopGhost {{ background: rgba(255,255,255,0.12); color: #ffffff; border: 1px solid rgba(255,255,255,0.55);
                        border-radius: 8px; padding: 6px 14px; font-size: 13px; font-weight: 600; }}
QPushButton#TopGhost:hover {{ background: rgba(255,255,255,0.24); border-color: #ffffff; }}

QTabWidget::pane {{ border: 1px solid {LINE}; background: {CARD}; border-radius: 10px; top: -1px; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{ background: transparent; color: {MUTED}; font-size: 14px; font-weight: 700;
               padding: 9px 18px; margin-right: 4px; border: none; border-bottom: 3px solid transparent; }}
QTabBar::tab:selected {{ color: {PRIMARY}; border-bottom: 3px solid {PRIMARY}; }}
QTabBar::tab:hover:!selected {{ color: {TEXT}; }}

/* 버튼: 기본 = 주 동작(파랑 채움) · Ghost/Quick = 보조 동작(흰 바탕 진한 테두리) · Danger = 흰 바탕 빨강 */
QPushButton {{ background: {PRIMARY}; color: #ffffff; font-size: 14px; font-weight: 700;
              border: 1px solid {PRIMARY}; border-radius: 9px; padding: 8px 16px; min-height: 20px; }}
QPushButton:hover {{ background: {PRIMARY_DARK}; border-color: {PRIMARY_DARK}; }}
QPushButton:pressed {{ background: #084A8E; }}
QPushButton:focus {{ border: 2px solid {CYAN}; }}
QPushButton:disabled {{ background: {BG3}; color: {DISABLED}; border: 1px solid {LINE}; }}
QPushButton#Danger {{ background: {CARD}; color: #B91C1C; border: 1px solid #F3B4B4; }}
QPushButton#Danger:hover {{ border-color: {RED}; background: #FEF2F2; color: {RED}; }}
QPushButton#Danger:disabled {{ background: {BG3}; color: {DISABLED}; border-color: {LINE}; }}
QPushButton#Ghost {{ background: {CARD}; color: {TEXT}; border: 1px solid {LINE2}; font-weight: 600; }}
QPushButton#Ghost:hover {{ border-color: {PRIMARY}; color: {PRIMARY}; background: {PRIMARY_LIGHT}; }}
QPushButton#Ghost:pressed {{ background: {BG3}; }}
QPushButton#Ghost:disabled {{ background: {BG3}; color: {DISABLED}; border-color: {LINE}; }}
QPushButton#Primary {{ font-size: 16px; padding: 12px 26px; background: {PRIMARY}; border-color: {PRIMARY}; border-radius: 12px; }}
QPushButton#Primary:hover {{ background: {PRIMARY_DARK}; }}
QPushButton#Quick {{ font-size: 14px; text-align: left; padding: 10px 14px; background: {CARD}; color: {TEXT};
                    border: 1px solid {LINE}; font-weight: 600; border-radius: 10px; }}
QPushButton#Quick:hover {{ border-color: {PRIMARY}; background: {PRIMARY_LIGHT}; }}
QPushButton#RowOpen {{ font-size: 12.5px; padding: 4px 10px; min-height: 16px; border-radius: 6px; margin: 3px 4px; }}
QPushButton#RowMake {{ font-size: 12.5px; padding: 4px 10px; min-height: 16px; border-radius: 6px; margin: 3px 4px;
                      background: {CARD}; color: {PRIMARY}; border: 1px solid {LINE2}; }}
QPushButton#RowMake:hover {{ border-color: {PRIMARY}; background: {PRIMARY_LIGHT}; }}
QToolButton {{ background: transparent; border: 1px solid transparent; border-radius: 6px; padding: 4px 8px; }}
QToolButton:hover {{ background: {PRIMARY_LIGHT}; border-color: {LINE2}; }}

QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateEdit {{ font-size: 14px; padding: 7px 11px; border: 1px solid {LINE2};
              border-radius: 9px; background: {CARD}; min-height: 20px; color: {TEXT};
              selection-background-color: {PRIMARY}; selection-color: #ffffff; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border: 2px solid {PRIMARY}; }}
QLineEdit:disabled, QComboBox:disabled {{ background: {BG3}; color: {DISABLED}; }}
QComboBox {{ padding-right: 28px; }}
QComboBox:hover {{ border-color: {PRIMARY}; }}
QComboBox::drop-down {{ subcontrol-origin: padding; subcontrol-position: center right; width: 26px; border: none; }}
QComboBox QAbstractItemView {{ font-size: 14px; background: {CARD}; border: 1px solid {LINE2}; border-radius: 8px; padding: 4px;
                               selection-background-color: {PRIMARY_LIGHT}; selection-color: {TEXT}; outline: none; }}
QComboBox QAbstractItemView::item {{ min-height: 28px; padding: 2px 8px; border-radius: 4px; }}

QCheckBox, QRadioButton {{ font-size: 14px; spacing: 8px; background: transparent; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 18px; height: 18px; border: 1px solid {LINE2}; border-radius: 4px; background: {CARD}; }}
QRadioButton::indicator {{ border-radius: 9px; }}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {PRIMARY}; }}
QCheckBox::indicator:checked, QRadioButton::indicator:checked {{ background: {PRIMARY}; border-color: {PRIMARY}; }}

/* 표: 머리글 연남색 띠 · 교차 행 · 선택 행 파랑 연함 */
QTableView, QTableWidget, QTreeView, QTreeWidget, QListView, QListWidget {{
    font-size: 13.5px; background: {CARD}; alternate-background-color: #F8FAFD; border: 1px solid {LINE}; border-radius: 10px;
    gridline-color: {LINE}; color: {TEXT}; selection-background-color: {PRIMARY_LIGHT}; selection-color: {TEXT}; outline: none; }}
QTableView::item, QTableWidget::item {{ padding: 4px 8px; border: none; border-bottom: 1px solid {LINE}; }}
QTableView::item:selected, QTableWidget::item:selected, QListView::item:selected, QListWidget::item:selected {{
    background: {PRIMARY_LIGHT}; color: {TEXT}; }}
QTableView::item:hover, QTableWidget::item:hover {{ background: {BG2}; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{ background: #E9F0F8; color: {NAVY}; font-size: 13px; font-weight: bold; padding: 9px 8px;
               border: none; border-bottom: 2px solid #B9C9DD; border-right: 1px solid {LINE}; }}
QHeaderView::section:hover {{ background: #DCE7F3; }}
QTableCornerButton::section {{ background: #E9F0F8; border: none; border-bottom: 2px solid #B9C9DD; }}

QTextEdit, QPlainTextEdit, QTextBrowser {{ font-size: 13.5px; background: {CARD}; border: 1px solid {LINE};
               border-radius: 10px; padding: 8px 12px; color: {TEXT}; selection-background-color: {PRIMARY}; selection-color: #ffffff; }}
QProgressBar {{ background: {BG3}; border: 1px solid {LINE}; border-radius: 7px; height: 16px;
               text-align: center; font-size: 11.5px; color: {TEXT}; }}
QProgressBar::chunk {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {PRIMARY}, stop:1 {CYAN}); border-radius: 6px; }}

/* 그룹박스: 흰 카드 + 뚜렷한 테두리, 제목은 박스 위에 남색 굵게 */
QGroupBox {{ font-size: 15px; font-weight: bold; color: {NAVY}; border: 1px solid {LINE};
            border-radius: 10px; margin-top: 26px; padding: 14px 12px 12px 12px; background: {CARD}; }}
QGroupBox::title {{ subcontrol-origin: margin; subcontrol-position: top left; left: 2px; top: 0px; padding: 0;
                   color: {NAVY}; font-size: 15px; font-weight: bold; background: transparent; }}
QStatusBar {{ font-size: 12.5px; background: {CARD}; color: {MUTED}; border-top: 1px solid {LINE}; }}
QStatusBar::item {{ border: none; }}
QScrollBar:vertical {{ background: transparent; width: 12px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {LINE2}; border-radius: 4px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {MUTED}; }}
QScrollBar:horizontal {{ background: transparent; height: 12px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {LINE2}; border-radius: 4px; min-width: 30px; }}
QScrollBar::handle:horizontal:hover {{ background: {MUTED}; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background: none; border: none; width: 0; height: 0; }}
QSplitter::handle {{ background: transparent; }}
QSplitter::handle:horizontal {{ width: 8px; }}
QSplitter::handle:vertical {{ height: 8px; }}
QSplitter::handle:hover {{ background: {LINE}; }}
QToolTip {{ background: {NAVY}; color: #ffffff; border: none; padding: 7px 11px; border-radius: 6px; font-size: 13px; }}
QMessageBox QLabel {{ font-size: 14px; }}
QDialogButtonBox QPushButton {{ min-width: 84px; }}
QMenu {{ background: {CARD}; border: 1px solid {LINE2}; border-radius: 8px; padding: 6px; }}
QMenu::item {{ padding: 7px 24px 7px 12px; border-radius: 6px; }}
QMenu::item:selected {{ background: {PRIMARY_LIGHT}; }}
QMenu::separator {{ height: 1px; background: {LINE}; margin: 4px 8px; }}
"""


def full_qss() -> str:
    """QSS + 체크박스 체크 표시(✓) 그림 규칙. 스타일시트는 그림을 파일로만 받으므로 흰 ✓ PNG 를 data 폴더에
    한 번 만들어 두고 경로로 참조한다(실패하면 파란 사각형만 — 기능에는 영향 없음)."""
    try:
        from pathlib import Path
        from PySide6.QtCore import QPointF, Qt
        from PySide6.QtGui import QColor, QImage, QPainter, QPen
        from .. import config
        d = Path(config.DATA_DIR) / "ui"
        d.mkdir(parents=True, exist_ok=True)
        p = d / "check16.png"
        if not p.is_file():
            img = QImage(16, 16, QImage.Format_ARGB32)
            img.fill(Qt.transparent)
            qp = QPainter(img)
            qp.setRenderHint(QPainter.Antialiasing)
            pen = QPen(QColor("#ffffff"))
            pen.setWidthF(2.2)
            pen.setCapStyle(Qt.RoundCap)
            pen.setJoinStyle(Qt.RoundJoin)
            qp.setPen(pen)
            qp.drawPolyline([QPointF(3.5, 8.5), QPointF(6.8, 11.6), QPointF(12.5, 4.8)])
            qp.end()
            img.save(str(p), "PNG")
        url = str(p).replace("\\", "/")
        return QSS + f"\nQCheckBox::indicator:checked {{ image: url(\"{url}\"); }}\n"
    except Exception as exc:                            # noqa: BLE001 - 그림 없이도 동작
        try:
            from .. import logger
            logger.quiet("ui.style.check_png", exc)
        except Exception:                               # noqa: BLE001
            return QSS
        return QSS


def kpi_card_qss(color: str) -> str:
    """KPI 카드: 흰 카드 + 뚜렷한 테두리 + 위쪽 색 띠(값 색) — 디자인 기준 v3."""
    return f"background:{CARD}; border:1px solid {LINE}; border-top:4px solid {color}; border-radius:10px;"
