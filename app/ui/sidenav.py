# -*- coding: utf-8 -*-
"""상단 밴드(로고·제품명 + 메뉴) + 화면 묶음 (v2.0 왼쪽 메뉴 → v3.1 가로 메뉴 → v3.2 네이비 밴드 → v5.0 디자인 기준 v1 → v6.1 디자인 기준 v2 kream 참고 미니멀).

v6.1.1 : 디자인 기준 v3 — 남색 그라데이션 밴드(흰 반전 워드마크) 안에 메뉴를 늘어놓고 선택한 메뉴는 시안 알약(남색 글자)으로 채운다.
       기존 코드가 쓰던 tabs.count()/setCurrentIndex()/widget()/tabText() 는 그대로 제공한다.
"""
from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import QFrame, QListWidget, QListWidgetItem, QStackedWidget, QVBoxLayout, QWidget

from .style import BG, CARD, CYAN, LINE, NAVY

NAV_QSS = f"""
QListWidget#SideNav {{ background: transparent; border: none; padding: 0; outline: 0; }}
QListWidget#SideNav::item {{ color: #D6E4F5; font-size: 14px; font-weight: 700; padding: 0 14px;
                            border-radius: 9px; border: 1px solid transparent; margin: 0; }}
QListWidget#SideNav::item:hover {{ color: #ffffff; background: rgba(255,255,255,0.10); }}
QListWidget#SideNav::item:selected {{ color: {NAVY}; background: {CYAN}; border-color: {CYAN}; }}
"""


class SideNav(QWidget):
    """v3.2: 네이비 상단 밴드(머리글 + 알약 메뉴) + 아래 흰 카드 화면 묶음. 이름은 v2.0 호환을 위해 그대로 두었다.

    header : 밴드 위쪽에 놓을 머리글 위젯(로고·제품명·버튼). None 이면 메뉴만 있는 밴드.
    content : 밴드 아래 내용 영역의 세로 레이아웃 — 메인 창이 안내 배너 등을 화면 묶음 위에 끼워 넣는다."""
    currentChanged = Signal(int)

    def __init__(self, parent=None, header: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        from PySide6.QtWidgets import QListView
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        self.band = QFrame()
        self.band.setObjectName("TopBand")
        band_lay = QVBoxLayout(self.band)
        band_lay.setContentsMargins(22, 10, 22, 8)
        band_lay.setSpacing(8)
        if header is not None:
            band_lay.addWidget(header)

        self.list = QListWidget()
        self.list.setObjectName("SideNav")
        self.list.setFlow(QListView.LeftToRight)
        self.list.setWrapping(False)
        self.list.setFixedHeight(42)
        self.list.setSpacing(6)
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setStyleSheet(NAV_QSS)
        self.list.setCursor(Qt.PointingHandCursor)
        band_lay.addWidget(self.list)
        lay.addWidget(self.band)

        content_w = QWidget()
        content_w.setObjectName("Content")
        self.content = QVBoxLayout(content_w)
        self.content.setContentsMargins(24, 14, 24, 10)
        self.content.setSpacing(10)
        self.stack = QStackedWidget()
        self.stack.setStyleSheet(f"QStackedWidget {{ background: {BG}; border: none; }}")
        self.content.addWidget(self.stack, 1)
        lay.addWidget(content_w, 1)

        self.list.currentRowChanged.connect(self._changed)
        self._titles: list = []

    def addTab(self, widget: QWidget, title: str) -> int:        # noqa: N802
        title = title.strip()
        n = self.stack.count()
        self.stack.addWidget(widget)
        from PySide6.QtGui import QFont, QFontMetrics
        f = QFont("Malgun Gothic")
        f.setPixelSize(14)
        f.setBold(True)
        text = f"{n + 1}  {title}"
        item = QListWidgetItem(text)
        item.setFont(f)
        item.setTextAlignment(Qt.AlignCenter)
        item.setSizeHint(QSize(int(QFontMetrics(f).horizontalAdvance(text) * 1.15) + 40, 36))
        self.list.addItem(item)
        self._titles.append(title)
        if n == 0:
            self.list.setCurrentRow(0)
        return n

    def _changed(self, row: int) -> None:
        if row >= 0:
            self.stack.setCurrentIndex(row)
            self.currentChanged.emit(row)

    # ---- QTabWidget 호환
    def count(self) -> int:
        return self.stack.count()

    def currentIndex(self) -> int:                              # noqa: N802
        return self.stack.currentIndex()

    def setCurrentIndex(self, i: int) -> None:                  # noqa: N802
        self.list.setCurrentRow(i)

    def widget(self, i: int) -> QWidget:
        return self.stack.widget(i)

    def tabText(self, i: int) -> str:                           # noqa: N802
        return self._titles[i] if 0 <= i < len(self._titles) else ""

    def setTabText(self, i: int, text: str) -> None:            # noqa: N802
        if 0 <= i < len(self._titles):
            self._titles[i] = text.strip()
            self.list.item(i).setText(f"{i + 1}  {text.strip()}")
