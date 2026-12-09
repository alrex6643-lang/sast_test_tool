# -*- coding: utf-8 -*-
"""클라이언트 AI 도우미 (v7.0) — 창 오른쪽에 붙는 확장 봇창(QDockWidget).

서버를 거쳐 클로드 · GPT · 제미나이 · 그록에 묻는다. 클라이언트에는 API 키가 없고, 서버 설정 [12 AI 연동] 에서
'클라이언트 허용' 을 켠 경우에만 동작한다. 보내는 것은 사용자가 적은 질문과 앞 3턴뿐이며 점검 결과·소스는 포함하지 않는다.
점검 중(네트워크 차단)에는 질문을 보류한다.
"""
from __future__ import annotations

from typing import Callable, Dict, List

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import (QComboBox, QDockWidget, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QTextBrowser, QVBoxLayout,
                               QWidget)

from app import logger, netguard
from .. import settings as cs, sync


class _Asker(QObject):
    done = Signal(dict)

    def __init__(self, s: cs.Settings, q: str, hist: List[Dict[str, str]], provider: str) -> None:
        super().__init__()
        self.s, self.q, self.hist, self.provider = s, q, hist, provider

    def run(self) -> None:
        try:
            out = sync.ai_chat(self.s, self.q, self.hist, self.provider)
        except sync.SyncError as exc:
            out = {"ok": False, "error": str(exc)}
        except Exception as exc:                        # noqa: BLE001
            logger.error("client.ai", "AI 도우미 질의 실패", exc)
            out = {"ok": False, "error": f"예기치 못한 오류: {exc}"}
        self.done.emit(out)


class AiDock(QDockWidget):
    """오른쪽 확장 봇창. toggle() 로 열고 닫는다."""

    def __init__(self, parent, settings_getter: Callable[[], cs.Settings]) -> None:
        super().__init__("AI 도우미", parent)
        self.setObjectName("AiDock")
        self.setAllowedAreas(Qt.RightDockWidgetArea | Qt.LeftDockWidgetArea)
        self.setFeatures(QDockWidget.DockWidgetClosable | QDockWidget.DockWidgetMovable)
        self._settings = settings_getter
        self._hist: List[Dict[str, str]] = []
        self._thread: QThread | None = None
        self._asker: _Asker | None = None
        self._allowed = False

        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(6)
        top = QHBoxLayout()
        self.cmb = QComboBox()
        self.cmb.setMinimumWidth(170)
        top.addWidget(QLabel("제공사"))
        top.addWidget(self.cmb, 1)
        b_clear = QPushButton("지우기")
        b_clear.clicked.connect(self.clear)
        top.addWidget(b_clear)
        lay.addLayout(top)
        self.lbl_state = QLabel("")
        self.lbl_state.setWordWrap(True)
        self.lbl_state.setStyleSheet("color:#92400E;background:#FEF3C7;border-radius:6px;padding:6px 8px;font-size:12.5px;")
        lay.addWidget(self.lbl_state)
        self.view = QTextBrowser()
        self.view.setOpenExternalLinks(False)
        self.view.setStyleSheet("QTextBrowser{background:#F4F6FA;border:1px solid #E3E8F0;border-radius:8px;font-size:13.5px;padding:6px;}")
        lay.addWidget(self.view, 1)
        self.ed = QPlainTextEdit()
        self.ed.setPlaceholderText("보안약점 · 조치 방법 · 도구 사용법을 물어보세요 (Ctrl+Enter 전송)")
        self.ed.setFixedHeight(64)
        lay.addWidget(self.ed)
        row = QHBoxLayout()
        row.addStretch(1)
        self.btn = QPushButton("보내기")
        self.btn.setObjectName("Primary")
        self.btn.clicked.connect(self.ask)
        row.addWidget(self.btn)
        lay.addLayout(row)
        foot = QLabel("보내는 것은 직접 적은 질문뿐 · 점검 결과·소스는 포함되지 않음 · 서버 이용 이력에 기록")
        foot.setWordWrap(True)
        foot.setStyleSheet("color:#6B7280;font-size:11.5px;")
        lay.addWidget(foot)
        self.setWidget(w)
        self.setMinimumWidth(340)
        self.ed.installEventFilter(self)
        self.hide()

    # ------------------------------------------------------------------
    def eventFilter(self, obj, ev):                    # noqa: N802
        from PySide6.QtCore import QEvent
        if obj is self.ed and ev.type() == QEvent.KeyPress and ev.key() in (Qt.Key_Return, Qt.Key_Enter) and ev.modifiers() & Qt.ControlModifier:
            self.ask()
            return True
        return super().eventFilter(obj, ev)

    def toggle(self) -> None:
        if self.isVisible():
            self.hide()
            return
        self.show()
        self.raise_()
        self.refresh_status()
        self.ed.setFocus()

    def refresh_status(self) -> None:
        s = self._settings()
        self.cmb.clear()
        if not s.registered:
            self._allowed = False
            self.lbl_state.setText("서버에 연결(등록)한 뒤 쓸 수 있습니다 — [4 서버 연결]. 서버 설정 [AI 연동] 에서 '클라이언트 허용' 이 켜져 있어야 합니다.")
            self.lbl_state.show()
            return
        if netguard.is_active():
            self._allowed = False
            self.lbl_state.setText("점검 중에는 네트워크가 차단되어 AI 도우미를 쓸 수 없습니다. 점검이 끝난 뒤 다시 여세요.")
            self.lbl_state.show()
            return
        try:
            st = sync.ai_status(s)
        except sync.SyncError as exc:
            self._allowed = False
            self.lbl_state.setText(f"서버에 물을 수 없습니다: {exc}")
            self.lbl_state.show()
            return
        self._allowed = bool(st.get("allowed"))
        if not self._allowed:
            self.lbl_state.setText("서버가 클라이언트의 AI 도우미를 허용하지 않았습니다. 서버 관리자에게 [AI 연동 → 클라이언트 허용] 을 요청하세요. (켜기 전에는 아무것도 밖으로 보내지 않습니다)")
            self.lbl_state.show()
            return
        self.lbl_state.hide()
        for p in st.get("providers", []):
            self.cmb.addItem(f'{p["name"]} · {p["model"]}', p["id"])
            if p["id"] == st.get("provider"):
                self.cmb.setCurrentIndex(self.cmb.count() - 1)

    def clear(self) -> None:
        self._hist = []
        self.view.clear()

    def _append(self, who: str, text: str, color: str) -> None:
        import html as _h
        body = _h.escape(text).replace("\n", "<br>")
        self.view.append(f'<div style="margin:6px 0;"><b style="color:{color}">{_h.escape(who)}</b><br>{body}</div>')
        self.view.moveCursor(QTextCursor.End)

    def ask(self) -> None:
        q = self.ed.toPlainText().strip()
        if not q or self._thread is not None:
            return
        if not self._allowed:
            self.refresh_status()
            if not self._allowed:
                return
        if netguard.is_active():
            self.lbl_state.setText("점검 중에는 AI 도우미를 쓸 수 없습니다.")
            self.lbl_state.show()
            return
        self.ed.clear()
        self._append("나", q, "#2563EB")
        hist = list(self._hist)
        self._hist.append({"role": "user", "content": q})
        self.btn.setEnabled(False)
        self.btn.setText("답 기다리는 중…")
        self._thread = QThread(self)
        self._asker = _Asker(self._settings(), q, hist[-6:], self.cmb.currentData() or "")
        self._asker.moveToThread(self._thread)
        self._thread.started.connect(self._asker.run)
        self._asker.done.connect(self._on_done)
        self._thread.start()

    def _on_done(self, out: dict) -> None:
        if self._thread is not None:
            self._thread.quit()
            self._thread.wait(2000)
            self._thread = None
        self._asker = None
        self.btn.setEnabled(True)
        self.btn.setText("보내기")
        if out.get("ok"):
            a = str(out.get("answer", ""))
            self._hist.append({"role": "assistant", "content": a})
            self._append(f'{out.get("provider_name", "AI")} · {out.get("model", "")} · {out.get("ms", 0)}ms', a, "#0F2A4A")
        else:
            self._append("오류", str(out.get("error", "응답을 받지 못했습니다.")), "#DC2626")
