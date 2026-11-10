# -*- coding: utf-8 -*-
"""처음 실행 준비 대화상자.

exe 를 처음 실행했을 때 한 번만 뜬다. 환경 체크리스트 16항목을 차례로 돌리며 진행 상황을 보여 주고,
바탕화면 바로가기를 만든 뒤 [프로그램 시작] 으로 넘어간다. 시니어도 읽기 쉽게 큰 글씨·한 화면 구성.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QDialog, QHBoxLayout, QLabel, QListWidget, QListWidgetItem,
    QProgressBar, QPushButton, QVBoxLayout,
)

from .. import config, envcheck, firstrun

_COLOR = {envcheck.OK: "#059669", envcheck.WARN: "#b9770e", envcheck.FAIL: "#DC2626"}


class FirstRunDialog(QDialog):
    """exec() 후 .proceed 가 True 면 프로그램을 계속 연다."""

    N_ITEMS = 16

    def __init__(self, parent=None, make_shortcut_default: bool = True) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"{config.APP_NAME} - 처음 실행 준비")
        self.setModal(True)
        self.setMinimumSize(860, 640)
        self.proceed = False
        self.result_obj = None
        self._build(make_shortcut_default)

    def _build(self, make_shortcut_default: bool) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(12)
        title = QLabel(f"{config.APP_NAME}  v{config.APP_VERSION}")
        f = QFont(title.font()); f.setPointSize(16); f.setBold(True); title.setFont(f)
        lay.addWidget(title)
        self.lbl_msg = QLabel(
            "처음 실행이라 이 PC 에서 프로그램이 제대로 돌아가는지 <b>16개 항목</b>을 자동으로 확인합니다. "
            "(10~30초, 한 번만) 인터넷 연결은 필요 없습니다.")
        self.lbl_msg.setWordWrap(True)
        self.lbl_msg.setObjectName("Banner")
        lay.addWidget(self.lbl_msg)

        self.bar = QProgressBar()
        self.bar.setRange(0, self.N_ITEMS)
        self.bar.setValue(0)
        self.bar.setTextVisible(True)
        self.bar.setFormat("%v / %m 항목")
        self.bar.setMinimumHeight(28)
        lay.addWidget(self.bar)

        self.lst = QListWidget()
        f2 = QFont(self.lst.font()); f2.setPointSize(11); self.lst.setFont(f2)
        self.lst.setAlternatingRowColors(True)
        lay.addWidget(self.lst, 1)

        self.lbl_fix = QLabel("")
        self.lbl_fix.setWordWrap(True)
        self.lbl_fix.setStyleSheet("color:#DC2626;font-size:13px;")
        lay.addWidget(self.lbl_fix)

        row = QHBoxLayout()
        self.chk_shortcut = QCheckBox("바탕화면에 바로가기 만들기 (다음부터는 바로가기만 더블클릭)")
        self.chk_shortcut.setChecked(make_shortcut_default and firstrun.target_exe() is not None)
        self.chk_shortcut.setEnabled(firstrun.target_exe() is not None)
        row.addWidget(self.chk_shortcut, 1)
        self.btn_close = QPushButton("닫기")
        self.btn_close.setObjectName("Ghost")
        self.btn_close.setMinimumHeight(46)
        self.btn_close.clicked.connect(self.reject)
        row.addWidget(self.btn_close)
        self.btn_go = QPushButton("프로그램 시작")
        self.btn_go.setObjectName("Primary")
        self.btn_go.setMinimumHeight(46)
        self.btn_go.setMinimumWidth(180)
        self.btn_go.setEnabled(False)
        self.btn_go.clicked.connect(self._go)
        row.addWidget(self.btn_go)
        lay.addLayout(row)

    # ------------------------------------------------------------------ 진행
    def start(self) -> None:
        """대화상자를 띄운 직후 호출. 항목을 하나씩 돌리며 목록을 채운다(메인 스레드, 이벤트 처리 병행)."""
        self.lst.clear()
        self.lbl_fix.setText("")
        self.btn_go.setEnabled(False)

        def progress(it):
            item = QListWidgetItem(f"[{it.status}]  {it.no:>2}. {it.name}   —   {it.detail}")
            item.setForeground(QColor(_COLOR.get(it.status, "#1b2631")))
            if it.status != envcheck.OK:
                item.setToolTip(it.fix)
                bf = item.font(); bf.setBold(True); item.setFont(bf)
            self.lst.addItem(item)
            self.lst.scrollToBottom()
            self.bar.setValue(min(self.bar.value() + 1, self.N_ITEMS))
            QApplication.processEvents()

        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            res = envcheck.run(progress=progress, include_sample=True)
        except Exception as exc:                  # noqa: BLE001  - 점검 자체가 죽어도 화면은 살아 있어야 한다
            QApplication.restoreOverrideCursor()
            from .. import logger
            logger.error("firstrun_dialog", "환경 점검 실행 오류", exc)
            self.lbl_msg.setText(f"<b>환경 점검 중 오류가 났습니다.</b> {exc}<br>"
                                 f"오류 내용은 {config.LOG_DIR} 에 기록되었습니다. 그래도 시작할 수 있습니다.")
            self.btn_go.setText("그래도 시작")
            self.btn_go.setEnabled(True)
            return
        finally:
            QApplication.restoreOverrideCursor()
        self.result_obj = res
        envcheck.save_report(res)
        self.bar.setValue(self.N_ITEMS)
        verdict = res.text().splitlines()[-1]
        if res.passed:
            self.lbl_msg.setText("<b>준비가 끝났습니다.</b> " + verdict.replace("결과 : ", "") +
                                 "<br>[프로그램 시작] 을 누르세요. 다음부터는 이 화면 없이 바로 열립니다.")
            self.btn_go.setText("프로그램 시작")
        else:
            fixes = [f"{it.no}. {it.name}: {it.fix.splitlines()[0]}" for it in res.items
                     if it.status == envcheck.FAIL and it.fix]
            self.lbl_msg.setText("<b>조치가 필요한 항목이 있습니다.</b> " + verdict.replace("결과 : ", "") +
                                 "<br>아래 조치 방법을 따른 뒤 프로그램을 다시 실행하면 다시 확인합니다. "
                                 "그래도 시작할 수는 있습니다.")
            self.lbl_fix.setText("<br>".join("→ " + x for x in fixes[:4]))
            self.btn_go.setText("그래도 시작")
        self.btn_go.setEnabled(True)
        self.btn_go.setFocus()

    def _go(self) -> None:
        res = self.result_obj
        shortcut = None
        if self.chk_shortcut.isChecked():
            shortcut = firstrun.create_desktop_shortcut()
        if res is not None and res.passed:
            firstrun.mark_done(True, shortcut, res.n_fail, res.n_warn)
        self.proceed = True
        self.accept()

    def showEvent(self, event) -> None:            # noqa: N802
        super().showEvent(event)
        if self.lst.count() == 0:
            from PySide6.QtCore import QTimer
            QTimer.singleShot(150, self.start)
