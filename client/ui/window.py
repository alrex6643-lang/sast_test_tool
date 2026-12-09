# -*- coding: utf-8 -*-
"""클라이언트 메인 창 — 1 점검하기 · 2 결과 보기 · 3 보고서·이력 · 4 서버 연결.

디자인 기준 v1(밝은 기업용 · 남색 헤더) 그대로. 기능 옆마다 도움말 ! 아이콘.
"""
from __future__ import annotations

import datetime as _dt
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QColor, QDesktopServices, QFont
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QGridLayout, QGroupBox, QHBoxLayout,
                               QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSplitter,
                               QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget)

from app import config, db, logger, netguard
from app.rules import RuleSet, load_rules, guideline_summary
from app.ui.charts import ChartPanel
from app.ui.sidenav import SideNav
from app.ui.style import full_qss, kpi_card_qss
from app.ui.tablefit import ElideLeftDelegate, fit_columns
from app.ui.worker import ScanWorker
from .. import settings as cs, sync
from .help import HELP_QSS, HelpDot, titled

SEVERITIES = ["높음", "중간", "낮음", "정보"]
_OPENABLE = {".html", ".htm", ".csv", ".pdf", ".txt", ".md", ".json", ".docx", ".pptx", ".zip"}


def _is_our_file(path: str) -> bool:
    try:
        p = Path(path).resolve()
        return p.is_file() and p.suffix.lower() in _OPENABLE and str(p).startswith(str(config.DATA_DIR.resolve()))
    except Exception as exc:                               # noqa: BLE001
        logger.quiet("client.ui.window.L39", exc)
        return False


def open_path(path: str) -> None:
    """프로그램이 만든 파일(보고서·로그·문서)이나 폴더만 기본 프로그램으로 연다(실행 파일·소스는 절대 열지 않음)."""
    try:
        p = Path(path)
        if not p.exists():
            return
        if p.is_file() and p.suffix.lower() not in _OPENABLE:
            open_source(str(p))
            return
        if sys.platform.startswith("win"):
            os.startfile(str(p))                  # noqa: S606 - 허용 확장자·폴더만
        elif sys.platform == "darwin":
            subprocess.run(["open", str(p)], check=False)
        else:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(p)))
    except Exception as exc:                      # noqa: BLE001
        logger.error("client.open_path", f"열기 실패: {path}", exc)


def open_source(path: str) -> None:
    """소스 파일은 '편집기'로만 연다(실행 위험 없음)."""
    try:
        p = Path(path)
        if not p.is_file():
            return
        if sys.platform.startswith("win"):
            try:
                os.startfile(str(p), "edit")      # noqa: S606
            except OSError:
                subprocess.Popen(["notepad.exe", str(p)])   # noqa: S603,S607
        elif sys.platform == "darwin":
            subprocess.run(["open", "-t", str(p)], check=False)
        else:
            for editor in ("gedit", "xdg-open"):
                try:
                    subprocess.Popen([editor, str(p)])
                    break
                except OSError:
                    continue
    except Exception as exc:                      # noqa: BLE001
        logger.error("client.open_source", f"소스 열기 실패: {path}", exc)


def _table(headers: List[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setAlternatingRowColors(True)
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setDefaultSectionSize(34)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setMinimumSectionSize(40)
    t.setWordWrap(False)
    t.setTextElideMode(Qt.ElideRight)
    t.setShowGrid(False)
    return t


def _kpi(title: str, color: str):
    box = QFrame()
    box.setStyleSheet(kpi_card_qss(color))
    box.setMinimumHeight(70)
    lay = QVBoxLayout(box)
    lay.setContentsMargins(14, 8, 14, 8)
    lay.setSpacing(2)
    t = QLabel(title)
    t.setStyleSheet("font-size:13px;color:#4E5D70;font-weight:700;border:none;background:transparent;")
    v = QLabel("0")
    v.setStyleSheet(f"font-size:26px;font-weight:bold;color:{color};border:none;background:transparent;")
    lay.addWidget(t)
    lay.addWidget(v)
    return box, v


def _group(title: str, key: str) -> QGroupBox:
    g = QGroupBox(title)
    g.setProperty("helpKey", key)
    return g


class ClientWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.ruleset: RuleSet = RuleSet()
        self.worker: Optional[ScanWorker] = None
        self.current_scan_id: Optional[int] = None
        self.settings = cs.load()
        self._src_cache: Dict[str, List[str]] = {}
        self.selftest_ok = False

        self.setWindowTitle(f"{config.CLIENT_NAME}  v{config.APP_VERSION}")
        self._fit_to_screen()
        self.setStyleSheet(full_qss() + HELP_QSS)
        self.setFont(QFont("Malgun Gothic", 10))

        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        header_w = QWidget()
        header_w.setObjectName("Header")
        header = QHBoxLayout(header_w)
        header.setContentsMargins(0, 0, 0, 0)
        try:
            from app.ui.ci import wordmark_pixmap_white, app_icon
            self.setWindowIcon(app_icon())
            logo = QLabel()
            logo.setPixmap(wordmark_pixmap_white(34))
            logo.setObjectName("Logo")
            header.addWidget(logo, 0, Qt.AlignVCenter)
            header.addSpacing(14)
        except Exception as exc:                        # noqa: BLE001
            logger.quiet("client.logo", exc)
        tb = QVBoxLayout()
        t = QLabel(config.CLIENT_NAME)
        t.setObjectName("Title")
        s = QLabel("소스 폴더를 고르고 버튼 한 번 — 국정원 · 국정자원 · KISA · OWASP 지침 기준 (인터넷 불필요)")
        s.setObjectName("SubTitle")
        tb.addWidget(t)
        tb.addWidget(s)
        header.addLayout(tb)
        header.addStretch(1)
        self.lbl_user = QLabel()
        self.lbl_user.setStyleSheet("color:#CFF8FF;font-size:12.5px;padding-right:10px;")
        header.addWidget(self.lbl_user)
        b = QPushButton("사용 설명서")
        b.setObjectName("TopGhost")
        b.setToolTip("매뉴얼 폴더의 쉬운 사용 설명서(PDF)를 엽니다")
        b.clicked.connect(self.open_manual)
        header.addWidget(b)
        b2 = QPushButton("저장 폴더 열기")
        b2.setObjectName("TopGhost")
        b2.clicked.connect(lambda: open_path(str(config.DATA_DIR)))
        header.addWidget(b2)
        b3 = QPushButton("🤖 AI 도우미")
        b3.setObjectName("TopGhost")
        b3.setToolTip("오른쪽에 AI 도우미 봇창을 엽니다 — 서버를 거쳐 클로드·GPT·제미나이·그록에 질문 (서버 설정에서 허용한 경우)")
        b3.clicked.connect(self.toggle_ai)
        header.addWidget(b3)

        self.tabs = SideNav(header=header_w)
        self.lbl_banner = QLabel()
        self.lbl_banner.setObjectName("Banner")
        self.lbl_banner.setWordWrap(True)
        self.lbl_banner.setMaximumHeight(74)
        self.tabs.content.insertWidget(0, self.lbl_banner)
        self.tabs.addTab(self._build_scan_tab(), "점검하기")
        self.tabs.addTab(self._build_result_tab(), "결과 보기")
        self.tabs.addTab(self._build_history_tab(), "보고서·이력")
        self.tabs.addTab(self._build_server_tab(), "서버 연결")
        root.addWidget(self.tabs, 1)
        self.setCentralWidget(central)
        from .aidock import AiDock                                   # v7.0 오른쪽 확장 봇창
        self.ai_dock = AiDock(self, lambda: self.settings)
        self.addDockWidget(Qt.RightDockWidgetArea, self.ai_dock)
        self.statusBar().showMessage("준비되었습니다.")
        self.lbl_copyright = QLabel(config.copyright_text())
        self.lbl_copyright.setStyleSheet("font-size:12px;color:#4E5D70;padding:0 14px;")
        self.statusBar().addPermanentWidget(self.lbl_copyright)

        self.reload_rules()
        self.refresh_history()
        self._refresh_user_label()
        self.run_selftest_startup()
        self._hb_timer = QTimer(self)
        self._hb_timer.timeout.connect(self._heartbeat_tick)
        self._hb_timer.start(60 * 1000)
        QTimer.singleShot(1500, self._heartbeat_tick)

    # ------------------------------------------------------------------ 공통
    def toggle_ai(self) -> None:
        """v7.0 AI 도우미 봇창 열기/닫기. 점검 중에는 안내만."""
        self.ai_dock.toggle()

    def _fit_to_screen(self) -> None:
        from PySide6.QtGui import QGuiApplication
        want_w, want_h = 1280, 860
        scr = QGuiApplication.primaryScreen()
        if scr is None:
            self.resize(want_w, want_h)
            return
        avail = scr.availableGeometry()
        w, h = min(want_w, avail.width() - 24), min(want_h, avail.height() - 48)
        self.resize(w, h)
        self.move(avail.x() + (avail.width() - w) // 2, avail.y() + (avail.height() - h) // 2)
        self._start_maximized = avail.height() < want_h + 48 or avail.width() < want_w + 24

    def showEvent(self, event) -> None:            # noqa: N802
        super().showEvent(event)
        if getattr(self, "_start_maximized", False) and not self.isMaximized():
            self._start_maximized = False
            self.showMaximized()

    def _set(self, table: QTableWidget, row: int, col: int, text, color: str = "", align_right: bool = False) -> None:
        item = QTableWidgetItem(str(text))
        if color:
            item.setForeground(QColor(color))
            f = item.font()
            f.setBold(True)
            item.setFont(f)
        if align_right:
            item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
        if len(str(text)) > 12:
            item.setToolTip(str(text))
        table.setItem(row, col, item)

    def _refresh_user_label(self) -> None:
        s = self.settings
        who = s.user_name or os.environ.get("USERNAME") or os.environ.get("USER") or ""
        srv = f"서버 {s.server_name or s.server_url}" if s.registered else "서버 미연결(혼자 사용)"
        self.lbl_user.setText(f"사용자 {who}{(' · ' + s.dept) if s.dept else ''}  ·  {srv}")

    # ------------------------------------------------------------------ 1 점검하기
    def _build_scan_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(10)

        g = QGroupBox()
        gl = QVBoxLayout(g)
        gl.addWidget(titled("1단계 · 점검할 소스 폴더를 선택하세요", "target"))
        row = QHBoxLayout()
        self.ed_target = QLineEdit()
        self.ed_target.setPlaceholderText("예) C:\\project\\myapp  — [폴더 찾기] 를 누르거나 경로를 직접 입력")
        row.addWidget(self.ed_target, 1)
        self.cb_recent = QComboBox()
        self.cb_recent.setMinimumWidth(180)
        self.cb_recent.setToolTip("최근에 점검한 폴더")
        self.cb_recent.currentIndexChanged.connect(self._pick_recent)
        row.addWidget(self.cb_recent)
        b = QPushButton("폴더 찾기")
        b.clicked.connect(self.choose_folder)
        row.addWidget(b)
        gl.addLayout(row)
        lay.addWidget(g)

        g2 = QGroupBox()
        g2l = QGridLayout(g2)
        g2l.addWidget(titled("2단계 · 점검 옵션", "options"), 0, 0, 1, 2)
        self.chk_auto_pdf = QCheckBox("점검이 끝나면 PDF 상세 조치 보고서를 자동으로 만듭니다")
        self.chk_auto_pdf.setChecked(self.settings.auto_pdf)
        g2l.addWidget(self.chk_auto_pdf, 1, 0)
        self.chk_upload = QCheckBox("점검이 끝나면 결과를 서버로 자동 업로드합니다 (서버에 등록된 경우)")
        self.chk_upload.setChecked(self.settings.auto_upload)
        g2l.addWidget(self.chk_upload, 1, 1)
        self.chk_open_report = QCheckBox("점검이 끝나면 PDF 보고서를 바로 엽니다")
        self.chk_open_report.setChecked(self.settings.open_report)
        g2l.addWidget(self.chk_open_report, 2, 0)
        self.chk_goto = QCheckBox("점검이 끝나면 [2 결과 보기] 화면으로 이동합니다")
        self.chk_goto.setChecked(self.settings.goto_results)
        g2l.addWidget(self.chk_goto, 2, 1)
        self.lbl_rule_info = QLabel()
        self.lbl_rule_info.setWordWrap(True)
        self.lbl_rule_info.setStyleSheet("color:#4E5D70;")
        g2l.addWidget(self.lbl_rule_info, 3, 0, 1, 2)
        lay.addWidget(g2)

        g3 = QGroupBox()
        g3.setMinimumHeight(140)
        g3l = QVBoxLayout(g3)
        g3l.addWidget(titled("3단계 · 점검 실행", "start"))
        row = QHBoxLayout()
        row.setSpacing(12)
        self.btn_scan = QPushButton("취약점 점검 시작")
        self.btn_scan.setObjectName("Primary")
        self.btn_scan.setMinimumHeight(54)
        self.btn_scan.clicked.connect(self.start_scan)
        row.addWidget(self.btn_scan, 2)
        self.btn_stop = QPushButton("점검 중지")
        self.btn_stop.setObjectName("Danger")
        self.btn_stop.setMinimumHeight(54)
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_scan)
        row.addWidget(self.btn_stop, 1)
        g3l.addLayout(row)
        self.progress = QProgressBar()
        self.progress.setMinimumHeight(30)
        self.progress.setValue(0)
        self.progress.setFormat("대기 중")
        g3l.addWidget(self.progress)
        self.lbl_progress = QLabel(" ")
        self.lbl_progress.setStyleSheet("font-size:13px;color:#4E5D70;")
        g3l.addWidget(self.lbl_progress)
        lay.addWidget(g3)

        g4 = QGroupBox()
        g4l = QVBoxLayout(g4)
        g4l.addWidget(titled("진행 상황", "progress"))
        self.txt_log = QPlainTextEdit()
        self.txt_log.setReadOnly(True)
        g4l.addWidget(self.txt_log)
        lay.addWidget(g4, 1)

        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setWidget(w)
        self._refresh_recent()
        return area

    def _refresh_recent(self) -> None:
        self.cb_recent.blockSignals(True)
        self.cb_recent.clear()
        self.cb_recent.addItem("최근 폴더…", "")
        for p in self.settings.recent_targets[:10]:
            self.cb_recent.addItem(p, p)
        self.cb_recent.blockSignals(False)

    def _pick_recent(self, _i: int) -> None:
        p = self.cb_recent.currentData()
        if p:
            self.ed_target.setText(p)

    def choose_folder(self) -> None:
        start = self.ed_target.text().strip() or str(Path.home())
        path = QFileDialog.getExistingDirectory(self, "점검할 소스 폴더를 선택하세요", start)
        if path:
            self.ed_target.setText(path)

    def start_scan(self) -> None:
        target = self.ed_target.text().strip()
        if not target:
            QMessageBox.warning(self, "확인", "점검할 소스 폴더를 먼저 선택해 주세요.")
            return
        if not Path(target).exists():
            QMessageBox.warning(self, "확인", f"경로를 찾을 수 없습니다.\n\n{target}")
            return
        if self.ruleset.rule_count == 0:
            QMessageBox.critical(self, "오류", "점검 지표가 없습니다. [4 서버 연결 → 지표 동기화] 로 받거나 rules 폴더를 확인하세요.")
            return
        from app import profiles
        eff = profiles.apply(self.ruleset, None)
        if eff.rule_count == 0:
            eff = self.ruleset
        self.txt_log.clear()
        self.progress.setValue(0)
        self.progress.setFormat("준비 중...")
        self.btn_scan.setEnabled(False)
        self.btn_stop.setEnabled(True)
        if self.settings.registered and not netguard.is_active():
            sync.notify(self.settings, "scan_start", target, wait=True)      # v6.6: 서버 관리자 화면에 '점검 시작' 알림(차단 전에 전송)
        self.worker = ScanWorker(target, eff, self)
        self.worker.progressed.connect(self.on_progress)
        self.worker.logged.connect(self.on_log)
        self.worker.failed.connect(self.on_failed)
        self.worker.finished_ok.connect(self.on_finished)
        self.worker.start()
        if target in self.settings.recent_targets:
            self.settings.recent_targets.remove(target)
        self.settings.recent_targets.insert(0, target)
        self.settings.recent_targets = self.settings.recent_targets[:10]
        self._save_options()
        self._refresh_recent()

    def _save_options(self) -> None:
        self.settings.auto_pdf = self.chk_auto_pdf.isChecked()
        self.settings.auto_upload = self.chk_upload.isChecked()
        self.settings.open_report = self.chk_open_report.isChecked()
        self.settings.goto_results = self.chk_goto.isChecked()
        cs.save(self.settings)

    def stop_scan(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.on_log("중지를 요청했습니다. 현재 파일 처리 후 종료합니다.")
            self.btn_stop.setEnabled(False)

    def on_progress(self, cur: int, total: int, path: str) -> None:
        if total:
            self.progress.setMaximum(total)
            self.progress.setValue(cur)
            self.progress.setFormat("%v / %m 파일 (%p%)")
        self.lbl_progress.setText(f"점검 중 : {Path(path).name}")

    def on_log(self, msg: str) -> None:
        self.txt_log.appendPlainText(f"[{_dt.datetime.now():%H:%M:%S}] {msg}")

    def on_failed(self, msg: str) -> None:
        if self.settings.registered:
            sync.notify(self.settings, "scan_fail", self.ed_target.text().strip() if hasattr(self, "ed_target") else "")
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress.setFormat("실패")
        self.on_log("[실패] " + msg)
        QMessageBox.critical(self, "점검 실패", f"점검 중 오류가 발생했습니다.\n\n{msg}\n\n오류 내용은 data\\logs 폴더에 기록되었습니다.")

    def on_finished(self, scan_id: int, info: dict) -> None:
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress.setFormat("완료")
        self.current_scan_id = scan_id
        self._src_cache.clear()
        self._refresh_folder_combo()
        self.refresh_results()
        pdf_path = ""
        if self.chk_auto_pdf.isChecked():
            pdf_path = self._auto_pdf(scan_id)
        up_line = ""
        if self.chk_upload.isChecked() and self.settings.registered:
            up_line = "\n\n" + self._upload(scan_id, quiet=True)
        elif self.settings.registered:
            sync.notify(self.settings, "scan_done", str(info.get("target_path", "")), int(info.get("total_findings") or 0))
        self.refresh_history()
        if self.chk_goto.isChecked():
            self.tabs.setCurrentIndex(1)
        if self.chk_open_report.isChecked() and pdf_path and _is_our_file(pdf_path):
            open_path(pdf_path)
        QMessageBox.information(self, "점검 완료",
                                f"점검이 완료되었습니다. (점검번호 {scan_id})\n\n총 {info.get('total_findings', 0)}건 발견\n"
                                f" · 높음 {info.get('높음', 0)}건 · 중간 {info.get('중간', 0)}건 · 낮음 {info.get('낮음', 0)}건 · 정보 {info.get('정보', 0)}건\n"
                                f" · 확정 {info.get('확정', 0)}건 / 검토 {info.get('검토', 0)}건"
                                + (f"\n\nPDF 보고서\n{pdf_path}" if pdf_path else "") + up_line)

    def _auto_pdf(self, scan_id: int) -> str:
        from app import pdf_report
        try:
            self.statusBar().showMessage("PDF 상세 조치 보고서를 만드는 중…")
            QApplication.processEvents()
            out = pdf_report.render(scan_id, None, self.ruleset, progress=lambda m: (self.statusBar().showMessage(m), QApplication.processEvents()))
            self.on_log(f"PDF 상세 조치 보고서 저장: {out}")
            self.statusBar().showMessage(f"PDF 저장: {out}")
            return str(out)
        except Exception as exc:                        # noqa: BLE001
            logger.error("client.auto_pdf", "PDF 자동 생성 실패", exc)
            self.on_log(f"[안내] PDF 자동 생성 실패: {exc} — [3 보고서·이력] 에서 [PDF 만들기] 로 다시 만들 수 있습니다")
            return ""

    # ------------------------------------------------------------------ 2 결과 보기
    def _build_result_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(10)
        self.lbl_result_head = QLabel("점검 결과가 없습니다. [1 점검하기] 에서 점검을 실행하세요.")
        self.lbl_result_head.setObjectName("Banner")
        self.lbl_result_head.setWordWrap(True)
        lay.addWidget(self.lbl_result_head)

        kp = QHBoxLayout()
        self.kpi = {}
        for name, color in (("합계", "#0B6FD1"), ("높음", "#DC2626"), ("중간", "#F59E0B"), ("낮음", "#2563EB"), ("정보", "#4E5D70"), ("확정", "#059669"), ("검토", "#9CA3AF")):
            box, v = _kpi(name, color)
            kp.addWidget(box)
            self.kpi[name] = v
        lay.addLayout(kp)

        bar = QHBoxLayout()
        bar.addWidget(HelpDot("filters"))
        bar.addWidget(QLabel("위험도"))
        self.cb_sev = QComboBox()
        self.cb_sev.addItems(["전체"] + SEVERITIES)
        self.cb_sev.currentIndexChanged.connect(self.refresh_results)
        bar.addWidget(self.cb_sev)
        bar.addWidget(QLabel("신뢰도"))
        self.cb_conf = QComboBox()
        self.cb_conf.addItems(["전체", "확정", "검토"])
        self.cb_conf.currentIndexChanged.connect(self.refresh_results)
        bar.addWidget(self.cb_conf)
        bar.addWidget(QLabel("영역"))
        self.cb_cat = QComboBox()
        self.cb_cat.addItem("전체", "")
        self.cb_cat.setMinimumWidth(200)
        self.cb_cat.currentIndexChanged.connect(self.refresh_results)
        bar.addWidget(self.cb_cat)
        bar.addWidget(QLabel("폴더"))
        self.cb_folder = QComboBox()
        self.cb_folder.addItem("전체", "")
        self.cb_folder.setMinimumWidth(160)
        self.cb_folder.currentIndexChanged.connect(self.refresh_results)
        bar.addWidget(self.cb_folder)
        self.ed_find = QLineEdit()
        self.ed_find.setPlaceholderText("항목명 · 파일명 · 코드 내용으로 검색")
        self.ed_find.returnPressed.connect(self.refresh_results)
        bar.addWidget(self.ed_find, 1)
        b = QPushButton("조회")
        b.clicked.connect(self.refresh_results)
        bar.addWidget(b)
        self.btn_pdf = QPushButton("PDF 보고서")
        self.btn_pdf.setObjectName("Ghost")
        self.btn_pdf.clicked.connect(lambda: self.make_or_open_pdf(self.current_scan_id))
        bar.addWidget(self.btn_pdf)
        bar.addWidget(HelpDot("pdf"))
        self.btn_html = QPushButton("HTML·CSV")
        self.btn_html.setObjectName("Ghost")
        self.btn_html.setToolTip("이 점검의 HTML 리포트를 브라우저로 엽니다(같은 폴더에 CSV 도 있습니다)")
        self.btn_html.clicked.connect(self.open_html_report)
        bar.addWidget(self.btn_html)
        self.btn_chart = QPushButton("그래프 숨김")
        self.btn_chart.setObjectName("Ghost")
        self.btn_chart.setCheckable(True)
        self.btn_chart.setChecked(True)
        self.btn_chart.toggled.connect(self._toggle_chart)
        bar.addWidget(self.btn_chart)
        bar.addWidget(HelpDot("chart"))
        lay.addLayout(bar)

        split = QSplitter(Qt.Vertical)
        self.tbl_result = _table(["위험도", "신뢰도", "영역", "점검 항목", "파일", "행", "발견된 코드"])
        fit_columns(self.tbl_result, [64, 58, 110, "*3", "*4", 50, "*4"])
        self.tbl_result.setItemDelegateForColumn(4, ElideLeftDelegate(self.tbl_result))
        self.tbl_result.itemSelectionChanged.connect(self.show_finding_detail)
        split.addWidget(self.tbl_result)
        bottom = QSplitter(Qt.Horizontal)
        dbox = QWidget()
        dl = QVBoxLayout(dbox)
        dl.setContentsMargins(0, 0, 0, 0)
        dl.setSpacing(4)
        dl.addWidget(titled("항목 상세 — 왜 위험한가 · 어떻게 고치나", "detail", 13))
        self.txt_detail = QTextEdit()
        self.txt_detail.setReadOnly(True)
        self.txt_detail.setHtml("<p style='color:#9CA3AF'>목록에서 항목을 선택하면 상세 내용과 조치 방안이 표시됩니다.</p>")
        dl.addWidget(self.txt_detail, 1)
        bottom.addWidget(dbox)
        src_box = QWidget()
        sl = QVBoxLayout(src_box)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(4)
        self.lbl_src = QLabel("점검에 걸린 소스코드 (앞뒤 문맥)")
        self.lbl_src.setStyleSheet("font-size:13px;font-weight:bold;color:#0B1E3A;")
        sl.addWidget(self.lbl_src)
        self.txt_src = QPlainTextEdit()
        self.txt_src.setReadOnly(True)
        self.txt_src.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.txt_src.setStyleSheet("font-family:Consolas,'D2Coding',monospace;font-size:13px;")
        sl.addWidget(self.txt_src, 1)
        r2 = QHBoxLayout()
        bo = QPushButton("파일 열기(편집기)")
        bo.setObjectName("Ghost")
        bo.clicked.connect(self.open_selected_source)
        r2.addWidget(bo)
        r2.addStretch(1)
        sl.addLayout(r2)
        bottom.addWidget(src_box)
        self.chart = ChartPanel()
        self.chart.setMinimumWidth(320)
        self.chart.picked.connect(self._chart_picked)
        bottom.addWidget(self.chart)
        bottom.setSizes([400, 400, 340])
        split.addWidget(bottom)
        split.setSizes([400, 360])
        lay.addWidget(split, 1)
        return w

    def _toggle_chart(self, on: bool) -> None:
        self.chart.setVisible(on)
        self.btn_chart.setText("그래프 숨김" if on else "그래프 보기")

    def _chart_picked(self, kind: str, key: str) -> None:
        if key.startswith("기타 ("):
            return
        for w in (self.cb_sev, self.cb_conf, self.cb_cat, self.cb_folder):
            w.blockSignals(True)
        try:
            if kind == "severity":
                self.cb_sev.setCurrentText(key)
            elif kind == "confidence":
                self.cb_conf.setCurrentText(key)
            elif kind == "category":
                i = self.cb_cat.findData(key)
                if i >= 0:
                    self.cb_cat.setCurrentIndex(i)
            elif kind == "folder":
                i = self.cb_folder.findData(key)
                if i < 0:
                    self.cb_folder.addItem(key, key)
                    i = self.cb_folder.count() - 1
                self.cb_folder.setCurrentIndex(i)
            elif kind == "cell":
                cat, folder = key.split("\t", 1)
                i = self.cb_cat.findData(cat)
                if i >= 0:
                    self.cb_cat.setCurrentIndex(i)
                if not folder.startswith("기타 ("):
                    j = self.cb_folder.findData(folder)
                    if j < 0:
                        self.cb_folder.addItem(folder, folder)
                        j = self.cb_folder.count() - 1
                    self.cb_folder.setCurrentIndex(j)
        finally:
            for w in (self.cb_sev, self.cb_conf, self.cb_cat, self.cb_folder):
                w.blockSignals(False)
        self.refresh_results()

    def _refresh_folder_combo(self) -> None:
        if self.current_scan_id is None:
            return
        try:
            folders = db.get_folders(self.current_scan_id)
        except Exception as exc:                          # noqa: BLE001
            logger.quiet("client.ui.window.L606", exc)
            folders = []
        self.cb_folder.blockSignals(True)
        self.cb_folder.clear()
        self.cb_folder.addItem("전체", "")
        for f in folders:
            self.cb_folder.addItem(f, f)
        self.cb_folder.blockSignals(False)

    def refresh_results(self) -> None:
        if self.current_scan_id is None:
            return
        sev = self.cb_sev.currentText()
        sev = "" if sev == "전체" else sev
        conf = self.cb_conf.currentText()
        conf = "" if conf == "전체" else conf
        cat = self.cb_cat.currentData() or ""
        folder = self.cb_folder.currentData() or ""
        kw = self.ed_find.text().strip()
        try:
            rows = db.get_findings(self.current_scan_id, sev, cat, kw, conf, folder)
            scan = db.get_scan(self.current_scan_id)
        except Exception as exc:                  # noqa: BLE001
            logger.error("client.refresh_results", "결과 조회 실패", exc)
            QMessageBox.critical(self, "오류", f"결과를 불러오지 못했습니다.\n{exc}")
            return
        if scan:
            keys = scan.keys()
            self.lbl_result_head.setText(
                f"점검번호 <b>{scan['id']}</b> · {scan['started_at']} · 상태 {scan['status']} · 대상 {scan['target_path']}<br>"
                f"전체 <b>{scan['total_findings']}</b>건 중 <b>{len(rows)}</b>건 표시 · 지표 v{scan['ruleset_version']} ({scan['ruleset_updated']})"
                + (f" · 프로필 {scan['profile']}" if "profile" in keys and scan["profile"] else ""))
            for name, col in (("합계", "total_findings"), ("높음", "cnt_high"), ("중간", "cnt_medium"), ("낮음", "cnt_low"), ("정보", "cnt_info"), ("확정", "cnt_confirmed"), ("검토", "cnt_review")):
                self.kpi[name].setText(f"{scan[col] or 0:,}")
        t = self.tbl_result
        t.setUpdatesEnabled(False)
        t.blockSignals(True)
        try:
            t.setRowCount(0)
            t.setRowCount(len(rows))
            for r, row in enumerate(rows):
                self._set(t, r, 0, row["severity"], config.SEVERITY_COLOR.get(row["severity"], ""))
                confv = row["confidence"] if "confidence" in row.keys() else "검토"
                self._set(t, r, 1, confv, "#059669" if confv == "확정" else "#9CA3AF")
                self._set(t, r, 2, row["category_name"] or "")
                self._set(t, r, 3, row["rule_name"])
                relp = row["rel_path"] or ""
                self._set(t, r, 4, relp)
                t.item(r, 4).setToolTip(relp)
                self._set(t, r, 5, row["line_no"], align_right=True)
                self._set(t, r, 6, (row["snippet"] or "").strip())
                t.item(r, 0).setData(Qt.UserRole, dict(row))
        finally:
            t.blockSignals(False)
            t.setUpdatesEnabled(True)
        self.statusBar().showMessage(f"{len(rows)}건을 표시했습니다.")
        try:
            self.chart.set_rows(rows)
        except Exception as exc:                  # noqa: BLE001
            logger.error("client.refresh_results", "그래프 집계 실패", exc)

    def _source_lines(self, path: str) -> Optional[List[str]]:
        if path in self._src_cache:
            return self._src_cache[path]
        try:
            from app.scanner import _read_lines
            lines = _read_lines(Path(path))
        except Exception as exc:                   # noqa: BLE001
            logger.warn("client._source_lines", f"소스 읽기 실패: {path} ({exc})")
            lines = None
        if len(self._src_cache) >= 40:
            self._src_cache.pop(next(iter(self._src_cache)))
        self._src_cache[path] = lines
        return lines

    def show_source_context(self, data: dict, around: int = 12) -> None:
        path = data.get("file_path") or ""
        ln = int(data.get("line_no") or 0)
        lines = self._source_lines(path) if path else None
        if not lines:
            self.lbl_src.setText("점검에 걸린 소스코드 — 파일을 읽을 수 없습니다 (이동/삭제되었거나 권한 없음)")
            self.txt_src.setPlainText(data.get("snippet") or "")
            return
        lo, hi = max(1, ln - around), min(len(lines), ln + around)
        width = len(str(hi))
        out = [f"{'▶' if i == ln else ' '}{i:>{width}} │ {lines[i - 1]}" for i in range(lo, hi + 1)]
        self.lbl_src.setText(f"점검에 걸린 소스코드 — {data.get('rel_path', '')}  ({ln}행, 앞뒤 {around}줄)")
        self.txt_src.setPlainText("\n".join(out))
        cursor = self.txt_src.textCursor()
        cursor.movePosition(cursor.MoveOperation.Start)
        for _ in range(ln - lo):
            cursor.movePosition(cursor.MoveOperation.Down)
        self.txt_src.setTextCursor(cursor)
        self.txt_src.centerCursor()

    def open_selected_source(self) -> None:
        items = self.tbl_result.selectedItems()
        if not items:
            return
        data = self.tbl_result.item(items[0].row(), 0).data(Qt.UserRole)
        if data and data.get("file_path"):
            open_source(data["file_path"])

    def show_finding_detail(self) -> None:
        items = self.tbl_result.selectedItems()
        if not items:
            return
        data = self.tbl_result.item(items[0].row(), 0).data(Qt.UserRole)
        if not data:
            return
        import html as _h
        e = _h.escape
        color = config.SEVERITY_COLOR.get(data["severity"], "#4E5D70")
        conf_note = "패턴 자체가 결정적이거나 외부 입력이 닿은 것을 확인했습니다" if (data.get("confidence") or "") == "확정" else "문맥 확인이 필요한 항목입니다"
        self.txt_detail.setHtml(f"""<div style="font-size:13px;line-height:1.6">
<table cellpadding="4"><tr><td style="background:{color};color:#fff;font-weight:bold;font-size:15px">&nbsp;{e(data['severity'])}&nbsp;</td>
<td style="font-size:15px;font-weight:bold">&nbsp;{e(data['rule_name'])}</td></tr></table>
<table cellpadding="5" style="font-size:13px">
<tr><td><b>규칙</b></td><td>{e(data['rule_id'])}</td><td><b>영역</b></td><td>{e(data.get('category_name') or '')}</td></tr>
<tr><td><b>신뢰도</b></td><td colspan="3">{e(data.get('confidence') or '검토')} <span style="color:#9CA3AF">— {conf_note}</span></td></tr>
<tr><td><b>CWE</b></td><td>{e(data.get('cwe') or '')}</td><td><b>OWASP</b></td><td>{e(data.get('owasp') or '')}</td></tr>
<tr><td><b>근거 지침</b></td><td colspan="3">{e(data.get('guidelines') or '')}</td></tr>
<tr><td><b>위치</b></td><td colspan="3">{e(data.get('rel_path') or '')} : {e(str(data.get('line_no') or ''))} 행</td></tr></table>
<p><b>발견된 코드</b></p><pre style="background:#f4f6f7;border:1px solid #EEF1F6;padding:8px;border-radius:6px;white-space:pre-wrap">{e(data.get('snippet') or '')}</pre>
<p><b>왜 위험한가</b><br>{e(data.get('description') or '')}</p>
<p><b>어떻게 고치나</b><br><span style="color:#059669">{e(data.get('remediation') or '')}</span></p></div>""")
        self.show_source_context(data)

    # ------------------------------------------------------------------ 3 보고서·이력
    def _build_history_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(10)
        lay.addWidget(titled("점검 이력 · PDF 보고서", "history"))
        bar = QHBoxLayout()
        self.ed_hist = QLineEdit()
        self.ed_hist.setPlaceholderText("점검 일자 또는 대상 경로로 검색 (예: 2026-09)")
        self.ed_hist.returnPressed.connect(self.refresh_history)
        bar.addWidget(self.ed_hist, 1)
        b = QPushButton("검색")
        b.clicked.connect(self.refresh_history)
        bar.addWidget(b)
        b1 = QPushButton("결과 보기")
        b1.setObjectName("Ghost")
        b1.clicked.connect(self.load_history_result)
        bar.addWidget(b1)
        b2 = QPushButton("PDF 보고서 열기/만들기")
        b2.setObjectName("Primary")
        b2.clicked.connect(lambda: self.make_or_open_pdf(self._selected_scan_id()))
        bar.addWidget(b2)
        bar.addWidget(HelpDot("pdf"))
        b3 = QPushButton("서버로 업로드")
        b3.setObjectName("Ghost")
        b3.clicked.connect(lambda: self._upload(self._selected_scan_id()))
        bar.addWidget(b3)
        bar.addWidget(HelpDot("upload"))
        b4 = QPushButton("보고서 폴더 열기")
        b4.setObjectName("Ghost")
        b4.clicked.connect(lambda: open_path(str(config.REPORT_DIR)))
        bar.addWidget(b4)
        b6 = QPushButton("오류 로그 보기")
        b6.setObjectName("Ghost")
        b6.clicked.connect(self.show_error_log)
        bar.addWidget(b6)
        bar.addWidget(HelpDot("errors"))
        b5 = QPushButton("이력 삭제")
        b5.setObjectName("Danger")
        b5.clicked.connect(self.delete_history)
        bar.addWidget(b5)
        lay.addLayout(bar)
        self.tbl_hist = _table(["번호", "점검일자", "시각", "상태", "대상 경로", "파일", "합계", "높음", "중간", "낮음", "확정", "소요(초)", "지표", "업로드", "PDF 보고서"])
        fit_columns(self.tbl_hist, [52, 96, 76, 54, "*3", 56, 56, 52, 52, 52, 52, 66, 100, 80, 122])
        self.tbl_hist.setItemDelegateForColumn(4, ElideLeftDelegate(self.tbl_hist))
        self.tbl_hist.doubleClicked.connect(self.load_history_result)
        self.tbl_hist.verticalHeader().setDefaultSectionSize(36)
        lay.addWidget(self.tbl_hist, 1)
        hint = QLabel("행 오른쪽 끝의 [보고서 열기] 를 누르면 그 점검의 PDF 상세 조치 보고서가 열립니다(왼쪽 목차가 먼저 펼쳐집니다). PDF 가 없는 점검은 [PDF 만들기] 로 바로 만듭니다.")
        hint.setObjectName("Hint")
        hint.setWordWrap(True)
        lay.addWidget(hint)
        return w

    def open_html_report(self) -> None:
        """이 점검의 HTML 리포트(같은 폴더에 CSV·DOCX)를 브라우저로 연다 — v5 [리포트 열기] 복원."""
        sid = self.current_scan_id
        row = db.get_scan(int(sid)) if sid else None
        p = (row["report_path"] if row and "report_path" in row.keys() else "") or ""
        if p and Path(p).is_file() and _is_our_file(p):
            open_path(p)
        else:
            QMessageBox.information(self, "HTML 리포트", "이 점검의 HTML 리포트 파일이 없습니다. (점검이 끝나면 data\\reports\\ 에 HTML·CSV 가 자동 저장됩니다)")

    def show_error_log(self) -> None:
        """오류 이력(DB 최근 100건 + 오늘 로그 파일)을 창으로 보여 준다 — 지침 6항(오류 이력 TXT 저장 · 화면 확인)."""
        from PySide6.QtWidgets import QDialog, QDialogButtonBox, QPlainTextEdit
        lines = []
        try:
            for r in db.get_errors(None, 100):
                lines.append(f"[{r['occurred_at']}] [{r['level']}] [{r['source'] or ''}] {(r['message'] or '')[:300]}")
        except Exception as exc:                        # noqa: BLE001
            lines.append(f"(오류 이력을 읽지 못했습니다: {exc})")
        logs = sorted(Path(config.LOG_DIR).glob("*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
        tail = ""
        if logs:
            try:
                tail = "\n".join(logs[0].read_text(encoding="utf-8", errors="replace").splitlines()[-200:])
            except Exception as exc:                    # noqa: BLE001
                tail = f"(로그 파일을 읽지 못했습니다: {exc})"
        dlg = QDialog(self)
        dlg.setWindowTitle("오류 로그")
        dlg.resize(900, 620)
        lay = QVBoxLayout(dlg)
        lay.addWidget(QLabel(f"오류 이력(DB) 최근 {len(lines)}건 · 로그 파일 폴더: {config.LOG_DIR}"))
        ed = QPlainTextEdit()
        ed.setReadOnly(True)
        ed.setPlainText(("\n".join(lines) if lines else "오류 이력이 없습니다.") + ("\n\n----- 최근 로그 파일 (" + logs[0].name + ") -----\n" + tail if logs else ""))
        lay.addWidget(ed, 1)
        bb = QDialogButtonBox()
        b_open = bb.addButton("로그 폴더 열기", QDialogButtonBox.ActionRole)
        b_open.clicked.connect(lambda: open_path(str(config.LOG_DIR)))
        b_rules = bb.addButton("지표 폴더 열기", QDialogButtonBox.ActionRole)
        b_rules.clicked.connect(lambda: open_path(str(config.RULES_DIR)))
        bb.addButton(QDialogButtonBox.Close).clicked.connect(dlg.close)
        lay.addWidget(bb)
        dlg.exec()

    def refresh_history(self) -> None:
        from app import pdf_report
        try:
            rows = db.list_scans(500, self.ed_hist.text().strip())
        except Exception as exc:                  # noqa: BLE001
            logger.error("client.refresh_history", "이력 조회 실패", exc)
            return
        t = self.tbl_hist
        t.setRowCount(0)
        for row in rows:
            r = t.rowCount()
            t.insertRow(r)
            keys = row.keys()
            started = row["started_at"] or ""
            self._set(t, r, 0, row["id"], align_right=True)
            self._set(t, r, 1, row["scan_date"])
            self._set(t, r, 2, started[11:19] if len(started) >= 19 else started)
            self._set(t, r, 3, row["status"], "#059669" if row["status"] == "완료" else "#F59E0B")
            self._set(t, r, 4, row["target_path"])
            self._set(t, r, 5, row["files_scanned"], align_right=True)
            self._set(t, r, 6, row["total_findings"], align_right=True)
            self._set(t, r, 7, row["cnt_high"], "#DC2626", True)
            self._set(t, r, 8, row["cnt_medium"], "#F59E0B", True)
            self._set(t, r, 9, row["cnt_low"], "#2563EB", True)
            self._set(t, r, 10, row["cnt_confirmed"] if "cnt_confirmed" in keys else 0, "#059669", True)
            self._set(t, r, 11, row["duration_sec"], align_right=True)
            self._set(t, r, 12, row["ruleset_version"] or "")
            up = sync.uploaded_info(row)
            self._set(t, r, 13, f"서버 #{up['server_scan_id']}" if up else "", "#2563EB" if up else "")
            pdf = pdf_report.find_existing(dict(row))
            b = QPushButton("보고서 열기" if pdf else "PDF 만들기")
            b.setObjectName("RowOpen" if pdf else "RowMake")
            b.setCursor(Qt.PointingHandCursor)
            sid = int(row["id"])
            if pdf:
                b.setToolTip(str(pdf))
                b.clicked.connect(lambda _=False, p=str(pdf): open_path(p) if _is_our_file(p) else self.refresh_history())
            else:
                b.clicked.connect(lambda _=False, s=sid: self.make_or_open_pdf(s))
            t.setCellWidget(r, 14, b)
            t.item(r, 0).setData(Qt.UserRole, sid)

    def _selected_scan_id(self) -> Optional[int]:
        items = self.tbl_hist.selectedItems()
        if not items:
            QMessageBox.information(self, "안내", "이력에서 점검을 먼저 선택하세요.")
            return None
        return int(self.tbl_hist.item(items[0].row(), 0).data(Qt.UserRole))

    def load_history_result(self) -> None:
        sid = self._selected_scan_id()
        if sid is None:
            return
        self.current_scan_id = sid
        self._src_cache.clear()
        self._refresh_folder_combo()
        self.refresh_results()
        self.tabs.setCurrentIndex(1)

    def make_or_open_pdf(self, scan_id: Optional[int]) -> None:
        if scan_id is None:
            QMessageBox.information(self, "안내", "먼저 점검을 실행하거나 이력에서 점검을 선택하세요.")
            return
        from app import pdf_report
        scan = db.get_scan(scan_id)
        if scan is None:
            return
        p = pdf_report.find_existing(dict(scan))
        if p and _is_our_file(str(p)):
            open_path(str(p))
            return
        out = self._auto_pdf(scan_id)
        self.refresh_history()
        if out and _is_our_file(out):
            open_path(out)

    def delete_history(self) -> None:
        sid = self._selected_scan_id()
        if sid is None:
            return
        if QMessageBox.question(self, "확인", f"점검번호 {sid} 이력과 결과를 삭제하시겠습니까?") != QMessageBox.StandardButton.Yes:
            return
        db.delete_scan(sid)
        if self.current_scan_id == sid:
            self.current_scan_id = None
        self.refresh_history()

    # ------------------------------------------------------------------ 4 서버 연결
    def _build_server_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(12)
        s = self.settings

        g1 = QGroupBox()
        l1 = QGridLayout(g1)
        l1.setVerticalSpacing(10)
        l1.setHorizontalSpacing(10)
        l1.addWidget(titled("사용자 정보 — 누가 점검했는지 남깁니다", "user"), 0, 0, 1, 4)
        l1.addWidget(QLabel("사용자 이름"), 1, 0)
        self.ed_user = QLineEdit(s.user_name)
        self.ed_user.setPlaceholderText("예) 홍길동")
        l1.addWidget(self.ed_user, 1, 1)
        l1.addWidget(QLabel("부서"), 1, 2)
        self.ed_dept = QLineEdit(s.dept)
        self.ed_dept.setPlaceholderText("예) 공공2본부")
        l1.addWidget(self.ed_dept, 1, 3)
        b = QPushButton("사용자 정보 저장")
        b.setObjectName("Ghost")
        b.clicked.connect(self._save_user)
        l1.addWidget(b, 2, 3)
        lay.addWidget(g1)

        g2 = QGroupBox()
        l2 = QGridLayout(g2)
        l2.setVerticalSpacing(10)
        l2.setHorizontalSpacing(10)
        l2.addWidget(titled("서버 등록 — 서버 관리자에게 받은 주소와 등록 키", "server"), 0, 0, 1, 4)
        l2.addWidget(QLabel("서버 주소"), 1, 0)
        self.ed_server = QLineEdit(s.server_url)
        self.ed_server.setPlaceholderText("예) http://192.168.0.10:8443")
        l2.addWidget(self.ed_server, 1, 1)
        bt = QPushButton("서버 확인")
        bt.setObjectName("Ghost")
        bt.clicked.connect(self._ping)
        l2.addWidget(bt, 1, 2)
        l2.addWidget(QLabel("등록 키"), 2, 0)
        self.ed_key = QLineEdit()
        self.ed_key.setPlaceholderText("예) SK-XXXXXXXX-XXXXXXXX  (등록 뒤에는 필요 없습니다)")
        l2.addWidget(self.ed_key, 2, 1)
        self.btn_register = QPushButton("등록")
        self.btn_register.setObjectName("Primary")
        self.btn_register.clicked.connect(self._register)
        l2.addWidget(self.btn_register, 2, 2)
        l2.addWidget(QLabel("기관 CA 인증서(선택)"), 3, 0)
        self.ed_ca = QLineEdit(s.ca_file)
        self.ed_ca.setPlaceholderText("HTTPS 서버가 기관 자체 CA 로 서명된 경우 그 CA 파일(PEM) 경로 — 인증서 검증은 항상 켜져 있습니다")
        l2.addWidget(self.ed_ca, 3, 1)
        bca = QPushButton("파일 찾기")
        bca.setObjectName("Ghost")
        bca.clicked.connect(self._pick_ca)
        l2.addWidget(bca, 3, 2)
        lay.addWidget(g2)

        g3 = QGroupBox()
        l3 = QVBoxLayout(g3)
        l3.setSpacing(10)
        l3.addWidget(titled("연결 상태", "status"))
        self.lbl_srv_status = QLabel()
        self.lbl_srv_status.setObjectName("Banner")
        self.lbl_srv_status.setWordWrap(True)
        self.lbl_srv_status.setMinimumHeight(60)
        l3.addWidget(self.lbl_srv_status)
        self.chk_auto_sync = QCheckBox("서버 지표 · 오탐 확정 목록이 바뀌면 자동으로 동기화합니다 (오탐 0% 유지)")
        self.chk_auto_sync.setChecked(self.settings.auto_sync)
        self.chk_auto_sync.toggled.connect(self._save_auto_sync)
        l3.addWidget(self.chk_auto_sync)
        row = QHBoxLayout()
        b1 = QPushButton("연결 확인")
        b1.setObjectName("Ghost")
        b1.clicked.connect(lambda: self._heartbeat_tick(verbose=True))
        row.addWidget(b1)
        b2 = QPushButton("서버 지표 동기화")
        b2.setObjectName("Primary")
        b2.clicked.connect(self._sync_rules)
        row.addWidget(b2)
        row.addWidget(HelpDot("sync"))
        b3 = QPushButton("최근 점검 결과 업로드")
        b3.setObjectName("Ghost")
        b3.clicked.connect(self._upload_latest)
        row.addWidget(b3)
        row.addWidget(HelpDot("upload"))
        b4 = QPushButton("등록 해제")
        b4.setObjectName("Danger")
        b4.clicked.connect(self._unregister)
        row.addWidget(b4)
        row.addStretch(1)
        l3.addLayout(row)
        lay.addWidget(g3)

        g4 = QGroupBox("이 PC 의 점검 지표")
        l4 = QVBoxLayout(g4)
        self.lbl_rules = QLabel()
        self.lbl_rules.setWordWrap(True)
        l4.addWidget(self.lbl_rules)
        lay.addWidget(g4)
        lay.addStretch(1)
        for g, h in ((g1, 120), (g2, 175), (g3, 150), (g4, 110)):
            g.setMinimumHeight(h)
        self._refresh_server_status()
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setWidget(w)
        return area

    def _save_user(self) -> None:
        self.settings.user_name = self.ed_user.text().strip()[:40]
        self.settings.dept = self.ed_dept.text().strip()[:40]
        cs.save(self.settings)
        self._refresh_user_label()
        self.statusBar().showMessage("사용자 정보를 저장했습니다.")

    def _pick_ca(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "기관 CA 인증서 파일", "", "인증서 (*.pem *.crt *.cer);;모든 파일 (*)")
        if path:
            self.ed_ca.setText(path)

    def _ping(self) -> None:
        url = self.ed_server.text().strip()
        if not url:
            QMessageBox.information(self, "안내", "서버 주소를 입력하세요.")
            return
        try:
            res = sync.ping(url, self.ed_ca.text().strip())
            QMessageBox.information(self, "서버 확인", f"{res.get('server')} v{res.get('version')}\n지표 {(res.get('rules') or {}).get('ruleset_version')} · 규칙 {(res.get('rules') or {}).get('rule_count')}개\n\n서버가 응답합니다.")
        except sync.SyncError as exc:
            QMessageBox.warning(self, "서버 확인 실패", str(exc))

    def _register(self) -> None:
        url = self.ed_server.text().strip()
        key = self.ed_key.text().strip()
        if not url or not key:
            QMessageBox.information(self, "안내", "서버 주소와 등록 키를 모두 입력하세요.")
            return
        self._save_user()
        self.settings.server_url = url
        self.settings.ca_file = self.ed_ca.text().strip()
        try:
            res = sync.register(self.settings, key)
        except sync.SyncError as exc:
            QMessageBox.warning(self, "등록 실패", str(exc))
            return
        self.ed_key.clear()
        self._refresh_server_status()
        self._refresh_user_label()
        QMessageBox.information(self, "등록 완료", f"{res.get('server')} 에 등록되었습니다.\n이제 점검 결과가 자동으로 서버에 올라가고, [서버 지표 동기화] 로 최신 지표를 받을 수 있습니다.")

    def _unregister(self) -> None:
        if not self.settings.registered:
            return
        if QMessageBox.question(self, "확인", "서버 등록을 해제하시겠습니까? (서버에는 이 PC 기록이 남습니다)") != QMessageBox.StandardButton.Yes:
            return
        self.settings.client_uid = ""
        self.settings.token = ""
        self.settings.server_name = ""
        cs.save(self.settings)
        self._refresh_server_status()
        self._refresh_user_label()

    def _refresh_server_status(self) -> None:
        s = self.settings
        if s.registered:
            mine = self.ruleset.meta.get("ruleset_version", "") if self.ruleset else ""
            diff = f" · <b style='color:#F59E0B'>서버 지표({s.server_rules_version})와 다릅니다 → [서버 지표 동기화]</b>" if s.server_rules_version and mine and s.server_rules_version != mine else ""
            self.lbl_srv_status.setText(f"<b>등록됨</b> · {s.server_name or s.server_url} · 식별자 {s.client_uid} · 마지막 통신 {s.last_sync or '-'} · 서버 지표 {s.server_rules_version or '?'}{diff}")
        else:
            self.lbl_srv_status.setText("<b>서버 미연결</b> — 혼자 사용 모드입니다. 점검 · 결과 · PDF 는 모두 이 PC 안에서 동작합니다. 서버에 결과를 모으려면 위에서 등록하세요.")
        rs = self.ruleset
        self.lbl_rules.setText(f"지표 {rs.meta.get('ruleset_version', '?')} ({rs.meta.get('ruleset_updated', '')}) · 규칙 {rs.rule_count}개 · " + guideline_summary(rs)[:300] if rs.rule_count else "지표가 없습니다.")

    def _save_auto_sync(self, on: bool) -> None:
        self.settings.auto_sync = bool(on)
        cs.save(self.settings)

    def _scanning(self) -> bool:
        """점검(네트워크 차단 구간)이 도는 중인지 — 이 동안은 서버 통신(하트비트·동기화·업로드)을 하지 않는다."""
        w = getattr(self, "worker", None)
        return bool(w is not None and w.isRunning()) or netguard.is_active()

    def _heartbeat_tick(self, verbose: bool = False) -> None:
        if not self.settings.registered:
            if verbose:
                QMessageBox.information(self, "안내", "서버에 등록되어 있지 않습니다.")
            return
        if self._scanning():                                    # v6.4: 점검 중에는 건너뛴다(점검이 끝나면 다음 주기에 이어감)
            if verbose:
                QMessageBox.information(self, "안내", "점검이 진행 중입니다. 점검이 끝난 뒤 다시 확인하세요.")
            return
        try:
            res = sync.heartbeat(self.settings)
            self._refresh_server_status()
            if verbose:
                QMessageBox.information(self, "연결 확인", f"서버 응답 정상 · 상태 {res.get('status')} · 서버 지표 {(res.get('rules') or {}).get('ruleset_version')}"
                                        + ("\n\n서버 지표가 이 PC 와 다릅니다. [서버 지표 동기화] 를 누르세요." if res.get("rules_outdated") else ""))
            elif self.settings.auto_sync and sync.needs_sync(self.settings) and self.worker is None:
                self.statusBar().showMessage("서버 지표·오탐 목록이 바뀌어 자동으로 동기화합니다…")
                self._sync_rules(quiet=True)
        except sync.SyncError as exc:
            if verbose:
                QMessageBox.warning(self, "연결 실패", str(exc))
            else:
                self.statusBar().showMessage(f"서버 연결 실패: {exc}", 8000)
        except Exception as exc:                                # noqa: BLE001 - 주기 작업은 어떤 경우에도 창을 띄우지 않는다
            logger.error("client.heartbeat", "하트비트 처리 오류", exc)
            self.statusBar().showMessage(f"서버 연결 확인 오류: {exc}", 8000)

    def _sync_rules(self, quiet: bool = False) -> None:
        if not self.settings.registered:
            if not quiet:
                QMessageBox.information(self, "안내", "먼저 서버에 등록하세요.")
            return
        if self._scanning():
            if not quiet:
                QMessageBox.information(self, "안내", "점검이 진행 중입니다. 점검이 끝난 뒤 동기화하세요.")
            return
        try:
            ok, msg = sync.sync_rules(self.settings, progress=lambda m: (self.statusBar().showMessage(m), QApplication.processEvents()))
        except sync.SyncError as exc:
            if quiet:
                self.statusBar().showMessage(f"자동 동기화 실패: {exc}", 10000)
            else:
                QMessageBox.warning(self, "지표 동기화 실패", str(exc))
            return
        if ok:
            self.reload_rules()
            self.run_selftest_startup()
            if quiet:
                self.statusBar().showMessage("서버 지표·오탐 목록을 자동으로 동기화했습니다: " + msg[:120], 15000)
                logger.info("client.autosync", msg)
            else:
                QMessageBox.information(self, "지표 동기화", msg)
        else:
            if quiet:
                self.statusBar().showMessage("자동 동기화 보류(자체검증 미통과): " + msg[:120], 15000)
            else:
                QMessageBox.warning(self, "지표 동기화", msg)
        self._refresh_server_status()

    def _upload(self, scan_id: Optional[int], quiet: bool = False) -> str:
        if scan_id is None:
            return ""
        if not self.settings.registered:
            if not quiet:
                QMessageBox.information(self, "안내", "먼저 [4 서버 연결] 에서 서버에 등록하세요.")
            return "서버 미연결 — 업로드하지 않음"
        try:
            self.statusBar().showMessage("서버로 점검 결과를 보내는 중…")
            QApplication.processEvents()
            res = sync.upload_scan(self.settings, scan_id)
            msg = f"서버 업로드 완료 — {res.get('message', '')}"
            self.statusBar().showMessage(msg)
            self.on_log(msg)
            if not quiet:
                QMessageBox.information(self, "업로드 완료", msg)
            self.refresh_history()
            return msg
        except sync.SyncError as exc:
            self.on_log(f"[안내] 서버 업로드 실패: {exc}")
            if not quiet:
                QMessageBox.warning(self, "업로드 실패", str(exc))
            return f"서버 업로드 실패: {exc}"

    def _upload_latest(self) -> None:
        rows = db.list_scans(limit=1)
        if not rows:
            QMessageBox.information(self, "안내", "아직 점검 결과가 없습니다.")
            return
        self._upload(int(rows[0]["id"]))

    # ------------------------------------------------------------------ 지표 · 자체검증 · 매뉴얼
    def reload_rules(self) -> None:
        self.ruleset = load_rules()
        rs = self.ruleset
        self.lbl_banner.setText(f"<b>점검 지표</b> {rs.meta.get('ruleset_name', '')} v{rs.meta.get('ruleset_version', '')} ({rs.meta.get('ruleset_updated', '')}) · 규칙 {rs.rule_count}개 · "
                                f"{guideline_summary(rs)[:170]}…")
        self.lbl_rule_info.setText(f"적용 지표: v{rs.meta.get('ruleset_version', '')} · 규칙 {rs.rule_count}개 · 근거 지침 {len(rs.guidelines)}종 (버전·발행일은 보고서에 그대로 표기)")
        if hasattr(self, "cb_cat"):
            self.cb_cat.blockSignals(True)
            self.cb_cat.clear()
            self.cb_cat.addItem("전체", "")
            for k, v in rs.categories.items():
                self.cb_cat.addItem(f"{k} {v}", k)
            self.cb_cat.blockSignals(False)
        if hasattr(self, "lbl_rules"):
            self._refresh_server_status()

    def run_selftest_startup(self) -> None:
        from app import selftest
        self.statusBar().showMessage("지표 자체검증 중…")
        try:
            res = selftest.run(self.ruleset, quick=False)
        except Exception as exc:                    # noqa: BLE001
            logger.error("client.selftest", "시작 자체검증 실패", exc)
            return
        self.selftest_ok = res.passed
        self.btn_scan.setEnabled(res.passed)
        if res.passed:
            self.btn_scan.setText("취약점 점검 시작")
            self.statusBar().showMessage(f"지표 자체검증 통과 · {res.summary()}")
        else:
            self.btn_scan.setText("지표 자체검증 실패 — 점검 잠김")
            QMessageBox.warning(self, "지표 자체검증 실패", "점검 지표가 자체검증에 실패해 점검을 잠갔습니다.\n\n" + res.summary() + "\n\n[4 서버 연결 → 서버 지표 동기화] 로 정상 지표를 다시 받으세요.")

    def open_manual(self) -> None:
        cands = []
        if config.MANUAL_DIR.exists():
            for pat in ("쉬운_사용설명서_클라이언트_v*.pdf", "쉬운_사용설명서_v*.pdf", "*.pdf"):
                cands += [p for p in config.MANUAL_DIR.glob(pat) if "슬라이드" not in p.name and "서버" not in p.name]
                if cands:
                    break
        if cands:
            open_path(str(sorted(cands, key=lambda p: p.name)[-1]))
        elif (config.ROOT_DIR / "사용설명서.md").exists():
            open_path(str(config.ROOT_DIR / "사용설명서.md"))
        else:
            QMessageBox.information(self, "안내", f"매뉴얼을 찾을 수 없습니다.\n{config.MANUAL_DIR}")

    def closeEvent(self, event) -> None:          # noqa: N802
        if self.worker and self.worker.isRunning():
            if QMessageBox.question(self, "확인", "점검이 진행 중입니다. 중지하고 종료하시겠습니까?") != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.worker.cancel()
            self.worker.wait(5000)
        self._save_options()
        event.accept()
