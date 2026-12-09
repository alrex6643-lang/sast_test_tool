# -*- coding: utf-8 -*-
"""클라이언트 실행 — python -m client.main  (EXE: SecurityScanner.exe)

처음 실행이면 환경 체크리스트 + 바탕화면 바로가기(app.firstrun)를 자동으로 처리하고 창을 띄운다.
콘솔 기능(점검 · PDF · 자체검증 등)은 공통 엔진 콘솔 `app.main` 을 그대로 쓴다.
"""
from __future__ import annotations

import sys


def run() -> int:
    from app import config, db, logger
    try:
        from PySide6.QtWidgets import QApplication, QMessageBox
    except ImportError:
        print("[오류] PySide6 가 설치되어 있지 않습니다. install.bat 을 먼저 실행하세요.")
        return 3

    def hook(exc_type, exc_value, tb) -> None:
        logger.error("uncaught", "처리되지 않은 예외", exc_value if isinstance(exc_value, BaseException) else None)
        try:
            db.log_error(None, "치명적", "uncaught", f"{exc_type}: {exc_value}"[:4000])
        except Exception as _ignored:                          # noqa: BLE001
            logger.quiet("client.main", _ignored)
        try:
            QMessageBox.critical(None, "오류", f"예기치 못한 오류가 발생했습니다.\n\n{exc_value}\n\n오류 내용은 다음 위치에 기록되었습니다.\n{config.LOG_DIR}")
        except Exception as _ignored:                          # noqa: BLE001
            logger.quiet("client.main", _ignored)

    sys.excepthook = hook
    config.ensure_dirs()
    db.init_db()
    logger.info("client", f"클라이언트 시작 (v{config.APP_VERSION}) · {config.ROOT_DIR}")
    app = QApplication(sys.argv)
    app.setApplicationName(config.CLIENT_NAME)
    try:
        from app.ui.ci import app_icon
        app.setWindowIcon(app_icon())
    except Exception as exc:                               # noqa: BLE001
        logger.quiet("client.icon", exc)
    from app.ui.style import full_qss
    app.setStyleSheet(full_qss())
    from app import firstrun
    if not firstrun.is_done():
        from app.ui.firstrun_dialog import FirstRunDialog
        dlg = FirstRunDialog()
        dlg.exec()
        if not dlg.proceed:
            logger.info("client", "처음 실행 준비 화면에서 종료")
            return 0
    from .ui.window import ClientWindow
    win = ClientWindow()
    win.show()
    return app.exec()


def _smoke_network_rules(win) -> tuple:
    """v6.4: 통신 규칙 확인 — ① 점검(네트워크 차단) 중 하트비트·동기화는 창을 띄우지 않고 조용히 보류된다
    ② 서버 주소는 폐쇄망(사설 IP·사내 이름)만 허용, 인터넷 주소는 거부된다. 실제 통신은 하지 않는다."""
    from app import netguard
    from . import settings as cs, sync
    try:
        s = cs.Settings(server_url="http://192.168.0.10:8443", client_uid="smoke", token="smoke")
        with netguard.no_network():
            try:
                sync.heartbeat(s)
                return False, "점검 중 통신이 차단되지 않음"
            except sync.SyncError as exc:
                if "보류" not in str(exc):
                    return False, f"점검 중 통신 오류 종류가 다름: {exc}"
            saved = win.settings
            try:
                win.settings = s                                # 등록된 상태로 가정하고 주기 작업을 불러 본다 — 예외·창 없이 돌아와야 한다
                win._heartbeat_tick()
                win._sync_rules(quiet=True)
            finally:
                win.settings = saved
        for url, expect_ok in (("http://192.168.0.10:8443", True), ("http://10.1.2.3:8443", True), ("http://localhost:8443", True),
                               ("http://scan-server:8443", True), ("http://8.8.8.8:8443", False), ("http://1.1.1.1", False), ("ftp://192.168.0.10", False)):
            got_ok = sync.check_server_url(url) == ""
            if got_ok != expect_ok:
                return False, f"주소 규칙 불일치: {url}"
        return True, ""
    except Exception as exc:                                   # noqa: BLE001
        return False, f"{exc.__class__.__name__}: {exc}"


def smoke() -> int:
    """창을 띄우지 않고 클라이언트 화면을 구성해 본다(배포판 검증용). 실패 시 9."""
    import os
    from app import config, db, logger
    if not sys.platform.startswith("win") and not os.environ.get("DISPLAY") and not os.environ.get("QT_QPA_PLATFORM"):
        config.qt_offscreen()
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    config.ensure_dirs()
    db.init_db()
    app = QApplication(sys.argv)
    from .ui.window import ClientWindow
    win = ClientWindow()
    win._start_maximized = False
    win.setAttribute(Qt.WA_DontShowOnScreen, True)
    win.resize(1280, 860)
    win.show()
    app.processEvents()
    tabs = win.tabs.count()
    for i in range(tabs):
        win.tabs.setCurrentIndex(i)
        app.processEvents()
    helps = len(win.findChildren(__import__("client.ui.help", fromlist=["HelpDot"]).HelpDot))
    net_ok, net_msg = _smoke_network_rules(win)
    ai_ok = False
    try:                                                   # v7.0 AI 도우미 봇창: 열림 → 미등록 안내 → 닫힘 (서버 통신 없음)
        win.toggle_ai(); app.processEvents()
        ai_ok = win.ai_dock.isVisible() and not win.ai_dock._allowed and "서버에 연결" in win.ai_dock.lbl_state.text()
        win.toggle_ai(); app.processEvents()
        ai_ok = ai_ok and not win.ai_dock.isVisible()
    except Exception as exc:                               # noqa: BLE001
        logger.error("client.smoke", "AI 도우미 봇창 확인 실패", exc)
    ok = tabs == 4 and helps >= 10 and ai_ok and win.lbl_copyright.text().endswith(f"(Ver. {config.APP_VERSION})") and win.selftest_ok and net_ok
    win.close()
    print(f"클라이언트 화면 확인 : 메뉴 {tabs}개 · 도움말 아이콘 {helps}개 · 자체검증 {'통과' if win.selftest_ok else '실패'} · 버전 {config.APP_VERSION} · "
          f"통신 규칙 {'정상' if net_ok else '실패(' + net_msg + ')'} · AI 봇창 {'정상' if ai_ok else '실패'} · {'정상' if ok else '실패'}")
    logger.info("client.smoke", f"화면 확인 메뉴 {tabs} 도움말 {helps} {'정상' if ok else '실패'}")
    return 0 if ok else 9


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    if "--smoke" in sys.argv:
        sys.exit(smoke())
    sys.exit(run())
