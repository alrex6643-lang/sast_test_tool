# -*- coding: utf-8 -*-
"""서버 실행 — python -m server.main [--host 0.0.0.0] [--port 8443] [--cert 파일 --key 파일] [--data 폴더]

  · 처음 실행하면 admin 계정을 만들고 임시 비밀번호를 data_server/초기관리자비밀번호.txt 에만 적는다(콘솔·빌드 로그에 남기지 않음 · 첫 로그인 때 변경 강제)
  · 데이터는 기본 data_server\\ (환경 변수 SCANNER_DATA_DIR) — 같은 폴더의 클라이언트 data\\ 와 섞이지 않는다
  · 인터넷 불필요 · 폐쇄망 LAN 안에서만 · 외부 CDN 없음
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path


def _prepare_env(args) -> None:
    root = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
    data = Path(args.data) if args.data else root / "data_server"
    os.environ["SCANNER_DATA_DIR"] = str(data)
    from app import config
    config.qt_offscreen()
    if "app.config" in sys.modules:                 # app.main --server 처럼 이미 적재된 경우: 경로를 서버 데이터 폴더로 바꾼다
        cfg = sys.modules["app.config"]
        cfg.DATA_DIR = data
        cfg.REPORT_DIR = data / "reports"
        cfg.LOG_DIR = data / "logs"
        cfg.DB_PATH = data / "scan_history.db"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="[솔리데오] 보안 취약점 자동점검 서버")
    ap.add_argument("--host", default="0.0.0.0", help="바인드 주소 (기본 0.0.0.0 = LAN 전체, 127.0.0.1 = 이 PC 만)")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", help="TLS 인증서 파일(PEM) — 지정하면 HTTPS")
    ap.add_argument("--key", help="TLS 개인키 파일(PEM)")
    ap.add_argument("--data", help="서버 데이터 폴더 (기본 data_server)")
    ap.add_argument("--check", action="store_true", help="기동 점검만 하고 종료 (배포판 검증용)")
    ap.add_argument("--open", action="store_true", help="서버가 켜지면 이 PC 의 브라우저를 자동으로 연다 (서버실행.bat)")
    args = ap.parse_args(argv)
    _prepare_env(args)

    from app import config, logger
    from . import api, auth, httpd, jobs, store, views, views_admin   # noqa: F401 - 라우트 등록
    config.ensure_dirs()
    store.init()
    pw = auth.ensure_initial_admin()
    if pw:
        note = config.DATA_DIR / "초기관리자비밀번호.txt"
        note.write_text(f"[솔리데오] 보안 취약점 자동점검 서버 v{config.APP_VERSION}\n초기 admin 계정\n  아이디  : admin\n  비밀번호: {pw}\n"
                        "첫 로그인 때 비밀번호를 바꾸게 됩니다. 바꾼 뒤 이 파일은 지우세요.\n", encoding="utf-8")
        print(f"\n[초기 설정] admin 계정을 만들었습니다. 임시 비밀번호는 화면에 표시하지 않고 파일에만 둡니다: {note}\n"
              "           (이 PC 의 브라우저에서 /setup 으로 비밀번호를 정하면 파일은 자동으로 지워집니다)\n")
    httpd.set_hook("authenticate", views.authenticate)
    httpd.set_hook("error_page", views.error_page)
    _write_static_logos()
    srv = httpd.Server(args.host, args.port, args.cert, args.key, int(store.get_setting("max_upload_mb") or 200))
    runner = jobs.start()
    from . import selfcheck
    selfcheck.set_runner(runner)
    from .views import lan_addresses, setup_needed
    lan = lan_addresses(args.port, srv.tls)
    print(f"{config.SERVER_NAME} v{config.APP_VERSION}")
    print(f"  주소     : {srv.url}   (다른 PC 에서는 {' 또는 '.join(lan) if lan else 'http://<이 서버의 IP>:' + str(args.port) + '/'})")
    if setup_needed():
        print(f"  처음 설정: {srv.url}setup  ← 이 PC 의 브라우저에서 admin 비밀번호를 정하면 바로 쓸 수 있습니다")
    print(f"  데이터   : {config.DATA_DIR}")
    print(f"  지표     : {config.RULES_DIR}  ({views.store._current_rules_version()})")
    print(f"  TLS      : {'사용' if srv.tls else '미사용(HTTP) - 폐쇄망 LAN 용 · --cert/--key 로 HTTPS 가능'}")
    print("  종료     : Ctrl+C")
    store.audit("system", "server", "서버 시작", detail=f"{args.host}:{args.port} tls={srv.tls}")
    logger.info("server", f"서버 시작 {srv.url}")
    if args.check:
        srv.shutdown()
        runner.stop()
        print("[확인] 서버 기동 점검 통과")
        return 0
    if args.open:
        _open_browser(srv.url + ("setup" if setup_needed() else ""))
    _start_background_checks(args.port, srv.tls)

    def _stop(*_a):
        raise KeyboardInterrupt
    try:
        signal.signal(signal.SIGTERM, _stop)
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.main.L68", exc)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        store.audit("system", "server", "서버 종료")
        runner.stop()
        srv.shutdown()
        print("서버를 종료했습니다.")
    return 0


def _start_background_checks(port: int, tls: bool) -> None:
    """서버가 뜨고 2초 뒤 별도 스레드에서 ① 운영 환경 자동 점검(12항목) ② 최신 지표 확인을 돌린다 — 웹 응답을 막지 않는다."""
    import threading

    def _go() -> None:
        try:
            from . import selfcheck
            r = selfcheck.run(port, tls)
            print("  자체점검 : " + r.summary())
        except Exception as exc:                               # noqa: BLE001
            from app import logger
            logger.error("server.selfcheck", "운영 환경 점검 실패", exc)
        try:
            from .views_admin import check_rules_update
            info = check_rules_update()
            if info:
                print(f"  지표 갱신 : 새 지표 {info.get('version')} 발견 → 대시보드에서 적용 여부를 확인하세요")
        except Exception as exc:                               # noqa: BLE001
            from app import logger
            logger.error("server.rules_update", "최신 지표 확인 실패", exc)
    threading.Timer(2.0, _go).start()


def _open_browser(url: str) -> None:
    """서버가 요청을 받기 시작한 뒤(1.2초 후) 이 PC 의 기본 브라우저를 연다 — 서버실행.bat 한 번으로 화면까지 뜨게."""
    import threading
    import webbrowser

    def _go() -> None:
        try:
            webbrowser.open(url, new=2)
        except Exception as exc:                               # noqa: BLE001
            from app import logger
            logger.quiet("server.open_browser", exc)
    threading.Timer(1.2, _go).start()


def _write_static_logos() -> None:
    """회사 CI 를 static 폴더에 PNG 로 둔다 (코드에 내장된 그림 → 파일). 이미 있으면 건너뛴다."""
    try:
        from app.ui import ci
        from . import httpd
        d = httpd.STATIC_DIR
        d.mkdir(exist_ok=True)
        if not (d / "logo.png").exists():
            (d / "logo.png").write_bytes(ci.wordmark_bytes())
        if not (d / "logo_s.png").exists():
            (d / "logo_s.png").write_bytes(ci.symbol_bytes())
        if not (d / "logo_white.png").exists():
            _white_logo(d / "logo_white.png")
    except Exception as exc:                            # noqa: BLE001
        from app import logger
        logger.quiet("server.logo", exc)


def _white_logo(out: Path) -> None:
    """워드마크의 검정 글자만 흰색으로 (빨간 S 유지) — PIL 없이 순수 파이썬 PNG 처리는 무거우므로 Qt 를 쓰되, 없으면 원본 사용."""
    from app import config
    from app.ui import ci
    try:
        config.qt_offscreen()
        from PySide6.QtGui import QGuiApplication, QImage, QColor
        app = QGuiApplication.instance() or QGuiApplication([])          # noqa: F841
        img = QImage()
        img.loadFromData(ci.wordmark_bytes())
        img = img.convertToFormat(QImage.Format.Format_ARGB32)
        for y in range(img.height()):
            for x in range(img.width()):
                c = img.pixelColor(x, y)
                if c.alpha() and max(c.red(), c.green(), c.blue()) < 110 and max(c.red(), c.green(), c.blue()) - min(c.red(), c.green(), c.blue()) < 40:
                    img.setPixelColor(x, y, QColor(255, 255, 255, c.alpha()))
        img.save(str(out))
    except Exception as exc:                                   # noqa: BLE001
        from app import logger
        logger.quiet("server.main.white_logo", exc)
        out.write_bytes(ci.wordmark_bytes())


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    sys.exit(main())
