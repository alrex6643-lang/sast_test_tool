# -*- coding: utf-8 -*-
"""서버 운영 환경 자동 점검 (v6.2) — 서버가 켜질 때와 관리자가 로그인할 때 전체 프로세스를 스스로 확인한다.

항목(12): 데이터 폴더 쓰기 · DB 읽기/쓰기 · 지표 적재 · 지표 자체검증(빠른 묶음) · 오탐 확정 목록 · 작업 실행기 · 엔진 콘솔 명령 ·
          PDF 엔진(Qt) · 정적 파일 · 디스크 여유 · LAN 주소 · 클라이언트 API 라우트. 결과는 메모리에 두고 대시보드·오류·환경 화면에 보여 준다."""
from __future__ import annotations

import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from app import config, logger


@dataclass
class Item:
    no: int
    name: str
    ok: bool
    detail: str = ""
    warn: bool = False                     # 통과는 아니지만 운영 가능(경고)


@dataclass
class Result:
    items: List[Item] = field(default_factory=list)
    started: str = ""
    duration: float = 0.0

    @property
    def n_ok(self) -> int:
        return sum(1 for i in self.items if i.ok)

    @property
    def n_warn(self) -> int:
        return sum(1 for i in self.items if i.warn)

    @property
    def passed(self) -> bool:
        return all(i.ok or i.warn for i in self.items)

    def summary(self) -> str:
        bad = [i.name for i in self.items if not (i.ok or i.warn)]
        return (f"서버 운영 환경 점검 {self.n_ok}/{len(self.items)} 정상" + (f" · 경고 {self.n_warn}" if self.n_warn else "")
                + (f" · 실패: {', '.join(bad)}" if bad else "") + f" · {self.duration:.1f}초")


_last: Optional[Result] = None
_lock = threading.Lock()
_runner_ref = None


def last() -> Optional[Result]:
    return _last


def set_runner(runner) -> None:
    global _runner_ref
    _runner_ref = runner


def run(port: int = 0, tls: bool = False) -> Result:
    """12항목을 순서대로 확인한다. 어떤 항목이 예외를 내도 나머지는 계속 확인한다."""
    global _last
    with _lock:
        t0 = time.time()
        res = Result(started=time.strftime("%Y-%m-%d %H:%M:%S"))
        items = res.items

        def add(no, name, fn, warn_only=False):
            try:
                ok, detail = fn()
                items.append(Item(no, name, bool(ok), str(detail), warn=(not ok) and warn_only))
            except Exception as exc:                # noqa: BLE001
                items.append(Item(no, name, False, f"{exc.__class__.__name__}: {exc}", warn=warn_only))
                logger.quiet(f"server.selfcheck.{no}", exc)

        def c_data():
            d = Path(config.DATA_DIR)
            d.mkdir(parents=True, exist_ok=True)
            p = d / ".write_test"
            p.write_text("ok", encoding="utf-8")
            p.unlink()
            return True, str(d)

        def c_db():
            from . import store
            store.set_setting("_selfcheck_at", res.started)
            v = store.get_setting("_selfcheck_at", "")
            with store.connect() as conn:
                n = conn.execute("SELECT COUNT(*) c FROM sqlite_master WHERE type='table'").fetchone()["c"]
            return v == res.started, f"{config.DB_PATH.name} · 테이블 {n}개"

        def c_rules():
            from app.rules import load_rules
            rs = load_rules()
            return not rs.load_errors and rs.rule_count > 0, f"지표 {rs.meta.get('ruleset_version', '')} · 규칙 {rs.rule_count}개 · 적재 오류 {len(rs.load_errors)}"

        def c_selftest():
            from app import selftest
            from app.rules import load_rules
            r = selftest.run(load_rules(), quick=True)
            return r.passed, r.summary()

        def c_fp():
            from app import suppress
            items_ = suppress.load(force=True)
            return True, f"오탐 확정 목록 {len(items_)}건 ({suppress.path().name})"

        def c_jobs():
            r = _runner_ref
            if r is None:
                from . import jobs
                r = getattr(jobs, "_runner", None)
            return bool(r is not None and r.is_alive()), "작업 실행기 스레드 " + ("동작 중" if r is not None and r.is_alive() else "없음")

        def c_cli():
            from . import jobs
            cmd = jobs._cli_command()
            p = Path(cmd[0])
            return p.exists(), " ".join(cmd)

        def c_pdf():
            import importlib
            importlib.import_module("PySide6.QtGui")
            importlib.import_module("pypdf")
            return True, "PySide6 · pypdf 사용 가능 (PDF 보고서 · 지침 PDF 읽기)"

        def c_static():
            from . import httpd
            d = httpd.STATIC_DIR
            missing = [n for n in ("style.css", "app.js", "logo.png", "logo_white.png") if not (d / n).exists()]
            return not missing, "static: " + ("모두 있음" if not missing else "없음 " + ", ".join(missing))

        def c_disk():
            u = shutil.disk_usage(str(config.DATA_DIR))
            free_mb = u.free // (1024 * 1024)
            return free_mb >= 500, f"여유 {free_mb:,} MB (500 MB 이상 필요)"

        def c_lan():
            from .views import lan_addresses
            a = lan_addresses(port or 8443, tls)
            return bool(a), " · ".join(a) if a else "LAN 주소를 찾지 못함(이 PC 에서만 접속 가능)"

        def c_routes():
            from .httpd import router
            need = ["/api/v1/ping", "/api/v1/register", "/api/v1/heartbeat", "/api/v1/rules", "/api/v1/scans", "/login", "/", "/clients", "/scans", "/rules"]
            have = set(getattr(router, "patterns", []))
            miss = [n for n in need if have and n not in have]
            from .httpd import is_private_ip, public_clients_allowed
            guard_ok = is_private_ip("192.168.0.1") and not is_private_ip("8.8.8.8")
            access = "사설망 밖 허용(설정 allow_public)" if public_clients_allowed() else "사설망 전용"
            return not miss and guard_ok, f"라우트 {len(have)}개 등록 · 접속 {access} · 인증 실패 자동 차단" + (" · 누락 " + ", ".join(miss) if miss else "")

        add(1, "데이터 폴더 쓰기", c_data)
        add(2, "DB 읽기/쓰기", c_db)
        add(3, "지표 적재", c_rules)
        add(4, "지표 자체검증(빠른 묶음)", c_selftest)
        add(5, "오탐 확정 목록", c_fp)
        add(6, "작업 실행기", c_jobs)
        add(7, "엔진 콘솔 명령", c_cli)
        add(8, "PDF 엔진(Qt · pypdf)", c_pdf, warn_only=True)
        add(9, "정적 파일(화면)", c_static)
        add(10, "디스크 여유", c_disk, warn_only=True)
        add(11, "LAN 주소", c_lan, warn_only=True)
        add(12, "클라이언트 API 라우트", c_routes)
        res.duration = time.time() - t0
        _last = res
        logger.info("server.selfcheck", res.summary())
        return res
