# -*- coding: utf-8 -*-
"""환경 체크리스트 - 처음 받은 PC 에서 "설치 → 구동" 까지 빠짐없이 확인한다.

    python -m app.main --check          (소스 설치본)
    SecurityScanner_cli.exe --check     (배포판)

각 항목은 ✓(정상) / △(경고: 동작은 하나 확인 권장) / ✗(실패: 조치 필요) 와 함께
**무엇을 하면 되는지** 를 같이 보여 준다. 결과는 data/logs/환경점검_*.txt 로도 남긴다.

항목 (순서대로 실행되며 앞 항목이 실패해도 끝까지 확인한다)
  1  운영체제 / 실행 방식(exe·소스)         8  화면 라이브러리(Qt) 로드
  2  프로그램 폴더 경로                     9  화면 플랫폼 플러그인(창 생성)
  3  data 폴더 쓰기 권한                   10  결과 DB(SQLite) 생성·읽기
  4  임시 폴더 쓰기                        11  점검 지표(JSON) 적재
  5  디스크 여유 공간                       12  자체검증 코퍼스 존재
  6  Python 버전(소스 설치본만)             13  지표·엔진 자체검증(전체)
  7  Visual C++ 런타임(Windows)             14  네트워크 차단 장치
                                          15  병렬 워커(프로세스) 기동 - 직렬과 결과 동일
                                          16  예제 소스 점검(샘플점검대상\\src)
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import platform
import shutil
import sys
import tempfile
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import config, logger

OK, WARN, FAIL = "✓", "△", "✗"


def pad(text: str, width: int) -> str:
    """한글(전각) 폭을 고려해 오른쪽을 공백으로 채운다(체크리스트 열 맞춤)."""
    w = sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)
    return text + " " * max(0, width - w)


@dataclass
class Item:
    no: int
    name: str
    status: str = OK
    detail: str = ""
    fix: str = ""
    required: bool = True

    @property
    def passed(self) -> bool:
        return self.status != FAIL


@dataclass
class CheckResult:
    items: List[Item] = field(default_factory=list)
    started_at: str = ""
    duration_sec: float = 0.0

    @property
    def passed(self) -> bool:
        return all(i.passed or not i.required for i in self.items)

    @property
    def n_fail(self) -> int:
        return sum(1 for i in self.items if i.status == FAIL)

    @property
    def n_warn(self) -> int:
        return sum(1 for i in self.items if i.status == WARN)

    def text(self) -> str:
        w = 40
        lines = [
            f"{config.APP_NAME} v{config.APP_VERSION} - 환경 체크리스트",
            f"실행 시각 : {self.started_at}   프로그램 폴더 : {config.ROOT_DIR}",
            "=" * 96,
        ]
        for it in self.items:
            lines.append(f"[{it.status}] {it.no:>2}. {pad(it.name, w)} {it.detail}")
            if it.status != OK and it.fix:
                for k, ln in enumerate(it.fix.splitlines()):
                    lines.append(("        → " if k == 0 else "          ") + ln)
        lines.append("=" * 96)
        n = len(self.items)
        ok = n - self.n_fail - self.n_warn
        verdict = "모든 항목 통과 - 프로그램을 실행할 수 있습니다." if self.passed and self.n_warn == 0 else \
                  ("실행 가능 - 경고 항목을 확인하세요." if self.passed else
                   "조치 필요 - ✗ 항목을 해결한 뒤 다시 실행하세요.")
        lines.append(f"결과 : {verdict}   (정상 {ok} / 경고 {self.n_warn} / 실패 {self.n_fail} · {self.duration_sec:.1f}초)")
        return "\n".join(lines)


def _frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.0f}PB"


# ------------------------------------------------------------------ 개별 항목

def _os_item() -> Item:
    it = Item(1, "운영체제 / 실행 방식")
    bits = "64비트" if sys.maxsize > 2 ** 32 else "32비트"
    mode = "배포판(exe)" if _frozen() else "소스 설치본(Python)"
    it.detail = f"{platform.system()} {platform.release()} {bits} · {mode}"
    if platform.system() == "Windows":
        try:
            major = int(platform.version().split(".")[0])
            if major < 10:
                it.status = WARN
                it.fix = "Windows 10 이상에서 검증되었습니다. 이전 버전에서는 화면이 뜨지 않을 수 있습니다."
        except ValueError:
            pass
    if bits == "32비트":
        it.status = FAIL
        it.fix = "64비트 Windows 가 필요합니다."
    return it


def _path_item() -> Item:
    it = Item(2, "프로그램 폴더 경로")
    root = str(config.ROOT_DIR)
    it.detail = root
    probs = []
    if root.startswith("\\\\"):
        probs.append("네트워크 공유 경로(\\\\서버\\...)에서는 실행 파일이 차단될 수 있습니다. 로컬 디스크(C:\\ 등)로 복사하세요.")
    if len(root) > 180:
        probs.append("경로가 너무 깁니다(180자 초과). 짧은 경로(예: C:\\SecurityScanner)로 옮기세요.")
    low = root.lower()
    if "program files" in low:
        probs.append("Program Files 아래는 쓰기 권한이 제한됩니다. 바탕화면·문서 등 사용자 폴더로 옮기세요.")
    if any(x in root for x in ("temp", "Temp", "TEMP")) and "AppData" in root:
        probs.append("압축 프로그램의 임시 폴더에서 바로 실행한 것 같습니다. ZIP 을 먼저 풀고 실행하세요.")
    if probs:
        it.status = WARN if len(probs) == 1 and "길" not in probs[0] else WARN
        it.fix = "\n".join(probs)
    return it


def _write_item(no: int, name: str, folder: Path, fix: str) -> Item:
    it = Item(no, name)
    it.detail = str(folder)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / f"_write_test_{os.getpid()}.tmp"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail += f"  ({exc.__class__.__name__}: {exc})"
        it.fix = fix
    return it


def _disk_item() -> Item:
    it = Item(5, "디스크 여유 공간")
    try:
        usage = shutil.disk_usage(str(config.ROOT_DIR))
        it.detail = f"여유 {_fmt_bytes(usage.free)} / 전체 {_fmt_bytes(usage.total)}"
        if usage.free < 200 * 1024 * 1024:
            it.status = FAIL
            it.fix = "최소 200MB 의 여유 공간이 필요합니다(결과 DB·리포트 저장)."
        elif usage.free < 1024 * 1024 * 1024:
            it.status = WARN
            it.fix = "여유 공간이 1GB 미만입니다. 대규모 점검 시 리포트 저장에 실패할 수 있습니다."
    except Exception as exc:                        # noqa: BLE001
        it.status = WARN
        it.detail = f"확인 불가 ({exc})"
    return it


def _python_item() -> Item:
    it = Item(6, "Python 버전", required=False)
    v = sys.version_info
    it.detail = f"{v.major}.{v.minor}.{v.micro}" + (" (exe 에 내장)" if _frozen() else "")
    if not _frozen() and (v.major, v.minor) < (3, 10):
        it.status = FAIL
        it.required = True
        it.fix = "Python 3.10 이상이 필요합니다. python.org 에서 최신 3.x 를 설치한 뒤 install.bat 을 다시 실행하세요."
    return it


def _vcruntime_item() -> Item:
    it = Item(7, "Visual C++ 런타임 (Windows)", required=False)
    if platform.system() != "Windows":
        it.detail = "해당 없음 (Windows 아님)"
        return it
    import ctypes
    missing = []
    for dll in ("vcruntime140.dll", "msvcp140.dll", "vcruntime140_1.dll"):
        try:
            ctypes.WinDLL(dll)                      # type: ignore[attr-defined]
        except OSError:
            missing.append(dll)
    if missing:
        it.status = WARN
        it.detail = "없음: " + ", ".join(missing)
        it.fix = ("화면이 뜨지 않으면 Visual C++ 재배포 패키지(x64)를 설치하세요.\n"
                  "https://aka.ms/vs/17/release/vc_redist.x64.exe  (관리자 권한 필요)")
    else:
        it.detail = "vcruntime140 / msvcp140 확인"
    return it


def _qt_import_item() -> Item:
    it = Item(8, "화면 라이브러리(PySide6/Qt) 로드")
    try:
        import PySide6                                        # noqa: F401
        from PySide6 import QtCore, QtGui, QtWidgets           # noqa: F401
        it.detail = f"PySide6 {PySide6.__version__} / Qt {QtCore.qVersion()}"
    except ImportError as exc:
        it.status = FAIL
        it.detail = f"불러오기 실패: {exc}"
        it.fix = ("소스 설치본: install.bat 을 다시 실행하세요.\n"
                  "배포판: 압축을 다시 풀어 _internal 폴더가 exe 옆에 있는지 확인하세요.")
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail = f"로드 오류: {exc}"
        it.fix = "Visual C++ 재배포 패키지(x64)를 설치한 뒤 다시 시도하세요. https://aka.ms/vs/17/release/vc_redist.x64.exe"
    return it


def _qt_platform_item() -> Item:
    """실제로 QApplication 을 만들어 본다(창은 띄우지 않음). 플랫폼 플러그인 누락을 여기서 잡는다."""
    it = Item(9, "화면 플랫폼 플러그인(창 생성)")
    try:
        from PySide6.QtWidgets import QApplication, QLabel
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail = f"화면 라이브러리 없음 ({exc.__class__.__name__})"
        it.fix = "8번 항목을 먼저 해결하세요."
        return it
    app = QApplication.instance()
    created = False
    try:
        if app is None:
            if platform.system() != "Windows" and not os.environ.get("DISPLAY") and not os.environ.get("QT_QPA_PLATFORM"):
                config.qt_offscreen()
            app = QApplication([])
            created = True
        lbl = QLabel("check")
        lbl.resize(10, 10)
        lbl.grab()                                  # 실제 렌더링 경로까지 확인
        it.detail = f"플랫폼 '{app.platformName()}' 정상"
        try:                                        # v6.3: 글꼴 DB — offscreen(콘솔·서버 작업) 에서 한글 글꼴이 없으면 PDF 글자가 네모로 나온다
            from PySide6.QtGui import QFontDatabase
            fams = list(QFontDatabase.families())
            kor = [f for f in fams if any(k in f for k in ("Malgun", "맑은", "Nanum", "나눔", "Noto Sans CJK", "Noto Sans KR", "Gulim", "굴림", "Batang", "바탕", "Dotum", "돋움"))]
            it.detail += f" · 글꼴 {len(fams)}개" + (f" · 한글 글꼴 {kor[0]}" if kor else " · 한글 글꼴 없음")
            if not kor:
                it.status = WARN
                it.fix = ("한글 글꼴을 찾지 못해 PDF 보고서의 한글이 네모로 나올 수 있습니다.\n"
                          "Windows 는 C:\\Windows\\Fonts 에 맑은 고딕이 있는지, 환경변수 QT_QPA_FONTDIR 가 잘못 지정되지 않았는지 확인하세요.")
        except Exception as _fx:                    # noqa: BLE001
            logger.quiet("envcheck.fonts", _fx)
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail = f"창을 만들 수 없음: {exc}"
        it.fix = ("배포판: _internal\\PySide6\\plugins\\platforms\\qwindows.dll 이 있는지 확인하고, 없으면 압축을 다시 푸세요.\n"
                  "백신이 격리했을 수 있습니다. 백신 격리함을 확인하세요.")
    finally:
        if created and app is not None:
            try:
                app.quit()
            except Exception as _ignored:                       # noqa: BLE001
                logger.quiet("envcheck", _ignored)
    return it


def _db_item() -> Item:
    it = Item(10, "결과 DB(SQLite) 생성·읽기")
    try:
        from . import db
        config.ensure_dirs()
        db.init_db()
        n = len(db.list_scans(limit=1)) if hasattr(db, "list_scans") else 0
        it.detail = f"{config.DB_PATH} (이력 {'있음' if n else '없음'})"
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail = f"실패: {exc}"
        it.fix = ("data 폴더가 네트워크 드라이브·동기화 폴더(OneDrive 등)이면 DB 가 열리지 않을 수 있습니다.\n"
                  "로컬 디스크로 옮기거나, data\\scan_history.db 를 다른 이름으로 바꾼 뒤 다시 실행하세요.")
    return it


def _rules_item() -> tuple:
    it = Item(11, "점검 지표(JSON) 적재")
    rs = None
    try:
        from .rules import load_rules
        rs = load_rules()
        if rs.rule_count == 0:
            it.status = FAIL
            it.detail = f"규칙 0개 - {config.RULES_DIR}"
            it.fix = "rules 폴더의 ruleset_kr.json 이 없거나 손상되었습니다. 배포판을 다시 풀어 rules 폴더를 복원하세요."
        else:
            it.detail = (f"v{rs.meta.get('ruleset_version')} ({rs.meta.get('ruleset_updated')}) · "
                         f"규칙 {rs.rule_count}개 · {config.RULES_DIR}")
            if getattr(rs, "load_errors", None):
                it.status = WARN
                it.fix = "일부 지표 파일에 오류: " + "; ".join(str(e) for e in rs.load_errors[:3])
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail = f"실패: {exc}"
        it.fix = "rules\\ruleset_kr.json 을 확인하세요(JSON 형식 오류 여부)."
    return it, rs


def _corpus_item() -> Item:
    it = Item(12, "자체검증 코퍼스 존재")
    base = config.RULES_DIR / "selftest"
    need = [base / "expected.json", base / "clean" / "src", base / "vuln" / "src"]
    missing = [str(p.relative_to(config.RULES_DIR)) for p in need if not p.exists()]
    if missing:
        it.status = FAIL
        it.detail = "없음: " + ", ".join(missing)
        it.fix = "rules\\selftest 폴더가 빠졌습니다. 배포판을 다시 풀거나 원본에서 rules 폴더를 복사하세요."
    else:
        try:
            exp = json.loads((base / "expected.json").read_text(encoding="utf-8"))
            it.detail = f"expected.json {len(exp) if hasattr(exp, '__len__') else '?'}항목 · clean/vuln 코퍼스 확인"
        except Exception as exc:                    # noqa: BLE001
            it.status = FAIL
            it.detail = f"expected.json 손상: {exc}"
            it.fix = "rules\\selftest\\expected.json 을 원본에서 복사하세요."
    return it


def _selftest_item(rs) -> Item:
    it = Item(13, "지표·엔진 자체검증(전체)")
    if rs is None or rs.rule_count == 0:
        it.status = FAIL
        it.detail = "지표가 없어 건너뜀"
        it.fix = "11번 항목을 먼저 해결하세요."
        return it
    try:
        from . import selftest
        res = selftest.run(rs, quick=False)
        it.detail = res.summary()
        if not res.passed:
            it.status = FAIL
            it.fix = "실패 항목: " + ", ".join(c.name for c in res.failed[:5]) + \
                     "\n지표 파일이 임의로 수정되었을 수 있습니다. 원본 rules 폴더로 되돌리세요."
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail = f"실행 오류: {exc}"
        it.fix = "data\\logs 의 오류 로그를 확인하세요."
    return it


def _netguard_item() -> Item:
    it = Item(14, "네트워크 차단 장치(로컬 SAST 전용)")
    try:
        from . import netguard
        ok = netguard.self_check()
        it.detail = "점검 중 인터넷 소켓 생성 차단 확인" if ok else "차단이 동작하지 않음"
        if not ok:
            it.status = FAIL
            it.fix = "프로그램 파일이 변조되었을 수 있습니다. 배포판을 다시 받으세요."
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.detail = f"오류: {exc}"
    return it


def _worker_probe(rules_dir: str, rule_ids, corpus: str, files, q) -> None:
    """(자식 프로세스) 워커 초기화 + 코퍼스 점검 → 건수를 큐로 돌려준다."""
    try:
        from .scanner import _worker_chunk, _worker_init
        _worker_init(rules_dir, rule_ids)
        q.put(("ok", len(_worker_chunk((corpus, files))["findings"])))
    except Exception as exc:                        # noqa: BLE001
        q.put(("err", f"{exc.__class__.__name__}: {str(exc)[:120]}"))


def _parallel_item(rs) -> Item:
    """병렬 워커 프로세스가 실제로 뜨고, 직렬과 같은 결과를 내는지 확인한다(배포판 exe 에서 특히 중요).

    v2.3.2 : 워커 기동을 별도 스레드에서 기다리고 90초를 넘기면 경고로 끝낸다 - 백신(V3 등)이 새 exe 의 실행을
    클라우드 분석 동안 보류하면 CreateProcess 가 몇 분씩 멈추는데, 그 때문에 환경 점검·빌드 전체가 멈추지 않게 한다."""
    it = Item(15, "병렬 워커(프로세스) 기동 · 직렬과 결과 동일", required=False)
    if rs is None or rs.rule_count == 0:
        it.status = WARN
        it.detail = "지표가 없어 건너뜀"
        return it
    corpus = config.RULES_DIR / "selftest" / "vuln" / "src"
    if not corpus.exists():
        it.status = WARN
        it.detail = "코퍼스가 없어 건너뜀"
        return it
    import multiprocessing
    import threading
    from .scanner import collect_entries, scan
    files = [(str(p), sz) for p, sz in collect_entries(corpus)]
    serial = scan(corpus, rs, workers=1)
    n_ser = len(serial.findings)
    t0 = time.time()
    result: Dict[str, Any] = {}
    done = threading.Event()
    ctx = multiprocessing.get_context("spawn")
    q = ctx.Queue()
    proc = ctx.Process(target=_worker_probe, args=(rs.rules_dir or str(config.RULES_DIR), tuple(rs.rule_ids),
                                                    str(corpus), files, q), daemon=True)

    def starter() -> None:
        try:
            proc.start()
            result["msg"] = q.get(timeout=120)
        except Exception as exc:                    # noqa: BLE001
            result["exc"] = exc
        finally:
            done.set()

    threading.Thread(target=starter, daemon=True).start()
    if not done.wait(90):
        it.status = WARN
        it.detail = "워커 기동 대기 90초 초과 - 백신이 새 실행 파일을 분석·보류 중일 수 있습니다"
        it.fix = ("병렬 점검이 안 되면 프로그램이 자동으로 직렬로 점검합니다(느려질 뿐 결과는 같음).\n"
                  "백신(V3 등)의 클라우드 분석이 끝난 뒤 다시 실행하거나, 이 폴더를 백신 예외 목록에 추가하세요.")
        try:
            proc.terminate()
        except Exception as exc:                    # noqa: BLE001
            logger.quiet("envcheck.parallel", exc)
        return it
    try:
        proc.join(5)
    except Exception as exc:                        # noqa: BLE001
        logger.quiet("envcheck.parallel", exc)
    if "exc" in result:
        exc = result["exc"]
        it.status = WARN
        it.detail = f"워커를 띄우지 못함: {exc.__class__.__name__}: {str(exc)[:120]}"
        it.fix = ("병렬 점검이 안 되면 프로그램이 자동으로 직렬로 점검합니다(느려질 뿐 결과는 같음).\n"
                  "백신이 자식 프로세스 생성을 막는 경우입니다. 백신 예외 목록에 이 폴더를 추가하세요.")
        return it
    kind, val = result.get("msg", ("err", "응답 없음"))
    if kind != "ok":
        it.status = WARN
        it.detail = f"워커 실행 오류: {val}"
        it.fix = "병렬 점검이 안 되면 프로그램이 자동으로 직렬로 점검합니다. 배포판을 다시 풀거나 백신 예외를 확인하세요."
        return it
    if val == n_ser:
        it.detail = f"워커 1개 기동 {time.time() - t0:.1f}초 · 병렬 {val}건 = 직렬 {n_ser}건"
    else:
        it.status = FAIL
        it.required = True
        it.detail = f"결과 불일치: 병렬 {val}건 / 직렬 {n_ser}건"
        it.fix = "프로그램 파일이 일부만 갱신되었을 수 있습니다. 배포판을 다시 풀어 주세요."
    return it


def _sample_item(rs) -> Item:
    it = Item(16, "예제 소스 점검(샘플점검대상\\src)", required=False)
    sample = config.ROOT_DIR / "샘플점검대상" / "src"
    if not sample.exists():
        it.status = WARN
        it.detail = "예제 폴더 없음 - 건너뜀"
        it.fix = "필수는 아닙니다. 배포판에는 샘플점검대상\\src 가 포함되어야 합니다."
        return it
    if rs is None or rs.rule_count == 0:
        it.status = WARN
        it.detail = "지표가 없어 건너뜀"
        return it
    try:
        from .scanner import scan
        r = scan(sample, rs, workers=1)
        c = r.counts()
        it.detail = (f"파일 {r.files_scanned}개 · 발견 {len(r.findings)}건 "
                     f"(높음 {c.get('높음', 0)} / 중간 {c.get('중간', 0)} / 낮음 {c.get('낮음', 0)} / 정보 {c.get('정보', 0)}) · {r.duration_sec:.1f}초")
        if r.files_scanned == 0 or len(r.findings) == 0:
            it.status = FAIL
            it.required = True
            it.fix = "예제 소스에서 취약점이 하나도 발견되지 않았습니다. 지표(rules)나 예제 폴더가 손상되었습니다."
    except Exception as exc:                        # noqa: BLE001
        it.status = FAIL
        it.required = True
        it.detail = f"점검 오류: {exc}"
    return it


# ------------------------------------------------------------------ 실행

def run(progress: Optional[Callable[[Item], None]] = None, include_sample: bool = True) -> CheckResult:
    res = CheckResult(started_at=_dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    t0 = time.time()

    def add(it: Item) -> None:
        res.items.append(it)
        if progress:
            try:
                progress(it)
            except Exception as _ignored:                       # noqa: BLE001
                logger.quiet("envcheck", _ignored)

    add(_os_item())
    add(_path_item())
    add(_write_item(3, "data 폴더 쓰기 권한", config.DATA_DIR,
                    "이 폴더에 쓸 수 없습니다. 바탕화면·문서 등 쓰기 가능한 폴더로 옮기거나 폴더 속성의 '읽기 전용'을 해제하세요."))
    add(_write_item(4, "임시 폴더 쓰기", Path(tempfile.gettempdir()),
                    "임시 폴더(TEMP)에 쓸 수 없습니다. 환경 변수 TEMP 가 가리키는 폴더의 권한을 확인하세요."))
    add(_disk_item())
    add(_python_item())
    add(_vcruntime_item())
    add(_qt_import_item())
    add(_qt_platform_item())
    add(_db_item())
    rules_it, rs = _rules_item()
    add(rules_it)
    add(_corpus_item())
    add(_selftest_item(rs))
    add(_netguard_item())
    add(_parallel_item(rs))
    if include_sample:
        add(_sample_item(rs))
    res.duration_sec = time.time() - t0
    return res


def save_report(res: CheckResult) -> Optional[Path]:
    try:
        config.ensure_dirs()
        p = config.LOG_DIR / f"환경점검_{_dt.datetime.now():%Y%m%d_%H%M%S}.txt"
        p.write_text(res.text(), encoding="utf-8")
        return p
    except Exception:                               # noqa: BLE001
        return None
