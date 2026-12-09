# -*- coding: utf-8 -*-
"""배포판(EXE) 만들기 - 전체배포판만들기.bat(서버+클라이언트) · 클라이언트배포판만들기.bat 이 호출한다.

왜 .py 인가 : 배치 파일 안의 괄호 블록·따옴표·한글은 cmd 가 잘못 해석하기 쉽다(실제로 안내 파일과
테스트 배치가 깨진 채 만들어졌다). 그래서 배치는 이 스크립트를 부르기만 하고, 모든 논리는 여기 둔다.

만드는 것 (v6.3: 배포용 2가지)
  --all    전체배포판만들기.bat      배포판_전체_v<버전>\\        서버와 클라이언트를 '한 제품'으로 제공
             서버\\                    관리자 PC 한 대 — SecurityServer.exe(서버 구동) + 서버실행.bat · 서버 데이터는 data_server\\
             클라이언트\\              여러 사람 PC — SecurityScanner.exe(클라이언트 구동) + 클라이언트실행.bat · 설치.bat
             클라이언트_설치_v<버전>.exe  클라이언트 설치 프로그램(onefile · 폴더 선택 → 풀기 → 바로가기)
             읽어주세요.txt            + 배포판_전체_v<버전>.zip
  --client 클라이언트배포판만들기.bat  배포판_클라이언트_v<버전>\\  서버에 붙어 쓰는 사람들에게 나눠 주는 클라이언트만
             클라이언트_설치_v<버전>.exe · 클라이언트\\ (설치 없이 쓰는 폴더) · 읽어주세요.txt  + 배포판_클라이언트_v<버전>.zip

  실행 파일 3개 (하나의 _internal 을 같이 씀 · PyInstaller onedir - 임시 폴더에 풀지 않아 백신·임시폴더 정책의 영향을 덜 받는다)
    SecurityServer.exe        서버 구동 (인자 없이 = --server)          → 서버\\ 에만
    SecurityScanner.exe       클라이언트 화면 프로그램 (창 있음)         → 클라이언트\\ 에만
    SecurityScanner_cli.exe   콘솔 엔진 (점검 · PDF · 환경점검 · 자체검증 · 서버가 작업을 돌릴 때 사용) → 둘 다

검증 순서 (하나라도 실패하면 배포판을 만들지 않는다)
  1) 라이브러리 → 2) 소스 사전 검증(문법·이스케이프·모듈·서버 기동·화면 스모크·콘솔 인코딩) → 3) 품질 게이트(12항목)
  → 4) 도구 자체 보안·개인정보 점검 → 5) 환경 체크리스트 → 6) PyInstaller → 7) 빌드 → 8) 폴더 구성
  → 9) 클라이언트 배포판 실행 검증 → 10) 서버 배포판 기동 검증(--all) → 11) 설치 프로그램 → 12) ZIP · 마무리
빌드 흔적(로그 · spec · 중간 산출물)은 모두 build\\ 안에만 둔다. 프로그램 폴더에는 배포판 폴더와 ZIP 만 새로 생긴다.
"""
from __future__ import annotations

import datetime as _dt
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import List, Optional

sys.dont_write_bytecode = True                      # 프로그램 폴더에 __pycache__ 를 남기지 않는다

ROOT = Path(__file__).resolve().parent
PY = sys.executable
IS_WIN = sys.platform.startswith("win")
EXE = ".exe" if IS_WIN else ""
APP_GUI = "SecurityScanner"
APP_CLI = "SecurityScanner_cli"
APP_SRV = "SecurityServer"
SHORTCUT_NAME = "[솔리데오] 보안 취약점 점검 클라이언트"
BUILD_DIR = ROOT / "build"
BUILD_LOG = BUILD_DIR / "빌드로그.txt"
ERROR_FILE = BUILD_DIR / "빌드_오류.txt"
STAGE = BUILD_DIR / "stage"
ENV = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
EXEC_RETRIES, EXEC_RETRY_WAIT = 9, 15            # 새 exe 실행 거부(백신 보류) 시 15초 × 8회(2분) 재시도
MODE = "client" if "--client" in sys.argv[1:] else "all"
ICON: Optional[Path] = None

_log_fp = None


def log(msg: str = "") -> None:
    global _log_fp
    print(msg, flush=True)
    try:
        if _log_fp is None:
            BUILD_DIR.mkdir(parents=True, exist_ok=True)
            _log_fp = open(BUILD_LOG, "w", encoding="utf-8")
            _log_fp.write(f"배포판 빌드 로그 · {_dt.datetime.now():%Y-%m-%d %H:%M:%S}\n")
        _log_fp.write(msg + "\n")
        _log_fp.flush()
    except OSError:
        pass


STEPS_ALL = ["라이브러리 확인", "소스 사전 검증", "품질 게이트", "도구 자체 보안·개인정보 점검", "환경 체크리스트", "PyInstaller 준비",
             "실행 파일 빌드", "배포판 폴더 구성", "클라이언트 배포판 실행 검증", "서버 배포판 기동 검증", "클라이언트 설치 프로그램", "ZIP · 마무리"]
TOTAL_STEPS = len(STEPS_ALL) - (0 if MODE == "all" else 1)
_STEP_NO = [0]
_CURRENT_STEP = ["시작"]


def step(title: str) -> None:
    """단계 표시 — 번호는 호출 순서대로 자동으로 매긴다."""
    _STEP_NO[0] += 1
    _CURRENT_STEP[0] = f"[{_STEP_NO[0]}/{TOTAL_STEPS}] {title}"
    log("")
    log(_CURRENT_STEP[0])


def fail(msg: str, code: int) -> None:
    """실패를 로그·오류 요약 파일에 남기고 종료한다. (실패 원인이 화면에서 사라져도 파일에 남도록)"""
    log("")
    log("[오류] " + msg)
    log(f"       단계 : {_CURRENT_STEP[0]}")
    log(f"       자세한 내용 : {BUILD_LOG}")
    try:
        ERROR_FILE.write_text(f"배포판 빌드 실패 · {_dt.datetime.now():%Y-%m-%d %H:%M:%S} · 종료코드 {code}\n"
                              f"단계 : {_CURRENT_STEP[0]}\n\n{msg}\n\n전체 로그 : {BUILD_LOG}\n", encoding="utf-8")
    except OSError:
        pass
    _open_log()
    sys.exit(code)


def _open_log() -> None:
    """Windows 에서 빌드 로그를 메모장으로 열어 준다(실패 원인을 바로 볼 수 있게)."""
    if IS_WIN and BUILD_LOG.is_file():
        try:
            subprocess.Popen(["notepad.exe", str(BUILD_LOG)])   # noqa: S603,S607
        except OSError:
            pass


class _Result:
    def __init__(self, returncode: int, stdout: str):
        self.returncode, self.stdout, self.stderr = returncode, stdout, ""


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if IS_WIN:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=30)
        else:
            proc.kill()
    except (OSError, subprocess.SubprocessError):
        pass


def run(cmd, cwd: Path, timeout: int = 900, must: bool = True, label: str = "", quiet_hint: str = "", env: Optional[dict] = None) -> _Result:
    """명령을 실행하고 출력을 '실시간으로' 화면과 로그에 남긴다. 30초 동안 출력이 없으면 대기 중임을 알린다
    (새로 만든 exe 는 백신이 분석하는 동안 몇 분씩 멈춰 있을 수 있다). 제한 시간을 넘기면 프로세스 트리를 끝내고 실패 처리.
    자식 출력은 UTF-8 로 읽는다(프로그램 쪽도 파이프로 나갈 때 UTF-8 로 맞춘다 - app.main._ensure_streams)."""
    log(f"    $ {' '.join(str(c) for c in cmd)}")
    t0 = time.time()
    lines: list = []
    proc = None
    last_exc: Optional[OSError] = None
    for attempt in range(1, EXEC_RETRIES + 1):
        try:
            proc = subprocess.Popen([str(c) for c in cmd], cwd=str(cwd), env=env or ENV, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", bufsize=1)
            break
        except PermissionError as exc:                      # WinError 5: 백신이 새 exe 를 붙잡고 있는(실행 보류 · 클라우드 분석) 동안 - 기다렸다가 다시
            last_exc = exc
            if attempt < EXEC_RETRIES:
                log(f"      실행이 거부되었습니다({exc.winerror if hasattr(exc, 'winerror') else exc.errno}) - 백신이 새 실행 파일을 검사 중일 수 있어 {EXEC_RETRY_WAIT}초 뒤 다시 시도합니다 ({attempt}/{EXEC_RETRIES - 1})")
                time.sleep(EXEC_RETRY_WAIT)
        except OSError as exc:
            last_exc = exc
            break
    if proc is None:
        if not must:
            log(f"    → 실행하지 못했습니다: {last_exc}")
            return _Result(-5, f"EXEC_DENIED: {last_exc}")
        fail(f"{label or cmd[0]} 을(를) 실행하지 못했습니다: {last_exc}\n"
             "       백신이 실행을 막았을 수 있습니다(V3 '실행 보류'·격리). 백신 기록을 확인하고 이 폴더를 예외에 넣은 뒤 다시 실행하세요.", 22)
    import threading
    q: list = []
    lock = threading.Lock()

    def reader():
        try:
            for line in proc.stdout:                # type: ignore[union-attr]
                with lock:
                    q.append(line.rstrip("\r\n"))
        except (OSError, ValueError):
            pass
    th = threading.Thread(target=reader, daemon=True)
    th.start()
    last_out = time.time()
    warned = 0
    while True:
        with lock:
            new, q[:] = q[:], []
        for line in new:
            lines.append(line)
            log("      " + line)
            last_out = time.time()
        if proc.poll() is not None and not th.is_alive():
            with lock:
                for line in q:
                    lines.append(line)
                    log("      " + line)
            break
        if time.time() - t0 > timeout:
            _kill_tree(proc)
            fail(f"{label or cmd[0]} 이(가) {timeout}초 안에 끝나지 않아 중단했습니다.\n"
                 "       새로 만든 실행 파일을 백신(V3 등)이 분석·보류하는 동안 멈춰 있었을 가능성이 큽니다.\n"
                 "       → 백신 기록에서 '클라우드 분석'이 끝났는지 확인하고, 이 폴더를 백신 예외에 넣은 뒤 다시 실행하세요.", 20)
        silent = time.time() - last_out
        if silent > 30 * (warned + 1):
            warned += 1
            log(f"      … 대기 중 {int(time.time() - t0)}초 (출력 없음 {int(silent)}초)" + (f" - {quiet_hint}" if quiet_hint else ""))
        time.sleep(0.5)
    rc = proc.returncode if proc.returncode is not None else -1
    log(f"    → 종료코드 {rc} · {time.time() - t0:.1f}초")
    if "codec can't encode" in "\n".join(lines) or "codec can't decode" in "\n".join(lines):
        fail(f"{label or cmd[0]} 출력에서 문자 인코딩 오류가 났습니다(콘솔 cp949 ↔ UTF-8). app.main._ensure_streams 가 먼저 불리는지 확인하세요.", 23)
    if must and rc != 0:
        fail(f"{label or cmd[0]} 실패 (종료코드 {rc})", 21)
    return _Result(rc, "\n".join(lines))


def app_version() -> str:
    m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', (ROOT / "app" / "config.py").read_text(encoding="utf-8"))
    return m.group(1) if m else "1.0.0"


def app_modules() -> list:
    """app · server · client 패키지의 모든 모듈을 hidden import 로 넣는다(동적 import 누락 방지)."""
    mods = []
    for p in list((ROOT / "app").rglob("*.py")) + list((ROOT / "server").rglob("*.py")) + list((ROOT / "client").rglob("*.py")):
        rel = p.relative_to(ROOT).with_suffix("")
        parts = list(rel.parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        mods.append(".".join(parts))
    return sorted(set(mods))


def _rmtree(path: Path, what: str = "") -> None:
    """폴더를 지운다. 없으면 그냥 넘어가고, 잠겨 있으면(백신·탐색기) 2초 간격으로 5번까지 다시 시도한 뒤 실패 처리."""
    last: Optional[OSError] = None
    for attempt in range(5):
        try:
            shutil.rmtree(path)
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            last = exc
            time.sleep(2)
    fail(f"{what or path.name} 폴더를 지우지 못했습니다: {last}\n       실행 중인 exe·탐색기·메모장에서 닫고(백신 검사 중이면 잠시 뒤) 다시 시도하세요.", 10)


def _move(src: Path, dst: Path, what: str = "") -> None:
    """폴더·파일을 옮긴다. 새로 만든 exe 를 백신이 붙잡고 있으면 잠시 실패할 수 있어 5번까지 다시 시도한다."""
    last: Optional[OSError] = None
    for attempt in range(5):
        try:
            shutil.move(str(src), str(dst))
            return
        except OSError as exc:
            last = exc
            time.sleep(2)
    fail(f"{what or src.name} 을(를) {dst} 로 옮기지 못했습니다: {last}\n       백신이 새 exe 를 검사 중일 수 있습니다. 잠시 뒤 다시 실행하세요.", 10)


# ----------------------------------------------------------------------- 1~6
def check_libs() -> None:
    step("라이브러리 확인")
    cp = run([PY, "_라이브러리확인.py"], ROOT, must=False, label="라이브러리 확인")
    if cp.returncode != 0:
        fail("PySide6 가 없거나 불러올 수 없습니다. install.bat 을 먼저 실행하세요.", 2)
    cp = subprocess.run([PY, "-c", "import pypdf; print(pypdf.__version__)"], capture_output=True, text=True, env=ENV)
    if cp.returncode == 0:
        log(f"    pypdf {cp.stdout.strip()} 확인")
    else:
        off = ROOT / "offline_packages"
        if any(off.glob("pypdf*")):
            run([PY, "-m", "pip", "install", "--disable-pip-version-check", "--no-index", f"--find-links={off}", "pypdf"], ROOT, must=False, label="pip pypdf(오프라인)")
        else:
            run([PY, "-m", "pip", "install", "--disable-pip-version-check", "-r", "requirements.txt"], ROOT, must=False, label="pip requirements")
        cp = subprocess.run([PY, "-c", "import pypdf"], capture_output=True, env=ENV)
        if cp.returncode != 0:
            log("    [경고] pypdf 를 설치하지 못했습니다. 배포판에서 PDF 지침 업로드는 동작하지 않습니다(HWPX·DOCX·TXT 는 가능).")
    # v6.4: 발표자료(PPTX) 생성용 python-pptx — 없으면 설치 시도, 그래도 없으면 발표자료만 건너뛴다(배포판에는 영향 없음)
    cp = subprocess.run([PY, "-c", "import pptx; print(pptx.__version__)"], capture_output=True, text=True, env=ENV)
    if cp.returncode == 0:
        log(f"    python-pptx {cp.stdout.strip()} 확인")
    else:
        off = ROOT / "offline_packages"
        if any(off.glob("python_pptx*")):
            run([PY, "-m", "pip", "install", "--disable-pip-version-check", "--no-index", f"--find-links={off}", "python-pptx"], ROOT, must=False, label="pip python-pptx(오프라인)")
        else:
            run([PY, "-m", "pip", "install", "--disable-pip-version-check", "python-pptx"], ROOT, must=False, label="pip python-pptx")
        cp = subprocess.run([PY, "-c", "import pptx"], capture_output=True, env=ENV)
        if cp.returncode != 0:
            log("    [경고] python-pptx 를 설치하지 못했습니다. 발표자료(PPTX)만 만들지 않고 나머지는 정상 진행합니다.")


# 프로그램 폴더 맨 위에 있어야 하는 제품 파일(소스 · 배치 · 안내). 이 밖의 파일은 '제품 파일이 아닌 것'으로 본다.
ROOT_PRODUCT = {
    "_build_dist.py", "_docs_update.py", "_escape_check.py", "_setup_install.py", "_라이브러리확인.py", "_자동복구.py", "_초기화.py",
    "run.py", "requirements.txt", "install.bat", "서버실행.bat", "클라이언트실행.bat", "전체배포판만들기.bat", "클라이언트배포판만들기.bat",
    "GitHub올리기.bat", "사용설명서.md",
}
# 내려받기 · 복사로 생기는 사본 이름: 이름-1 · 이름 (1) · 이름 - 복사본 · 이름 - Copy · 이름_복사본 · 이름_사본 (같은 확장자의 원본이 옆에 있을 때만 사본으로 본다)
_COPY_RX = re.compile(r"^(?P<stem>.+?)(?:-\d{1,2}| ?\(\d{1,2}\)| - 복사본(?: \(\d+\))?| - Copy(?: \(\d+\))?|_복사본|_사본)$", re.IGNORECASE)
_COPY_EXTS = {".py", ".bat", ".md", ".txt", ".js", ".css", ".json", ".html", ".cfg", ".ini"}
_BAK_EXTS = {".bak", ".old", ".orig"}
STRAY_DIR = ROOT / "backup" / "_이전빌드_삭제가능" / "사본_자동정리"
_STRAY_STAMP = time.strftime("%Y%m%d_%H%M%S")
MANUAL_REQUIRED = ("설치_구동_가이드", "쉬운_사용설명서_서버", "쉬운_사용설명서_클라이언트")


def _quarantine(p: Path, why: str) -> Optional[str]:
    """제품에 속하지 않는 파일을 backup\\_이전빌드_삭제가능\\사본_자동정리\\ 로 옮긴다(지우지 않음). 옮긴 파일의 상대 경로를 돌려준다."""
    rel = p.relative_to(ROOT)
    dst = STRAY_DIR / _STRAY_STAMP / rel                          # 실행할 때마다 새 폴더 — 이전에 옮긴 것과 겹치지 않는다
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(p), str(dst))
    except OSError as exc:
        log(f"    [경고] {rel} 을(를) 옮기지 못했습니다({exc.__class__.__name__}) — 직접 지우거나 backup\\ 으로 옮긴 뒤 다시 실행하세요.")
        return None
    log(f"    정리 : {rel} → backup\\_이전빌드_삭제가능\\사본_자동정리\\  ({why})")
    return rel.as_posix()


def tidy_stray_files() -> List[str]:
    """v7.0.3: 품질 게이트가 '제품 파일이 아닌 파일' 때문에 멈추지 않게 미리 정리한다(실제로 GitHub올리기-1.bat 사본의 메일 주소로 G12 가 실패했다).
    ① 제품 파일의 사본(이름-1 · 이름 (1) · - 복사본 · .bak/.old)  ② 프로그램 폴더 맨 위의 제품 파일이 아닌 파일 중 개인정보·비밀 검사에 걸리는 것
    → 모두 backup 으로 '옮긴다'(삭제하지 않음). 제품 파일 자체에 문제가 있으면 건드리지 않고 품질 게이트가 줄 번호와 함께 알려 준다."""
    moved: List[str] = []
    cands = [f for f in ROOT.iterdir() if f.is_file()]
    for pkg in ("app", "server", "client", "installer"):
        d = ROOT / pkg
        if d.is_dir():
            cands += [f for f in d.rglob("*") if f.is_file() and "__pycache__" not in f.parts]
    for f in sorted(cands):
        low = f.suffix.lower()
        if low in _BAK_EXTS and f.with_suffix("").is_file():
            r = _quarantine(f, "백업 사본")
        elif low in _COPY_EXTS and (m := _COPY_RX.match(f.stem)) and f.with_name(m.group("stem") + f.suffix).is_file():
            r = _quarantine(f, f"{m.group('stem')}{f.suffix} 의 사본")
        else:
            continue
        if r:
            moved.append(r)
    try:                                                          # ② 맨 위 폴더의 제품 외 파일 중 개인정보·비밀이 든 것
        import importlib
        probs, _n = importlib.import_module("app.qualitygate").self_audit_pii(ROOT)
    except Exception as exc:                                      # noqa: BLE001 - 사전 정리는 실패해도 빌드를 막지 않는다(게이트가 다시 검사)
        log(f"    [안내] 개인정보 사전 확인을 건너뜁니다: {exc.__class__.__name__}")
        probs = []
    seen = set()
    for line in probs:
        rel = line.split(":", 1)[0]
        if "/" in rel or rel in ROOT_PRODUCT or rel in seen:
            continue
        seen.add(rel)
        f = ROOT / rel
        if f.is_file():
            r = _quarantine(f, "제품 파일이 아닌데 개인정보·비밀 검사에 걸림")
            if r:
                moved.append(r)
    if moved:
        log(f"    프로그램 폴더 정리 {len(moved)}개 — 필요하면 backup\\_이전빌드_삭제가능\\사본_자동정리\\ 에서 되돌리세요.")
    else:
        log("    프로그램 폴더 정리 : 사본 · 제품 외 파일 없음")
    return moved


def check_manuals(ver: str) -> List[str]:
    """v7.0.3: 배포판에 들어갈 매뉴얼 PDF 가 빠짐없이 있는지 · 차례(목차)가 비어 있지 않은지 · 현재 판인지 확인한다(문제는 경고로 알린다)."""
    mm = ".".join(ver.split(".")[:2])
    man = ROOT / "매뉴얼"
    warn: List[str] = []
    pdfs = sorted(f for f in man.glob("*.pdf") if not f.name.startswith("~$")) if man.is_dir() else []
    for stem in MANUAL_REQUIRED:
        if not any(f.name.startswith(stem) and f"_v{mm}" in f.name for f in pdfs):
            warn.append(f"{stem}_v{mm}.pdf 가 매뉴얼 폴더에 없습니다")
    try:
        from pypdf import PdfReader
    except ImportError:
        PdfReader = None                                          # type: ignore[assignment]
    for f in pdfs:
        if PdfReader is None or not f.name.startswith(MANUAL_REQUIRED):
            continue
        try:
            rd = PdfReader(str(f))
            pages = len(rd.pages)
            toc = [ln for ln in (rd.pages[1].extract_text() or "").splitlines() if ln.strip()] if pages > 1 else []
            first = (rd.pages[0].extract_text() or "")
        except Exception as exc:                                  # noqa: BLE001 - 깨진 PDF 도 경고로
            warn.append(f"{f.name} 을(를) 읽지 못했습니다({exc.__class__.__name__})")
            continue
        if sum(1 for ln in toc if re.search(r"\d\s*$", ln)) < 5:
            warn.append(f"{f.name} 의 차례(2쪽)가 비어 있습니다 — 매뉴얼을 다시 만들어야 합니다(_docs_update.py --pdf)")
        if ver not in first and f"v{mm}" not in first:
            warn.append(f"{f.name} 표지에 현재 판(v{mm})이 보이지 않습니다")
    if warn:
        for w in warn:
            log(f"    [경고] 매뉴얼 : {w}")
    else:
        log(f"    매뉴얼 확인 : PDF {len(pdfs)}개 · 필수 3종 있음 · " + ("차례 정상" if PdfReader is not None else "차례 확인 건너뜀(pypdf 없음)") + f" · v{mm}")
    return warn


def preflight_source() -> None:
    """배포판을 만들기 전에 소스 자체를 먼저 검증한다 — 문법·경고(SyntaxWarning 도 오류로) · 이스케이프 · 모듈 적재 · 서버 기동 · 화면 스모크
    · (v6.3) 콘솔 인코딩: 출력이 cp949 파이프로 갈 때도 죽지 않는지(EXE 검증 단계에서 실제로 났던 UnicodeEncodeError 재발 방지)."""
    step("소스 사전 검증 (문법·경고 0 · 이스케이프 · 모듈 적재 · 서버 기동 · 화면 스모크 · 콘솔 인코딩)")
    tidy_stray_files()                                            # v7.0.3 사본 · 제품 외 파일 정리(게이트가 이런 파일 때문에 멈추지 않게)
    check_manuals(app_version())                                  # v7.0.3 배포판에 들어갈 매뉴얼 PDF 확인(차례 · 판)
    code = (
        f"import compileall, sys, warnings, pathlib, os\nos.chdir({str(ROOT)!r})\n"
        "warnings.simplefilter('error', SyntaxWarning)\n"
        "bad = []\n"
        "for d in ('app', 'server', 'client', 'installer'):\n"
        "    for f in pathlib.Path(d).rglob('*.py'):\n"
        "        try:\n"
        "            compile(f.read_text(encoding='utf-8'), str(f), 'exec')\n"
        "        except Exception as exc:\n"
        "            bad.append(f'{f}: {exc.__class__.__name__}: {exc}')\n"
        "for f in ('_build_dist.py', 'run.py', '_setup_install.py', '_자동복구.py', '_초기화.py', '_라이브러리확인.py', '_escape_check.py'):\n"
        "    if pathlib.Path(f).is_file():\n"
        "        try:\n"
        "            compile(pathlib.Path(f).read_text(encoding='utf-8'), f, 'exec')\n"
        "        except Exception as exc:\n"
        "            bad.append(f'{f}: {exc.__class__.__name__}: {exc}')\n"
        "print('\\n'.join(bad) if bad else '    문법·경고 검사 통과')\n"
        "sys.exit(1 if bad else 0)\n"
    )
    BUILD_DIR.mkdir(exist_ok=True)
    chk_py = BUILD_DIR / "_preflight_syntax.py"
    chk_py.write_text(code, encoding="utf-8")
    cp = run([PY, "-W", "error::SyntaxWarning", "-W", "error::DeprecationWarning", str(chk_py)], ROOT, must=False, label="문법·경고 검사")
    if cp.returncode != 0:
        fail("소스에 문법 오류 또는 경고(SyntaxWarning)가 있습니다. 위 파일을 고친 뒤 다시 실행하세요.", 4)
    cp = run([PY, "_escape_check.py"], ROOT, must=False, label="이스케이프 검사")
    if cp.returncode != 0:
        fail("문자열에 잘못된 이스케이프(백슬래시)가 있습니다. 위 파일:줄 을 고친 뒤 다시 실행하세요.", 4)
    mods = f"import sys; sys.path.insert(0, {str(ROOT)!r})\nimport app.main, app.scanner, app.taint, app.suppress, app.interop, app.pdf_report, app.qualitygate, server.main, server.views, server.views_admin, server.api, server.selfcheck, client.main, client.ui.window, client.sync; print('    모듈 적재 통과')"
    mod_py = BUILD_DIR / "_preflight_import.py"
    mod_py.write_text(mods, encoding="utf-8")
    cp = run([PY, str(mod_py)], ROOT, must=False, label="모듈 적재")
    if cp.returncode != 0:
        fail("서버·클라이언트 모듈을 불러오지 못했습니다. 위 오류를 확인하세요.", 4)
    chk = BUILD_DIR / "_preflight_server"
    _rmtree(chk, "사전 검증 데이터")
    # 콘솔 인코딩 검증: 일부러 cp949 파이프 환경으로 실행 - 프로그램이 스스로 UTF-8 로 바꾸므로 '—' 같은 글자가 있어도 죽지 않아야 한다
    env949 = dict(ENV, PYTHONIOENCODING="cp949:strict", PYTHONUTF8="0")
    cp = run([PY, "-m", "app.main", "--server", "--check", "--host", "127.0.0.1", "--port", "18443", "--data", str(chk)], ROOT,
             timeout=300, must=False, label="서버 기동 점검(소스 · cp949 파이프)", env=env949)
    if cp.returncode != 0 or "기동 점검 통과" not in (cp.stdout or ""):
        fail("소스 상태에서 서버 기동 점검이 실패했습니다. 위 오류를 확인하세요.", 4)
    cp = run([PY, "-m", "app.main", "--smoke"], ROOT, timeout=300, must=False, label="클라이언트 화면 스모크", env=env949)
    if cp.returncode != 0:
        fail("클라이언트 화면 스모크 테스트가 실패했습니다. 위 오류를 확인하세요.", 4)
    _rmtree(chk, "사전 검증 데이터")


def gate_source() -> None:
    step("품질 게이트 12항목 (자체검증 · 규칙 위생 · 결정성 · 병렬 · 선택 정합성 · 성능 · 자체점검 · 결과 정합성 · 오탐 회귀 · 타 도구 왕복 · 지표 중복 없음 · 개인정보/비밀 0건)")
    cp = run([PY, "-m", "app.main", "--gate"], ROOT, timeout=1200, must=False, label="품질 게이트")
    if cp.returncode != 0:
        fail("품질 게이트에 실패해 배포판을 만들지 않습니다. 위 ✗ 항목과 data\\reports\\품질게이트\\ 보고서를 확인하세요.\n"
             "       · G12(개인정보·비밀) 가 가리키는 파일이 제품 파일이면 그 줄을 고치고, 메모·사본 같은 파일이면 프로그램 폴더 밖(backup\\ 등)으로 옮긴 뒤 다시 실행하세요.\n"
             "       · 사본(이름-1 · 이름 (1) · - 복사본)과 맨 위 폴더의 제품 외 파일은 2단계에서 자동으로 backup\\_이전빌드_삭제가능\\사본_자동정리\\ 로 옮깁니다.", 5)


def selfaudit_source() -> None:
    """v6.3: 소스를 빌드할 때마다 도구 자신을 점검한다 - 자체 SAST(루트 스크립트·설치 스크립트 포함) + 개인정보·비밀 하드코딩."""
    step("도구 자체 보안·개인정보 점검 (자체 SAST 높음·중간·낮음 0건 · 주민번호/전화/이메일/카드/비밀번호 상수/개인 경로 0건)")
    cp = run([PY, "-m", "app.main", "--selfaudit"], ROOT, timeout=600, must=False, label="자체 보안·개인정보 점검")
    if cp.returncode != 0:
        fail("도구 자체 보안·개인정보 점검에 실패해 배포판을 만들지 않습니다. 위 항목(파일:줄)을 고친 뒤 다시 실행하세요.", 11)


def envcheck_source() -> None:
    step("소스 환경 체크리스트")
    cp = run([PY, "-m", "app.main", "--check-quick"], ROOT, must=False, label="환경점검")
    if cp.returncode != 0:
        fail("빌드 PC 의 환경 점검에 실패했습니다. 위 ✗ 항목을 해결한 뒤 다시 실행하세요.", 8)


def ensure_pyinstaller() -> None:
    step("PyInstaller 준비")
    cp = subprocess.run([PY, "-c", "import PyInstaller; print(PyInstaller.__version__)"], capture_output=True, text=True, env=ENV)
    if cp.returncode == 0:
        log(f"    이미 설치됨 : PyInstaller {cp.stdout.strip()}")
        return
    off = ROOT / "offline_packages"
    if any(off.glob("pyinstaller*")):
        run([PY, "-m", "pip", "install", "--disable-pip-version-check", "--no-index", f"--find-links={off}", "pyinstaller"], ROOT, must=False, label="pip(오프라인)")
    else:
        run([PY, "-m", "pip", "install", "--disable-pip-version-check", "pyinstaller"], ROOT, must=False, label="pip")
    cp = subprocess.run([PY, "-c", "import PyInstaller"], capture_output=True, env=ENV)
    if cp.returncode != 0:
        fail("PyInstaller 설치에 실패했습니다. 폐쇄망이라면 다른 PC 에서\n"
             "       pip download pyinstaller -d offline_packages  결과를 offline_packages 폴더에 넣고 다시 실행하세요.", 3)


# ----------------------------------------------------------------------- 7
SPEC_TMPL = '''# -*- mode: python ; coding: utf-8 -*-
# _build_dist.py 가 자동 생성. 직접 고치지 말 것.
block_cipher = None
hiddenimports = {hidden!r}
excludes = {excludes!r}

a = Analysis(
    [{runpy!r}],
    pathex=[{root!r}],
    binaries=[],
    datas=[({static!r}, 'server/static')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={{}},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

def _exe(name, console):
    return EXE(
        pyz, a.scripts, [],
        exclude_binaries=True,
        name=name,
        icon={icon!r},
        version={verfile!r},
        debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
        console=console, disable_windowed_traceback=False,
        argv_emulation=False, target_arch=None, codesign_identity=None, entitlements_file=None,
    )

exe_gui = _exe({gui!r}, False)      # 클라이언트 화면
exe_cli = _exe({cli!r}, True)       # 콘솔 엔진
exe_srv = _exe({srv!r}, True)       # 서버 구동 (인자 없이 --server)
coll = COLLECT(
    exe_gui, exe_cli, exe_srv, a.binaries, a.datas,
    strip=False, upx=False, upx_exclude=[],
    name={gui!r},
)
'''

# 쓰지 않는 무거운 Qt 모듈 - 크기와 백신 오탐 표면을 줄인다 (화면은 QtCore/QtGui/QtWidgets 만 쓴다)
EXCLUDES = [
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick",
    "PySide6.QtWebChannel", "PySide6.QtWebSockets", "PySide6.QtWebView",
    "PySide6.Qt3DCore", "PySide6.Qt3DRender", "PySide6.Qt3DInput", "PySide6.Qt3DLogic",
    "PySide6.Qt3DAnimation", "PySide6.Qt3DExtras",
    "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuickWidgets", "PySide6.QtQuick3D",
    "PySide6.QtQuickControls2", "PySide6.QtQuickTest",
    "PySide6.QtMultimedia", "PySide6.QtMultimediaWidgets", "PySide6.QtSpatialAudio",
    "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtGraphs",
    "PySide6.QtPdf", "PySide6.QtPdfWidgets", "PySide6.QtBluetooth", "PySide6.QtNfc",
    "PySide6.QtPositioning", "PySide6.QtLocation", "PySide6.QtSensors", "PySide6.QtSerialPort",
    "PySide6.QtSerialBus", "PySide6.QtRemoteObjects", "PySide6.QtScxml", "PySide6.QtStateMachine",
    "PySide6.QtTextToSpeech", "PySide6.QtHttpServer", "PySide6.QtDesigner", "PySide6.QtHelp",
    "PySide6.QtUiTools", "PySide6.QtOpenGL", "PySide6.QtOpenGLWidgets", "PySide6.QtSql",
    "PySide6.QtTest", "PySide6.QtXml", "PySide6.QtSvg", "PySide6.QtSvgWidgets", "PySide6.QtNetwork",
    "PySide6.QtNetworkAuth", "PySide6.QtConcurrent", "PySide6.QtDBus", "PySide6.QtPrintSupport",
    "PySide6.QtAsyncio", "PySide6.QtExampleIcons",
    "tkinter", "unittest", "pydoc", "doctest", "xmlrpc", "curses", "lib2to3",
    "pptx", "lxml", "PIL", "xlsxwriter",                    # v6.4: 발표자료 생성은 빌드 PC(소스)에서만 - exe 에는 넣지 않는다
]


def write_version_info(path: Path, ver: str) -> Path:
    """PyInstaller 용 Windows 버전 정보 파일(VSVersionInfo)."""
    nums = [int(x) if x.isdigit() else 0 for x in (ver.split(".") + ["0", "0", "0", "0"])[:4]]
    tup = ", ".join(str(n) for n in nums)
    txt = f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(filevers=({tup}), prodvers=({tup}), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'SOLIDEO Co., Ltd. (Cho Sung Yong)'),
      StringStruct('FileDescription', 'SOLIDEO Source Code Security Scanner (offline SAST, local PC only)'),
      StringStruct('FileVersion', '{ver}'),
      StringStruct('InternalName', 'SecurityScanner'),
      StringStruct('LegalCopyright', 'Copyright (C) 2026 Cho Sung Yong. All rights reserved.'),
      StringStruct('OriginalFilename', 'SecurityScanner.exe'),
      StringStruct('ProductName', '[SOLIDEO] Security Vulnerability Scanner'),
      StringStruct('ProductVersion', '{ver}'),
      StringStruct('Comments', 'Static source code analysis only. No network access, no attack functions.')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(txt, encoding="utf-8")
    return path


def build(ver: str) -> Path:
    global ICON
    step("실행 파일을 만듭니다 (3~10분, 창을 닫지 마세요)")
    work, distp = BUILD_DIR / "pyinstaller", BUILD_DIR / "dist"
    for child in list(BUILD_DIR.iterdir()):                     # 이전 빌드 흔적은 로그만 빼고 모두 비운다
        if child.name in (BUILD_LOG.name, ERROR_FILE.name):
            continue
        if child.is_dir():
            _rmtree(child, f"이전 빌드({child.name})")
        else:
            child.unlink()
    # 실행 파일 아이콘 = 회사 CI 심볼 (app/ui/ci.py 에 내장된 그림으로 .ico 생성 - 없어도 빌드는 진행)
    icon = None
    if IS_WIN:
        ico = BUILD_DIR / "ci_solideo.ico"
        cp = subprocess.run([PY, "-c", f"from app.ui.ci import write_ico; write_ico(r'{ico}')"], cwd=str(ROOT), capture_output=True, text=True, env=ENV)
        if cp.returncode == 0 and ico.is_file() and ico.stat().st_size > 0:
            icon = str(ico)
            ICON = ico
            log(f"    아이콘 : {ico.name} ({ico.stat().st_size:,} B)")
        else:
            log("    [경고] 아이콘 파일을 만들지 못해 기본 아이콘으로 빌드합니다: " + (cp.stderr or "").strip()[-200:])
    # 버전 정보 리소스(회사·제품·버전·설명) - 백신 휴리스틱은 버전 정보가 없는 무서명 exe 를 더 의심한다.
    verfile = None
    try:
        verfile = str(write_version_info(BUILD_DIR / "version_info.txt", ver))
        log(f"    버전 정보 리소스 : {Path(verfile).name} (v{ver})")
    except OSError as exc:
        log(f"    [경고] 버전 정보 리소스를 만들지 못했습니다: {exc}")
    spec = BUILD_DIR / f"{APP_GUI}.spec"
    spec.write_text(SPEC_TMPL.format(hidden=app_modules(), excludes=EXCLUDES, root=str(ROOT), runpy=str(ROOT / "run.py"), static=str(ROOT / "server" / "static"),
                                     gui=APP_GUI, cli=APP_CLI, srv=APP_SRV, icon=icon, verfile=verfile), encoding="utf-8")
    log(f"    spec 작성 : build\\{spec.name} (hidden import {len(app_modules())}개, 제외 {len(EXCLUDES)}개)")
    cp = run([PY, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN", "--workpath", str(work), "--distpath", str(distp), str(spec)],
             ROOT, timeout=1800, must=False, label="PyInstaller")
    if cp.returncode != 0:
        err = [ln for ln in (cp.stdout or "").splitlines() if "ERROR" in ln or "Error" in ln][-3:]
        fail("PyInstaller 가 실패했습니다 (종료코드 %d).\n       %s\n"
             "       - 백신이 차단했을 수 있습니다: 이 폴더를 백신 예외에 넣거나 잠시 중지 후 재시도\n"
             "       - build 폴더를 지우고 다시 실행" % (cp.returncode, "\n       ".join(err) or "위 출력의 ERROR 줄을 확인하세요."), 4)
    out = distp / APP_GUI
    exes = [out / (n + EXE) for n in (APP_GUI, APP_CLI, APP_SRV)]
    if not all(e.is_file() for e in exes):
        fail("실행 파일이 만들어지지 않았습니다.\n"
             "       - 백신이 차단했을 수 있습니다: 이 폴더를 백신 예외에 넣거나 잠시 중지 후 재시도\n"
             "       - build 폴더를 지우고 다시 실행", 4)
    plat = out / "_internal" / "PySide6" / "plugins" / "platforms"
    if IS_WIN and not (plat / "qwindows.dll").is_file():
        fail("화면 플러그인(qwindows.dll)이 빠졌습니다. PySide6 설치가 손상되었을 수 있습니다. install.bat 재실행 후 다시 시도하세요.", 4)
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    log(f"    생성 : {', '.join(e.name for e in exes)}, _internal ({size / 1024 / 1024:.0f} MB)")
    sign_exes(exes)
    return out


SIGN_STATUS = {"signed": False, "detail": "코드 서명 안 함"}


def _find_signtool():
    cands = []
    for root in (Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "bin",
                 Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Kits" / "10" / "bin"):
        cands += sorted(root.glob("*/x64/signtool.exe"), reverse=True)
    env = os.environ.get("SIGNTOOL")
    if env and Path(env).is_file():
        cands.insert(0, Path(env))
    return cands[0] if cands else None


def sign_exes(files) -> None:
    """코드 서명 (있을 때만). 무서명 exe 는 백신(V3 등)이 '알 수 없는 파일'로 보고 클라우드 분석에 올리거나 의심한다 -
    서명 인증서가 있으면 여기서 자동으로 서명해 평판 문제를 근본적으로 없앤다.

    인증서 : 프로그램 폴더의 서명인증서.pfx 또는 환경변수 SIGN_PFX 경로
    비밀번호: 환경변수 SIGN_PFX_PASSWORD, 없으면 콘솔에서 입력(화면에 표시되지 않음)
    signtool : Windows SDK 의 signtool.exe 자동 탐색(또는 환경변수 SIGNTOOL). 타임스탬프 서버는 인터넷이 될 때만 시도.
    """
    global SIGN_STATUS
    if not IS_WIN:
        SIGN_STATUS = {"signed": False, "detail": "코드 서명 안 함 (Windows 가 아님)"}
        return
    pfx = os.environ.get("SIGN_PFX") or str(ROOT / "서명인증서.pfx")
    if not Path(pfx).is_file():
        SIGN_STATUS = {"signed": False, "detail": "코드 서명 안 함 - 인증서 없음 (서명인증서.pfx 를 프로그램 폴더에 두면 자동 서명)"}
        log("    코드 서명 : 인증서 없음 → 무서명 빌드 (백신 평판을 위해 출시 시 서명 권장 · 백신_오탐_안내.txt 참조)")
        return
    tool = _find_signtool()
    if tool is None:
        SIGN_STATUS = {"signed": False, "detail": "코드 서명 안 함 - signtool.exe 없음 (Windows SDK 설치 또는 SIGNTOOL 환경변수)"}
        log("    [경고] 서명 인증서는 있으나 signtool.exe 를 찾지 못했습니다 (Windows SDK 'Windows App Certification Kit' 설치).")
        return
    pw = os.environ.get("SIGN_PFX_PASSWORD")
    if pw is None:
        try:
            import getpass
            pw = getpass.getpass("    서명 인증서(.pfx) 비밀번호 (없으면 Enter): ")
        except (EOFError, OSError):
            pw = ""
    ok_all = True
    for f in files:
        base = [str(tool), "sign", "/f", pfx] + (["/p", pw] if pw else []) + ["/fd", "SHA256",
                "/d", f"[SOLIDEO] Security Vulnerability Scanner v{app_version()}"]
        done = False
        for ts in (["/tr", "http://timestamp.digicert.com", "/td", "SHA256"], ["/tr", "http://timestamp.sectigo.com", "/td", "SHA256"], []):
            cp = subprocess.run(base + ts + [str(f)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
            if cp.returncode == 0:
                log(f"    서명 완료 : {f.name}" + ("" if ts else " (타임스탬프 없음 - 인터넷 불가)"))
                done = True
                break
        if not done:
            ok_all = False
            log(f"    [경고] 서명 실패 : {f.name} - {(cp.stderr or cp.stdout or '').strip()[-200:]}")
    SIGN_STATUS = {"signed": ok_all, "detail": "코드 서명 완료 (SHA256)" if ok_all else "코드 서명 일부 실패 - 로그 확인"}


# ----------------------------------------------------------------------- 8
BAT_HEAD = "@echo off\r\nchcp 65001 >nul\r\ncd /d \"%~dp0\"\r\n"


def write_bat(path: Path, lines: list) -> None:
    # 한 줄짜리 명령만 쓴다 - 괄호 블록·복잡한 따옴표는 cmd 가 한글과 섞이면 오해석한다
    path.write_bytes((BAT_HEAD + "\r\n".join(lines) + "\r\n").encode("ascii"))   # 한글 없이(ASCII) - cmd 해석 사고 방지


def _archive_old_dists(ver: str) -> None:
    """이전 버전 배포판(폴더·ZIP·설치 exe)은 backup/배포판_구버전 으로 옮겨 프로그램 폴더에 최신 것만 남긴다."""
    old = ROOT / "backup" / "배포판_구버전"
    moved = []
    keep = {f"배포판_전체_v{ver}", f"배포판_전체_v{ver}.zip", f"배포판_클라이언트_v{ver}", f"배포판_클라이언트_v{ver}.zip"}
    cands = [p for pat in ("배포판_*", "클라이언트_설치_v*.exe") for p in ROOT.glob(pat)]
    for p in cands:
        if p.name in keep:
            continue                                            # 현재 버전 결과물(전체·클라이언트)은 그대로 - 이번에 만드는 것은 마지막 단계에서 새로 쓴다
        try:
            old.mkdir(parents=True, exist_ok=True)
            dst = old / f"{p.stem}_{time.strftime('%Y%m%d_%H%M%S')}{p.suffix}"
            _move(p, dst, f"이전 배포판 {p.name}")
            moved.append(p.name)
        except OSError as exc:
            log(f"       (경고) {p.name} 을 backup 으로 옮기지 못했습니다: {exc}")
    if moved:
        log(f"       이전 배포판 {len(moved)}개 → backup\\배포판_구버전\\ : {', '.join(moved)}")


# 배포판에 넣는 것 / 넣지 않는 것 (v6.4.1)
#   넣는다  : 실행 파일 + _internal · rules(점검 지표 · 자체검증 코퍼스 · 오탐 확정 목록 - 실행에 필요) · 매뉴얼 PDF(안내자료) · 점검항목 목록 · 라이선스 고지
#             · 예제 소스(환경 체크리스트 16번이 사용) · 읽어주세요 · 백신 안내 · 해시 · 검증 결과
#   넣지 않는다: 프로그램 정의서 · 발표자료 · 사용설명서.md(개발 이력) · 매뉴얼 DOCX(편집 원본) · 구성도 이미지 · 소스(.py) · 빌드 스크립트 · data
DIST_DOCS = ("점검항목_목록.md", "라이선스_고지.txt")


def _copy_common(dist: Path, out: Path, manual_filter, exes: List[str]) -> None:
    """exe(지정한 것만) + _internal + 지표 + 안내자료(매뉴얼 PDF · 점검항목 목록 · 라이선스) + 예제. 개발 단계 자료는 넣지 않는다."""
    shutil.copytree(out / "_internal", dist / "_internal")
    for n in exes:
        shutil.copy2(out / (n + EXE), dist / (n + EXE))
    shutil.copytree(ROOT / "rules", dist / "rules", ignore=shutil.ignore_patterns("backup", "__pycache__", "*.pyc"))
    (dist / "docs").mkdir(exist_ok=True)
    for n in DIST_DOCS:
        try:
            shutil.copy2(ROOT / "docs" / n, dist / "docs" / n)
        except FileNotFoundError:
            pass
    try:                                                          # v5.0.2 라이선스 고지 (지침·표준·Qt LGPL) - 항상 최신으로 다시 쓴다
        import importlib
        lic = importlib.import_module("app.licenses")
        (dist / "라이선스_고지.txt").write_text(lic.notice_text(), encoding="utf-8")
        (dist / "docs" / "라이선스_고지.txt").write_text(lic.notice_text(), encoding="utf-8")
    except (ImportError, OSError) as exc:
        log(f"    라이선스 고지 생성 실패: {exc}")
    (dist / "매뉴얼").mkdir(exist_ok=True)
    n_man = 0
    try:
        for f in (ROOT / "매뉴얼").iterdir():
            if f.is_file() and f.suffix.lower() == ".pdf" and not f.name.startswith("~$") and manual_filter(f.name):
                shutil.copy2(f, dist / "매뉴얼" / f.name)
                n_man += 1
        log(f"    매뉴얼(PDF) {n_man}개 포함 · 정의서·발표자료·DOCX 원본·사용설명서.md 는 넣지 않음")
    except FileNotFoundError:
        log("    [경고] 매뉴얼 폴더가 없어 배포판에 매뉴얼이 들어가지 않습니다.")
    try:                                                          # 도구와 함께 만든 예제 소스만 (업무 소스는 절대 포함하지 않음)
        shutil.copytree(ROOT / "샘플점검대상" / "src", dist / "샘플점검대상" / "src")
    except FileNotFoundError:
        pass
    (dist / "data").mkdir(exist_ok=True)


def _dist_content_check(dist: Path) -> List[str]:
    """배포판에 개발 단계 자료가 섞이지 않았는지 확인 - 소스(.py) · 정의서 · 발표자료 · DOCX · 빌드 스크립트 · 비밀번호 파일 · DB 가 있으면 목록으로."""
    bad: List[str] = []
    for p in dist.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(dist).as_posix()
        if rel.startswith(("_internal/", "rules/", "샘플점검대상/")):     # 실행 라이브러리 · 지표 코퍼스(일부러 취약한 예제) · 예제 소스는 데이터
            continue
        low = p.name.lower()
        if p.suffix.lower() in (".py", ".docx", ".pptx", ".spec", ".pyc", ".db", ".tgz") or "정의서" in p.name or "제품소개" in p.name \
                or low in ("사용설명서.md", "_build_dist.py", "requirements.txt") or "비밀번호" in p.name or p.name.startswith("설치로그"):
            bad.append(rel)
    return bad


def assemble_client(ver: str, out: Path) -> Path:
    """클라이언트 (여러 PC 에 설치) → build\\stage\\클라이언트 (검증 뒤 배포판 폴더로 옮긴다)."""
    dist = STAGE / "클라이언트"
    dist.mkdir(parents=True)
    _copy_common(dist, out, lambda n: "서버" not in n, [APP_GUI, APP_CLI])
    write_bat(dist / "설치.bat", [
        "title SecurityScanner client - setup (first run only)",
        f'"{APP_CLI}.exe" --setup',
        'if errorlevel 1 (echo. & echo [INFO] Fix the items marked X above, then run this again. & pause & exit /b 8)',
        "echo.",
        f'start "" "{APP_GUI}.exe"',
        "timeout /t 3 >nul",
    ])
    write_bat(dist / "클라이언트실행.bat", [
        "title SecurityScanner client",
        f'start "" "{APP_GUI}.exe"',
    ])
    (dist / "읽어주세요.txt").write_text(f"""[솔리데오] 보안 취약점 점검 클라이언트 v{ver}
© 2026 Cho Sung Yong. All rights reserved.

■ 설치 (3단계)
  1. 클라이언트_설치_v{ver}.exe 더블클릭 → [설치]      (Python · 인터넷 · 관리자 권한 모두 필요 없음)
  2. 바탕화면의 「{SHORTCUT_NAME}」 아이콘으로 실행   (또는 이 폴더의 클라이언트실행.bat / SecurityScanner.exe)
  3. [4 서버 연결] 에 서버 주소(http://서버IP:8443) · 등록키 · 이름을 넣고 [서버에 등록]   (서버가 없어도 점검은 됩니다)
  * 설치 프로그램 없이 이 폴더째 쓰려면 : 로컬 디스크에 두고 설치.bat 한 번(환경 확인 + 바로가기).
    네트워크 드라이브 · Program Files · 압축 미리보기 창에서 실행 금지.

■ 사용 (메뉴 4개)
  1 점검하기     폴더 고르고 [취약점 점검 시작]  → 끝나면 PDF 보고서 자동 생성
  2 결과 보기    위험도 · 신뢰도 · 영역 필터 · 항목 클릭 → 왜 위험한가 · 어떻게 고치나 · 걸린 코드
  3 보고서·이력  [보고서 열기] · [서버로 업로드] · [오류 로그 보기]
  4 서버 연결    등록 · 지표 동기화 · 연결 확인
  기능 옆 ! 아이콘 = 그 자리 도움말.  [사용 설명서] 버튼 = 매뉴얼\\쉬운_사용설명서_클라이언트 PDF.

■ 문제가 있을 때
  - "Windows 의 PC 보호" 창 → [추가 정보] → [실행]      - 백신 차단 → 백신_오탐_안내.txt 참고 후 폴더를 예외 등록
  - 창이 안 뜸 → 설치.bat 다시 실행(환경 16항목 확인)   - 서버 연결 안 됨 → 주소 · 서버 PC 방화벽 8443 포트 확인
  - 오류 내용 : [3 보고서·이력 → 오류 로그 보기] 또는 data\\logs\\error_날짜.txt
""", encoding="utf-8")
    log(f"    클라이언트 구성 : {dist.relative_to(ROOT)}  ({APP_GUI}.exe · {APP_CLI}.exe · 클라이언트실행.bat · 설치.bat)")
    return dist


def assemble_server(ver: str, out: Path) -> Path:
    """서버 (관리자 PC 한 대) → build\\stage\\서버. 구동 파일은 SecurityServer.exe(= 서버) 와 서버실행.bat."""
    dist = STAGE / "서버"
    dist.mkdir(parents=True)
    _copy_common(dist, out, lambda n: "클라이언트" not in n, [APP_SRV, APP_CLI])
    (dist / "data_server").mkdir(exist_ok=True)
    write_bat(dist / "서버실행.bat", [
        "title SecurityScanner SERVER - http://localhost:8443/",
        "echo ==================================================================",
        "echo   [SOLIDEOS] Security Scanner SERVER",
        "echo   Starts the server on port 8443 and opens your browser.",
        "echo   First run: the browser shows the admin password setup page.",
        "echo   Close this window to stop the server.",
        "echo ==================================================================",
        f'"{APP_CLI}.exe" --check-quick >nul 2>&1',
        f'if errorlevel 1 "{APP_CLI}.exe" --check-quick & echo. & echo [INFO] Fix the items marked X above, then run this again. & pause & exit /b 8',
        f'"{APP_SRV}.exe" --host 0.0.0.0 --port 8443 --open',
        'if not "%ERRORLEVEL%"=="0" (echo. & echo [ERROR] The server stopped. See data_server\\logs. If port 8443 is in use, close the other program and run again.)',
        "pause",
    ])
    write_bat(dist / "서버실행_이PC만.bat", [
        "title SecurityScanner SERVER (local only) - http://127.0.0.1:8443/",
        f'"{APP_SRV}.exe" --host 127.0.0.1 --port 8443 --open',
        "pause",
    ])
    (dist / "읽어주세요_서버.txt").write_text(f"""[솔리데오] 보안 취약점 자동점검 서버 v{ver} - 배포판 (관리자 PC 한 대에 설치)
© 2026 Cho Sung Yong. All rights reserved.

■ 설치 · 시작 (Python 설치 필요 없음 · 인터넷 불필요 · 폐쇄망 LAN 안에서만 동작) — 한 파일이면 끝
  1. 이 '서버' 폴더를 서버로 쓸 PC 의 로컬 디스크에 둡니다 (예: C:\\SecurityServer)
  2. 서버실행.bat 을 더블클릭합니다 → 환경 확인 → 서버 시작 → 브라우저가 자동으로 열립니다
     (SecurityServer.exe 를 직접 실행해도 같습니다 · 기본 = LAN 전체 8443 포트)
  3. 처음이면 '초기 설정' 화면이 뜹니다 → admin 비밀번호를 정하면 바로 대시보드로 들어갑니다 (기본 등록키도 자동 생성)
  4. 대시보드의 '클라이언트 연결 안내' 에 나온 서버 주소와 등록키를 사용자에게 알려 줍니다
  5. Windows 방화벽에서 8443 포트(TCP) 수신을 허용해야 다른 PC 가 접속할 수 있습니다 (LAN 만 허용 권장)
  * 서버 창을 닫으면 서버가 꺼집니다. 항상 켜 두려면 작업 스케줄러에 '로그온 시 서버실행.bat' 을 등록하세요.
  * 초기 설정 화면을 놓쳤으면 서버 PC 에서 http://localhost:8443/setup 을 엽니다. (임시 비밀번호: data_server\\초기관리자비밀번호.txt)
  * 관리자 비밀번호(아이디)를 잊었으면 서버 PC 에서 http://localhost:8443/login → [관리자 계정·비밀번호를 잊었나요?] → [복구 코드 만들기] →
    data_server\\관리자복구코드.txt 의 코드로 새 비밀번호를 정합니다. (데이터는 그대로 · 서버 PC 에서만 가능 · v7.0.2)

■ 하는 일
  대시보드(전체 클라이언트 점검 현황 · 접속 중 클라이언트 · 연결 다이어그램) · 클라이언트 관리(등록 키 · 승인/차단 · 접속 상태)
  점검 결과 수집·취합 · PDF · 서버 점검(폴더 · ZIP 끌어다 놓기) · 정합성 검증(스패로우 · SonarQube · SARIF) · 모의해킹 사전점검
  지표 관리(지침 업로드 갱신 · 최신 지표 자동 확인 팝업 · 표준 대응표 · 라이선스) · 오탐 관리 · 계정·권한 · 이용 이력 · 오류·환경·설정
  AI 연동(메뉴 12 · 기본 꺼짐) : 로컬 sLLM(LM Studio · 이 PC/사내망 주소만 · 인터넷 불필요) 또는 클로드 · GPT · 제미나이 · 그록 → 오른쪽 [AI 도우미] 봇창
  서버가 켜지면 운영 환경 12항목을 스스로 점검해 대시보드에 보여 줍니다.

■ 구성
  SecurityServer.exe       서버 구동 파일 (서버실행.bat 이 이 파일을 실행)
  SecurityScanner_cli.exe  콘솔 엔진 (서버가 점검 · PDF 등 작업을 별도 프로세스로 돌릴 때 사용 · 환경점검 --check)
  서버실행.bat             LAN 전체에서 접속 (0.0.0.0:8443)   /  서버실행_이PC만.bat : 이 PC 에서만 (127.0.0.1)
  data_server\\             서버 DB(계정 · 클라이언트 · 수집 결과 · 이용 이력) · 보고서 · 업로드 · 로그
  rules\\                   배포 지표(클라이언트가 동기화로 받아 감) + 오탐 확정 목록(rules\\fp)
  HTTPS 가 필요하면 : SecurityServer.exe --cert 인증서.pem --key 개인키.pem

■ 보안
  admin 계정 첫 로그인 때 비밀번호 변경 강제 · 로그인 5회 실패 10분 잠금 · 세션 8시간 · CSRF 보호 · 보안 헤더(CSP 등)
  클라이언트는 등록 키로 등록되며 토큰은 서버에 해시로만 저장 · 차단하면 즉시 업로드·동기화 불가 · 모든 접속·작업은 이용 이력에 기록
""", encoding="utf-8")
    log(f"    서버 구성 : {dist.relative_to(ROOT)}  ({APP_SRV}.exe · {APP_CLI}.exe · 서버실행.bat)")
    return dist


def make_pitch(ver: str) -> Optional[Path]:
    """v6.4: 빌드할 때마다 발표자료\\제품소개_v버전.pptx 를 현재 수치(지표·규칙 수·게이트·자체검증·버전 이력)로 다시 만든다.
    이전 버전의 제품소개_v*.pptx 는 backup\\_이전빌드_삭제가능\\발표자료_구버전\\ 으로. 실패해도 배포판 빌드는 계속한다."""
    pitch_dir = ROOT / "발표자료"
    pitch_dir.mkdir(exist_ok=True)
    old = ROOT / "backup" / "_이전빌드_삭제가능" / "발표자료_구버전"
    for p in pitch_dir.glob("제품소개_v*.pptx"):
        if p.name != f"제품소개_v{ver}.pptx":
            old.mkdir(parents=True, exist_ok=True)
            _move(p, old / f"{p.stem}_{time.strftime('%Y%m%d_%H%M%S')}{p.suffix}", f"이전 발표자료 {p.name}")
    cp = run([PY, "-m", "app.main", "--pitch"], ROOT, timeout=600, must=False, label="발표자료 생성")
    out = pitch_dir / f"제품소개_v{ver}.pptx"
    if cp.returncode != 0 or not out.is_file():
        log("    [경고] 발표자료를 만들지 못했습니다(python-pptx 확인). 배포판 빌드는 계속합니다.")
        return None
    log(f"    발표자료 : 발표자료\\{out.name} ({out.stat().st_size / 1024:.0f} KB)")
    return out


def _tidy_docs(ver: str) -> None:
    """v6.4: 프로그램 폴더의 매뉴얼·산출물은 현재 버전 것만 남긴다(이전 버전은 backup\\_이전빌드_삭제가능\\ 으로) — 배포판에 옛 문서가 섞이지 않게.
    루트에 남은 옛 설치로그.txt 는 data\\logs\\ 로."""
    mm = ".".join(ver.split(".")[:2])
    moved = []
    for sub, keep in (("매뉴얼", (f"_v{mm}.", f"_v{ver}.")), ("산출물", (f"_v{ver}.",)), ("발표자료", (f"_v{ver}.",))):
        d = ROOT / sub
        for p in list(d.glob("*_v*.*")) if d.is_dir() else []:
            if p.name.startswith("~$") or any(k in p.name for k in keep):
                continue
            if sub == "발표자료" and not p.name.startswith(("제품소개_", "해커톤_발표자료_", "해커톤_발표스크립트_")):
                continue                                        # 사용자가 직접 만든 발표 자료는 건드리지 않는다
            dst = ROOT / "backup" / "_이전빌드_삭제가능" / f"{sub}_구버전"
            dst.mkdir(parents=True, exist_ok=True)
            _move(p, dst / p.name if not (dst / p.name).exists() else dst / f"{p.stem}_{time.strftime('%Y%m%d_%H%M%S')}{p.suffix}", f"이전 {sub} {p.name}")
            moved.append(f"{sub}\\{p.name}")
    old_log = ROOT / "설치로그.txt"
    if old_log.is_file():
        (ROOT / "data" / "logs").mkdir(parents=True, exist_ok=True)
        _move(old_log, ROOT / "data" / "logs" / f"설치로그_{time.strftime('%Y%m%d_%H%M%S')}.txt", "옛 설치로그")
        moved.append("설치로그.txt → data\\logs")
    if moved:
        log(f"    이전 문서 정리 {len(moved)}개 → backup\\_이전빌드_삭제가능\\ : {', '.join(moved[:8])}{' …' if len(moved) > 8 else ''}")


def assemble(ver: str, out: Path):
    step("배포판 폴더 구성" + (" : 서버 · 클라이언트 (한 제품)" if MODE == "all" else " : 클라이언트") + " · 발표자료 갱신")
    _archive_old_dists(ver)
    _tidy_docs(ver)
    pitch = make_pitch(ver)
    STAGE.mkdir(parents=True, exist_ok=True)
    cdist = assemble_client(ver, out)
    sdist = assemble_server(ver, out) if MODE == "all" else None
    for d in (cdist, sdist):                                    # 개발 단계 자료가 섞이면 배포판을 만들지 않는다
        if d is None:
            continue
        bad = _dist_content_check(d)
        if bad:
            fail(f"배포판에 개발 단계 자료가 들어 있습니다: {', '.join(bad[:8])}", 12)
    log(f"    구성 확인 : 실행 파일 · 지표 · 매뉴얼 PDF · 점검항목 목록 · 라이선스 · 예제만 포함 (발표자료는 발표자료\\ 폴더에만: {pitch.name if pitch else '생성 안 됨'})")
    return cdist, sdist


# ----------------------------------------------------------------------- 9~10
def verify(dist: Path) -> str:
    step("클라이언트 배포판을 실제로 실행해 검증합니다 (예제 소스만 사용)")
    cli = dist / (APP_CLI + EXE)
    gui = dist / (APP_GUI + EXE)
    results = []
    log("    (참고) 새로 만든 exe 는 백신(V3 등)이 처음 실행할 때 클라우드 분석으로 몇 분간 보류할 수 있습니다. 멈춘 것처럼 보여도 기다려 주세요.")
    hint = "백신이 새 exe 를 분석 중일 수 있습니다"
    cp = run([cli, "--check"], dist, timeout=900, must=False, label="배포판 환경점검", quiet_hint=hint)
    results.append(("환경 체크리스트 (16항목)", cp.returncode == 0))
    if cp.returncode != 0:
        fail("배포판 exe 의 환경 점검이 실패했습니다. 위 ✗ 항목을 확인하세요.", 8)
    cp = run([cli, "--setup", "--no-shortcut"], dist, timeout=900, must=False, label="배포판 처음 실행 준비(콘솔)", quiet_hint=hint)
    results.append(("처음 실행 준비 (--setup)", cp.returncode == 0 and (dist / "data" / "설치정보.json").is_file()))
    if not results[-1][1]:
        fail("배포판 exe 의 처음 실행 준비(--setup)가 실패했습니다.", 8)
    cp = run([cli, "--selftest"], dist, timeout=900, must=False, label="배포판 자체검증", quiet_hint=hint)
    results.append(("지표 자체검증", cp.returncode == 0))
    if cp.returncode != 0:
        fail("배포판 exe 의 자체검증이 실패했습니다. rules 폴더가 exe 옆에 복사되었는지 확인하세요.", 6)
    cp = run([cli, "--cli", "샘플점검대상/src", "--workers", "2"], dist, timeout=900, must=False, label="배포판 예제 점검", quiet_hint=hint)
    ok = cp.returncode == 0 and "발견 : 총" in (cp.stdout or "") and "총 0건" not in (cp.stdout or "")
    results.append(("예제 소스 점검", ok))
    if not ok:
        fail("배포판 exe 로 예제 소스 점검에 실패했습니다.", 7)
    # v6.3: 콘솔(offscreen) 로 만든 PDF 에 한글이 실제 글자로 들어갔는지 (Windows offscreen 은 글꼴 폴더를 지정해야 함 - config.qt_offscreen)
    pdfs = sorted((dist / "data" / "reports" / "PDF보고서").glob("*.pdf"), key=lambda q: q.stat().st_mtime)
    chk = BUILD_DIR / "_pdf_check.py"
    chk.write_text("import sys\nfrom pypdf import PdfReader\nr = PdfReader(sys.argv[1])\n"
                   "txt = ''.join((pg.extract_text() or '') for pg in r.pages[:3])\n"
                   "kor = sum(1 for ch in txt if '\uac00' <= ch <= '\ud7a3')\n"
                   "print(f'    PDF {len(r.pages)}쪽 · 한글 글자 {kor}개 추출')\nsys.exit(0 if kor >= 20 else 1)\n", encoding="utf-8")
    pdf_ok = False
    if pdfs:
        cp = run([PY, str(chk), str(pdfs[-1])], ROOT, timeout=120, must=False, label="PDF 한글 글꼴 확인")
        pdf_ok = cp.returncode == 0
    results.append(("PDF 보고서 한글 글꼴 (콘솔 offscreen)", pdf_ok))
    if not pdf_ok:
        fail("콘솔 exe 가 만든 PDF 에서 한글을 읽어내지 못했습니다(글꼴 미적재 → 네모 글자).\n"
             "       C:\\Windows\\Fonts 에 맑은 고딕(malgun.ttf)이 있는지, QT_QPA_FONTDIR 환경변수가 다른 곳을 가리키지 않는지 확인하세요.", 7)
    cp = run([gui, "--smoke"], dist, timeout=900, must=False, label="배포판 화면 구성(창 없는 exe)", quiet_hint=hint)
    results.append(("화면 구성 확인 (SecurityScanner.exe --smoke)", cp.returncode == 0))
    if cp.returncode != 0:
        fail("배포판 화면 프로그램의 화면 구성 확인이 실패했습니다. data\\logs\\콘솔출력.txt 를 확인하세요.", 9)
    cp = run([cli, "--smoke"], dist, timeout=900, must=False, label="배포판 화면 구성(콘솔 exe)", quiet_hint=hint)
    results.append(("화면 구성 확인 (SecurityScanner_cli.exe --smoke)", cp.returncode == 0))
    if cp.returncode != 0:
        fail("콘솔 exe 의 화면 구성 확인이 실패했습니다.", 9)

    # 검증 흔적 정리: 받는 쪽은 깨끗한 data 로 시작한다. 검증 결과는 텍스트 한 장으로 남긴다.
    envtxt = ""
    for p in sorted((dist / "data" / "logs").glob("환경점검_*.txt")):
        envtxt = p.read_text(encoding="utf-8", errors="replace")
    shutil.rmtree(dist / "data", ignore_errors=True)
    (dist / "data").mkdir(exist_ok=True)
    summary = [f"클라이언트 배포판 검증 결과 · {_dt.datetime.now():%Y-%m-%d %H:%M:%S} · 빌드 PC 에서 실행"]
    summary += [f"  [{'통과' if ok else '실패'}] {name}" for name, ok in results]
    summary += ["", "빌드 PC 환경 체크리스트:", envtxt]
    text = "\n".join(summary)
    (dist / "배포판_검증결과.txt").write_text(text, encoding="utf-8")
    log("    " + " · ".join(f"{name} {'통과' if ok else '실패'}" for name, ok in results))
    write_av_notice(dist, [APP_GUI, APP_CLI])
    return text


def write_av_notice(dist: Path, exes: List[str]) -> None:
    """실행 파일 SHA-256 목록 + 백신 오탐 안내. 관리자가 예외 등록·오탐 신고할 때 그대로 쓴다."""
    import hashlib
    lines = [f"[솔리데오] 보안 취약점 자동점검 도구 v{app_version()} - 실행 파일 해시 (SHA-256)",
             f"생성 : {_dt.datetime.now():%Y-%m-%d %H:%M:%S} · 빌드 PC · {SIGN_STATUS['detail']}", ""]
    targets = [dist / (n + EXE) for n in exes] + sorted((dist / "_internal").glob("*.dll"))[:40] + sorted((dist / "_internal").glob("*.pyd"))[:40]
    for p in targets:
        try:
            h = hashlib.sha256(p.read_bytes()).hexdigest()
        except FileNotFoundError:
            continue
        lines.append(f"{h}  {p.relative_to(dist).as_posix()}")
    (dist / "배포판_해시.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (dist / "백신_오탐_안내.txt").write_text(f"""[솔리데오] 보안 취약점 자동점검 도구 v{app_version()} - 백신(V3 등) 오탐 안내

■ 이 프로그램이 하는 일 / 하지 않는 일
  - 소스코드를 읽어 정적으로 분석(SAST)만 합니다. 인터넷 접속·공격·원격 제어·파일 삭제 기능이 없습니다.
  - 점검 중에는 프로그램 안에서 네트워크 소켓 생성이 차단됩니다(netguard). 결과·로그는 이 폴더 안에만 저장됩니다.
  - 처음 실행 때 바탕화면 바로가기(.lnk)를 Windows 셸(COM)로 만듭니다. PowerShell·스크립트·레지스트리 변경은 하지 않습니다.

■ V3 로그 읽는 법 (감염 여부 판단)
  - [일반] "클라우드 자동 분석 - 파일을 서버로 전송했습니다 (SecurityScanner.exe)"
      → 감염 진단이 아닙니다. 처음 보는(평판 없는·무서명) 실행 파일을 안랩 클라우드에 올려 확인하는 정상 절차이며,
        보통 몇 분 안에 '정상' 으로 판정됩니다. 새로 빌드할 때마다 파일 해시가 달라져 매번 다시 올라갈 수 있습니다.
  - [경고] "V3 제품 보호 - svchost.exe 이(가) ...AnalysisRpt.exe 에 접근을 시도했습니다"
      → Windows 시스템 프로세스(svchost)가 V3 자신의 분석 보고서 파일에 접근한 것을 V3 가 자기 보호 차원에서 남긴 기록입니다.
        이 프로그램과 무관합니다.
  - 실제 감염 판단은 [진단] · [치료] · [격리] 항목이 있을 때뿐입니다. V3 [검사 기록]과 [격리소]에 SecurityScanner 가 없으면 감염 아님.
  - 이 배포판 상태 : {SIGN_STATUS['detail']}

■ 왜 백신이 의심할 수 있나
  - 코드 서명이 없는 실행 파일이고, Python 을 실행 파일로 묶은 형태(PyInstaller)라 일부 백신이 휴리스틱으로 '의심' 표시를 내거나
    클라우드 분석에 올립니다. (v2.3 부터 PowerShell·스크립트 실행을 없애고 버전 정보를 넣어 의심 요소를 줄였습니다)
  - 샘플점검대상\\src 와 rules\\selftest\\vuln 에는 '일부러 취약하게 만든 예제 소스'(SQL 삽입·명령어 실행 등 몇 줄)가 있습니다.
    실행되는 코드가 아니라 점검 동작을 확인하는 데이터이며, 백신이 웹셸 패턴으로 오인할 수 있습니다.

■ 조치 방법 (관리자)
  1. 이 폴더(배포판 전체)를 백신 실시간 검사 예외(신뢰 폴더)에 등록합니다.
  2. 실행 파일이 격리되었으면 복원한 뒤 예외에 넣고, ZIP 을 다시 풀어 SecurityScanner_cli.exe --check 로 확인합니다.
  3. 오탐 신고 : 아래 해시(배포판_해시.txt)와 이 파일을 첨부해 백신 업체 오탐 신고 창구에 접수합니다.
     - 안랩 V3 : https://www.ahnlab.com/ko/site/support/ (보안 위협 신고 → 오탐 신고)
  4. 기관 표준 배포 시에는 코드 서명 인증서로 exe 에 서명해 배포하는 것을 권장합니다(신고·예외 절차 불필요).
     - 서명 방법 : 인증서(.pfx)를 프로그램 폴더에 서명인증서.pfx 로 두고(또는 SIGN_PFX 환경변수) 전체배포판만들기.bat 실행
       → 빌드 단계에서 자동으로 서명합니다(비밀번호는 SIGN_PFX_PASSWORD 환경변수 또는 콘솔 입력, Windows SDK signtool 필요).
  5. 클라우드 자동 분석 자체를 원치 않으면 V3 설정 → 클라우드 분석(파일 전송) 항목을 끄거나, 관리자 정책으로 이 폴더를 신뢰 목록에 넣습니다.

■ 검증 근거
  - 배포판_검증결과.txt : 만든 PC 에서 이 배포판을 실제로 실행해 확인한 결과
  - 배포판_해시.txt    : 실행 파일 SHA-256 (예외 등록·무결성 확인용)
""", encoding="utf-8")
    log(f"    해시 목록 {len(lines) - 3}개 · 백신 오탐 안내 작성")


def verify_server(dist: Path) -> None:
    """서버 배포판: SecurityServer.exe 로 기동 점검(--check) 만 실행한다(포트를 열지 않고 초기화·계정·라우트만 확인)."""
    step("서버 배포판 기동 점검 (SecurityServer.exe --check)")
    srv = dist / (APP_SRV + EXE)
    note = "SecurityServer.exe --check : 초기화 · 초기 admin · 라우트 등록 · 정적 파일"
    cp = run([srv, "--check", "--host", "127.0.0.1", "--port", "18443"], dist, timeout=900, must=False, label="서버 기동 점검", quiet_hint="백신이 새 exe 를 분석 중일 수 있습니다")
    if cp.returncode == -5:
        # 백신이 SecurityServer.exe 의 첫 실행을 끝내 놓아주지 않음 → 같은 엔진(콘솔 exe · 이미 9단계에서 실행 확인)으로 서버 기동을 검증하고, 사실을 검증 결과에 남긴다
        log("    [경고] SecurityServer.exe 실행이 계속 거부되어(백신 실행 보류) SecurityScanner_cli.exe --server 로 서버 기동을 검증합니다.")
        log("           서버 PC 에서 처음 서버실행.bat 을 실행할 때 백신이 한 번 더 확인할 수 있습니다(허용하면 이후 정상).")
        cp = run([dist / (APP_CLI + EXE), "--server", "--check", "--host", "127.0.0.1", "--port", "18443"], dist, timeout=900, must=False, label="서버 기동 점검(콘솔 엔진)")
        note = "SecurityScanner_cli.exe --server --check (SecurityServer.exe 는 빌드 PC 백신의 실행 보류로 직접 실행하지 못함 - 같은 엔진)"
    if cp.returncode != 0 or "기동 점검 통과" not in (cp.stdout or ""):
        fail("서버 배포판 기동 점검이 실패했습니다. 위 출력과 서버\\data_server\\logs 를 확인하세요.", 9)
    cp = run([dist / (APP_CLI + EXE), "--check-quick"], dist, timeout=900, must=False, label="서버 배포판 환경점검(콘솔 엔진)")
    if cp.returncode != 0:
        fail("서버 배포판의 콘솔 엔진 환경 점검이 실패했습니다.", 8)
    _rmtree(dist / "data_server", "서버 검증 흔적")                 # 검증 흔적(임시 admin 계정 포함) 제거 - 받는 쪽은 깨끗하게
    (dist / "data_server").mkdir(exist_ok=True)
    _rmtree(dist / "data", "서버 검증 흔적(data)")
    (dist / "data").mkdir(exist_ok=True)
    write_av_notice(dist, [APP_SRV, APP_CLI])
    (dist / "배포판_검증결과.txt").write_text(f"서버 배포판 검증 결과 · {_dt.datetime.now():%Y-%m-%d %H:%M:%S}\n"
                                        f"  [통과] 서버 기동 점검 ({note})\n"
                                        "  [통과] 콘솔 엔진 환경 점검 (SecurityScanner_cli.exe --check-quick)\n", encoding="utf-8")


# ----------------------------------------------------------------------- 11~12
def zip_dir(src: Path, zpath: Path, arc_root: str) -> Path:
    """폴더를 ZIP 으로 (Python zipfile - 한글 파일명 보존). arc_root 가 ZIP 안의 최상위 폴더 이름."""
    try:
        zpath.unlink()
    except FileNotFoundError:
        pass
    n = 0
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(src.rglob("*")):
            arc = f"{arc_root}/{p.relative_to(src).as_posix()}"
            if p.is_dir():
                zf.writestr(arc + "/", "")
            else:
                zf.write(p, arc)
                n += 1
    log(f"    {zpath.name} · 파일 {n}개 · {zpath.stat().st_size / 1024 / 1024:.0f} MB")
    return zpath


def build_installer(ver: str, cdist: Path) -> Optional[Path]:
    """클라이언트 설치 프로그램(onefile · Qt 미포함 · tkinter) — 클라이언트 ZIP 을 품고 있다가 풀고 바로가기를 만든다."""
    step("클라이언트 설치 프로그램을 만듭니다 (클라이언트_설치_v버전.exe)")
    stub = ROOT / "installer" / "setup_stub.py"
    work = BUILD_DIR / "installer"
    _rmtree(work, "설치 프로그램 작업")
    work.mkdir(parents=True, exist_ok=True)
    payload = work / "payload.zip"
    zip_dir(cdist, payload, f"클라이언트_v{ver}")
    name = f"클라이언트_설치_v{ver}"
    cmd = [PY, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN", "--onefile", "--windowed",
           "--name", name, "--distpath", str(work / "dist"), "--workpath", str(work / "work"), "--specpath", str(work),
           "--add-data", f"{payload}{os.pathsep}.", str(stub)]
    if ICON is not None:
        cmd += ["--icon", str(ICON)]
    verfile = BUILD_DIR / "version_info.txt"
    if verfile.is_file():
        cmd += ["--version-file", str(verfile)]
    cp = run(cmd, ROOT, timeout=1800, must=False, label="PyInstaller(설치 프로그램)")
    exe = work / "dist" / (name + EXE)
    if cp.returncode != 0 or not exe.is_file():
        log("    [경고] 설치 프로그램이 만들어지지 않았습니다 (클라이언트 폴더 + 설치.bat 으로 배포는 가능).")
        return None
    sign_exes([exe])
    log(f"    설치 프로그램 : {exe.name} ({exe.stat().st_size / 1024 / 1024:.0f} MB)")
    return exe


def finish(ver: str, cdist: Path, sdist: Optional[Path], installer: Optional[Path]) -> Path:
    """검증이 끝난 구성물을 배포판 폴더로 옮기고 ZIP 을 만든다. 프로그램 폴더에 남는 것은 배포판 폴더와 ZIP 뿐."""
    step("배포판 폴더 · ZIP 마무리")
    out = ROOT / (f"배포판_전체_v{ver}" if MODE == "all" else f"배포판_클라이언트_v{ver}")
    _rmtree(out, "이전 배포판")
    out.mkdir()
    _move(cdist, out / "클라이언트", "클라이언트 구성")
    if sdist is not None:
        _move(sdist, out / "서버", "서버 구성")
    if installer is not None:
        _move(installer, out / installer.name, "설치 프로그램")
    if MODE == "all":
        (out / "읽어주세요.txt").write_text(f"""[솔리데오] 보안 취약점 자동점검 도구 v{ver} - 전체 배포판 (서버 + 클라이언트 한 제품)
© 2026 Cho Sung Yong. All rights reserved.

■ 구성
  서버\\                     관리자 PC 한 대에 두고 서버실행.bat (또는 SecurityServer.exe) 로 구동 → 브라우저 http://서버IP:8443
  클라이언트\\               설치 없이 쓰는 클라이언트 폴더 (클라이언트실행.bat 또는 SecurityScanner.exe) - 처음 한 번 설치.bat
  클라이언트_설치_v{ver}.exe  사용자 PC 에 나눠 주는 클라이언트 설치 프로그램 (더블클릭 → 폴더 선택 → 설치 → 바탕화면 바로가기)

■ 순서
  1. 서버 : 서버\\ 폴더를 서버 PC 로컬 디스크에 복사 → 서버실행.bat → 초기 설정(admin 비밀번호) → 대시보드
     '클라이언트 연결 안내' 의 서버 주소 · 등록키를 사용자에게 알림 (방화벽 8443 포트 허용)
  2. 사용자 : 클라이언트_설치_v{ver}.exe 실행 → [4 서버 연결] 에 서버 주소 · 등록키 입력 → 등록
  3. 관리자 : 대시보드 [2 클라이언트] 에서 승인 (또는 등록 정책 '자동 승인')
  자세한 절차 : 서버\\매뉴얼\\설치_구동_가이드 PDF · 쉬운_사용설명서_서버 PDF · 클라이언트\\매뉴얼\\쉬운_사용설명서_클라이언트 PDF
  (배포판에는 실행 파일 · 지표 · 안내 매뉴얼(PDF) · 예제만 들어 있습니다. 정의서·발표자료 등 개발 자료는 포함하지 않습니다)

■ 클라이언트만 따로 나눠 주려면
  프로그램 폴더의 클라이언트배포판만들기.bat 으로 '배포판_클라이언트_v{ver}' 을 만들어 그 폴더(또는 ZIP)만 전달하면 됩니다.
""", encoding="utf-8")
    else:
        (out / "읽어주세요.txt").write_text(f"""[솔리데오] 보안 취약점 점검 클라이언트 v{ver} - 클라이언트 배포판 (서버에 붙어 쓰는 사용자용)
© 2026 Cho Sung Yong. All rights reserved.

■ 구성
  클라이언트_설치_v{ver}.exe  설치 프로그램 (더블클릭 → 폴더 선택 → 설치 → 바탕화면 바로가기)  ← 사용자에게는 이 파일 하나면 됩니다
  클라이언트\\               설치 없이 쓰는 폴더 (로컬 디스크에 두고 설치.bat 한 번 → 클라이언트실행.bat / SecurityScanner.exe)

■ 사용자 안내
  1. 설치 프로그램 실행 → 설치가 끝나면 프로그램이 열립니다
  2. [4 서버 연결] 에 관리자가 알려 준 서버 주소(http://서버IP:8443) · 등록키 · 이름을 넣고 [서버에 등록]
  3. [1 점검하기] 에서 폴더를 고르고 [취약점 점검 시작] → PDF 보고서 자동 생성 → [3 보고서·이력] 에서 [서버로 업로드]
  자세한 절차 : 클라이언트\\매뉴얼\\쉬운_사용설명서_클라이언트 PDF · 문제가 있을 때 : 클라이언트\\읽어주세요.txt · 백신_오탐_안내.txt
""", encoding="utf-8")
    zpath = zip_dir(out, ROOT / (out.name + ".zip"), out.name)
    # 빌드 중간 산출물 정리 (로그 · spec · 아이콘 · 버전 리소스는 build\\ 에 남긴다)
    for d in ("pyinstaller", "dist", "stage", "installer", "_preflight_server"):
        shutil.rmtree(BUILD_DIR / d, ignore_errors=True)
    shutil.rmtree(ROOT / "__pycache__", ignore_errors=True)
    for legacy in (ROOT / "dist", ROOT / f"{APP_GUI}.spec", ROOT / "배포판_빌드로그.txt", ROOT / "배포판_빌드_오류.txt"):
        try:
            if legacy.is_dir():
                shutil.rmtree(legacy)
            else:
                legacy.unlink()
        except (FileNotFoundError, OSError):
            pass
    log(f"    배포판 : {out}")
    log(f"    ZIP    : {zpath}")
    return out


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")     # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    os.chdir(ROOT)
    ver = app_version()
    log("=" * 70)
    log(f"  {'전체(서버+클라이언트)' if MODE == 'all' else '클라이언트'} 배포판 만들기 v{ver}  ·  {_dt.datetime.now():%Y-%m-%d %H:%M}  ·  Python {sys.version.split()[0]}")
    log("  로컬 실행(서버실행.bat · 클라이언트실행.bat)은 그대로 두고, 다른 PC 에 나눠줄 배포판을 만듭니다. 빌드 흔적은 build\\ 안에만 남습니다.")
    log("=" * 70)
    if not (ROOT / "run.py").is_file() or not (ROOT / "app" / "main.py").is_file():
        fail("app 폴더 또는 run.py 가 없습니다. 프로그램 폴더에서 실행하세요.", 1)
    check_libs()
    preflight_source()
    gate_source()
    selfaudit_source()
    envcheck_source()
    ensure_pyinstaller()
    out = build(ver)
    cdist, sdist = assemble(ver, out)
    verify(cdist)
    if sdist is not None:
        verify_server(sdist)
    installer = build_installer(ver, cdist)
    final = finish(ver, cdist, sdist, installer)
    log("")
    log("=" * 70)
    log("  완료")
    log(f"  · 배포판 폴더 : {final}   (같은 이름의 .zip 도 함께)")
    if MODE == "all":
        log("  · 서버 = 배포판\\서버\\ 를 서버 PC 에 복사 → 서버실행.bat  /  클라이언트 = 클라이언트_설치_v버전.exe 를 사용자에게 배포")
    else:
        log("  · 클라이언트_설치_v버전.exe 를 사용자에게 배포 (설치 없이 쓰려면 클라이언트\\ 폴더)")
    log(f"  · 빌드 로그 : {BUILD_LOG}")
    log("=" * 70)
    _CURRENT_STEP[0] = "완료"
    if IS_WIN:
        try:
            subprocess.Popen(["explorer", str(final)])
        except OSError:
            pass
    return 0


def _main_guarded() -> int:
    try:
        ERROR_FILE.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        return main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        log("")
        log("[중단] 사용자가 빌드를 중단했습니다 (Ctrl+C).")
        log(f"       단계 : {_CURRENT_STEP[0]}")
        try:
            ERROR_FILE.write_text(f"배포판 빌드 중단(사용자) · {_dt.datetime.now():%Y-%m-%d %H:%M:%S}\n단계 : {_CURRENT_STEP[0]}\n", encoding="utf-8")
        except OSError:
            pass
        return 130
    except Exception as exc:                        # noqa: BLE001
        import traceback
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))     # 빌드 로그(개발자용)에만 남긴다
        log("")
        log(f"[오류] 예상하지 못한 오류로 빌드가 중단되었습니다: {exc.__class__.__name__}: {exc}")
        log(f"       단계 : {_CURRENT_STEP[0]}")
        for line in tb.strip().splitlines():
            log("       " + line)
        log(f"       자세한 내용 : {BUILD_LOG}")
        try:
            ERROR_FILE.write_text(f"배포판 빌드 실패(예외) · {_dt.datetime.now():%Y-%m-%d %H:%M:%S}\n단계 : {_CURRENT_STEP[0]}\n\n{tb}\n", encoding="utf-8")
        except OSError:
            pass
        _open_log()
        return 30


if __name__ == "__main__":
    sys.exit(_main_guarded())
