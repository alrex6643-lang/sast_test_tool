# -*- coding: utf-8 -*-
"""자동 설치 (install.bat 이 호출) - 소스 설치본을 이 폴더 안에 완성한다 (지침 9·17·19).

왜 .py 인가 : 배치 파일이 한글·괄호·줄바꿈(LF/CRLF)에 따라 엉뚱하게 해석되는 사고가 실제로 났다.
그래서 install.bat 은 Python 을 찾아 이 스크립트를 부르기만 하고, 모든 논리·메시지는 여기 있다.

단계 (실패하면 원인을 정리하고 한 번 더 시도한다)
  1/6 Python 확인            3.10 이상, 64비트
  2/6 전용 실행환경(.venv)    없으면 만든다 · 깨졌으면 지우고 다시
  3/6 pip 최신화
  4/6 라이브러리 설치         requirements.txt → 호환 버전 → 최신 버전 → 캐시 비우고 재시도 / offline_packages 있으면 오프라인
  5/6 저장 폴더·DB 초기화
  6/6 환경 체크리스트         16항목 (실패 항목이 있으면 조치 방법 안내)
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
IS_WIN = sys.platform.startswith("win")
VENV = ROOT / ".venv"
VPY = VENV / ("Scripts/python.exe" if IS_WIN else "bin/python")
LOG = ROOT / "data" / "logs" / "설치로그.txt"          # v6.3: 프로그램 폴더가 아니라 data\logs 에 (실행 기록은 모두 data 아래)
ENV = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
_fp = None


def log(msg: str = "") -> None:
    global _fp
    print(msg, flush=True)
    try:
        if _fp is None:
            LOG.parent.mkdir(parents=True, exist_ok=True)
            _fp = open(LOG, "w", encoding="utf-8")
        _fp.write(msg + "\n")
        _fp.flush()
    except OSError:
        pass


def step(n: int, title: str) -> None:
    log("")
    log(f"[{n}/6] {title}")


def run(cmd, timeout=1800, label="") -> int:
    """명령을 실행하며 출력을 실시간으로 화면·로그에 흘려 보낸다(설치가 오래 걸려도 멈춘 것처럼 보이지 않게)."""
    log("    $ " + " ".join(str(c) for c in cmd))
    t0 = time.time()
    try:
        proc = subprocess.Popen([str(c) for c in cmd], cwd=str(ROOT), env=ENV, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    except OSError as exc:
        log(f"    → 실행 실패: {exc}")
        return 127
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            log("      " + line.rstrip())
            if time.time() - t0 > timeout:
                proc.kill()
                log(f"    → {label or cmd[0]} 시간 초과({timeout}초)")
                return 124
        rc = proc.wait()
    except KeyboardInterrupt:
        proc.kill()
        raise
    log(f"    → 종료코드 {rc} · {time.time() - t0:.0f}초")
    return rc


def fail(msg: str, code: int) -> None:
    log("")
    log("=" * 64)
    log("[오류] " + msg)
    log(f"       자세한 내용 : {LOG}")
    log("=" * 64)
    sys.exit(code)


def recover(stage: str) -> bool:
    log(f"    자동 복구를 시도합니다 ({stage})…")
    return run([sys.executable, "_자동복구.py", stage], label="자동복구") == 0


# ----------------------------------------------------------------------- 단계
def check_python() -> None:
    step(1, "Python 확인")
    log(f"    버전 : Python {platform.python_version()} ({platform.architecture()[0]})")
    log(f"    경로 : {sys.executable}")
    if sys.version_info < (3, 10):
        fail("Python 3.10 이상이 필요합니다 (3.9 는 2025-10 지원 종료).\n"
             "       https://www.python.org/downloads/ 에서 최신 3.x 를 설치할 때 'Add python.exe to PATH' 를 체크한 뒤\n"
             "       install.bat 을 다시 실행하세요.", 1)
    if sys.maxsize <= 2 ** 32:
        fail("64비트 Python 이 필요합니다. 64비트 설치 파일로 다시 설치하세요.", 1)


def make_venv() -> None:
    step(2, "전용 실행환경(.venv) 준비")
    try:
        cp = subprocess.run([str(VPY), "-c", "import sys; print(sys.version)"], capture_output=True, text=True)
        if cp.returncode == 0:
            log("    이미 만들어져 있습니다 : " + cp.stdout.strip().split()[0])
            return
        log("    기존 .venv 가 손상되어 다시 만듭니다.")
        shutil.rmtree(VENV, ignore_errors=True)
    except FileNotFoundError:
        pass                                            # .venv 가 아직 없음 - 아래에서 새로 만든다
    for attempt in (1, 2):
        rc = run([sys.executable, "-m", "venv", str(VENV)], label="venv")
        if rc == 0 and VPY.exists():
            log("    새로 만들었습니다.")
            return
        if attempt == 1:
            recover("venv")
    fail("전용 실행환경(.venv)을 만들지 못했습니다.\n"
         "       - 이 폴더에 쓰기 권한이 있는지, 백신이 차단하지 않는지 확인하세요.\n"
         "       - .venv 폴더가 남아 있으면 지운 뒤 다시 실행하세요.", 2)


def upgrade_pip() -> None:
    step(3, "pip 최신화")
    if (ROOT / "offline_packages").exists():
        log("    offline_packages 가 있어 건너뜁니다(폐쇄망).")
        return
    run([VPY, "-m", "pip", "install", "--upgrade", "pip", "--quiet"], label="pip 최신화")


def _import_ok(mod: str) -> bool:
    return subprocess.run([str(VPY), "-c", f"import {mod}"], capture_output=True, env=ENV).returncode == 0


def install_libs() -> None:
    step(4, "화면 라이브러리(PySide6) · PDF 모듈(pypdf) 을 이 폴더 안에 설치합니다")
    off = ROOT / "offline_packages"
    pip = [VPY, "-m", "pip", "install"]
    if off.exists() and any(off.glob("*.whl")):
        log("    offline_packages 폴더에서 설치합니다 (인터넷 불필요).")
        run(pip + ["--no-index", f"--find-links={off}", "PySide6"], label="PySide6(오프라인)")
        run(pip + ["--no-index", f"--find-links={off}", "pypdf"], label="pypdf(오프라인)")
    else:
        nocache = ["--no-cache-dir"] if (ROOT / ".nocache").exists() else []
        tries = [
            ("1차 requirements.txt 기준", pip + nocache + ["-r", "requirements.txt"]),
            ("2차 이 Python 에 맞는 호환 버전", pip + nocache + ["PySide6>=6.9,<7", "pypdf>=4.0"]),
            ("3차 설치 가능한 최신 버전", pip + nocache + ["PySide6", "pypdf"]),
        ]
        ok = False
        for label, cmd in tries:
            log(f"    [{label}] 설치를 시도합니다…")
            if run(cmd, label=label) == 0 and _import_ok("PySide6"):
                ok = True
                break
        if not ok and recover("pip"):
            log("    [자동 복구 후 재시도] 캐시 없이 다시 설치합니다…")
            ok = run(pip + ["--no-cache-dir", "PySide6", "pypdf"], label="재시도") == 0 and _import_ok("PySide6")
        if not ok:
            fail("PySide6 설치에 실패했습니다.\n"
                 "       [사내망/폐쇄망] 인터넷 되는 PC 에서  pip download PySide6 pypdf -d offline_packages  를 실행하고\n"
                 "                      만들어진 offline_packages 폴더를 이 폴더에 복사한 뒤 다시 실행하세요.\n"
                 "       [프록시]       set HTTPS_PROXY=http://프록시주소:포트  를 지정한 뒤 다시 실행하세요.\n"
                 "       [Python 문제]  서버실행.bat 또는 install.bat 을 다시 실행해 환경 확인 결과를 보세요.", 3)
    # 확인
    rc = run([VPY, "_라이브러리확인.py"], label="라이브러리 확인")
    if rc == 2:
        fail("PySide6 는 설치되었으나 화면 라이브러리를 불러오지 못했습니다.\n"
             "       Microsoft Visual C++ 재배포 패키지(x64)를 설치한 뒤 다시 실행하세요.\n"
             "       https://aka.ms/vs/17/release/vc_redist.x64.exe", 5)
    if rc != 0:
        fail("PySide6 가 설치되지 않았습니다. 위 메시지를 확인하세요.", 3)
    if _import_ok("pypdf"):
        log("    pypdf 확인 (PDF 지침 업로드 가능)")
    else:
        log("    [경고] pypdf 가 없어 PDF 지침 업로드는 동작하지 않습니다 (HWPX·DOCX·TXT 는 가능). 나중에 install.bat 을 다시 실행하면 재시도합니다.")
    try:
        (ROOT / ".nocache").unlink()
    except FileNotFoundError:
        pass


def init_data() -> None:
    step(5, "저장 폴더 및 데이터베이스 준비")
    for attempt in (1, 2):
        if run([VPY, "_초기화.py"], label="초기화") == 0:
            return
        if attempt == 1:
            recover("init")
    fail("저장 폴더/데이터베이스 준비에 실패했습니다. data 폴더의 쓰기 권한을 확인한 뒤 다시 실행하세요.", 4)


def env_check() -> int:
    step(6, "설치부터 구동까지 환경 체크리스트 (10~30초)")
    return run([VPY, "-m", "app.main", "--check-quick"], timeout=600, label="환경점검")


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")     # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    os.chdir(ROOT)
    log("=" * 64)
    log("  [솔리데오] 보안 취약점 자동점검 도구 - 자동 설치")
    log(f"  폴더 : {ROOT}")
    log("=" * 64)
    if not (ROOT / "app" / "main.py").exists():
        fail("app 폴더가 없습니다. 프로그램 폴더 안에서 install.bat 을 실행하세요.", 1)
    check_python()
    make_venv()
    upgrade_pip()
    install_libs()
    init_data()
    rc = env_check()
    log("")
    log("=" * 64)
    if rc == 0:
        log("  설치가 완료되었습니다. 환경 체크리스트도 모두 통과했습니다.")
        log("  서버 = 서버실행.bat · 클라이언트 = 클라이언트실행.bat 을 더블클릭하여 실행하세요.")
        log("  환경은 install.bat 을 다시 실행하면 언제든 다시 확인됩니다.")
    else:
        log("  설치는 끝났지만 환경 체크리스트에 [X] 항목이 있습니다.")
        log("  위 화살표의 조치 방법을 따른 뒤 install.bat 을 다시 실행해 확인하세요.")
        log("  결과 파일 : data\\logs\\환경점검_*.txt")
    log("=" * 64)
    return 0


if __name__ == "__main__":
    sys.exit(main())
