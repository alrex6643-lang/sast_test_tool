# -*- coding: utf-8 -*-
"""환경 세팅 실패 시 자동 복구 (지침 19).

install.bat 이 어느 단계에서 실패했는지 인자로 받아, 되돌릴 수 있는 원인을
스스로 정리하고 재시도 가능 여부를 종료 코드로 알린다.

종료 코드
  0 : 복구 조치를 했으니 다시 시도해 볼 것
  1 : 자동으로 고칠 수 없음 (사람이 조치해야 함)
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STAGE = (sys.argv[1] if len(sys.argv) > 1 else "").lower()

print("=" * 60)
print("  환경 세팅 자동 복구")
print("=" * 60)
print(f"  실패 단계 : {STAGE or '(미지정)'}")
print()

fixed = []


def rm(path: Path) -> None:
    try:
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)
        fixed.append(str(path.name))
    except Exception as exc:                        # noqa: BLE001
        print(f"   [건너뜀] {path.name} 정리 실패: {exc}")


if STAGE == "venv":
    # 가상환경이 깨진 채 남아 있으면 다음 시도도 같은 이유로 실패한다
    print("  · 손상된 .venv 폴더를 정리합니다.")
    rm(ROOT / ".venv")

elif STAGE == "pip":
    # 반쯤 받다 만 캐시가 남으면 같은 오류가 반복된다
    print("  · pip 캐시와 미완성 설치 흔적을 정리합니다.")
    for c in (ROOT / ".venv" / "pip-cache", Path(os.environ.get("LOCALAPPDATA", "")) / "pip" / "Cache"):
        if c and str(c) != "pip" and c.exists():
            rm(c)
    print("  · 다음 시도에서는 캐시를 쓰지 않도록 표시합니다.")
    (ROOT / ".nocache").write_text("1", encoding="utf-8")
    fixed.append(".nocache 표시")

elif STAGE == "init":
    # 데이터 폴더 권한/잔여 파일 문제
    print("  · 데이터 폴더를 다시 만듭니다 (기존 결과는 보존).")
    data = ROOT / "data"
    for name in ("scan_history.db-journal", "scan_history.db-wal", "scan_history.db-shm"):
        rm(data / name)
    for sub in ("reports", "logs"):
        try:
            (data / sub).mkdir(parents=True, exist_ok=True)
            fixed.append(f"data/{sub}")
        except Exception as exc:                    # noqa: BLE001
            print(f"   [실패] data/{sub} 생성 불가: {exc}")

else:
    print("  · 알 수 없는 단계입니다. 임시 파일만 정리합니다.")
    rm(ROOT / ".venv" / "pip-cache")

print()
if fixed:
    print("  정리한 항목 :", ", ".join(fixed))
    print("  → 설치를 한 번 더 시도합니다.")
    sys.exit(0)

print("  자동으로 고칠 수 있는 원인을 찾지 못했습니다.")
print("  환경점검.bat 을 실행해 조치 방법을 확인해 주세요.")
sys.exit(1)
