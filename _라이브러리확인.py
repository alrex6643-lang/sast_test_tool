# -*- coding: utf-8 -*-
"""설치된 화면 라이브러리(PySide6) 확인.

종료코드
  0 : 정상
  1 : 설치되어 있지 않음
  2 : 설치는 되어 있으나 불러오기 실패(시스템 구성요소 문제)
"""
import sys

try:
    import PySide6
except ImportError:
    print("      [오류] PySide6 가 설치되어 있지 않습니다.")
    sys.exit(1)

try:
    from PySide6 import QtCore, QtWidgets  # noqa: F401
except Exception as exc:                          # noqa: BLE001
    print("      [오류] PySide6 는 설치되었으나 불러올 수 없습니다:", exc)
    print("      Visual C++ 재배포 패키지가 없거나 OS 구성요소가 누락된 경우입니다.")
    sys.exit(2)

print("      설치 확인 : PySide6", PySide6.__version__, "/ Qt", QtCore.qVersion())
