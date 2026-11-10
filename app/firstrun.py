# -*- coding: utf-8 -*-
"""처음 실행 자동 준비 - 받는 사람은 exe 만 실행하면 된다.

배포판을 풀고 SecurityScanner.exe 를 처음 실행하면
  1) 환경 체크리스트 16항목(자체검증·예제 점검 포함)을 자동으로 돌리고
  2) 바탕화면에 바로가기를 만들고
  3) data/설치정보.json 에 완료 표시를 남긴다.
두 번째 실행부터는 이 과정을 건너뛰고 바로 프로그램이 뜬다(시작 시 자체검증은 그대로).

콘솔에서는  SecurityScanner_cli.exe --setup  (같은 일을 화면 없이).
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from pathlib import Path
from typing import Optional

from . import config, logger

MARKER = "설치정보.json"
SHORTCUT_NAME = f"{config.CLIENT_NAME}"        # 바탕화면 바로가기 이름 (v6.0: 클라이언트)


def marker_path() -> Path:
    return config.DATA_DIR / MARKER


def is_done() -> bool:
    """이 폴더에서 처음 실행 준비가 끝났는지. 버전이 바뀌면 다시 한다(새 항목 검증)."""
    try:
        d = json.loads(marker_path().read_text(encoding="utf-8"))
        return d.get("version") == config.APP_VERSION and d.get("root") == str(config.ROOT_DIR)
    except Exception:                               # noqa: BLE001
        return False


def mark_done(check_passed: bool, shortcut: Optional[str], n_fail: int, n_warn: int) -> None:
    try:
        config.ensure_dirs()
        marker_path().write_text(json.dumps({
            "version": config.APP_VERSION,
            "root": str(config.ROOT_DIR),
            "done_at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "check_passed": check_passed,
            "fail": n_fail, "warn": n_warn,
            "shortcut": shortcut or "",
            "frozen": bool(getattr(sys, "frozen", False)),
        }, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as exc:                        # noqa: BLE001
        logger.error("firstrun.mark_done", "설치 정보 저장 실패", exc)


# ------------------------------------------------------------------ 바로가기

def _desktop_dir() -> Optional[Path]:
    """실제 바탕화면 경로(OneDrive 로 옮겨진 경우 포함)."""
    if sys.platform.startswith("win"):
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(1024)
            # CSIDL_DESKTOPDIRECTORY = 0x10
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buf) == 0 and buf.value:
                return Path(buf.value)
        except Exception as _ignored:                           # noqa: BLE001
            logger.quiet("firstrun", _ignored)
    for cand in (Path.home() / "Desktop", Path.home() / "바탕 화면"):
        if cand.exists():
            return cand
    return None


def target_exe() -> Optional[Path]:
    """바로가기가 가리킬 화면 프로그램. 배포판(exe)에서만 의미가 있다."""
    if getattr(sys, "frozen", False):
        gui = config.ROOT_DIR / "SecurityScanner.exe"
        if gui.exists():
            return gui
        return Path(sys.executable)
    return None


def _guid(text: str):
    """{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} → ctypes GUID 구조체."""
    import ctypes
    import uuid

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort), ("Data3", ctypes.c_ushort),
                    ("Data4", ctypes.c_ubyte * 8)]
    u = uuid.UUID(text)
    g = GUID()
    g.Data1, g.Data2, g.Data3 = u.time_low, u.time_mid, u.time_hi_version
    for i, b in enumerate(u.bytes[8:]):
        g.Data4[i] = b
    return g


def _lnk_via_com(lnk: Path, exe: Path, desc: str) -> None:
    """Windows 셸의 IShellLinkW 를 프로세스 안에서 직접 호출해 .lnk 를 만든다.
    (외부 프로세스·PowerShell·스크립트를 전혀 쓰지 않는다 - 백신 행위 탐지 회피가 아니라 정상 설치 프로그램과 같은 방식)"""
    import ctypes
    from ctypes import POINTER, byref, c_void_p, c_wchar_p, c_int, c_ulong
    ole32 = ctypes.windll.ole32
    ole32.CoInitialize(None)
    psl = c_void_p()
    ppf = c_void_p()
    try:
        clsid = _guid("{00021401-0000-0000-C000-000000000046}")      # CLSID_ShellLink
        iid_sl = _guid("{000214F9-0000-0000-C000-000000000046}")     # IID_IShellLinkW
        iid_pf = _guid("{0000010B-0000-0000-C000-000000000046}")     # IID_IPersistFile
        hr = ole32.CoCreateInstance(byref(clsid), None, 1, byref(iid_sl), byref(psl))   # CLSCTX_INPROC_SERVER
        if hr != 0 or not psl:
            raise OSError(f"CoCreateInstance 실패 0x{hr & 0xFFFFFFFF:08X}")

        def method(obj, idx, *argtypes):
            vtbl = ctypes.cast(obj, POINTER(POINTER(c_void_p)))[0]
            fn = ctypes.WINFUNCTYPE(ctypes.c_long, c_void_p, *argtypes)(vtbl[idx])
            return lambda *a: fn(obj, *a)

        # IShellLinkW vtable: 0 QueryInterface 1 AddRef 2 Release 3 GetPath 4 GetIDList 5 SetIDList 6 GetDescription
        # 7 SetDescription 8 GetWorkingDirectory 9 SetWorkingDirectory 10 GetArguments 11 SetArguments 12 GetHotkey
        # 13 SetHotkey 14 GetShowCmd 15 SetShowCmd 16 GetIconLocation 17 SetIconLocation 18 SetRelativePath 19 Resolve 20 SetPath
        method(psl, 20, c_wchar_p)(str(exe))
        method(psl, 9, c_wchar_p)(str(exe.parent))
        method(psl, 7, c_wchar_p)(desc)
        method(psl, 17, c_wchar_p, c_int)(str(exe), 0)
        method(psl, 15, c_int)(1)                                     # SW_SHOWNORMAL
        hr = method(psl, 0, c_void_p, POINTER(c_void_p))(byref(iid_pf), byref(ppf))
        if hr != 0 or not ppf:
            raise OSError(f"IPersistFile QueryInterface 실패 0x{hr & 0xFFFFFFFF:08X}")
        # IPersistFile vtable: 3 GetClassID 4 IsDirty 5 Load 6 Save 7 SaveCompleted 8 GetCurFile
        hr = method(ppf, 6, c_wchar_p, c_int)(str(lnk), 1)
        if hr != 0:
            raise OSError(f"IPersistFile.Save 실패 0x{hr & 0xFFFFFFFF:08X}")
    finally:
        try:
            if ppf:
                method(ppf, 2)()
            if psl:
                method(psl, 2)()
        except Exception as exc:                            # noqa: BLE001
            logger.quiet("firstrun.lnk_release", exc)
        ole32.CoUninitialize()


def _lnk_pure(lnk: Path, exe: Path, desc: str) -> None:
    """순수 파이썬으로 Shell Link(.lnk) 바이너리를 쓴다 (MS-SHLLINK). COM 이 막힌 환경의 대체 수단.
    IDList 없이 LinkInfo(LocalBasePath) + 문자열(설명·작업 폴더·아이콘)만 담는다."""
    import struct
    flags = 0x02 | 0x04 | 0x10 | 0x40 | 0x80         # HasLinkInfo | HasName | HasWorkingDir | HasIconLocation | IsUnicode
    header = struct.pack("<I16sIIQQQIIIHHII", 0x4C,
                         bytes.fromhex("0114020000000000C000000000000046"), flags, 0x20, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)
    try:
        base = str(exe).encode("mbcs") + b"\x00"
    except LookupError:
        base = str(exe).encode("utf-8", "replace") + b"\x00"
    volume = struct.pack("<IIII", 17, 3, 0, 16) + b"\x00"          # VolumeID: size 17, DRIVE_FIXED, serial 0, label ""
    li_header = 28
    vol_off = li_header
    base_off = vol_off + len(volume)
    suffix_off = base_off + len(base)
    li_size = suffix_off + 1
    linkinfo = struct.pack("<IIIIIII", li_size, li_header, 0x01, vol_off, base_off, 0, suffix_off) + volume + base + b"\x00"

    def sdata(text: str) -> bytes:
        u = text.encode("utf-16-le")
        return struct.pack("<H", len(u) // 2) + u
    body = header + linkinfo + sdata(desc) + sdata(str(exe.parent)) + sdata(str(exe)) + b"\x00\x00\x00\x00"
    lnk.write_bytes(body)


def create_desktop_shortcut() -> Optional[str]:
    """바탕화면 바로가기(.lnk)를 만든다. 성공하면 만든 파일 경로, 못 만들면 None.

    v2.3 : PowerShell(-ExecutionPolicy Bypass)·WScript.Shell·.bat 실행기를 더 이상 쓰지 않는다 - 그 방식이
    백신(V3 등)의 행위 탐지에 걸리는 대표적 유형이었다. 1순위 프로세스 안 COM(IShellLinkW) → 2순위 순수 파이썬 .lnk.
    둘 다 실패하면 바로가기 없이 진행한다(프로그램 동작에는 영향 없음).
    """
    exe = target_exe()
    desk = _desktop_dir()
    if exe is None or desk is None or not sys.platform.startswith("win"):
        return None
    lnk = desk / f"{SHORTCUT_NAME}.lnk"
    desc = f"{config.APP_NAME} v{config.APP_VERSION}"
    for label, fn in (("COM", _lnk_via_com), ("pure", _lnk_pure)):
        try:
            fn(lnk, exe, desc)
            if lnk.exists() and lnk.stat().st_size > 0:
                logger.info("firstrun", f"바탕화면 바로가기 생성({label}) {lnk}")
                return str(lnk)
        except Exception as exc:                    # noqa: BLE001
            logger.warn("firstrun", f"바로가기 생성 실패({label}), 다음 방식 시도: {exc}")
    logger.warn("firstrun", "바탕화면 바로가기를 만들지 못했습니다 - 프로그램 폴더의 SecurityScanner.exe 를 직접 실행하세요.")
    return None


# ------------------------------------------------------------------ 콘솔용

def run_console(make_shortcut: bool = True) -> int:
    """화면 없이 처음 실행 준비를 한다(SecurityScanner_cli.exe --setup). 실패 항목이 있으면 8."""
    from . import envcheck
    print(f"{config.APP_NAME} v{config.APP_VERSION} - 처음 실행 준비")
    print(f"프로그램 폴더 : {config.ROOT_DIR}")
    print("-" * 96)

    def show(it):
        print(f"[{it.status}] {it.no:>2}. {envcheck.pad(it.name, 40)} {it.detail}", flush=True)
        if it.status != envcheck.OK and it.fix:
            for k, ln in enumerate(it.fix.splitlines()):
                print(("        → " if k == 0 else "          ") + ln, flush=True)

    res = envcheck.run(progress=show, include_sample=True)
    envcheck.save_report(res)
    print("-" * 96)
    print(res.text().splitlines()[-1])
    sc = create_desktop_shortcut() if make_shortcut else None
    if make_shortcut:
        print("바탕화면 바로가기 :", sc or "만들지 못함 (exe 를 직접 실행하세요)")
    if res.passed:                      # 실패가 남아 있으면 다음 실행 때 다시 확인한다
        mark_done(res.passed, sc, res.n_fail, res.n_warn)
    if res.passed:
        print("준비가 끝났습니다. 이제 바탕화면 바로가기 또는 SecurityScanner.exe 만 실행하면 됩니다.")
    else:
        print("✗ 항목을 조치한 뒤 SecurityScanner.exe 를 실행하면 준비를 다시 확인합니다.")
    return 0 if res.passed else 8
