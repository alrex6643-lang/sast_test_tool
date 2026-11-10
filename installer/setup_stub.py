# -*- coding: utf-8 -*-
"""클라이언트 설치 프로그램 (v6.0) — PyInstaller onefile 로 묶이는 작은 창 하나.

품고 있는 payload.zip(클라이언트 배포판)을 사용자가 고른 폴더에 풀고, SecurityScanner_cli.exe --setup 으로
환경 확인 + 바탕화면 바로가기를 만든 뒤 프로그램을 연다. Qt 를 쓰지 않고 tkinter 만 쓴다(설치 파일이 작고, LGPL 무관).
관리자 권한 불필요 · 인터넷 불필요 · 레지스트리 변경 없음(프로그램 추가/제거 등록도 하지 않음 — 폴더 삭제로 제거).
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

APP = "[솔리데오] 보안 취약점 점검 클라이언트"


def _payload() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "payload.zip"


def _default_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "Programs" / "SolideoScanner"


def _version() -> str:
    try:
        with zipfile.ZipFile(_payload()) as z:
            for n in z.namelist():
                if n.endswith("/") and n.count("/") == 1:
                    return n.split("_v")[-1].rstrip("/")
    except (OSError, zipfile.BadZipFile):
        pass
    return ""


def install(target: Path, say, done) -> None:
    try:
        target.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(_payload()) as z:
            names = z.namelist()
            root = names[0].split("/")[0] if names and "/" in names[0] else ""
            total = len(names)
            for i, n in enumerate(names, 1):
                rel = n[len(root) + 1:] if root and n.startswith(root + "/") else n
                if not rel or rel.endswith("/"):
                    continue
                if ".." in rel.split("/"):
                    continue
                dest = target / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                with z.open(n) as src, open(dest, "wb") as dst:
                    dst.write(src.read())
                if i % 50 == 0:
                    say(f"파일을 푸는 중… {i}/{total}")
        say("환경 확인과 바탕화면 바로가기를 만드는 중… (1분 안팎)")
        cli = target / "SecurityScanner_cli.exe"
        rc = subprocess.run([str(cli), "--setup"], cwd=str(target), capture_output=True, text=True, encoding="utf-8", errors="replace",
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=900).returncode
        if rc != 0:
            done(False, f"설치 폴더에 풀었지만 환경 확인에서 조치가 필요한 항목이 있습니다.\n{target}\\설치.bat 을 실행해 ✗ 항목을 확인하세요.")
            return
        try:
            subprocess.Popen([str(target / "SecurityScanner.exe")], cwd=str(target))
        except OSError:
            pass                                    # 자동 실행만 못 한 것 - 설치는 끝났으므로 안내로 대신한다
        done(True, f"설치가 끝났습니다.\n\n설치 폴더: {target}\n바탕화면 바로가기로 실행하세요.")
    except Exception as exc:                        # noqa: BLE001
        done(False, f"설치 실패: {exc}")


def main() -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    root = tk.Tk()
    ver = _version()
    root.title(f"{APP} v{ver} 설치")
    root.resizable(False, False)
    try:
        root.iconbitmap(default="")
    except tk.TclError:
        pass
    frm = ttk.Frame(root, padding=18)
    frm.grid()
    ttk.Label(frm, text=f"{APP}  v{ver}", font=("Malgun Gothic", 13, "bold")).grid(row=0, column=0, columnspan=3, sticky="w")
    ttk.Label(frm, text="Python 설치 필요 없음 · 인터넷 불필요 · 관리자 권한 불필요 · 폴더를 지우면 제거됩니다", foreground="#6B7280").grid(row=1, column=0, columnspan=3, sticky="w", pady=(2, 12))
    ttk.Label(frm, text="설치 폴더").grid(row=2, column=0, sticky="w")
    var = tk.StringVar(value=str(_default_dir()))
    ent = ttk.Entry(frm, textvariable=var, width=56)
    ent.grid(row=2, column=1, padx=6)

    def pick():
        d = filedialog.askdirectory(initialdir=var.get())
        if d:
            var.set(str(Path(d) / "SolideoScanner") if not d.rstrip("/\\").endswith("SolideoScanner") else d)
    ttk.Button(frm, text="찾아보기", command=pick).grid(row=2, column=2)
    status = tk.StringVar(value="[설치] 를 누르면 파일을 풀고 바탕화면 바로가기를 만듭니다.")
    ttk.Label(frm, textvariable=status, foreground="#0F2A4A").grid(row=3, column=0, columnspan=3, sticky="w", pady=(12, 4))
    bar = ttk.Progressbar(frm, mode="indeterminate", length=520)
    bar.grid(row=4, column=0, columnspan=3, pady=(0, 12))
    btn = ttk.Button(frm, text="설치")

    def say(msg: str):
        root.after(0, status.set, msg)

    def done(ok: bool, msg: str):
        def _f():
            bar.stop()
            status.set("완료" if ok else "실패")
            (messagebox.showinfo if ok else messagebox.showwarning)(APP, msg)
            if ok:
                root.destroy()
            else:
                btn.config(state="normal")
        root.after(0, _f)

    def go():
        t = Path(var.get().strip())
        if not str(t):
            return
        btn.config(state="disabled")
        bar.start(12)
        say("설치를 시작합니다…")
        threading.Thread(target=install, args=(t, say, done), daemon=True).start()
    btn.config(command=go)
    btn.grid(row=5, column=2, sticky="e")
    ttk.Button(frm, text="취소", command=root.destroy).grid(row=5, column=1, sticky="e", padx=6)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
