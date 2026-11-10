# -*- coding: utf-8 -*-
"""에러 이력 로그를 로컬 PC 에 TXT 로 기록한다."""
from __future__ import annotations

import datetime as _dt
import threading
import traceback
from pathlib import Path
from typing import List

from . import config

_LOCK = threading.Lock()


def format_exc_text(exc: BaseException) -> str:
    """예외를 문자열로 변환한다. Python 3.9 ~ 3.14 의 API 차이를 흡수한다."""
    try:
        return "".join(traceback.format_exception(exc))          # Python 3.10+
    except TypeError:
        return "".join(traceback.format_exception(              # Python 3.9
            type(exc), exc, exc.__traceback__))
    except Exception:                                            # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def _today_file() -> Path:
    config.ensure_dirs()
    return config.LOG_DIR / f"error_{_dt.date.today():%Y%m%d}.txt"


def write(level: str, where: str, message: str, exc: BaseException | None = None) -> None:
    """로그 한 건을 TXT 파일에 추가한다. 로깅 실패는 프로그램을 중단시키지 않는다."""
    stamp = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    body = f"[{stamp}] [{level}] [{where}] {message}"
    if exc is not None:
        body += "\n" + format_exc_text(exc).rstrip()
    body += "\n" + "-" * 90 + "\n"
    try:
        with _LOCK:
            with open(_today_file(), "a", encoding="utf-8") as fp:
                fp.write(body)
    except Exception as io_exc:                    # noqa: BLE001 - 로그 파일에 못 쓰면 마지막 수단으로 표준오류
        try:
            import sys
            if sys.stderr is not None:
                sys.stderr.write(f"[로그 기록 실패: {io_exc}] {body}")
        except Exception as last:                  # noqa: BLE001
            _ = last                                # 더 이상 알릴 곳이 없다


def quiet(where: str, exc: BaseException) -> None:
    """무시해도 되는(최선 노력) 예외를 조용히 기록한다 - 삼키지 않고 흔적을 남긴다."""
    write("정보", where, f"무시된 예외: {exc.__class__.__name__}: {exc}")


def info(where: str, message: str) -> None:
    write("정보", where, message)


def warn(where: str, message: str) -> None:
    write("경고", where, message)


def error(where: str, message: str, exc: BaseException | None = None) -> None:
    write("오류", where, message, exc)


def list_log_files() -> List[Path]:
    config.ensure_dirs()
    # 오류 로그 · 환경점검 결과 · 모의해킹 감사 로그 등 data/logs 의 TXT 전부 (최근 것 먼저)
    files = [p for p in config.LOG_DIR.glob("*.txt") if p.is_file()]
    return sorted(files, key=lambda p: (p.stat().st_mtime, p.name), reverse=True)


def read_log(path: Path, max_bytes: int = 2_000_000) -> str:
    try:
        data = path.read_bytes()
        if len(data) > max_bytes:
            data = data[-max_bytes:]
        return data.decode("utf-8", errors="replace")
    except Exception as exc:            # noqa: BLE001
        return f"로그 파일을 읽을 수 없습니다: {exc}"
