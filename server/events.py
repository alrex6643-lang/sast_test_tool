# -*- coding: utf-8 -*-
"""서버 실시간 안내 (v6.6) — 관리자 화면 오른쪽 위 알림(토스트)에 띄울 사건을 메모리 링버퍼에 쌓는다.

  push(kind, text, link="", level="info", key="")   사건 추가 (스레드 안전)
  since(seq) -> (events, latest_seq)                 seq 보다 뒤의 사건 (화면이 3초마다 가져간다 · /api/ui/events)

무엇을 알리나 : 클라이언트 점검 시작/완료(클라이언트가 보고) · 클라이언트 결과 수신 중/완료(서버가 감지) · 작업 시작/진행/완료/실패.
key 가 같은 사건은 화면에서 같은 알림 칸을 갱신한다(예: '수신 중' → '수신 완료'). 저장하지 않으며 서버를 다시 켜면 비워진다.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Dict, List, Tuple

_buf: deque = deque(maxlen=300)
_seq = 0
_lock = threading.Lock()


def push(kind: str, text: str, link: str = "", level: str = "info", key: str = "", sticky: bool = False) -> int:
    """level: info · ok · warn · err.  sticky: 같은 key 의 다음 사건이 올 때까지 화면에 남긴다(수신 중 · 진행 중)."""
    global _seq
    with _lock:
        _seq += 1
        _buf.append({"seq": _seq, "kind": kind, "text": str(text)[:300], "link": link[:300], "level": level, "key": key[:80],
                     "sticky": bool(sticky), "at": time.strftime("%H:%M:%S")})
        return _seq


def since(seq: int, limit: int = 50) -> Tuple[List[Dict], int]:
    with _lock:
        items = [e for e in _buf if e["seq"] > seq][-limit:]
        return items, _seq


def latest_seq() -> int:
    return _seq
