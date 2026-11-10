# -*- coding: utf-8 -*-
"""네트워크 차단 장치 - 점검은 로컬 PC 안에서만(SAST) 이루어진다.

"외부 공격을 하지 않는다"는 약속을 코드 리뷰에만 맡기지 않고, 점검이 도는 동안에는
프로세스 안에서 인터넷 소켓을 **만들 수 없게** 막는다. 어떤 규칙·플러그인·실수도
이 안에서는 바깥으로 패킷을 보낼 수 없다.

  with no_network():
      scan(...)            # 이 블록 안에서 socket.socket(AF_INET) 은 예외를 던진다

차단 대상 : AF_INET / AF_INET6 소켓 생성, getaddrinfo, create_connection,
           urllib.request.urlopen, http.client 연결.
허용 대상 : AF_UNIX 등 로컬 IPC (병렬 워커가 쓰는 파이프/큐는 영향 없음).

지표 갱신 탭의 [온라인 확인] 은 사용자가 직접 누를 때만, 이 장치 밖에서 실행된다.
"""
from __future__ import annotations

import socket
import threading
from contextlib import contextmanager
from typing import Iterator

_LOCK = threading.RLock()
_DEPTH = 0


class NetworkBlockedError(RuntimeError):
    """점검 중 네트워크 접근 시도가 차단되었을 때."""


_BLOCKED_FAMILIES = {socket.AF_INET}
if hasattr(socket, "AF_INET6"):
    _BLOCKED_FAMILIES.add(socket.AF_INET6)

_orig_socket_cls = socket.socket
_orig_getaddrinfo = socket.getaddrinfo
_orig_create_connection = socket.create_connection


class _GuardedSocket(_orig_socket_cls):           # type: ignore[misc,valid-type]
    def __init__(self, family=-1, type=-1, proto=-1, fileno=None):   # noqa: A002
        fam = family
        if fam == -1:
            fam = socket.AF_INET
        if fileno is None and fam in _BLOCKED_FAMILIES:
            raise NetworkBlockedError(
                "점검 중에는 네트워크 접근이 차단됩니다 (로컬 SAST 전용 · 외부 공격 불가).")
        super().__init__(family, type, proto, fileno)


def _blocked(*_a, **_k):
    raise NetworkBlockedError(
        "점검 중에는 네트워크 접근이 차단됩니다 (로컬 SAST 전용 · 외부 공격 불가).")


@contextmanager
def no_network() -> Iterator[None]:
    """블록 안에서 인터넷 소켓 생성을 막는다. 중첩 사용 가능."""
    global _DEPTH
    with _LOCK:
        _DEPTH += 1
        if _DEPTH == 1:
            socket.socket = _GuardedSocket                 # type: ignore[misc]
            socket.getaddrinfo = _blocked                  # type: ignore[assignment]
            socket.create_connection = _blocked            # type: ignore[assignment]
            try:
                import urllib.request as _ur
                _ur_orig = _ur.urlopen
                _ur.urlopen = _blocked                     # type: ignore[assignment]
            except Exception:                              # noqa: BLE001
                _ur_orig = None
            try:
                import http.client as _hc
                _hc_orig = _hc.HTTPConnection.connect
                _hc.HTTPConnection.connect = _blocked      # type: ignore[assignment]
            except Exception:                              # noqa: BLE001
                _hc_orig = None
            _STATE["ur"] = _ur_orig
            _STATE["hc"] = _hc_orig
    try:
        yield
    finally:
        with _LOCK:
            _DEPTH -= 1
            if _DEPTH == 0:
                socket.socket = _orig_socket_cls           # type: ignore[misc]
                socket.getaddrinfo = _orig_getaddrinfo     # type: ignore[assignment]
                socket.create_connection = _orig_create_connection  # type: ignore[assignment]
                try:
                    import urllib.request as _ur
                    if _STATE.get("ur"):
                        _ur.urlopen = _STATE["ur"]         # type: ignore[assignment]
                    import http.client as _hc
                    if _STATE.get("hc"):
                        _hc.HTTPConnection.connect = _STATE["hc"]  # type: ignore[assignment]
                except Exception as restore_exc:           # noqa: BLE001 - 복구 실패는 알려야 한다
                    import sys
                    if sys.stderr is not None:
                        sys.stderr.write(f"[netguard] 원상 복구 중 예외(무시): {restore_exc}\n")


_STATE: dict = {}


def is_active() -> bool:
    return _DEPTH > 0


def self_check() -> bool:
    """차단 장치가 실제로 동작하는지 확인한다(자체검증용). True 면 정상."""
    try:
        with no_network():
            try:
                socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                return False                                # 만들어졌다면 차단 실패
            except NetworkBlockedError:
                pass
            try:
                socket.getaddrinfo("example.com", 80)
                return False
            except NetworkBlockedError:
                pass
        # 블록을 벗어나면 원래대로 복구되어야 한다
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.close()
        return True
    except Exception:                                      # noqa: BLE001
        return False
