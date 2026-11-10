# -*- coding: utf-8 -*-
"""HTTP 서버 · 라우터 · 요청/응답 (표준 라이브러리 http.server 위에 얇게).

보안 원칙 (점검 도구 자체에 취약점이 없어야 한다)
  · 모든 응답에 보안 헤더 (CSP: 자기 자신만 · 인라인 스크립트 금지, X-Frame-Options DENY, nosniff, Referrer-Policy)
  · 세션 쿠키 HttpOnly · SameSite=Strict (· TLS 면 Secure)
  · 상태를 바꾸는 요청(POST)은 세션 CSRF 토큰 필수, 클라이언트 API 는 토큰 헤더
  · 업로드 크기 제한, 파일명 정규화, 정적 파일은 static 폴더 안으로만
  · 경로 조작 방지: 서버 점검 대상 경로는 관리자가 설정한 허용 루트 안에서만
"""
from __future__ import annotations

import datetime as _dt
import email.parser
import email.policy
import http.cookies
import json
import mimetypes
import os
import re
import ssl
import threading
import traceback
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from app import config, logger

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_FORM_BYTES = 2 * 1024 * 1024


class HttpError(Exception):
    def __init__(self, status: int, message: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class Upload:
    def __init__(self, filename: str, data: bytes, content_type: str = "") -> None:
        self.filename = filename
        self.data = data
        self.content_type = content_type

    @property
    def safe_name(self) -> str:
        n = os.path.basename(self.filename.replace("\\", "/"))
        n = re.sub(r"[^\w.\-()가-힣 ]", "_", n).strip() or "upload"
        return n[:120]


class Request:
    def __init__(self, handler: "Handler", method: str, path: str, query: Dict[str, List[str]]) -> None:
        self.h = handler
        self.method = method
        self.path = path
        self.query = query
        self.params: Dict[str, str] = {}
        self.form: Dict[str, str] = {}
        self.form_multi: Dict[str, List[str]] = {}          # 같은 이름의 값 여러 개(체크박스 목록)
        self.files: Dict[str, Upload] = {}
        self.json: Any = None
        self.user: Optional[Dict] = None
        self.client_row = None
        self.cookies = http.cookies.SimpleCookie(handler.headers.get("Cookie", ""))
        self.ip = handler.client_address[0] if handler.client_address else ""
        self.agent = handler.headers.get("User-Agent", "")[:200]

    def q(self, key: str, default: str = "") -> str:
        v = self.query.get(key)
        return (v[0] if v else default).strip()

    def f(self, key: str, default: str = "") -> str:
        return (self.form.get(key) or default).strip()

    def f_all(self, key: str) -> List[str]:
        return [x.strip() for x in self.form_multi.get(key, []) if x.strip()]

    def cookie(self, name: str) -> str:
        m = self.cookies.get(name)
        return m.value if m else ""

    @property
    def role(self) -> str:
        return (self.user or {}).get("role", "")

    @property
    def username(self) -> str:
        return (self.user or {}).get("username", "")


class Response:
    def __init__(self, body: bytes = b"", status: int = 200, content_type: str = "text/html; charset=utf-8",
                 headers: Optional[List[Tuple[str, str]]] = None) -> None:
        self.body = body
        self.status = status
        self.content_type = content_type
        self.headers = headers or []

    @staticmethod
    def html(text: str, status: int = 200) -> "Response":
        return Response(text.encode("utf-8"), status)

    @staticmethod
    def json(obj: Any, status: int = 200) -> "Response":
        return Response(json.dumps(obj, ensure_ascii=False).encode("utf-8"), status, "application/json; charset=utf-8")

    @staticmethod
    def redirect(location: str, status: int = 303) -> "Response":
        return Response(b"", status, headers=[("Location", location)])

    @staticmethod
    def file(path: Path, download_name: Optional[str] = None, inline: bool = False) -> "Response":
        data = path.read_bytes()
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/json",):
            ctype += "; charset=utf-8"
        name = urllib.parse.quote(download_name or path.name)
        disp = "inline" if inline else "attachment"
        return Response(data, 200, ctype, [("Content-Disposition", f"{disp}; filename*=UTF-8''{name}")])

    @staticmethod
    def text(text: str, status: int = 200) -> "Response":
        return Response(text.encode("utf-8"), status, "text/plain; charset=utf-8")


Route = Tuple[str, "re.Pattern[str]", Callable[[Request], Response]]


class Router:
    def __init__(self) -> None:
        self.routes: List[Route] = []
        self.patterns: List[str] = []                 # 등록된 경로 패턴(자체 점검용)

    def add(self, method: str, pattern: str, fn: Callable[[Request], Response]) -> None:
        rx = re.compile("^" + re.sub(r"<(\w+)>", r"(?P<\1>[^/]+)", pattern) + "$")
        self.routes.append((method, rx, fn))
        self.patterns.append(pattern)

    def get(self, pattern: str):
        def deco(fn):
            self.add("GET", pattern, fn)
            return fn
        return deco

    def post(self, pattern: str):
        def deco(fn):
            self.add("POST", pattern, fn)
            return fn
        return deco

    def match(self, method: str, path: str) -> Tuple[Optional[Callable], Dict[str, str], bool]:
        path_exists = False
        for m, rx, fn in self.routes:
            mm = rx.match(path)
            if mm:
                path_exists = True
                if m == method:
                    return fn, mm.groupdict(), True
        return None, {}, path_exists


router = Router()
_hooks: Dict[str, Callable] = {}


def set_hook(name: str, fn: Callable) -> None:
    """auth 훅: 'authenticate'(req) → user dict|None, 'error_page'(req, status, msg) → html."""
    _hooks[name] = fn


def _parse_multipart(body: bytes, content_type: str, req: Request) -> None:
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b"Content-Type: " + content_type.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    if not msg.is_multipart():
        return
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename:
            req.files[str(name)] = Upload(str(filename), payload, part.get_content_type())
        else:
            req.form[str(name)] = payload.decode("utf-8", "replace")
            req.form_multi.setdefault(str(name), []).append(req.form[str(name)])


class Handler(BaseHTTPRequestHandler):
    server_version = "SolideoScanServer/" + config.APP_VERSION
    sys_version = ""
    protocol_version = "HTTP/1.1"
    max_upload_bytes = 200 * 1024 * 1024
    use_tls = False

    def log_message(self, fmt: str, *args: Any) -> None:       # 콘솔에 매 요청을 찍지 않는다(이용 이력은 DB)
        pass

    # ------------------------------------------------------------ dispatch
    def do_GET(self) -> None:      # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:     # noqa: N802
        self._handle("POST")

    def do_HEAD(self) -> None:     # noqa: N802
        self._handle("GET", head=True)

    def _handle(self, method: str, head: bool = False) -> None:
        try:
            parsed = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(parsed.path)
            if len(path) > 2000 or "\x00" in path:
                raise HttpError(400, "잘못된 요청")
            ip = self.client_address[0] if self.client_address else ""
            if not is_private_ip(ip) and not public_clients_allowed():       # v6.4.1 폐쇄망 전용 - 사설망 밖 주소는 거부
                raise HttpError(403, "이 서버는 사내망(사설 IP)에서만 접속할 수 있습니다")
            wait = ratelimit.blocked_for(ip)
            if wait:
                raise HttpError(429, f"인증 실패가 너무 많아 잠시 차단되었습니다. {wait}초 뒤 다시 시도하세요")
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            req = Request(self, method, path, query)
            if path.startswith("/static/"):
                resp = self._static(path[len("/static/"):])
            else:
                if method == "POST":
                    if path == "/api/v1/scans":                       # v6.6: 관리자 화면에 '수신 중' 을 바로 알린다(본문을 다 읽기 전에)
                        try:
                            from . import events
                            cid = self.headers.get("X-Client-Id", "")[:40]
                            mb = int(self.headers.get("Content-Length") or 0) / 1024 / 1024
                            events.push("upload.start", f"클라이언트 점검 결과 수신 중… ({mb:.1f} MB)", "/scans", "info", key="cli:" + cid, sticky=True)
                        except Exception as exc:                         # noqa: BLE001
                            logger.quiet("server.httpd.events", exc)
                    self._read_body(req)
                fn, params, exists = router.match(method, path)
                if fn is None:
                    raise HttpError(405 if exists else 404, "허용되지 않은 방식" if exists else "페이지가 없습니다")
                req.params = params
                auth = _hooks.get("authenticate")
                if auth:
                    auth(req)
                resp = fn(req)
        except HttpError as he:
            if he.status in (401, 403) and self.client_address:
                ratelimit.hit(self.client_address[0])                       # 무차별 대입(등록 키 · 토큰 · 로그인) 방지
            if he.status in (301, 302, 303, 307):
                resp = Response.redirect(he.message, he.status)
            elif self.path.startswith("/api/"):
                resp = Response.json({"ok": False, "error": he.message}, he.status)
            else:
                resp = self._error(he.status, he.message)
        except Exception as exc:                            # noqa: BLE001
            logger.error("server.http", f"{method} {self.path} 처리 실패", exc)
            if self.path.startswith("/api/"):
                resp = Response.json({"ok": False, "error": "서버 내부 오류"}, 500)
            else:
                resp = self._error(500, "서버 내부 오류가 발생했습니다. 오류 로그를 확인하세요.")
        self._send(resp, head)

    def _read_body(self, req: Request) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        ctype = self.headers.get("Content-Type", "")
        if length < 0 or length > self.max_upload_bytes:
            raise HttpError(413, f"업로드 크기가 너무 큽니다 (최대 {self.max_upload_bytes // (1024 * 1024)} MB)")
        body = self.rfile.read(length) if length else b""
        if ctype.startswith("application/x-www-form-urlencoded"):
            if length > MAX_FORM_BYTES:
                raise HttpError(413, "입력이 너무 큽니다")
            for k, v in urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items():
                req.form[k] = v[0]
                req.form_multi[k] = list(v)
        elif ctype.startswith("multipart/form-data"):
            _parse_multipart(body, ctype, req)
        elif ctype.startswith("application/json"):
            try:
                req.json = json.loads(body.decode("utf-8")) if body else None
            except Exception as exc:                               # noqa: BLE001
                logger.quiet("server.httpd.L257", exc)
                raise HttpError(400, "JSON 형식이 올바르지 않습니다")

    def _static(self, rel: str) -> Response:
        p = (STATIC_DIR / rel).resolve()
        if STATIC_DIR.resolve() not in p.parents or not p.is_file():          # 접두 문자열 비교가 아니라 실제 상위 폴더 관계로 판단
            raise HttpError(404, "파일이 없습니다")
        ctype = mimetypes.guess_type(str(p))[0] or "application/octet-stream"
        if p.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        elif p.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        return Response(p.read_bytes(), 200, ctype, [("Cache-Control", "public, max-age=3600")])

    def _error(self, status: int, message: str) -> Response:
        page = _hooks.get("error_page")
        if page:
            try:
                return Response.html(page(self, status, message), status)
            except Exception as exc:                               # noqa: BLE001
                logger.quiet("server.httpd.L276", exc)
        return Response.text(f"{status} {message}", status)

    def _send(self, resp: Response, head: bool = False) -> None:
        try:
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(resp.body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
                             "form-action 'self'; frame-ancestors 'none'; base-uri 'self'")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            if self.use_tls:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Cache-Control", "no-store")
            for k, v in resp.headers:
                self.send_header(k, v)
            self.end_headers()
            if not head and resp.body:
                self.wfile.write(resp.body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def set_cookie(resp: Response, name: str, value: str, max_age: int, secure: bool) -> None:
    v = f"{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    if secure:
        v += "; Secure"
    resp.headers.append(("Set-Cookie", v))


def clear_cookie(resp: Response, name: str) -> None:
    resp.headers.append(("Set-Cookie", f"{name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"))


# ---------------------------------------------------------------- v6.4.1 접근 통제 (폐쇄망 전용 · 무차별 대입 방지)
import ipaddress as _ipa
import threading as _thr
import time as _time


def is_private_ip(ip: str) -> bool:
    """사설망(10/8 · 172.16/12 · 192.168/16) · 루프백 · 링크로컬 · ULA 만 True. 판정 불가(이상한 문자열)는 False."""
    try:
        a = _ipa.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return bool(a.is_private or a.is_loopback or a.is_link_local)


class _RateLimit:
    """IP 별 인증 실패(401/403) 횟수 제한 — 창(window)초 안에 limit 번 넘으면 block 초 동안 429. 메모리만 쓰며 서버 재시작 시 초기화."""

    def __init__(self, limit: int = 20, window: int = 60, block: int = 300):
        self.limit, self.window, self.block = limit, window, block
        self._hits: dict = {}
        self._blocked: dict = {}
        self._lock = _thr.Lock()

    def blocked_for(self, ip: str) -> int:
        with self._lock:
            until = self._blocked.get(ip, 0)
            now = _time.time()
            if until > now:
                return int(until - now)
            self._blocked.pop(ip, None)
            return 0

    def hit(self, ip: str) -> None:
        with self._lock:
            now = _time.time()
            q = [t for t in self._hits.get(ip, []) if now - t < self.window] + [now]
            self._hits[ip] = q
            if len(q) >= self.limit:
                self._blocked[ip] = now + self.block
                self._hits[ip] = []
            if len(self._hits) > 5000:                          # 메모리 상한 - 오래된 IP 부터 버린다
                for k in list(self._hits)[:1000]:
                    self._hits.pop(k, None)


ratelimit = _RateLimit()
_access_cfg = {"public_ok": False, "at": 0.0}


def public_clients_allowed() -> bool:
    """설정 allow_public=1 이면 사설망 밖 주소도 받는다(기본 꺼짐 · 30초 캐시). 폐쇄망 도구이므로 기본은 사설망 전용."""
    now = _time.time()
    if now - _access_cfg["at"] > 30:
        try:
            from . import store
            _access_cfg["public_ok"] = str(store.get_setting("allow_public", "")).strip() == "1"
        except Exception as exc:                                   # noqa: BLE001
            logger.quiet("server.httpd.access_cfg", exc)
        _access_cfg["at"] = now
    return _access_cfg["public_ok"]


class Server:
    def __init__(self, host: str, port: int, certfile: Optional[str] = None, keyfile: Optional[str] = None, max_upload_mb: int = 200) -> None:
        self.host, self.port = host, port
        Handler.max_upload_bytes = max(1, max_upload_mb) * 1024 * 1024
        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self.httpd.daemon_threads = True
        self.tls = False
        if certfile and keyfile and Path(certfile).exists() and Path(keyfile).exists():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile, keyfile)
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
            self.tls = True
        Handler.use_tls = self.tls
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        host = "localhost" if self.host in ("0.0.0.0", "", "::") else self.host
        return f"{'https' if self.tls else 'http'}://{host}:{self.port}/"

    def serve_forever(self) -> None:
        self._serving = True
        try:
            self.httpd.serve_forever(poll_interval=0.5)
        finally:
            self._serving = False

    def start_background(self) -> None:
        self._thread = threading.Thread(target=self.serve_forever, name="httpd", daemon=True)
        self._thread.start()

    def shutdown(self) -> None:
        try:
            if getattr(self, "_serving", False):
                self.httpd.shutdown()
            self.httpd.server_close()
        except Exception as exc:                                   # noqa: BLE001
            logger.quiet("server.httpd.L352", exc)
