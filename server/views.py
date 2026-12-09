# -*- coding: utf-8 -*-
"""화면 — 로그인 · 대시보드 · 클라이언트 · 점검 결과 · 서버 점검 · 정합성 검증 · 사전점검 · 작업 · 파일 내려받기."""
from __future__ import annotations

import datetime as _dt
import json
import sys
import shutil
import zipfile
from pathlib import Path
from typing import Dict, List

from app import config, db, logger
from . import auth, jobs, store
from .html import (badge, bar_chart, btn, card, conf, csrf, donut, e, form_row, hbar_chart, inp, kpi, kpi_row, layout, num,
                   plain_layout, post_btn, select, sev, status, table)
from .httpd import HttpError, Request, Response, clear_cookie, router, set_cookie

_OPEN_PATHS = {"/login", "/setup", "/recover", "/recover/code", "/recover/reset", "/api/v1/ping", "/api/v1/register", "/api/v1/heartbeat", "/api/v1/rules", "/api/v1/scans", "/health"}
SEVERITIES = ["높음", "중간", "낮음", "정보"]


# ------------------------------------------------------------------ auth hook
def authenticate(req: Request) -> None:
    if req.path.startswith("/api/") or req.path in _OPEN_PATHS:
        return
    if req.path.startswith("/static/"):
        return
    req.user = auth.session_user(req.cookie("sid"))
    if req.user is None:
        raise _Redirect("/login?next=" + _safe_next(req.path))
    if req.method == "POST":
        if req.f("_csrf") != req.user.get("csrf"):
            store.audit("user", req.username, "CSRF 불일치", target=req.path, ip=req.ip, ok=False)
            raise HttpError(403, "요청 확인값(CSRF)이 맞지 않습니다. 화면을 새로 고친 뒤 다시 시도하세요.")
    if req.user.get("must_change") and req.path not in ("/account", "/logout"):
        raise _Redirect("/account?msg=" + _q("처음 로그인입니다. 비밀번호를 먼저 바꿔 주세요.") + "&kind=warn")


class _Redirect(HttpError):
    def __init__(self, location: str) -> None:
        super().__init__(303, location)


def _q(s: str) -> str:
    import urllib.parse
    return urllib.parse.quote(s)


def _safe_next(p: str) -> str:
    return _q(p) if p.startswith("/") and not p.startswith("//") else "/"


def error_page(handler, status_: int, message: str) -> str:
    body = f'<div class="err"><h2>{status_}</h2><p>{e(message)}</p><p><a class="btn ghost" href="/">대시보드로</a> <a class="btn ghost" href="/login">로그인</a></p></div>'
    return plain_layout(f"오류 {status_}", body)


def require(req: Request, perm: str) -> None:
    if not auth.can(req.role, perm):
        store.audit("user", req.username, "권한 없음", target=req.path, ip=req.ip, ok=False)
        raise HttpError(403, "이 기능을 사용할 권한이 없습니다. (역할: " + auth.ROLE_LABEL.get(req.role, req.role) + ")")


def _redirect_msg(path: str, msg: str, kind: str = "ok") -> Response:
    sep = "&" if "?" in path else "?"
    return Response.redirect(f"{path}{sep}msg={_q(msg)}&kind={kind}")


# ------------------------------------------------------------------ login / account
@router.get("/health")
def health(req: Request) -> Response:
    return Response.json({"ok": True, "version": config.APP_VERSION})


@router.get("/login")
def login_get(req: Request) -> Response:
    if auth.session_user(req.cookie("sid")):
        return Response.redirect("/")
    if setup_needed() and _is_local(req):
        return Response.redirect("/setup")
    return Response.html(_login_page(req.q("msg"), "ok" if req.q("kind") == "ok" else "warn"))


# ------------------------------------------------------------------ 초기 설정 마법사 (v6.1 · 서버 PC 에서만 · 처음 한 번)
def setup_needed() -> bool:
    """admin 비밀번호를 아직 사람이 정하지 않았으면 True (초기 설정 화면을 띄운다)."""
    return store.get_setting("setup_done", "") != "1"


def _is_local(req: Request) -> bool:
    return req.ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost")


def lan_addresses(port: int, tls: bool) -> List[str]:
    """이 PC 의 LAN 주소 목록 — 클라이언트에 알려 줄 서버 주소 (인터넷 연결 없이 로컬 인터페이스만 조회)."""
    import socket
    ips: List[str] = []
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.lan_addresses", exc)
    if not ips:
        try:
            s_ = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s_.connect(("10.255.255.255", 1))                  # 패킷을 보내지 않고 라우팅 인터페이스만 알아낸다(UDP connect)
            ips.append(s_.getsockname()[0])
            s_.close()
        except Exception as exc:                               # noqa: BLE001
            logger.quiet("server.lan_addresses.2", exc)
    scheme = "https" if tls else "http"
    return [f"{scheme}://{ip}:{port}/" for ip in ips]


def _setup_page(req: Request, msg: str = "") -> str:
    m = f'<div class="flash warn">{e(msg)}</div>' if msg else ""
    body = f"""{m}<p class="muted" style="margin-top:-8px">서버를 처음 켰습니다. 관리자(admin) 비밀번호를 정하면 바로 쓸 수 있습니다. 이 화면은 서버 PC 에서만 열립니다.</p>
<form method="post" action="/setup" class="login-form">
{form_row("관리자 이름", inp("name", "시스템 관리자", placeholder="예: 홍길동"))}
{form_row("부서", inp("dept", "", placeholder="예: 공공2본부"))}
{form_row("admin 비밀번호", inp("new1", typ="password", required=True, extra='autofocus'))}
{form_row("비밀번호 확인", inp("new2", typ="password", required=True))}
<p class="muted small" style="margin:0 0 12px">9자 이상, 영문·숫자·특수문자 중 2종류 이상. 잊어버리면 로그인 화면의 [관리자 계정·비밀번호를 잊었나요?] 로 서버 PC 에서 다시 정할 수 있습니다.</p>
<button class="btn primary wide">설정 완료하고 시작하기</button></form>"""
    return plain_layout("초기 설정", body)


@router.get("/setup")
def setup_get(req: Request) -> Response:
    if not setup_needed():
        return Response.redirect("/login")
    if not _is_local(req):
        return Response.html(plain_layout("초기 설정", '<p>초기 설정은 <b>서버 PC 에서</b> 브라우저로 <code>http://localhost:%d/setup</code> 을 열어 진행하세요.</p>'
                                          '<p class="muted small">(서버실행.bat 을 실행하면 자동으로 열립니다. 임시 비밀번호 파일 data_server\\초기관리자비밀번호.txt 로 로그인해도 됩니다.)</p>'
                                          '<p><a class="btn ghost" href="/login">로그인 화면으로</a></p>' % req.h.server.server_port), 403)
    return Response.html(_setup_page(req))


@router.post("/setup")
def setup_post(req: Request) -> Response:
    if not setup_needed():
        return Response.redirect("/login")
    if not _is_local(req):
        raise HttpError(403, "초기 설정은 서버 PC 에서만 할 수 있습니다.")
    n1, n2 = req.form.get("new1", ""), req.form.get("new2", "")
    if n1 != n2:
        return Response.html(_setup_page(req, "비밀번호 두 칸이 다릅니다."), 400)
    prob = auth.password_problem(n1)
    if prob:
        return Response.html(_setup_page(req, prob), 400)
    u = auth.get_user_by_name("admin")
    if u is None:
        auth.create_user("admin", n1, "admin", name=req.f("name") or "시스템 관리자", dept=req.f("dept"))
        u = auth.get_user_by_name("admin")
    else:
        auth.set_password(int(u["id"]), n1, must_change=False)
        auth.update_user(int(u["id"]), name=req.f("name") or None, dept=req.f("dept") or None)
    store.set_setting("setup_done", "1")
    try:
        note = config.DATA_DIR / "초기관리자비밀번호.txt"
        if note.exists():
            note.unlink()                                       # 임시 비밀번호는 더 이상 유효하지 않으니 파일도 지운다
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.setup.note", exc)
    if not auth.list_reg_keys():
        key0 = auth.create_reg_key("기본 등록키(초기 설정)", "admin", days=365, max_uses=200)
        store.set_setting("guide_reg_key", key0)               # 연결 안내 카드에 한 번 보여 주기 위해(관리자가 [감추기] 하면 지움)
    store.audit("user", "admin", "초기 설정 완료", ip=req.ip)
    token, csrf_tok, err = auth.login("admin", n1, req.ip, req.agent)
    resp = Response.redirect("/?msg=" + _q("초기 설정을 마쳤습니다. 아래 '클라이언트 연결 안내'의 서버 주소와 등록키를 사용자에게 알려 주세요."))
    if token:
        set_cookie(resp, "sid", token, int(store.get_setting("session_hours") or 8) * 3600, req.h.use_tls)
    return resp


def _login_page(msg: str = "", kind: str = "warn") -> str:
    m = f'<div class="flash {e(kind)}">{e(msg)}</div>' if msg else ""
    body = f"""{m}<form method="post" action="/login" class="login-form">
{form_row("아이디", inp("username", required=True, extra='autofocus'))}
{form_row("비밀번호", inp("password", typ="password", required=True))}
<button class="btn primary wide">로그인</button></form>
<p class="small" style="margin:10px 0 6px"><a href="/recover">관리자 계정·비밀번호를 잊었나요?</a></p>
<p class="muted small">admin · 관리자 계정으로만 접속할 수 있습니다. 연속 실패 시 계정이 잠깁니다. 모든 접속은 이용 이력에 기록됩니다.</p>"""
    return plain_layout("로그인", body)


@router.post("/login")
def login_post(req: Request) -> Response:
    token, csrf_tok, err = auth.login(req.f("username"), req.form.get("password", ""), req.ip, req.agent)
    if not token:
        return Response.html(_login_page(err), 401)
    nxt = req.q("next") or "/"
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/"
    resp = Response.redirect(nxt)
    set_cookie(resp, "sid", token, int(store.get_setting("session_hours") or 8) * 3600, req.h.use_tls)
    return resp


# ------------------------------------------------------------------ 관리자 계정 복구 (v7.0.2 · 서버 PC 에서만 · 1회용 코드 파일)
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]", "::1")


def _recover_allowed(req: Request) -> bool:
    """복구 화면은 서버 PC 자신의 브라우저에서 localhost 주소로 열었을 때만 — 접속 IP 가 루프백이고 Host 머리글도 localhost 여야 한다
    (다른 이름이 127.0.0.1 로 풀리게 만드는 DNS 재지정 방어). POST 는 같은 출처(Origin)에서 온 것만 받는다(다른 사이트가 대신 보내는 요청 방어)."""
    if not _is_local(req):
        return False
    host = (req.h.headers.get("Host") or "").strip().lower()
    name = host.rsplit(":", 1)[0] if host.count(":") == 1 or host.startswith("[") else host
    if name not in _LOCAL_HOSTS:
        return False
    if req.method == "POST":
        origin = (req.h.headers.get("Origin") or "").strip().lower()
        if origin and origin.split("://", 1)[-1] != host:
            return False
    return True


def _recover_denied(req: Request) -> Response:
    port = req.h.server.server_port
    body = ('<p>관리자 계정 복구는 <b>서버 PC 에서만</b> 할 수 있습니다.</p>'
            f'<p>서버가 켜져 있는 PC 에서 브라우저 주소창에 <code>http://localhost:{port}/recover</code> 를 입력해 주세요.</p>'
            '<p class="muted small">저장된 비밀번호는 복원할 수 없는 형태(해시)라서 알려 드릴 수 없고, 서버 PC 를 직접 다룰 수 있는 분이 새 비밀번호로 다시 정하는 방식입니다. '
            '운영 관리자·조회 계정의 비밀번호는 시스템 관리자가 [계정·권한] 에서 초기화합니다.</p>'
            '<p><a class="btn ghost" href="/login">로그인 화면으로</a></p>')
    return Response.html(plain_layout("관리자 계정 복구", body), 403)


def _recover_page(req: Request, msg: str = "", kind: str = "warn") -> str:
    m = f'<div class="flash {e(kind)}">{e(msg)}</div>' if msg else ""
    pending = auth.recovery_pending()
    step1 = f"""<h2 class="rec-h">① 복구 코드 만들기</h2>
<p class="muted small">단추를 누르면 서버가 1회용 복구 코드를 이 PC 의 파일에만 적습니다(화면에는 보이지 않습니다).</p>
<p class="rec-path"><code>{e(str(config.DATA_DIR / auth.RECOVER_FILE))}</code></p>
<form method="post" action="/recover/code" class="login-form"><button class="btn {'ghost' if pending else 'primary'} wide">{'복구 코드 다시 만들기' if pending else '복구 코드 만들기'}</button></form>"""
    if pending:
        step2 = f"""<h2 class="rec-h">② 파일을 열어 코드 · 아이디 확인 → 새 비밀번호 정하기</h2>
<p class="muted small">위 경로의 <b>{e(auth.RECOVER_FILE)}</b> 을 메모장으로 열면 복구 코드와 관리자 아이디가 적혀 있습니다. 코드는 {auth.RECOVER_MINUTES}분 동안 · {auth.RECOVER_TRIES}회까지 입력할 수 있습니다.</p>
<form method="post" action="/recover/reset" class="login-form" autocomplete="off">
{form_row("복구 코드", inp("code", "", "예: ABCDE-FGHJK", required=True, extra='autofocus autocomplete="off"'))}
{form_row("관리자 아이디", inp("username", "", "파일에 적힌 아이디 (예: admin)", required=True, extra='autocomplete="off"'))}
{form_row("새 비밀번호", inp("new1", typ="password", required=True, extra='autocomplete="new-password"'))}
{form_row("새 비밀번호 확인", inp("new2", typ="password", required=True, extra='autocomplete="new-password"'))}
<p class="muted small" style="margin:0 0 12px">9자 이상, 영문·숫자·특수문자 중 2종류 이상. 정하면 그 계정의 잠금이 풀리고 열려 있던 로그인은 모두 끊깁니다.</p>
<button class="btn primary wide">새 비밀번호로 정하기</button></form>"""
    else:
        step2 = '<h2 class="rec-h muted">② 새 비밀번호 정하기</h2><p class="muted small">먼저 ① 에서 복구 코드를 만들어 주세요.</p>'
    body = (m + '<p class="muted" style="margin-top:-8px">저장된 비밀번호는 복원할 수 없어 알려 드릴 수 없습니다. 대신 서버 PC 에서 새 비밀번호로 다시 정합니다. 점검 결과 · 설정 · 이력은 그대로 유지됩니다.</p>'
            + step1 + step2 + '<p style="margin-top:14px"><a class="btn ghost" href="/login">로그인 화면으로</a></p>')
    return plain_layout("관리자 계정 복구", body)


@router.get("/recover")
def recover_get(req: Request) -> Response:
    if setup_needed() and _is_local(req):
        return Response.redirect("/setup")
    if not _recover_allowed(req):
        return _recover_denied(req)
    return Response.html(_recover_page(req, req.q("msg"), req.q("kind") or "ok"))


@router.post("/recover/code")
def recover_code(req: Request) -> Response:
    if not _recover_allowed(req):
        return _recover_denied(req)
    try:
        path = auth.issue_recovery_code(req.ip)
    except OSError as exc:
        logger.error("server.recover", "복구 코드 파일을 쓰지 못함", exc)
        return Response.html(_recover_page(req, "복구 코드 파일을 쓰지 못했습니다. 서버 데이터 폴더의 쓰기 권한을 확인해 주세요."), 500)
    from . import events
    events.push("auth.recover", "관리자 복구 코드가 발급되었습니다 (서버 PC 에서 요청)", "/audit", "warn")
    return Response.html(_recover_page(req, f"복구 코드를 만들었습니다. 이 PC 의 파일을 열어 확인하세요: {path}", "ok"))


@router.post("/recover/reset")
def recover_reset(req: Request) -> Response:
    if not _recover_allowed(req):
        return _recover_denied(req)
    n1, n2 = req.form.get("new1", ""), req.form.get("new2", "")
    if n1 != n2:
        return Response.html(_recover_page(req, "새 비밀번호 두 칸이 다릅니다."), 400)
    ok, msg = auth.recover_admin(req.f("code"), req.f("username"), n1, req.ip)
    if not ok:
        return Response.html(_recover_page(req, msg), 400)
    from . import events
    events.push("auth.recover", f"관리자 계정 {msg} 의 비밀번호가 복구 절차로 다시 정해졌습니다", "/audit", "warn")
    return Response.redirect("/login?msg=" + _q(f"관리자 계정 '{msg}' 의 비밀번호를 새로 정했습니다. 새 비밀번호로 로그인하세요.") + "&kind=ok")


@router.post("/logout")
def logout(req: Request) -> Response:
    auth.logout(req.cookie("sid"))
    store.audit("user", req.username, "로그아웃", ip=req.ip)
    resp = Response.redirect("/login")
    clear_cookie(resp, "sid")
    return resp


@router.get("/account")
def account_get(req: Request) -> Response:
    u = req.user or {}
    body = card("비밀번호 변경", f"""<form method="post" action="/account">{csrf(req)}
{form_row("현재 비밀번호", inp("current", typ="password", required=True))}
{form_row("새 비밀번호", inp("new1", typ="password", required=True), "9자 이상, 영문·숫자·특수문자 중 2종류 이상")}
{form_row("새 비밀번호 확인", inp("new2", typ="password", required=True))}
{btn("변경")}</form>""") + card("내 정보", table(["항목", "값"], [["아이디", e(u.get("username", ""))], ["역할", e(auth.ROLE_LABEL.get(u.get("role", ""), ""))],
                                                             ["이름", e(u.get("name") or "")], ["부서", e(u.get("dept") or "")], ["마지막 로그인", e(u.get("last_login") or "")]]))
    return Response.html(layout(req, "내 계정", body))


@router.post("/account")
def account_post(req: Request) -> Response:
    u = auth.get_user(int(req.user["id"]))
    if not auth.verify_password(req.form.get("current", ""), u["pw_hash"]):
        return _redirect_msg("/account", "현재 비밀번호가 맞지 않습니다.", "warn")
    n1, n2 = req.form.get("new1", ""), req.form.get("new2", "")
    if n1 != n2:
        return _redirect_msg("/account", "새 비밀번호 두 칸이 다릅니다.", "warn")
    prob = auth.password_problem(n1)
    if prob:
        return _redirect_msg("/account", prob, "warn")
    auth.set_password(int(u["id"]), n1)
    store.audit("user", req.username, "비밀번호 변경", ip=req.ip)
    resp = Response.redirect("/login?msg=" + _q("비밀번호를 바꿨습니다. 다시 로그인하세요."))
    clear_cookie(resp, "sid")
    return resp


# ------------------------------------------------------------------ dashboard
@router.get("/")
def dashboard(req: Request) -> Response:
    require(req, "dashboard")
    d = store.dashboard()
    k = kpi_row([
        kpi("등록 클라이언트", d["clients"], "#222222", f"승인 {d['clients_approved']} · 온라인 {d['clients_online']}", "/clients"),
        kpi("점검 결과(전체)", d["scans_total"], "#222222", f"클라이언트 수집 {d['scans_client']} · 최근 7일 {d['scans_7d']}", "/scans"),
        kpi("높음", d["high"], "#DC2626", "전체 점검 합계", "/scans"),
        kpi("중간", d["medium"], "#F59E0B", "", "/scans"),
        kpi("확정", d["confirmed"], "#059669", f"검토 {num(d['review'])}", "/scans"),
        kpi("실행 중 작업", d["jobs_running"], "#222222", f"오류 이력 {num(d['errors'])}", "/jobs"),
    ])
    by_day = [(r["d"][5:], r["c"]) for r in d["by_day"]]
    left = card("일자별 점검 건수 (최근 30일)", bar_chart(by_day, title="일자별 점검 건수") if any(c for _, c in by_day) else '<p class="empty">아직 점검 결과가 없습니다.</p>',
                help_text="클라이언트가 올린 결과와 서버에서 직접 점검한 결과를 합친 하루 점검 횟수입니다.")
    right = card("위험도 분포 (전체 합계)", donut([("높음", d["high"], "#DC2626"), ("중간", d["medium"], "#F59E0B"), ("낮음", d["low"], "#2563EB"), ("정보", d["info"], "#6B7280")]),
                 help_text="모든 점검 결과의 위험도별 발견 건수 합계입니다.")
    rows = []
    for r in d["by_client"]:
        rows.append([f'<a href="/clients/{r["id"]}">{e(r["name"] or r["host"] or "-")}</a>', e(r["user_name"] or ""), e(r["dept"] or ""), status(r["status"]),
                     e(r["last_seen"] or "-"), e(r["app_version"] or ""), e(r["rules_version"] or ""), num(r["n"]), f'<b style="color:#DC2626">{num(r["h"])}</b>', num(r["cf"])])
    clients_tbl = card("클라이언트별 현황", table(["클라이언트", "사용자", "부서", "상태", "마지막 접속", "버전", "지표", "점검", "높음", "확정"], rows, "등록된 클라이언트가 없습니다."),
                       btn("클라이언트 관리", "/clients", "ghost", True), "PC 마다 마지막 접속 시각, 프로그램·지표 버전, 올린 점검 결과 합계입니다.")
    top = card("자주 발견된 항목 (확정, 상위 10)", hbar_chart([(f"{r['rule_id']} {r['rule_name']}", r["c"], config.SEVERITY_COLOR.get(r["severity"], "#2563EB")) for r in d["top_rules"]]))
    rec_rows = []
    for r in d["recent"]:
        who = f'{e(r["client_name"] or r["client_host"])} · {e(r["cs_user"] or "")}' if r["client_name"] or r["client_host"] else "서버"
        rec_rows.append([f'<a href="/scans/{r["id"]}">{r["id"]}</a>', e(r["started_at"] or ""), who, f'<span class="path" title="{e(r["target_path"])}">{e(r["target_path"])}</span>',
                         status(r["status"]), num(r["total_findings"]), f'<b style="color:#DC2626">{num(r["cnt_high"])}</b>', num(r["cnt_confirmed"]), e(r["ruleset_version"] or "")])
    recent = card("최근 점검 결과", table(["번호", "일시", "누가", "대상", "상태", "합계", "높음", "확정", "지표"], rec_rows, "아직 결과가 없습니다."), btn("전체 보기", "/scans", "ghost", True))
    stale = ""
    if d["stale_rules"]:
        stale = f'<div class="flash warn">지표 버전이 서버와 다른 클라이언트 {len(d["stale_rules"])}대 — 클라이언트의 [서버 연결 → 지표 동기화]를 안내하세요: ' + \
                ", ".join(e(r["name"] or r["host"] or "") + f'({e(r["rules_version"] or "없음")})' for r in d["stale_rules"][:8]) + "</div>"
    guide = ""
    if d["clients"] == 0 or req.q("guide"):
        guide = connect_guide(req)
    # v6.2: 접속 중 클라이언트 · 연결 구성도 팝업 · 운영 환경 자체점검 · 새 지표 팝업
    on_rows = [[f'<span class="dot on"></span><a href="/clients/{r["id"]}"><b>{e(r["name"] or r["host"] or "-")}</b></a>', e(r["user_name"] or ""), e(r["dept"] or ""), e(r["last_ip"] or ""),
                e((r["last_seen"] or "")[11:16]), e(r["app_version"] or ""), e(r["rules_version"] or "")] for r in store.online_clients(30)]
    hb = int(store.get_setting("heartbeat_minutes") or 5) * 3
    online = card(f"지금 접속 중인 클라이언트 ({len(on_rows)}대)", table(["PC", "사용자", "부서", "IP", "마지막 보고", "버전", "지표"], on_rows, f"최근 {hb}분 안에 상태를 보고한 PC 가 없습니다."),
                  btn("연결 구성도 보기", "#map", "primary", True) + " " + btn("클라이언트 관리", "/clients", "ghost", True),
                  f"최근 {hb}분(상태 보고 주기 × 3) 안에 서버에 상태를 보고한 PC 입니다. [연결 구성도 보기] 는 서버와 모든 PC 의 연결 상태를 그림으로 보여 줍니다.")
    modal = (f'<div class="modal" id="map"><div class="modal-b wide"><h2>서버 ↔ 클라이언트 연결 구성도</h2>{connection_map_svg(req, 640)}'
             f'<div class="filters" style="justify-content:flex-end;margin-top:10px">{btn("클라이언트 목록", "/clients", "ghost", True)} <a class="btn primary small" href="#" data-close="1">닫기</a></div></div></div>')
    from .views_admin import rules_update_popup, selfcheck_card
    body = rules_update_popup(req) + modal + k + stale + guide + selfcheck_card(req, compact=True) + online + \
        f'<div class="grid2">{left}{right}</div>{clients_tbl}<div class="grid2">{recent}{top}</div>'
    return Response.html(layout(req, "대시보드", body, "전체 클라이언트 점검 현황 모니터링 · 지표 " + (store._current_rules_version() or "?")))


def connect_guide(req: Request) -> str:
    """클라이언트 연결 안내 카드 — 서버 주소 · 등록키 · 사용자 3단계 (첫 화면 · 클라이언트 0대일 때 자동 표시)."""
    port = req.h.server.server_port
    addrs = lan_addresses(port, req.h.use_tls)
    addr_html = "".join(f'<span class="addr">{e(a)}</span>' for a in addrs) or f'<span class="addr">http://&lt;이 PC 의 IP&gt;:{port}/</span>'
    keys = [k for k in auth.list_reg_keys() if k["active"]]
    shown = store.get_setting("guide_reg_key", "")
    if shown:
        key_html = f'<code class="key">{e(shown)}</code> ' + post_btn(req, "/clients/keys/hide", "이 키 감추기", "ghost", confirm="연결 안내에서 등록키를 더 이상 보여 주지 않습니다. 필요하면 [등록키 관리]에서 새 키를 만드세요.")
    elif keys:
        key_html = f'<code class="key">{e(keys[0]["key_hint"])}</code> <span class="muted small">(전체 키는 만들 때 한 번만 표시 · <a href="/clients/keys">새 키 만들기</a>)</span>'
    else:
        key_html = '<span class="muted">활성 등록키가 없습니다 → <a href="/clients/keys">등록키 만들기</a></span>'
    steps = f"""<div class="steps">
<div class="step"><span class="no">1</span><b>서버 주소</b><p>사용자 PC 의 클라이언트 [서버 연결] 탭에 아래 주소를 넣습니다. (같은 LAN · 방화벽에서 {port} 포트 허용)</p>{addr_html}</div>
<div class="step"><span class="no">2</span><b>등록키</b><p>클라이언트가 처음 연결할 때 한 번 넣는 열쇠입니다. 사용자에게 알려 주세요. ({len(keys)}개 활성 · <a href="/clients/keys">등록키 관리</a>)</p>{key_html}</div>
<div class="step"><span class="no">3</span><b>사용자 PC 설치</b><p>클라이언트_설치_v{e(config.APP_VERSION)}.exe 를 실행 → 바탕화면 아이콘 → [서버 연결] 탭에서 주소·등록키·이름 입력 → [서버에 등록]. 등록되면 이 대시보드에 나타납니다.</p></div>
</div>"""
    return card("클라이언트 연결 안내", steps, btn("숨기기", "/", "ghost", True) if req.q("guide") else btn("항상 보기", "/?guide=1", "ghost", True),
                "새 사용자 PC 를 연결할 때 필요한 세 가지입니다. 서버 주소는 이 PC 의 LAN 주소를 자동으로 찾은 것입니다.")


# ------------------------------------------------------------------ clients
@router.get("/clients")
def clients(req: Request) -> Response:
    require(req, "clients.view")
    can_m = auth.can(req.role, "clients.manage")
    sm = store.client_summary()
    cur_rules = store._current_rules_version()
    since = store.online_since()
    head = kpi_row([kpi("등록 PC", sm["total"], "#0B6FD1", "전체", "/clients"), kpi("온라인", sm["online"], "#059669", f"최근 {int(store.get_setting('heartbeat_minutes') or 5) * 3}분 안 보고", "/clients?f=online"),
                    kpi("승인 대기", sm["pending"], "#F59E0B" if sm["pending"] else "#0B6FD1", "관리자 승인 필요", "/clients?status=대기"),
                    kpi("차단", sm["blocked"], "#DC2626" if sm["blocked"] else "#0B6FD1", "", "/clients?status=차단"),
                    kpi("지표 구버전", sm["stale"], "#F59E0B" if sm["stale"] else "#059669", f"서버 지표 {cur_rules}", "/clients?f=stale")])
    f = req.q("f")
    rows = []
    for r in store.list_clients(req.q("status"), req.q("q")):
        online = r["status"] == "승인" and (r["last_seen"] or "") >= since
        stale = r["status"] == "승인" and (r["rules_version"] or "") != cur_rules
        if f == "online" and not online:
            continue
        if f == "stale" and not stale:
            continue
        dot = '<span class="dot on" title="온라인"></span>' if online else ('<span class="dot off" title="오프라인"></span>' if r["status"] == "승인" else '<span class="dot none"></span>')
        acts = ""
        if can_m:
            if r["status"] != "승인":
                acts += post_btn(req, f"/clients/{r['id']}/status", "승인", "primary", {"status": "승인"})
            if r["status"] != "차단":
                acts += post_btn(req, f"/clients/{r['id']}/status", "차단", "danger", {"status": "차단"}, "이 PC 를 차단할까요? 결과 업로드·지표 동기화가 막힙니다.")
            if r["status"] == "차단" and auth.can(req.role, "clients.delete"):
                acts += post_btn(req, f"/clients/{r['id']}/delete", "삭제", "danger", {}, "이 PC 와 올린 점검 결과를 모두 삭제합니다. 계속하시겠습니까?")
        chk = f'<input type="checkbox" name="ids" value="{r["id"]}" form="bulk">' if can_m else ""
        who = f'<a href="/clients/{r["id"]}"><b>{e(r["name"] or r["host"] or "-")}</b></a><br><span class="muted small">{e(r["host"])} · {e(r["user_name"] or "")}{(" · " + e(r["dept"])) if r["dept"] else ""}</span>'
        ver = f'{e(r["app_version"])}<br><span class="{"warn-t" if stale else "muted"} small">지표 {e(r["rules_version"] or "-")}{" ⚠ 구버전" if stale else ""}</span>'
        rows.append([chk, dot + status(r["status"]), who, e((r["last_seen"] or "-")[:16]) + f'<br><span class="muted small">{e(r["last_ip"] or "")}</span>', ver,
                     f'{num(r["scan_count"])}<br><span class="muted small">{e((r["last_upload"] or "-")[:16])}</span>', acts])
    filt = f"""<form method="get" action="/clients" class="filters">{inp("q", req.q("q"), "이름 · PC · 사용자 · 부서 검색")}
{select("status", [("", "상태 전체"), "승인", "대기", "차단"], req.q("status"))}<button class="btn ghost small">조회</button>
{btn("온라인만", "/clients?f=online", "active" if f == "online" else "ghost", True)} {btn("지표 구버전만", "/clients?f=stale", "active" if f == "stale" else "ghost", True)} {btn("전체", "/clients", "ghost", True)}</form>"""
    bulk = ""
    if can_m:
        bulk = f"""<form method="post" action="/clients/bulk" id="bulk" class="filters">{csrf(req)}<span class="muted small">선택한 PC 를 한꺼번에:</span>
<button class="btn primary small" name="do" value="승인">승인</button><button class="btn danger small" name="do" value="차단" data-confirm="선택한 PC 를 모두 차단할까요?">차단</button>
<button class="btn ghost small" name="do" value="대기">대기로</button></form>"""
    auto = store.get_setting("auto_approve", "1") == "1"
    policy = ""
    if can_m:
        policy = card("등록 정책 · 등록키", f"""<div class="grid2"><div>{post_btn(req, "/clients/policy", ("자동 승인 켜짐 → 끄기(승인제)" if auto else "승인제 켜짐 → 자동 승인으로"), "ghost", {"auto": "0" if auto else "1"}, small=False)}
<p class="muted small" style="margin:8px 0 0">{"지금은 등록키만 맞으면 바로 승인됩니다. 승인제로 바꾸면 새 PC 는 '대기' 로 들어오고 관리자가 [승인] 해야 결과 업로드·지표 동기화가 됩니다." if auto else "승인제입니다. 새 PC 는 '대기' 로 등록되며 관리자가 [승인] 해야 씁니다."}</p></div>
<div>{_keys_compact(req)}</div></div>""", help_text="등록키 = 처음 등록할 때 한 번 넣는 열쇠(만료 · 사용 횟수 제한). 승인제 = 키가 맞아도 관리자가 승인해야 통신 허용. 차단 = 즉시 업로드·동기화 차단.")
    body = head + policy + card("클라이언트 PC", filt + bulk + table(["", "상태", "PC · 사용자", "마지막 접속", "버전 · 지표", "점검 · 마지막 업로드", "동작"], rows,
                                                                  "등록된 클라이언트가 없습니다. 오른쪽 위 등록키를 사용자에게 알려 주세요."),
                                btn("연결 구성도", "/clients/map", "ghost", True), "● 초록 = 온라인(최근 보고 있음) · 회색 = 오프라인 · 대기 = 승인 필요 · 차단 = 통신 불가. 이름을 누르면 상세(올린 결과 · 정보 수정).")
    return Response.html(layout(req, "클라이언트", body, "등록 · 승인 · 차단 · 접속 상태 · 지표 버전 — 한 화면에서 통제", wide=True))


def _keys_compact(req: Request) -> str:
    keys = [k for k in auth.list_reg_keys() if k["active"]]
    new_key = req.q("new")
    shown = f'<div class="flash ok" style="margin:0 0 8px">새 등록키(지금만 표시): <code class="key">{e(new_key)}</code></div>' if new_key else ""
    rows = [[e(k["key_hint"]), e(k["label"]), e((k["expires_at"] or "")[:10]), f'{k["used"]}/{k["max_uses"]}',
             post_btn(req, f"/clients/keys/{k['id']}/toggle", "비활성", "ghost", {"active": "0", "back": "/clients"})] for k in keys[:5]]
    form = f"""<form method="post" action="/clients/keys" class="filters">{csrf(req)}<input type="hidden" name="back" value="/clients">{inp("label", "", "용도 (예: 개발 1팀)", extra='style="min-width:160px"')}
<label>일수 {inp("days", "30", typ="number", extra='min="1" max="365" style="width:70px;min-width:0"')}</label><label>횟수 {inp("max_uses", "50", typ="number", extra='min="1" max="1000" style="width:70px;min-width:0"')}</label><button class="btn primary small">등록키 만들기</button></form>"""
    return shown + form + table(["키", "용도", "만료", "사용", ""], rows, "활성 등록키가 없습니다.") + f'<p class="muted small" style="margin:6px 0 0">{btn("등록키 전체 보기", "/clients/keys", "ghost", True)}</p>'


@router.post("/clients/policy")
def clients_policy(req: Request) -> Response:
    require(req, "clients.manage")
    on = req.f("auto") == "1"
    store.set_setting("auto_approve", "1" if on else "0")
    store.audit("user", req.username, "등록 정책 변경", detail="자동 승인" if on else "승인제", ip=req.ip)
    return _redirect_msg("/clients", "새 PC 는 등록키만 맞으면 바로 승인됩니다." if on else "승인제로 바꿨습니다. 새 PC 는 '대기' 로 들어옵니다.")


@router.post("/clients/bulk")
def clients_bulk(req: Request) -> Response:
    require(req, "clients.manage")
    st = req.f("do")
    if st not in ("승인", "차단", "대기"):
        raise HttpError(400, "동작이 올바르지 않습니다")
    ids = [int(x) for x in req.f_all("ids") if x.isdigit()]
    for cid in ids:
        store.set_client_status(cid, st)
    store.audit("user", req.username, f"클라이언트 일괄 {st}", detail=f"{len(ids)}대", ip=req.ip)
    return _redirect_msg("/clients", f"{len(ids)}대를 {st} 처리했습니다." if ids else "선택한 PC 가 없습니다.", "ok" if ids else "warn")


@router.get("/clients/map")
def clients_map(req: Request) -> Response:
    require(req, "clients.view")
    body = card("서버 ↔ 클라이언트 연결 구성도", connection_map_svg(req), btn("클라이언트 목록", "/clients", "ghost", True),
                "가운데가 이 서버, 둘레가 등록된 PC 입니다. 초록 = 온라인 · 회색 = 오프라인 · 노랑 = 승인 대기 · 빨강 = 차단. 선 굵기는 올린 점검 수.")
    return Response.html(layout(req, "연결 구성도", body, "실시간 접속 상태 (상태 보고 주기 기준)", wide=True))


def connection_map_svg(req: Request, size: int = 720) -> str:
    """서버(중앙) ↔ 클라이언트(둘레) 연결 그림 — SVG (외부 라이브러리 없음)."""
    import math
    rows = store.list_clients("", "")
    since = store.online_since()
    port = req.h.server.server_port
    n = len(rows)
    cx = cy = size / 2
    R = size * 0.38 if n else 0
    out = [f'<svg class="chart" viewBox="0 0 {size} {size}" style="max-width:{size}px;margin:0 auto">']
    out.append('<defs><radialGradient id="g"><stop offset="0" stop-color="#22D3EE"/><stop offset="1" stop-color="#0B6FD1"/></radialGradient></defs>')
    if n:
        out.append(f'<circle cx="{cx}" cy="{cy}" r="{R}" fill="none" stroke="#DCE4EE" stroke-width="1" stroke-dasharray="4 4"/>')
    mx = max([int(r["scan_count"] or 0) for r in rows] + [1])
    for i, r in enumerate(rows):
        ang = -math.pi / 2 + 2 * math.pi * i / max(1, n)
        x, y = cx + R * math.cos(ang), cy + R * math.sin(ang)
        online = r["status"] == "승인" and (r["last_seen"] or "") >= since
        col = "#059669" if online else ("#F59E0B" if r["status"] == "대기" else ("#DC2626" if r["status"] == "차단" else "#8B9AB0"))
        w = 1.5 + 4 * (int(r["scan_count"] or 0) / mx)
        dash = "" if online else ' stroke-dasharray="6 5"'
        out.append(f'<line x1="{cx}" y1="{cy}" x2="{x:.1f}" y2="{y:.1f}" stroke="{col}" stroke-width="{w:.1f}" opacity=".7"{dash}/>')
        label = e((r["name"] or r["host"] or "-")[:14])
        sub = e((r["user_name"] or "")[:10])
        out.append(f'<a href="/clients/{r["id"]}"><g><circle cx="{x:.1f}" cy="{y:.1f}" r="22" fill="#fff" stroke="{col}" stroke-width="3"><title>{e(r["name"] or r["host"] or "")} · {e(r["user_name"] or "")} · {e(r["status"])} · 마지막 접속 {e(r["last_seen"] or "-")} · 점검 {r["scan_count"]}</title></circle>'
                   f'<text x="{x:.1f}" y="{y + 4:.1f}" text-anchor="middle" font-size="11" font-weight="700" fill="{col}">PC</text>'
                   f'<text x="{x:.1f}" y="{y + 38:.1f}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0B1220">{label}</text>'
                   f'<text x="{x:.1f}" y="{y + 52:.1f}" text-anchor="middle" font-size="10.5" fill="#4E5D70">{sub}</text></g></a>')
    out.append(f'<circle cx="{cx}" cy="{cy}" r="46" fill="url(#g)" stroke="#0B1E3A" stroke-width="3"/>')
    out.append(f'<text x="{cx}" y="{cy - 4}" text-anchor="middle" font-size="13" font-weight="800" fill="#fff">서버</text>')
    out.append(f'<text x="{cx}" y="{cy + 12}" text-anchor="middle" font-size="10" fill="#E0F7FF">:{port}</text>')
    if not n:
        out.append(f'<text x="{cx}" y="{cy + 80}" text-anchor="middle" font-size="13" fill="#4E5D70">등록된 클라이언트가 없습니다</text>')
    on = sum(1 for r in rows if r["status"] == "승인" and (r["last_seen"] or "") >= since)
    out.append(f'<text x="{size - 8}" y="{size - 10}" text-anchor="end" font-size="11" fill="#4E5D70">전체 {n}대 · 온라인 {on}대 · {e(store.now()[:16])}</text>')
    out.append("</svg>")
    legend = ('<div class="legend" style="flex-direction:row;gap:16px;justify-content:center;margin-top:8px">'
              '<span class="lg"><i style="background:#059669"></i>온라인</span><span class="lg"><i style="background:#8B9AB0"></i>오프라인</span>'
              '<span class="lg"><i style="background:#F59E0B"></i>승인 대기</span><span class="lg"><i style="background:#DC2626"></i>차단</span></div>')
    return "".join(out) + legend


@router.get("/clients/keys")
def client_keys(req: Request) -> Response:
    require(req, "clients.manage")
    rows = []
    for r in auth.list_reg_keys():
        act = post_btn(req, f"/clients/keys/{r['id']}/toggle", "비활성" if r["active"] else "활성", "ghost", {"active": "0" if r["active"] else "1"})
        rows.append([e(r["key_hint"]), e(r["label"]), e(r["created_by"] or ""), e(r["created_at"]), e(r["expires_at"] or ""), f'{r["used"]} / {r["max_uses"]}', badge("활성" if r["active"] else "비활성", "#059669" if r["active"] else "#9CA3AF"), act])
    new_key = req.q("new")
    shown = f'<div class="flash ok">새 등록 키 (지금만 표시됩니다 — 복사해 클라이언트 PC 에 전달): <code class="key">{e(new_key)}</code></div>' if new_key else ""
    form = f"""<form method="post" action="/clients/keys" class="filters">{csrf(req)}
{inp("label", "", "용도 (예: 정부24 전환 사업 개발팀)")}<label>유효 일수 {inp("days", "30", typ="number", extra='min="1" max="365" style="width:80px"')}</label>
<label>사용 횟수 {inp("max_uses", "50", typ="number", extra='min="1" max="1000" style="width:80px"')}</label><button class="btn primary small">등록 키 만들기</button></form>"""
    body = shown + card("등록 키", form + table(["키", "용도", "만든 사람", "만든 시각", "만료", "사용", "상태", ""], rows, "등록 키가 없습니다."), btn("클라이언트 목록", "/clients", "ghost", True),
                        "클라이언트 PC 의 [서버 연결] 화면에 서버 주소와 이 키를 넣으면 등록됩니다. 키는 서버에 해시로만 저장되어 다시 볼 수 없습니다.")
    return Response.html(layout(req, "등록 키", body, "클라이언트 등록에 쓰는 일회성 키 발급 · 만료 · 비활성"))


@router.post("/clients/keys")
def client_keys_post(req: Request) -> Response:
    require(req, "clients.manage")
    days = int(req.f("days") or 30) if req.f("days").isdigit() else 30
    uses = int(req.f("max_uses") or 50) if req.f("max_uses").isdigit() else 50
    key = auth.create_reg_key(req.f("label") or "등록키", req.username, days, uses)
    store.audit("user", req.username, "등록 키 발급", detail=req.f("label"), ip=req.ip)
    back = req.f("back") if req.f("back").startswith("/clients") else "/clients/keys"
    return Response.redirect(back + "?new=" + _q(key))


@router.post("/clients/keys/hide")
def client_keys_hide(req: Request) -> Response:
    require(req, "clients.manage")
    store.set_setting("guide_reg_key", "")
    store.audit("user", req.username, "연결 안내 등록키 감춤", ip=req.ip)
    return _redirect_msg("/", "연결 안내에서 등록키를 감췄습니다.")


@router.post("/clients/keys/<kid>/toggle")
def client_keys_toggle(req: Request) -> Response:
    require(req, "clients.manage")
    auth.set_reg_key_active(int(req.params["kid"]), req.f("active") == "1")
    store.audit("user", req.username, "등록 키 상태 변경", target=req.params["kid"], detail="활성" if req.f("active") == "1" else "비활성", ip=req.ip)
    return _redirect_msg(req.f("back") if req.f("back").startswith("/clients") else "/clients/keys", "저장했습니다.")


@router.get("/clients/<cid>")
def client_detail(req: Request) -> Response:
    require(req, "clients.view")
    c = store.get_client(int(req.params["cid"]))
    if c is None:
        raise HttpError(404, "클라이언트가 없습니다")
    info = table(["항목", "값"], [["이름", e(c["name"])], ["PC(호스트)", e(c["host"])], ["OS", e(c["os"])], ["사용자", e(c["user_name"])], ["부서", e(c["dept"])],
                                ["상태", status(c["status"])], ["프로그램 버전", e(c["app_version"])], ["지표 버전", e(c["rules_version"])],
                                ["등록", e(c["registered_at"])], ["마지막 접속", f'{e(c["last_seen"] or "-")} ({e(c["last_ip"] or "")})'], ["식별자", e(c["client_uid"])], ["비고", e(c["note"] or "")]])
    acts = ""
    if auth.can(req.role, "clients.manage"):
        acts += post_btn(req, f"/clients/{c['id']}/status", "차단" if c["status"] == "승인" else "승인", "danger" if c["status"] == "승인" else "primary",
                         {"status": "차단" if c["status"] == "승인" else "승인"})
    if auth.can(req.role, "clients.delete"):
        acts += post_btn(req, f"/clients/{c['id']}/delete", "삭제", "danger", {}, "이 클라이언트와 올린 점검 결과를 모두 삭제합니다. 계속하시겠습니까?")
    edit = ""
    if auth.can(req.role, "clients.manage"):
        edit = card("정보 수정", f"""<form method="post" action="/clients/{c['id']}/edit">{csrf(req)}{form_row("표시 이름", inp("name", c["name"]))}
{form_row("부서", inp("dept", c["dept"]))}{form_row("비고", inp("note", c["note"] or ""))}{btn("저장")}</form>""")
    rows = []
    for s in store.client_scans(int(c["id"])):
        rows.append([f'<a href="/scans/{s["id"]}">{s["id"]}</a>', e(s["started_at"]), e(s["cs_user"] or ""), f'<span class="path">{e(s["target_path"])}</span>', status(s["status"]),
                     num(s["files_scanned"]), num(s["total_findings"]), f'<b style="color:#DC2626">{num(s["cnt_high"])}</b>', num(s["cnt_medium"]), num(s["cnt_confirmed"]), e(s["ruleset_version"]), e(s["uploaded_at"])])
    body = f'<div class="grid2">{card("클라이언트 정보", info, acts)}{edit}</div>' + card("이 클라이언트가 올린 점검 결과", table(["번호", "점검 일시", "사용자", "대상", "상태", "파일", "합계", "높음", "중간", "확정", "지표", "업로드"], rows, "올린 결과가 없습니다."))
    return Response.html(layout(req, f"클라이언트 · {c['name'] or c['host']}", body, wide=True))


@router.post("/clients/<cid>/status")
def client_status(req: Request) -> Response:
    require(req, "clients.manage")
    st = req.f("status")
    if st not in ("승인", "차단", "대기"):
        raise HttpError(400, "상태 값이 올바르지 않습니다")
    store.set_client_status(int(req.params["cid"]), st)
    store.audit("user", req.username, f"클라이언트 {st}", target=req.params["cid"], ip=req.ip)
    ref = req.h.headers.get("Referer", "")
    back = "/clients" if ref.rstrip("/").endswith("/clients") or "/clients?" in ref else f"/clients/{req.params['cid']}"
    return _redirect_msg(back, f"{st} 처리했습니다.")


@router.post("/clients/<cid>/edit")
def client_edit(req: Request) -> Response:
    require(req, "clients.manage")
    store.update_client_note(int(req.params["cid"]), req.f("name"), req.f("dept"), req.f("note"))
    store.audit("user", req.username, "클라이언트 정보 수정", target=req.params["cid"], ip=req.ip)
    return _redirect_msg(f"/clients/{req.params['cid']}", "저장했습니다.")


@router.post("/clients/<cid>/delete")
def client_delete(req: Request) -> Response:
    require(req, "clients.delete")
    store.delete_client(int(req.params["cid"]))
    store.audit("user", req.username, "클라이언트 삭제", target=req.params["cid"], ip=req.ip)
    return _redirect_msg("/clients", "삭제했습니다.")


# ------------------------------------------------------------------ scans
@router.get("/scans")
def scans(req: Request) -> Response:
    require(req, "scans.view")
    rows = []
    for s in store.list_all_scans(500, req.q("q"), req.q("origin"), int(req.q("client") or 0), req.q("day")):
        who = f'<a href="/clients/{s["client_id"]}">{e(s["client_name"] or s["client_host"] or "")}</a> · {e(s["cs_user"] or "")}' if s["client_id"] else badge("서버", "#222222")
        rows.append([f'<a href="/scans/{s["id"]}"><b>{s["id"]}</b></a>', e(s["started_at"]), who, f'<span class="path" title="{e(s["target_path"])}">{e(s["target_path"])}</span>', status(s["status"]),
                     num(s["files_scanned"]), num(s["total_findings"]), f'<b style="color:#DC2626">{num(s["cnt_high"])}</b>', num(s["cnt_medium"]), num(s["cnt_low"]), num(s["cnt_confirmed"]),
                     e(s["ruleset_version"] or ""), btn("보기", f"/scans/{s['id']}", "ghost", True) + " " + btn("PDF", f"/scans/{s['id']}/pdf", "ghost", True)])
    filt = f"""<form method="get" action="/scans" class="filters">{inp("q", req.q("q"), "대상 경로 · 클라이언트 · 사용자 검색")}
{select("origin", [("", "출처 전체"), ("client", "클라이언트 수집"), ("server", "서버 점검")], req.q("origin"))}{inp("day", req.q("day"), "일자 (예: 2026-09)")}<button class="btn ghost small">조회</button></form>"""
    body = card("점검 결과 목록", filt + table(["번호", "점검 일시", "출처 · 사용자", "대상", "상태", "파일", "합계", "높음", "중간", "낮음", "확정", "지표", ""], rows, "점검 결과가 없습니다."),
                help_text="클라이언트 PC 에서 올린 결과와 서버에서 직접 점검한 결과가 함께 보입니다. [PDF] 는 개발자용 상세 조치 보고서입니다.")
    return Response.html(layout(req, "점검 결과", body, "수집 · 취합된 모든 점검 결과 — 일자별 · 클라이언트별", wide=True))


def _scan_or_404(scan_id: int):
    s = db.get_scan(scan_id)
    if s is None:
        raise HttpError(404, "점검 결과가 없습니다")
    return s


@router.get("/scans/<sid>")
def scan_detail(req: Request) -> Response:
    require(req, "scans.view")
    sid = int(req.params["sid"])
    s = _scan_or_404(sid)
    origin = store.scan_origin(sid)
    sevf, conff, catf, kw, folder, group = req.q("sev"), req.q("conf"), req.q("cat"), req.q("q"), req.q("folder"), req.q("group")
    page = max(1, int(req.q("page") or 1) if req.q("page").isdigit() else 1)
    per = 200
    rows_all = db.get_findings(sid, sevf, catf, kw, conff)
    cats = sorted({(r["category"] or "", r["category_name"] or "") for r in rows_all if r["category"]})

    def _top(rp: str) -> str:
        rp = (rp or "").replace("\\", "/")
        return rp.split("/", 1)[0] if "/" in rp else "(루트)"

    def _dir(rp: str) -> str:
        rp = (rp or "").replace("\\", "/")
        return rp.rsplit("/", 1)[0] if "/" in rp else "(루트)"
    folders = sorted({_top(r["rel_path"]) for r in rows_all})
    if folder:
        rows_all = [r for r in rows_all if _top(r["rel_path"]) == folder]
    if group in ("top", "dir", "file"):
        keyf = {"top": _top, "dir": _dir, "file": lambda rp: (rp or "").replace("\\", "/")}[group]
        rows_all = sorted(rows_all, key=lambda r: (keyf(r["rel_path"]), {"높음": 0, "중간": 1, "낮음": 2, "정보": 3}.get(r["severity"], 9), r["line_no"] or 0))
    total = len(rows_all)
    rows = rows_all[(page - 1) * per: page * per]
    who = f'클라이언트 <a href="/clients/{origin["client_id"]}">{e(origin["client_name"] or origin["client_host"])}</a> · 사용자 {e(origin["user_name"] or "")} · 업로드 {e(origin["uploaded_at"])}' if origin else "서버 점검"
    head = kpi_row([kpi("합계", s["total_findings"], "#222222"), kpi("높음", s["cnt_high"], "#DC2626"), kpi("중간", s["cnt_medium"], "#F59E0B"),
                    kpi("낮음", s["cnt_low"], "#2563EB"), kpi("정보", s["cnt_info"], "#6B7280"), kpi("확정", s["cnt_confirmed"], "#059669", f"검토 {num(s['cnt_review'])}")])
    info = table(["항목", "값"], [["출처", who], ["대상", e(s["target_path"])], ["점검 일시", f'{e(s["started_at"])} ~ {e(s["finished_at"] or "")} ({s["duration_sec"]}초)'],
                                ["상태", status(s["status"])], ["파일", f'{num(s["files_scanned"])} (제외 {num(s["files_skipped"])})'],
                                ["지표", f'{e(s["ruleset_version"] or "")} ({e(s["ruleset_updated"] or "")}) · 규칙 {s["rule_count"]}' + (f' · 프로필 {e(s["profile"])}' if "profile" in s.keys() and s["profile"] else "")]])
    acts = btn("PDF 상세 조치 보고서", f"/scans/{sid}/pdf", "primary", True) + " " + btn("CSV", f"/scans/{sid}/csv", "ghost", True)
    if s["report_path"] and Path(s["report_path"]).is_file():
        acts += " " + btn("HTML 리포트", "/dl?p=" + _q(s["report_path"]) + "&inline=1", "ghost", True)
        csvp = Path(s["report_path"]).with_suffix(".csv")
        if csvp.is_file():
            acts += " " + btn("CSV(리포트)", "/dl?p=" + _q(str(csvp)), "ghost", True)
    if auth.can(req.role, "verify.run"):
        acts += " " + btn("정합성 검증", f"/verify?scan={sid}", "ghost", True)
    if auth.can(req.role, "scans.delete"):
        acts += " " + post_btn(req, f"/scans/{sid}/delete", "삭제", "danger", {}, "이 점검 결과를 삭제합니다. 계속하시겠습니까?")
    filt = f"""<form method="get" action="/scans/{sid}" class="filters">{select("sev", [("", "위험도 전체")] + SEVERITIES, sevf)}{select("conf", [("", "신뢰도 전체"), "확정", "검토"], conff)}
{select("cat", [("", "영역 전체")] + [(c, f"{c} {n}") for c, n in cats], catf)}{select("folder", [("", "폴더 전체")] + folders, folder)}
{select("group", [("", "그룹 없음"), ("top", "최상위 폴더별"), ("dir", "파일 폴더별"), ("file", "파일별")], group)}{inp("q", kw, "항목 · 파일 · 코드 검색")}<button class="btn ghost small">조회</button>
<span class="muted small">{num(total)}건 중 {(page - 1) * per + 1 if total else 0}~{min(page * per, total)}</span></form>"""
    frows = []
    from app import suppress
    fp_set = {it.get("fp") for it in suppress.load()} | {("rule", it["rule_id"]) for it in suppress.load() if it.get("scope") == "rule"}
    can_fp = auth.can(req.role, "rules.check")
    last_group = None
    grp_key = {"top": _top, "dir": _dir, "file": lambda rp: (rp or "").replace("\\", "/")}.get(group)
    for i, r in enumerate(rows):
        fid = r["id"]
        if grp_key is not None:
            g = grp_key(r["rel_path"])
            if g != last_group:
                n_g = sum(1 for x in rows_all if grp_key(x["rel_path"]) == g)
                frows.append([f'<div class="grp"><b>{e(g)}</b> <span class="muted small">{num(n_g)}건</span></div>', "", "", "", "", "", ""])
                last_group = g
        is_fp = suppress.fingerprint(r["rule_id"], r["snippet"] or "") in fp_set or ("rule", r["rule_id"]) in fp_set
        fp_form = ""
        if can_fp and not is_fp:
            fp_form = (f'<form method="post" action="/scans/{sid}/fp" class="filters fpform">{csrf(req)}<input type="hidden" name="finding_id" value="{fid}">'
                       f'{inp("reason", "", "오탐 사유 (예: 상수 문자열만 결합 · 테스트 코드)", extra="style=min-width:320px")}'
                       f'{select("scope", [("snippet", "같은 코드 줄이면 오탐"), ("file", "이 파일에서는 오탐"), ("rule", "이 규칙 전체 끔(admin)")])}'
                       f'<button class="btn danger small" data-confirm="이 항목을 오탐으로 확정합니다. 다음 점검부터 제외되고 클라이언트에 배포됩니다.">오탐으로 확정</button></form>')
        frows.append([sev(r["severity"]), conf(r["confidence"]) + (badge("오탐 확정", "#7C3AED") if is_fp else ""), e(r["category_name"] or ""),
                      f'<a class="fl" href="#f{fid}" data-toggle="d{fid}">{e(r["rule_name"])}</a>',
                      f'<span class="path" title="{e(r["rel_path"] or r["file_path"])}">{e(r["rel_path"] or r["file_path"])}</span>', str(r["line_no"] or ""),
                      f'<code class="snip">{e((r["snippet"] or "").strip()[:160])}</code>'])
        frows.append([f'<div class="detail" id="d{fid}" hidden><b>{e(r["rule_id"])}</b> · CWE {e(r["cwe"] or "")} · {e(r["owasp"] or "")} · 근거 {e(r["guidelines"] or "")}<br>'
                      f'<b>설명</b> {e(r["description"] or "")}<br><b>조치</b> <span style="color:#059669">{e(r["remediation"] or "")}</span><br>'
                      f'<span class="muted small">전체 경로: {e(r["file_path"])}</span>{fp_form}</div>', "", "", "", "", "", ""])
    pager = ""
    if total > per:
        pages = (total + per - 1) // per
        links = " ".join(f'<a class="btn ghost small{" active" if p == page else ""}" href="/scans/{sid}?sev={_q(sevf)}&conf={_q(conff)}&cat={_q(catf)}&folder={_q(folder)}&group={_q(group)}&q={_q(kw)}&page={p}">{p}</a>' for p in range(1, pages + 1))
        pager = f'<div class="pager">{links}</div>'
    all_rows = db.get_findings(sid, "", "", "", "")
    by_cat: Dict[str, int] = {}
    by_top: Dict[str, int] = {}
    for r in all_rows:
        by_cat[r["category_name"] or r["category"] or "-"] = by_cat.get(r["category_name"] or r["category"] or "-", 0) + 1
        by_top[_top(r["rel_path"])] = by_top.get(_top(r["rel_path"]), 0) + 1
    charts = (f'<div class="grid2">{donut([("높음", s["cnt_high"], "#DC2626"), ("중간", s["cnt_medium"], "#F59E0B"), ("낮음", s["cnt_low"], "#2563EB"), ("정보", s["cnt_info"], "#6B7280")])}'
              f'<div><p class="muted small" style="margin:0 0 4px">영역별</p>{hbar_chart(sorted(by_cat.items(), key=lambda kv: -kv[1])[:9], width=420, row_h=20, color="#222222")}'
              f'<p class="muted small" style="margin:8px 0 4px">최상위 폴더별</p>{hbar_chart(sorted(by_top.items(), key=lambda kv: -kv[1])[:8], width=420, row_h=20, color="#8E8E8E")}</div></div>')
    body = head + f'<div class="grid2">{card("점검 정보", info, acts)}{card("위험도 · 영역 · 폴더", charts, help_text="v5 결과 화면의 그래프(전체 · 영역별 · 폴더별)입니다. 아래 표는 폴더 필터와 그룹 보기로 좁혀 볼 수 있습니다.")}</div>' + \
        card("발견 항목", filt + table(["위험도", "신뢰도", "영역", "점검 항목", "파일", "행", "발견된 코드"], frows, "조건에 맞는 항목이 없습니다.", cls="findings") + pager,
             help_text="항목 이름을 누르면 설명·조치 방안이 펼쳐집니다. 위험도 '높음' + 신뢰도 '확정' 부터 보세요.")
    return Response.html(layout(req, f"점검 결과 #{sid}", body, e(s["target_path"]), wide=True))


@router.get("/scans/<sid>/pdf")
def scan_pdf(req: Request) -> Response:
    require(req, "scans.pdf")
    sid = int(req.params["sid"])
    s = _scan_or_404(sid)
    from app import pdf_report
    p = pdf_report.find_existing(dict(s))
    if p and p.exists():
        store.audit("user", req.username, "PDF 내려받기", target=str(sid), ip=req.ip)
        return Response.file(p, inline=req.q("inline") == "1")
    jid = jobs.submit("pdf", f"PDF 보고서 (점검 {sid})", {"scan_id": sid}, req.username)
    store.audit("user", req.username, "PDF 생성 요청", target=str(sid), ip=req.ip)
    return Response.redirect(f"/jobs/{jid}?back=/scans/{sid}/pdf")


@router.get("/scans/<sid>/csv")
def scan_csv(req: Request) -> Response:
    require(req, "scans.view")
    sid = int(req.params["sid"])
    s = _scan_or_404(sid)
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["점검번호", "위험도", "신뢰도", "영역", "규칙", "점검 항목", "CWE", "OWASP", "파일", "행", "발견된 코드", "설명", "조치"])
    for r in db.get_findings(sid):
        w.writerow([sid, r["severity"], r["confidence"], r["category_name"], r["rule_id"], r["rule_name"], r["cwe"], r["owasp"], r["rel_path"] or r["file_path"], r["line_no"], (r["snippet"] or "").strip(), r["description"], r["remediation"]])
    data = ("\ufeff" + buf.getvalue()).encode("utf-8")
    store.audit("user", req.username, "CSV 내려받기", target=str(sid), ip=req.ip)
    fname = _q("점검결과_%s_%04d.csv" % (s["scan_date"], sid))
    return Response(data, 200, "text/csv; charset=utf-8", [("Content-Disposition", "attachment; filename*=UTF-8''" + fname)])


@router.post("/scans/<sid>/delete")
def scan_delete(req: Request) -> Response:
    require(req, "scans.delete")
    sid = int(req.params["sid"])
    _scan_or_404(sid)
    with store.connect() as conn:
        conn.execute("DELETE FROM client_scans WHERE scan_id=?", (sid,))
    db.delete_scan(sid)
    store.audit("user", req.username, "점검 결과 삭제", target=str(sid), ip=req.ip)
    return _redirect_msg("/scans", f"점검 {sid} 을 삭제했습니다.")


# ------------------------------------------------------------------ server scan
def _drives() -> List[Path]:
    """서버 PC 의 최상위(드라이브). Windows 는 존재하는 드라이브 문자, 그 밖은 / 와 홈."""
    if sys.platform.startswith("win"):
        out = []
        for ch in "CDEFGHIJKLMNOPQRSTUVWXYZAB":
            d = Path(f"{ch}:\\")
            if d.exists():
                out.append(d)
        return out or [Path("C:\\")]
    return [Path("/"), Path.home()]


_PROTECTED_NAMES = {"windows", "program files", "program files (x86)", "programdata", "$recycle.bin", "system volume information", "recovery",
                    "appdata", "proc", "sys", "dev", "boot", "etc", "run", "lost+found"}


def _is_protected(rp: Path) -> bool:
    """점검·탐색에서 제외하는 시스템 폴더(운영체제 · 프로그램 설치 · 휴지통 · 사용자 AppData) 와 서버 자기 데이터 폴더."""
    parts = [x.lower() for x in rp.parts[1:]] if len(rp.parts) > 1 else []
    if parts and parts[0] in _PROTECTED_NAMES:
        return True
    if any(x == "appdata" for x in parts[:3]):
        return True
    try:
        dd = config.DATA_DIR.resolve()
        if rp == dd or dd in rp.parents:
            return True
    except OSError:
        pass
    return False


def _scan_roots() -> List[Path]:
    """관리자가 [서버 설정] 에 허용 루트를 적었으면 그 안으로만(빈 값 = 서버 PC 전체 · 시스템 폴더 제외). 업로드 폴더는 항상 포함."""
    raw = store.get_setting("scan_roots", "")
    roots = [Path(x.strip().strip('"').strip("'")) for x in raw.splitlines() if x.strip()]
    roots.append(config.DATA_DIR / "uploads")
    return roots


def _roots_restricted() -> bool:
    return bool(store.get_setting("scan_roots", "").strip())


def _roots_label() -> str:
    return (" · ".join(str(r) for r in _scan_roots()) if _roots_restricted()
            else "서버 PC 전체 (Windows · Program Files · ProgramData · AppData · 휴지통 등 시스템 폴더와 서버 데이터 폴더 제외 — [오류·환경 → 서버 설정] 에 허용 루트를 적으면 그 안으로 제한)")


def _browse_roots() -> List[Path]:
    """[폴더 찾기] 첫 화면: 허용 루트가 있으면 그 목록, 없으면 드라이브 전체 + 업로드 폴더."""
    if _roots_restricted():
        return _scan_roots()
    return _drives() + [Path.home(), config.DATA_DIR / "uploads"]


def _check_target(path_str: str) -> Path:
    path_str = (path_str or "").strip().strip('"').strip("'").strip()
    if not path_str:
        raise HttpError(400, "점검할 폴더 경로를 넣거나 ZIP 파일을 올려 주세요.")
    p = Path(path_str).expanduser()
    try:
        rp = p.resolve()
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.views.L420", exc)
        raise HttpError(400, "경로가 올바르지 않습니다: " + path_str)
    if not rp.exists():
        raise HttpError(400, "경로가 없습니다: " + path_str + "  (서버 PC 기준 경로입니다. 다른 PC 의 폴더는 ZIP 으로 올려 주세요)")
    if not _roots_restricted():
        if _is_protected(rp):
            raise HttpError(403, "시스템 폴더·서버 데이터 폴더는 점검 대상에서 제외됩니다: " + str(rp))
        return rp
    for root in _scan_roots():
        try:
            rr = root.resolve()
            if rp == rr or rr in rp.parents or str(rp).lower() == str(rr).lower() or any(str(x).lower() == str(rr).lower() for x in rp.parents):
                return rp
        except Exception as exc:                               # noqa: BLE001
            logger.quiet("server.views.L428", exc)
            continue
    raise HttpError(403, "허용된 점검 루트 밖의 경로입니다. [오류·환경 → 서버 설정] 의 '서버 점검 허용 루트' 에 추가하거나 비워서(서버 PC 전체) 쓰거나, ZIP 으로 올려 주세요. (허용: "
                    + " · ".join(str(r) for r in _scan_roots()) + ")")


def _zip_name(info: "zipfile.ZipInfo") -> str:
    """ZIP 안 파일 이름 — Windows 압축 폴더가 만든 CP949 이름을 바로잡는다(UTF-8 플래그 없으면 cp437 로 읽힌 것을 되돌려 cp949 로)."""
    name = info.filename
    if not (info.flag_bits & 0x800):
        try:
            name = name.encode("cp437").decode("cp949")
        except (UnicodeEncodeError, UnicodeDecodeError):
            name = info.filename                               # 이미 UTF-8 이거나 변환 불가 → 원래 이름
    return name.replace("\\", "/")


def _extract_zip(zp: Path, out: Path) -> int:
    """ZIP 을 out 에 안전하게 푼다(zip-slip · 절대 경로 · 크기 2GB · 항목 20만 개 제한). 푼 파일 수를 돌려준다."""
    total, n = 0, 0
    try:
        zf = zipfile.ZipFile(zp)
    except zipfile.BadZipFile:
        raise HttpError(400, "올린 파일이 ZIP 형식이 아니거나 손상되었습니다. Windows 탐색기에서 폴더 → 오른쪽 클릭 → [압축(ZIP) 폴더로 보내기] 로 만든 파일을 올려 주세요.")
    with zf as z:
        infos = z.infolist()
        if len(infos) > 200000:
            raise HttpError(413, "ZIP 안 파일이 너무 많습니다 (20만 개 초과)")
        for info in infos:
            name = _zip_name(info)
            parts = name.split("/")
            if name.startswith("/") or ".." in parts or info.is_dir() or not name.strip():
                continue
            total += info.file_size
            if total > 2 * 1024 * 1024 * 1024:
                raise HttpError(413, "압축을 푼 크기가 너무 큽니다 (2GB 초과)")
            dest = (out / name).resolve()
            if out.resolve() not in dest.parents:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            n += 1
    if n == 0:
        raise HttpError(400, "ZIP 안에 파일이 없습니다.")
    return n


def _save_upload_zip(up, subdir: str) -> Path:
    if not up.filename.lower().endswith(".zip"):
        raise HttpError(400, "ZIP 파일만 올릴 수 있습니다 (올린 파일: " + up.safe_name + ")")
    if len(up.data) < 22:
        raise HttpError(400, "올린 파일이 비어 있습니다. 파일을 다시 골라 주세요.")
    base = config.DATA_DIR / "uploads" / subdir / _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    base.mkdir(parents=True, exist_ok=True)
    zp = base / up.safe_name
    zp.write_bytes(up.data)
    out = base / "src"
    out.mkdir(exist_ok=True)
    try:
        _extract_zip(zp, out)
    finally:
        zp.unlink(missing_ok=True)
    return out


def _zip_path_target(path_str: str, subdir: str) -> Path:
    """서버 PC 에 있는 ZIP 파일 경로(허용 루트 안)를 풀어 점검 대상으로 — 브라우저 파일 선택 창이 안 될 때의 우회로."""
    zp = _check_target(path_str)
    if not zp.is_file():
        raise HttpError(400, "ZIP 파일 경로가 아닙니다: " + path_str)
    base = config.DATA_DIR / "uploads" / subdir / _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = base / "src"
    out.mkdir(parents=True, exist_ok=True)
    _extract_zip(zp, out)
    return out


def _jobs_table(kind: str, limit: int = 20) -> str:
    rows = []
    for j in store.list_jobs(limit, kind):
        res = json.loads(j["result"] or "{}") if j["result"] else {}
        links = ""
        if res.get("scan_id"):
            links += btn(f"결과 #{res['scan_id']}", f"/scans/{res['scan_id']}", "ghost", True) + " "
        for k in ("pdf", "html", "docx", "csv", "json", "out"):
            if res.get(k):
                links += btn(k.upper(), "/dl?p=" + _q(res[k]), "ghost", True) + " "
        rows.append([f'<a href="/jobs/{j["id"]}">{j["id"]}</a>', e(j["title"]), status(j["status"]), e(j["created_by"] or ""), e(j["created_at"]), e(j["finished_at"] or ""), links or btn("로그", f"/jobs/{j['id']}", "ghost", True)])
    return table(["작업", "제목", "상태", "요청자", "요청", "완료", "결과"], rows, "작업 이력이 없습니다.")


_PATH_EXAMPLE = "예) C:\\Users\\이름\\Desktop\\myapp  또는  ...\\myapp.zip"


def folder_picker_html(target_input: str = "target") -> str:
    """v6.5: [폴더 찾기] 버튼 + 서버 PC 폴더 탐색 팝업. 브라우저는 보안상 서버 PC 의 절대 경로를 알 수 없으므로,
    서버가 허용 루트 안의 폴더 목록을 주고(/scan/browse) 사용자가 눌러 내려가며 고른다. 선택하면 입력칸에 경로가 들어간다."""
    return (f'<a class="btn ghost small" href="#folder-picker" data-pick="{e(target_input)}">📁 폴더 찾기</a>'
            '<div class="modal" id="folder-picker"><div class="modal-b wide"><h2>서버 PC 의 폴더 고르기</h2>'
            '<p class="muted small">허용 루트 안에서만 고를 수 있습니다. 폴더 이름을 누르면 안으로 들어가고, [이 폴더 선택] 을 누르면 경로가 입력됩니다.</p>'
            '<div class="fp-path" id="fp-path"></div><div class="fp-list" id="fp-list"><p class="muted">불러오는 중…</p></div>'
            '<div class="filters" style="justify-content:flex-end;margin-top:10px"><a class="btn ghost small" href="#" id="fp-up">↑ 상위 폴더</a> '
            '<a class="btn primary small" href="#" id="fp-choose">이 폴더 선택</a> <a class="btn ghost small" href="#" data-close="1">닫기</a></div></div></div>')


@router.get("/ui/events")
def ui_events(req: Request) -> Response:
    """v6.6: 화면 알림(토스트)용 — 마지막으로 본 seq 이후의 사건. 로그인 세션 필요(관리자 화면 전용)."""
    require(req, "dashboard")
    from . import events
    try:
        seq = int(req.q("since") or 0)
    except ValueError:
        seq = 0
    items, latest = events.since(seq)
    return Response.json({"ok": True, "seq": latest, "events": items})


@router.get("/scan/browse")
def scan_browse(req: Request) -> Response:
    """폴더 탐색 API (JSON). path 가 비면 허용 루트 목록, 있으면 그 폴더의 하위 폴더 목록(허용 루트 안일 때만)."""
    require(req, "scan.run")
    path_str = (req.q("path") or "").strip()
    if not path_str:
        roots = []
        seen = set()
        for r in _browse_roots():
            try:
                rr = r.resolve()
            except OSError:
                continue
            if str(rr) in seen or not rr.exists():
                continue
            seen.add(str(rr))
            roots.append({"name": str(r), "path": str(rr), "dir": True})
        return Response.json({"ok": True, "path": "", "parent": "", "items": roots, "root": True, "restricted": _roots_restricted()})
    try:
        rp = _check_target(path_str)
    except HttpError as he:
        return Response.json({"ok": False, "error": he.message}, he.status)
    if not rp.is_dir():
        return Response.json({"ok": False, "error": "폴더가 아닙니다"}, 400)
    items = []
    try:
        for ch in sorted(rp.iterdir(), key=lambda x: x.name.lower()):
            if ch.name.startswith((".", "$")) or ch.name.lower() in ("node_modules", "__pycache__", "system volume information"):
                continue
            if ch.is_dir() and not _roots_restricted() and _is_protected(ch.resolve()):
                continue
            if ch.is_dir():
                items.append({"name": ch.name, "path": str(ch), "dir": True})
            elif ch.suffix.lower() == ".zip":
                items.append({"name": ch.name, "path": str(ch), "dir": False})
            if len(items) >= 500:
                break
    except OSError as exc:
        return Response.json({"ok": False, "error": f"폴더를 읽을 수 없습니다: {exc}"}, 400)
    parent = ""
    try:
        _check_target(str(rp.parent))
        parent = str(rp.parent) if rp.parent != rp else ""
    except HttpError:
        parent = ""
    return Response.json({"ok": True, "path": str(rp), "parent": parent, "items": items, "root": False})


@router.get("/scan")
def scan_page(req: Request) -> Response:
    require(req, "scan.run")
    from app import profiles
    from app.rules import load_rules
    _rs = load_rules()
    _n_eff = len(profiles.apply_guide_filter(profiles.resolve_active_ids(_rs), _rs))
    roots = e(_roots_label())
    form = f"""<form method="post" action="/scan" enctype="multipart/form-data" id="scanform">{csrf(req)}
{form_row("① 서버 PC 의 소스 폴더 경로", '<div class="row-inline">' + inp("target", "", _PATH_EXAMPLE, extra='id="target"') + folder_picker_html("target") + '</div>', "[📁 폴더 찾기] 로 서버 PC 의 드라이브부터 내려가며 폴더를 고르거나, 탐색기 주소창의 경로를 복사해 붙여 넣으세요(ZIP 파일도 됨). 시스템 폴더는 제외됩니다.")}
{form_row("② 또는 ZIP 업로드", '<div class="drop" id="drop"><input type="file" name="zip" id="zipfile" accept=".zip,application/zip,application/x-zip-compressed"><div class="drop-hint">여기에 ZIP 파일을 끌어다 놓아도 됩니다 (파일 선택 창이 안 될 때)</div><div class="drop-name" id="dropname"></div></div>',
          "소스 폴더를 ZIP 으로 묶어 올리면 서버의 data_server/uploads 에 풀어 점검합니다. Windows 파일 선택 창에서 '파일이 없습니다' 가 뜨면(이름에 쉼표가 있거나 OneDrive 파일) 탐색기에서 이 상자로 끌어다 놓거나, 파일 이름에서 쉼표를 빼거나, ①에 ZIP 경로를 적으세요.")}
{form_row("지표 프로필", select("profile", [("", f"화면 기본(적용 중: {profiles.active_label()} · {_n_eff}개 규칙)")] + profiles.names()))}
{form_row("PDF", '<label><input type="checkbox" name="pdf" value="1" checked> 점검 뒤 PDF 상세 조치 보고서 자동 생성</label>')}
{btn("서버 점검 시작")}</form><p class="muted small">점검 가능 범위: {roots}</p>"""
    c1 = card("서버 점검", form, help_text="점검은 별도 프로세스에서 네트워크가 차단된 채(netguard) 돕니다. 결과는 [점검 결과] 에 '서버' 출처로 저장됩니다.")
    c2 = card("최근 서버 점검 작업", _jobs_table("scan"), btn("모든 작업", "/jobs", "ghost", True))
    body = f'<div class="grid2">{c1}{c2}</div>'
    return Response.html(layout(req, "서버 점검", body, "서버에서 직접 소스 폴더 · ZIP 을 점검 (인터넷 · 외부 통신 없음)"))


@router.post("/scan")
def scan_post(req: Request) -> Response:
    require(req, "scan.run")
    up = req.files.get("zip")
    tgt = req.f("target").strip().strip('"').strip("'")
    if up and up.data:
        target = _save_upload_zip(up, "scan")
        title = f"서버 점검 (ZIP {up.safe_name})"
    elif tgt.lower().endswith(".zip"):
        target = _zip_path_target(tgt, "scan")
        title = f"서버 점검 (ZIP {Path(tgt).name})"
    else:
        target = _check_target(tgt)
        if target.is_file():
            raise HttpError(400, "폴더 경로를 넣어 주세요 (파일은 ZIP 만 됩니다): " + tgt)
        title = f"서버 점검 ({target})"
    args = {"target": str(target), "profile": req.f("profile"), "no_pdf": req.f("pdf") != "1"}
    jid = jobs.submit("scan", title, args, req.username)
    store.audit("user", req.username, "서버 점검 요청", target=str(target), ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


# ------------------------------------------------------------------ jobs
@router.get("/jobs")
def jobs_page(req: Request) -> Response:
    require(req, "dashboard")
    rows = []
    for j in store.list_jobs(200):
        act = post_btn(req, f"/jobs/{j['id']}/stop", "중지", "danger", confirm="이 작업을 중지할까요?") if j["status"] in ("대기", "실행중") and auth.can(req.role, "scan.run") else ""
        rows.append([f'<a href="/jobs/{j["id"]}">{j["id"]}</a>', e(jobs.KINDS.get(j["kind"], j["kind"])), e(j["title"]), status(j["status"]), e(j["created_by"] or ""), e(j["created_at"]), e(j["started_at"] or ""), e(j["finished_at"] or ""), act])
    body = card("작업 이력", table(["작업", "종류", "제목", "상태", "요청자", "요청", "시작", "완료", ""], rows, "작업이 없습니다."), help_text="점검 · PDF · 정합성 비교 · 사전점검 · 자체검증 · 품질 게이트 · 지침 검토/갱신 · 환경 점검은 한 번에 하나씩 순서대로 실행됩니다. 실행 중인 작업은 [중지] 로 끝낼 수 있습니다.")
    return Response.html(layout(req, "작업", body, wide=True))


@router.post("/jobs/<jid>/stop")
def job_stop(req: Request) -> Response:
    require(req, "scan.run")
    jid = int(req.params["jid"])
    msg = jobs.cancel(jid)
    store.audit("user", req.username, "작업 중지", target=str(jid), detail=msg, ip=req.ip)
    return _redirect_msg(f"/jobs/{jid}", msg)


@router.get("/jobs/<jid>")
def job_detail(req: Request) -> Response:
    if not (auth.can(req.role, "dashboard") or auth.can(req.role, "scans.view")):
        require(req, "dashboard")
    j = store.get_job(int(req.params["jid"]))
    if j is None:
        raise HttpError(404, "작업이 없습니다")
    res = json.loads(j["result"] or "{}") if j["result"] else {}
    links = ""
    if res.get("scan_id"):
        links += btn(f"점검 결과 #{res['scan_id']} 보기", f"/scans/{res['scan_id']}", "primary", True) + " "
    for k in ("pdf", "html", "docx", "csv", "json", "out"):
        if res.get(k):
            links += btn(k.upper() + " 내려받기", "/dl?p=" + _q(res[k]), "ghost", True) + " "
            if k in ("html", "pdf"):
                links += btn(k.upper() + " 보기", "/dl?p=" + _q(res[k]) + "&inline=1", "ghost", True) + " "
    back = req.q("back")
    running = j["status"] in ("대기", "실행중")
    if running and auth.can(req.role, "scan.run"):
        links += post_btn(req, f"/jobs/{j['id']}/stop", "작업 중지", "danger", confirm="이 작업을 중지할까요?")
    if j["kind"] == "preview" and j["status"] == "완료" and res.get("ready") and auth.can(req.role, "rules.apply"):
        links += post_btn(req, "/rules/guideline/apply", "④ 갱신 적용 (검증 통과 · 이전 지표 자동 백업)", "primary", {"file": res.get("file", ""), "preview_job": str(j["id"])},
                          "검토한 갱신안을 지표에 적용합니다. 적용 뒤 자체검증에 실패하면 자동으로 되돌립니다. 계속하시겠습니까?", small=False)
    auto = '<p class="muted small">실행 중 — 이 화면은 3초마다 새로 고쳐집니다.</p><meta http-equiv="refresh" content="3">' if running else ""
    if not running and back and back.startswith("/") and not back.startswith("//") and j["status"] == "완료":
        return Response.redirect(back)
    info_rows = [["종류", e(jobs.KINDS.get(j["kind"], j["kind"]))], ["제목", e(j["title"])], ["상태", status(j["status"])], ["요청자", e(j["created_by"] or "")],
                 ["요청", e(j["created_at"])], ["시작", e(j["started_at"] or "")], ["완료", e(j["finished_at"] or "")], ["소요", f'{res.get("duration", "")}초' if res.get("duration") is not None else ""]]
    if res.get("summary"):
        info_rows.append(["요약", e(res["summary"])])
    info = table(["항목", "값"], info_rows)
    extra = ""
    if j["kind"] == "pentest" and res.get("json"):
        extra = _pentest_result_card(res["json"], req.q("kind"))
    if j["kind"] == "preview" and j["status"] == "완료":
        note = ("검증을 통과했습니다. 위 [④ 갱신 적용] 을 누르면 지표에 반영됩니다." if res.get("ready") else
                ("변경할 내용이 없습니다 (이미 최신)." if res.get("nochange") else "검증을 통과하지 못해 적용할 수 없습니다. 로그의 ✗ 항목을 확인하세요."))
        extra = f'<div class="flash {"ok" if res.get("ready") else "warn"}">{e(note)}</div>' + extra
    logc = card("실행 로그", "<pre class=log>" + e(j["log"] or "(아직 출력이 없습니다)") + "</pre>")
    body = auto + extra + f'<div class="grid2">{card("작업 정보", info, links)}{logc}</div>'
    return Response.html(layout(req, f"작업 #{j['id']} · {jobs.KINDS.get(j['kind'], j['kind'])}", body, wide=(j["kind"] == "pentest")))


def _pentest_result_card(json_path: str, kind_filter: str = "") -> str:
    """사전점검 JSON 결과를 표로 (v5 화면의 결과표·구분 필터 복원)."""
    try:
        data = json.loads(Path(json_path).read_text(encoding="utf-8"))
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.pentest.result", exc)
        return ""
    rows_ = data.get("rows") or data.get("findings") or (data if isinstance(data, list) else [])
    out = []
    for r in rows_:
        k = r.get("kind", "")
        c = r.get("confidence", "")
        if kind_filter and kind_filter not in (k, c):
            continue
        out.append([e(r.get("rule_id", "")), e(r.get("name", "")), badge(k, "#DC2626" if k == "파괴" else "#F59E0B"), sev(r.get("severity", "")), conf(c),
                    f'<span class="path">{e(r.get("rel_path", ""))}</span>', str(r.get("line_no", "")), f'<code class="snip">{e((r.get("snippet") or "")[:100])}</code>',
                    e((r.get("why") or r.get("description") or "")[:160])])
    filt = " ".join(btn(lab, f"?kind={_q(v)}" if v else "?", "active" if kind_filter == v else "ghost", True) for lab, v in (("전체", ""), ("파괴", "파괴"), ("비파괴", "비파괴"), ("확정", "확정"), ("검토", "검토")))
    st = data.get("stats") or {}
    head = f'<p class="muted small">파일 {num(st.get("files", 0))}개 · {num(st.get("lines", 0))}줄 · 위험 지점 {num(len(rows_))}건 · 승인 {e(str((data.get("approval") or {}).get("approver", "")))}</p>' if st else ""
    return card("모의해킹 위험 지점 (사전점검 결과)", head + table(["규칙", "항목", "구분", "위험도", "신뢰도", "파일", "행", "코드", "왜 위험한가"], out, "해당 항목이 없습니다."), filt,
                "실제 모의해킹 때 문제가 될 수 있는 코드 지점입니다(오프라인 정적 점검 · 공격 없음). 파괴 = 데이터 변경·삭제 가능 지점.")


# ------------------------------------------------------------------ file download (data 폴더 안 산출물만)
_DL_OK = {".pdf", ".html", ".htm", ".csv", ".docx", ".json", ".txt", ".zip", ".xlsx", ".sarif", ".md"}


@router.get("/dl")
def download(req: Request) -> Response:
    require(req, "scans.view")
    p = Path(req.q("p"))
    try:
        rp = p.resolve()
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.views.L554", exc)
        raise HttpError(400, "경로가 올바르지 않습니다")
    allowed = [config.DATA_DIR.resolve(), config.RULES_DIR.resolve(), (config.ROOT_DIR / "docs").resolve()]
    if not rp.is_file() or rp.suffix.lower() not in _DL_OK or not any(a in rp.parents for a in allowed):
        raise HttpError(403, "내려받을 수 없는 파일입니다 (서버 data 폴더 안의 산출물만)")
    store.audit("user", req.username, "파일 내려받기", target=rp.name, ip=req.ip)
    return Response.file(rp, inline=req.q("inline") == "1")


def _file_list(folder: Path, pattern: str = "*", limit: int = 60) -> str:
    try:
        files = sorted((p for p in folder.glob(pattern) if p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.views.L566", exc)
        files = []
    rows = [[e(p.name), f"{p.stat().st_size // 1024:,} KB", _dt.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M"), btn("내려받기", "/dl?p=" + _q(str(p)), "ghost", True) +
             (" " + btn("보기", "/dl?p=" + _q(str(p)) + "&inline=1", "ghost", True) if p.suffix.lower() in (".pdf", ".html", ".htm", ".txt", ".md", ".json") else "")] for p in files]
    return table(["파일", "크기", "수정", ""], rows, "파일이 없습니다.")


# ------------------------------------------------------------------ verify (정합성 검증)
@router.get("/verify")
def verify_page(req: Request) -> Response:
    require(req, "verify.run")
    from app import interop
    scans_ = store.list_all_scans(200)
    opts = [(s["id"], f'#{s["id"]} {s["started_at"]} · {s["target_path"][:60]} ({s["total_findings"]}건)') for s in scans_]
    form = f"""<form method="post" action="/verify" enctype="multipart/form-data">{csrf(req)}
{form_row("우리 점검 결과", select("scan", opts, req.q("scan")), "비교할 우리 점검 결과(서버 수집·서버 점검)를 고릅니다.")}
{form_row("타 도구 결과 파일", '<input type="file" name="file" required accept=".pdf,.csv,.xlsx,.json,.sarif">', "스패로우 분석 보고서 PDF · CSV/XLSX, SonarQube JSON, SARIF 2.1.0")}
{form_row("줄 허용 오차", inp("tolerance", "2", typ="number", extra='min="0" max="20" style="width:80px"'))}
{form_row("비교 옵션", '<label><input type="checkbox" name="align" value="1" checked> 비교 범위 맞추기 (타 도구가 분석하지 않는 파일 형식은 제외)</label><br>'
                    '<label><input type="checkbox" name="skip_info" value="1" checked> 정보 등급(코딩 관행 참고)은 비교에서 제외</label>', "v5 화면의 두 옵션과 같습니다. 끄면 우리만 항목이 늘어날 수 있습니다.")}
{btn("비교 검증 실행")}</form>"""
    exp = f"""<form method="post" action="/verify/export" class="filters">{csrf(req)}{select("scan", opts, req.q("scan"))}
{select("format", [(k, v) for k, v in interop.FORMAT_LABEL.items()])}<button class="btn ghost small">타 도구 형식으로 내보내기</button></form>"""
    rep = _file_list(config.REPORT_DIR / interop.REPORT_SUBDIR, "비교보고서_*")
    if not opts:
        form = '<p class="empty">비교할 점검 결과가 아직 없습니다. 먼저 [서버 점검] 을 하거나 클라이언트 결과를 수집하세요.</p>'
        exp = ""
    body = f'<div class="grid2">{card("정합성 검증 — 타 도구 결과와 비교", form, btn("기준 지표 대응표 (49항목)", "/verify/basis", "ghost", True), "KISA 49 번호 기준으로 같은 항목을 짝짓고, 우리만 · 타 도구만 항목을 근거별로 판정합니다. 결과는 HTML·CSV·PDF·DOCX 로 저장되고 아래 최근 비교에 요약이 나옵니다.")}{card("내보내기 · 최근 비교", exp + "<hr>" + _compare_jobs_table(10))}</div>' + card("비교 보고서 파일", rep)
    return Response.html(layout(req, "정합성 검증", body, "스패로우 · SonarQube · SARIF 결과와 같은 기준으로 대조", wide=True))


def _compare_jobs_table(limit: int = 10) -> str:
    rows = []
    for j in store.list_jobs(200):
        if j["kind"] != "compare":
            continue
        res = json.loads(j["result"] or "{}") if j["result"] else {}
        rate = f'<b>{res["rate"]:.1f}%</b>' if res.get("rate") is not None else ""
        view = (btn("보고서 보기", "/dl?p=" + _q(res["html"]) + "&inline=1", "ghost", True) + " ") if res.get("html") else ""
        rows.append([f'<a href="/jobs/{j["id"]}">{j["id"]}</a>', e(j["title"]), status(j["status"]), rate, e(res.get("summary", ""))[:160], view + btn("상세", f"/jobs/{j['id']}", "ghost", True)])
        if len(rows) >= limit:
            break
    return table(["작업", "제목", "상태", "일치율", "요약", ""], rows, "아직 비교한 적이 없습니다.")


@router.get("/verify/basis")
def verify_basis(req: Request) -> Response:
    require(req, "verify.run")
    from app import interop, kb_weakness
    from app.rules import load_rules
    rs = load_rules()
    by_no: Dict[int, List[str]] = {}
    for r in rs.rules:
        for n in interop.kisa_nos_of_rule(r.id, r.cwe or ""):
            by_no.setdefault(int(n), []).append(r.id)
    rows = []
    for w in kb_weakness.WEAKNESSES:
        ours = by_no.get(w.no, [])
        rows.append([str(w.no), e(w.name), e(w.category), e(w.cwe or ""), e(w.owasp or ""), e(", ".join(ours[:8]) + (" …" if len(ours) > 8 else "")),
                     f'<b>{len(ours)}</b>' if ours else '<span class="muted">0 · 수동 점검</span>'])
    body = card("기준 지표 대응표 — 행안부·KISA 보안약점 ↔ 우리 규칙", table(["번호", "보안약점", "영역", "CWE", "OWASP", "우리 규칙", "개수"], rows),
                btn("수동 점검 항목", "/rules/manual", "ghost", True),
                "정합성 검증은 이 번호 단위로 양쪽 결과를 맞춥니다. 우리 규칙이 0개인 번호는 정적 점검으로 잡기 어려운 항목(설계·운영 성격)이라 수동 점검 항목으로 안내합니다.")
    return Response.html(layout(req, "기준 지표 대응표", body, f"지표 {rs.meta.get('ruleset_version', '')} · 규칙 {rs.rule_count}개", wide=True))


@router.post("/verify")
def verify_post(req: Request) -> Response:
    require(req, "verify.run")
    up = req.files.get("file")
    if not up or not up.data:
        raise HttpError(400, "타 도구 결과 파일을 올려 주세요")
    if Path(up.safe_name).suffix.lower() not in (".pdf", ".csv", ".xlsx", ".json", ".sarif"):
        raise HttpError(400, "지원하지 않는 파일 형식입니다")
    base = config.DATA_DIR / "uploads" / "verify"
    base.mkdir(parents=True, exist_ok=True)
    fp = base / f"{_dt.datetime.now():%Y%m%d_%H%M%S}_{up.safe_name}"
    fp.write_bytes(up.data)
    if not req.f("scan").isdigit():
        raise HttpError(400, "비교할 점검 결과를 고르세요")
    sid = int(req.f("scan"))
    _scan_or_404(sid)
    jid = jobs.submit("compare", f"정합성 비교 (점검 {sid} ↔ {up.safe_name})",
                      {"scan_id": sid, "file": str(fp), "tolerance": int(req.f("tolerance") or 2), "no_align_scope": req.f("align") != "1", "keep_info": req.f("skip_info") != "1"}, req.username)
    store.audit("user", req.username, "정합성 비교 요청", target=str(sid), detail=up.safe_name, ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


@router.post("/verify/export")
def verify_export(req: Request) -> Response:
    require(req, "verify.run")
    from app import interop
    sid = int(req.f("scan"))
    fmt = req.f("format")
    if fmt not in interop.FORMAT_LABEL:
        raise HttpError(400, "형식이 올바르지 않습니다")
    _scan_or_404(sid)
    out_dir = config.REPORT_DIR / "내보내기"
    out_dir.mkdir(parents=True, exist_ok=True)
    ext = {"sonar": ".json", "sarif": ".sarif", "sparrow-csv": ".csv", "sparrow-xlsx": ".xlsx"}.get(fmt, ".json")
    out = out_dir / f"점검{sid:04d}_{fmt}_{_dt.datetime.now():%Y%m%d_%H%M%S}{ext}"
    jid = jobs.submit("export", f"내보내기 (점검 {sid} · {interop.FORMAT_LABEL[fmt]})", {"scan_id": sid, "format": fmt, "out": str(out)}, req.username)
    store.audit("user", req.username, "타 도구 형식 내보내기", target=str(sid), detail=fmt, ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


# ------------------------------------------------------------------ pentest
@router.get("/pentest")
def pentest_page(req: Request) -> Response:
    require(req, "pentest.run")
    from app import pentest_guard as pg, pentest_report
    ap = pg.load_approval()
    rs = pg.load_rules()
    ok = ap.is_valid()
    form = f"""<form method="post" action="/pentest/approval">{csrf(req)}
{form_row("승인번호", inp("approval_no", ap.approval_no, required=True))}{form_row("요청자", inp("requester", ap.requester, required=True))}
{form_row("승인권자", inp("approver", ap.approver, required=True))}{form_row("점검 기간", inp("start_date", ap.start_date, "YYYY-MM-DD", extra='style="width:140px"') + " ~ " + inp("end_date", ap.end_date, "YYYY-MM-DD", extra='style="width:140px"'))}
{form_row("점검 범위", inp("scope", ap.scope, "예) 개발계 소스 저장소 전체", required=True))}
{form_row("확인", f'<label><input type="checkbox" name="written_consent" value="1" {"checked" if ap.written_consent else ""}> 서면 승인 문서 보유</label> <label><input type="checkbox" name="prod_excluded" value="1" {"checked" if ap.prod_excluded else ""}> 운영계 제외</label>')}
{btn("승인 정보 저장")}</form><div class="flash {'ok' if ok else 'warn'}">{e(ap.status_text())}</div>"""
    run = f"""<form method="post" action="/pentest" enctype="multipart/form-data">{csrf(req)}
{form_row("서버의 소스 폴더", '<div class="row-inline">' + inp("target", "", "허용 루트 안의 경로", extra='id="target"') + folder_picker_html("target") + '</div>')}{form_row("또는 ZIP 업로드", '<div class="drop"><input type="file" name="zip" accept=".zip,application/zip,application/x-zip-compressed"><div class="drop-hint">여기에 ZIP 파일을 끌어다 놓아도 됩니다</div><div class="drop-name"></div></div>')}
{btn("사전점검 실행" if ok else "승인 정보를 먼저 저장하세요", kind="primary" if ok else "ghost")}</form>
<p class="muted small">지표 {e(rs.version)} · {len(rs.rules)}개 · 공격을 하지 않는 오프라인 정적 점검 · 실행 이력은 감사 로그와 이용 이력에 남습니다.</p>"""
    rows = [[e(r.id), badge(r.kind, "#DC2626" if r.kind == "파괴" else "#F59E0B"), e(r.name), e(r.severity), e((r.why or "")[:90])] for r in rs.rules]
    body = f'<div class="grid2">{card("1단계 · 승인 정보 (없으면 잠김)", form, help_text="승인번호·기간·범위·담당자·서면 승인·운영계 제외를 모두 채워야 실행됩니다. 오용 방지 장치입니다.")}{card("2단계 · 사전점검 실행", run + "<hr>" + _jobs_table("pentest", 10))}</div>' + \
        card("사전점검 지표", table(["지표", "구분", "항목", "위험도", "설명"], rows)) + card("보고서 파일 (PDF · HTML · JSON)", _file_list(pentest_report.default_dir()))
    return Response.html(layout(req, "모의해킹 사전점검", body, "공격 없이 — 모의해킹 전에 사고 날 지점을 소스에서 먼저 찾는다", wide=True))


@router.post("/pentest/approval")
def pentest_approval(req: Request) -> Response:
    require(req, "pentest.run")
    from app import pentest_guard as pg
    a = pg.Approval(approval_no=req.f("approval_no")[:60], requester=req.f("requester")[:40], approver=req.f("approver")[:40], start_date=req.f("start_date")[:10],
                    end_date=req.f("end_date")[:10], scope=req.f("scope")[:200], written_consent=req.f("written_consent") == "1", prod_excluded=req.f("prod_excluded") == "1")
    pg.save_approval(a)
    store.audit("user", req.username, "사전점검 승인 정보 저장", detail=a.status_text(), ip=req.ip)
    return _redirect_msg("/pentest", "승인 정보를 저장했습니다.")


@router.post("/pentest")
def pentest_post(req: Request) -> Response:
    require(req, "pentest.run")
    from app import pentest_guard as pg
    if not pg.load_approval().is_valid():
        raise HttpError(403, "승인 정보가 유효하지 않아 실행할 수 없습니다")
    up = req.files.get("zip")
    tgt = req.f("target").strip().strip('"').strip("'")
    if up and up.data:
        target = _save_upload_zip(up, "pentest")
    elif tgt.lower().endswith(".zip"):
        target = _zip_path_target(tgt, "pentest")
    else:
        target = _check_target(tgt)
        if target.is_file():
            raise HttpError(400, "폴더 경로를 넣어 주세요 (파일은 ZIP 만 됩니다): " + tgt)
    jid = jobs.submit("pentest", f"사전점검 ({target})", {"target": str(target)}, req.username)
    store.audit("user", req.username, "사전점검 요청", target=str(target), ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")
