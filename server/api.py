# -*- coding: utf-8 -*-
"""클라이언트 API (JSON) — 클라이언트 프로그램이 서버와 주고받는 전부.

  POST /api/v1/register     등록 키 → 클라이언트 등록 (client_uid · token 발급)
  POST /api/v1/heartbeat    상태 보고 (버전 · 지표 버전 · 사용자) → 서버 지표 버전 · 상태
  GET  /api/v1/rules        서버 지표 패키지(ZIP) 내려받기 — 지표 동기화
  POST /api/v1/scans        점검 결과 업로드 (JSON: scan + findings)
  GET  /api/v1/ping         서버 확인(인증 없음)
인증: 헤더 X-Client-Id · X-Client-Token (등록 때 발급, 서버에는 해시만 저장). 차단된 클라이언트는 403.
"""
from __future__ import annotations

import io
import json
import zipfile

from app import logger, config
from app.rules import load_rules
from . import auth, events, store
from .httpd import HttpError, Request, Response, router


def _client(req: Request):
    uid = req.h.headers.get("X-Client-Id", "")
    tok = req.h.headers.get("X-Client-Token", "")
    row = auth.client_by_token(uid, tok)
    if row is None:
        store.audit("client", uid[:20] or "?", "API 인증 실패", ip=req.ip, ok=False)
        raise HttpError(401, "클라이언트 인증 실패")
    if row["status"] != "승인":
        store.audit("client", row["client_uid"], "차단된 클라이언트 접근" if row["status"] == "차단" else "승인 대기 클라이언트 접근", ip=req.ip, ok=False)
        raise HttpError(403, "서버 관리자가 이 클라이언트를 차단했습니다" if row["status"] == "차단" else "서버 관리자의 승인을 기다리는 중입니다 (관리자가 [클라이언트] 화면에서 승인하면 됩니다)")
    return row


def _rules_meta() -> dict:
    rs = load_rules()
    return {"ruleset_version": rs.meta.get("ruleset_version"), "ruleset_updated": rs.meta.get("ruleset_updated"),
            "rule_count": rs.rule_count, "ruleset_name": rs.meta.get("ruleset_name"), "stamp": rules_stamp()}


def rules_stamp() -> str:
    """지표 + 오탐 확정 목록의 '도장' — 둘 중 하나라도 바뀌면 달라진다. 클라이언트는 이 값이 다르면 자동 동기화한다(v6.2)."""
    from app import suppress
    try:
        rs = load_rules()
        p = suppress.path()
        fp = str(int(p.stat().st_mtime)) if p.exists() else "0"
        return f"{rs.meta.get('ruleset_version', '')}|{fp}|{len(suppress.load())}"
    except Exception as exc:                                   # noqa: BLE001
        from app import logger
        logger.quiet("server.api.stamp", exc)
        return ""


@router.get("/api/v1/ping")
def api_ping(req: Request) -> Response:
    return Response.json({"ok": True, "server": config.SERVER_NAME, "version": config.APP_VERSION, "rules": _rules_meta()})


@router.post("/api/v1/register")
def api_register(req: Request) -> Response:
    body = req.json if isinstance(req.json, dict) else {}
    key = str(body.get("reg_key") or "")
    if not key:
        raise HttpError(400, "등록 키가 없습니다")
    row = auth.use_reg_key(key)
    if row is None:
        store.audit("client", str(body.get("host") or "?")[:40], "등록 실패", detail="등록 키 없음/만료/횟수 초과", ip=req.ip, ok=False)
        raise HttpError(403, "등록 키가 올바르지 않거나 만료되었습니다")
    uid, token = auth.register_client(row, {k: str(body.get(k) or "") for k in ("name", "host", "os", "user_name", "dept", "app_version", "rules_version")}, req.ip)
    store.audit("client", uid, "클라이언트 등록", target=str(body.get("host") or ""), detail=f"등록 키 {row['key_hint']} · 사용자 {body.get('user_name', '')}", ip=req.ip)
    return Response.json({"ok": True, "client_uid": uid, "token": token, "server": config.SERVER_NAME, "rules": _rules_meta(),
                          "heartbeat_minutes": int(store.get_setting("heartbeat_minutes") or 5)})


@router.post("/api/v1/heartbeat")
def api_heartbeat(req: Request) -> Response:
    c = _client(req)
    body = req.json if isinstance(req.json, dict) else {}
    auth.touch_client(int(c["id"]), req.ip, {k: str(body.get(k) or "") for k in ("app_version", "rules_version", "user_name", "host", "os", "dept")})
    meta = _rules_meta()
    return Response.json({"ok": True, "status": c["status"], "rules": meta,
                          "rules_outdated": bool(body.get("rules_version") and body.get("rules_version") != meta["ruleset_version"]),
                          "heartbeat_minutes": int(store.get_setting("heartbeat_minutes") or 5), "server_time": store.now()})


@router.get("/api/v1/rules")
def api_rules(req: Request) -> Response:
    """서버 rules 폴더(지표 JSON + 자체검증 코퍼스)를 ZIP 으로 내려준다. 클라이언트는 자체검증을 통과해야 적용한다."""
    c = _client(req)
    buf = io.BytesIO()
    root = config.RULES_DIR
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(root.rglob("*")):
            if p.is_file() and "backup" not in p.parts and p.suffix.lower() in (".json", ".java", ".jsp", ".js", ".py", ".xml", ".sql", ".properties", ".txt", ".vue", ".md", ".yml", ".yaml"):
                z.write(p, str(p.relative_to(root)).replace("\\", "/"))
        z.writestr("_package.json", json.dumps({"server": config.SERVER_NAME, "version": config.APP_VERSION, "rules": _rules_meta(), "at": store.now()}, ensure_ascii=False))
    store.audit("client", c["client_uid"], "지표 내려받기", detail=_rules_meta().get("ruleset_version") or "", ip=req.ip)
    return Response(buf.getvalue(), 200, "application/zip", [("Content-Disposition", "attachment; filename=rules_package.zip")])


@router.post("/api/v1/event")
def api_event(req: Request) -> Response:
    """v6.6: 클라이언트가 점검 시작·완료를 알린다(관리자 화면 알림용 · 저장하지 않음)."""
    c = _client(req)
    body = req.json if isinstance(req.json, dict) else {}
    kind = str(body.get("kind") or "")[:20]
    who = c["name"] or c["host"] or c["client_uid"][:8]
    target = str(body.get("target") or "")[-60:]
    if kind == "scan_start":
        events.push("client.scan", f"{who} 점검 시작 — {target}", "/clients", "info", key="cli:" + c["client_uid"][:40], sticky=True)
    elif kind == "scan_done":
        events.push("client.scan", f"{who} 점검 완료 — {target} · {int(body.get('total') or 0):,}건 (결과 전송 중)", "/clients", "info", key="cli:" + c["client_uid"][:40])
    elif kind == "scan_fail":
        events.push("client.scan", f"{who} 점검 실패 — {target}", "/clients", "warn", key="cli:" + c["client_uid"][:40])
    else:
        raise HttpError(400, "알 수 없는 사건")
    return Response.json({"ok": True})


@router.get("/api/v1/ai/status")
def api_ai_status(req: Request) -> Response:
    """v7.0 클라이언트 AI 도우미 — 서버가 허용하는지 · 쓸 수 있는 제공사 목록(키는 절대 내려가지 않음)."""
    _client(req)
    from . import ai
    st = ai.status()
    allowed = bool(st["client_allowed"] and st["configured"])
    return Response.json({"ok": True, "allowed": allowed, "provider": st["provider"],
                          "providers": [{"id": p, "name": ai.PROVIDERS[p]["short"], "model": ai.model_of(p)} for p in st["configured"]] if allowed else []})


@router.post("/api/v1/ai/chat")
def api_ai_chat(req: Request) -> Response:
    """v7.0 클라이언트 AI 도우미 질의 — 서버가 대신 제공사에 묻고 답만 돌려준다(키는 서버에만 · 이용 이력 기록)."""
    c = _client(req)
    from . import ai
    body = req.json if isinstance(req.json, dict) else {}
    hist = body.get("history") if isinstance(body.get("history"), list) else []
    who = (c["name"] or c["host"] or c["client_uid"][:8]) + (f"({body.get('user')})" if body.get("user") else "")
    out = ai.chat(str(who)[:80], str(body.get("q") or ""), hist, str(body.get("provider") or ""), "", "client", req.ip)
    return Response.json(out)


@router.post("/api/v1/scans")
def api_scans(req: Request) -> Response:
    c = _client(req)
    body = req.json if isinstance(req.json, dict) else None
    if not body or not isinstance(body.get("scan"), dict):
        raise HttpError(400, "점검 결과 형식이 올바르지 않습니다")
    try:
        sid = store.import_client_scan(c, body)
    except Exception:
        events.push("upload.fail", f"{c['name'] or c['host'] or c['client_uid'][:8]} 결과 수신 실패", "/errors", "err", key="cli:" + c["client_uid"][:40])
        raise
    n = len(body.get("findings") or [])
    store.audit("client", c["client_uid"], "점검 결과 업로드", target=str(sid), detail=f"{body['scan'].get('target_path', '')} · {n}건 · 사용자 {body.get('user_name', '')}", ip=req.ip)
    events.push("upload.done", f"{c['name'] or c['host'] or c['client_uid'][:8]} 결과 수신 완료 — 점검 #{sid} · {n:,}건 · {str(body['scan'].get('target_path', ''))[-60:]}",
                f"/scans/{sid}", "ok", key="cli:" + c["client_uid"][:40])
    # PDF 는 서버에서도 만들어 둔다(관리자가 화면에서 내려받을 수 있게) — 별도 프로세스, 실패해도 결과는 저장됨
    try:
        from . import jobs
        jobs.submit("pdf", f"수집 결과 PDF (점검 {sid})", {"scan_id": sid}, "system")
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.api.L103", exc)
    return Response.json({"ok": True, "server_scan_id": sid, "message": f"서버에 저장되었습니다 (서버 점검번호 {sid})"})
