# -*- coding: utf-8 -*-
"""서버 전용 테이블 — 계정 · 세션 · 등록 키 · 클라이언트 · 수집 결과 · 이용 이력 · 작업 · 설정.

점검 결과(scans · findings)는 공통 엔진의 app.db 테이블을 그대로 쓰고, 어느 클라이언트가 올렸는지는
client_scans 로 잇는다. 모든 질의는 파라미터 바인딩만 쓴다.
"""
from __future__ import annotations

import datetime as _dt
import json
import sqlite3
from typing import Any, Dict, List, Optional

from app import config, db, logger

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL UNIQUE,
    pw_hash      TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'viewer',
    name         TEXT DEFAULT '',
    dept         TEXT DEFAULT '',
    active       INTEGER NOT NULL DEFAULT 1,
    must_change  INTEGER NOT NULL DEFAULT 0,
    failed       INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at   TEXT NOT NULL,
    last_login   TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    ip          TEXT,
    agent       TEXT
);
CREATE TABLE IF NOT EXISTS reg_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash    TEXT NOT NULL UNIQUE,
    key_hint    TEXT NOT NULL,
    label       TEXT DEFAULT '',
    created_by  TEXT,
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    max_uses    INTEGER NOT NULL DEFAULT 50,
    used        INTEGER NOT NULL DEFAULT 0,
    active      INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS clients (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    client_uid    TEXT NOT NULL UNIQUE,
    token_hash    TEXT NOT NULL,
    name          TEXT DEFAULT '',
    host          TEXT DEFAULT '',
    os            TEXT DEFAULT '',
    user_name     TEXT DEFAULT '',
    dept          TEXT DEFAULT '',
    app_version   TEXT DEFAULT '',
    rules_version TEXT DEFAULT '',
    status        TEXT NOT NULL DEFAULT '승인',
    registered_at TEXT NOT NULL,
    last_seen     TEXT,
    last_ip       TEXT,
    reg_key_id    INTEGER,
    note          TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS client_scans (
    scan_id      INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    client_id    INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    user_name    TEXT DEFAULT '',
    uploaded_at  TEXT NOT NULL,
    client_scan_no INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cs_client ON client_scans(client_id);
CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    actor_type  TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT DEFAULT '',
    detail      TEXT DEFAULT '',
    ip          TEXT DEFAULT '',
    ok          INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT '대기',
    args        TEXT NOT NULL,
    created_by  TEXT,
    created_at  TEXT NOT NULL,
    started_at  TEXT,
    finished_at TEXT,
    log         TEXT DEFAULT '',
    result      TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS fp_marks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER,
    finding_id  INTEGER,
    rule_id     TEXT NOT NULL,
    rule_name   TEXT DEFAULT '',
    rel_path    TEXT DEFAULT '',
    line_no     INTEGER DEFAULT 0,
    snippet     TEXT DEFAULT '',
    fp          TEXT NOT NULL,
    scope       TEXT NOT NULL DEFAULT 'snippet',
    reason      TEXT DEFAULT '',
    by          TEXT DEFAULT '',
    at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fp_rule ON fp_marks(rule_id);
CREATE TABLE IF NOT EXISTS profile_history (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    at        TEXT NOT NULL,
    by        TEXT DEFAULT '',
    profile   TEXT NOT NULL,
    action    TEXT NOT NULL,
    rev       INTEGER DEFAULT 1,
    mode      TEXT DEFAULT '',
    before    TEXT DEFAULT '',
    after     TEXT DEFAULT '',
    added     TEXT DEFAULT '',
    removed   TEXT DEFAULT '',
    n_before  INTEGER DEFAULT 0,
    n_after   INTEGER DEFAULT 0,
    summary   TEXT DEFAULT '',
    ruleset   TEXT DEFAULT '',
    ip        TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ph_profile ON profile_history(profile, id);
"""


def now() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def connect() -> sqlite3.Connection:
    return db.connect()


def init() -> None:
    db.init_db()
    with connect() as conn:
        conn.executescript(_SCHEMA)


# ------------------------------------------------------------------ settings
_DEFAULTS = {
    "server_title": config.SERVER_NAME,
    "session_hours": "8",
    "max_upload_mb": "200",
    "lock_after": "5",
    "lock_minutes": "10",
    "heartbeat_minutes": "5",
    "rules_channel_note": "",
}


def get_setting(key: str, default: Optional[str] = None) -> str:
    with connect() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if row is None:
        return _DEFAULTS.get(key, default or "")
    return row["value"]


def set_setting(key: str, value: str) -> None:
    with connect() as conn:
        conn.execute("INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def all_settings() -> Dict[str, str]:
    out = dict(_DEFAULTS)
    with connect() as conn:
        for r in conn.execute("SELECT key, value FROM settings"):
            out[r["key"]] = r["value"]
    return out


# ------------------------------------------------------------------ audit
def audit(actor_type: str, actor: str, action: str, target: str = "", detail: str = "", ip: str = "", ok: bool = True) -> None:
    try:
        with connect() as conn:
            conn.execute("INSERT INTO audit(at, actor_type, actor, action, target, detail, ip, ok) VALUES(?,?,?,?,?,?,?,?)",
                         (now(), actor_type, actor[:80], action[:80], str(target)[:200], str(detail)[:1000], ip[:64], 1 if ok else 0))
    except Exception as exc:                        # noqa: BLE001
        logger.error("server.audit", "이용 이력 저장 실패", exc)


def audit_count_action(action: str) -> int:
    with connect() as conn:
        return int(conn.execute("SELECT COUNT(*) AS n FROM audit WHERE action=?", (action,)).fetchone()["n"])


def list_audit(limit: int = 300, keyword: str = "", actor_type: str = "", day: str = "") -> List[sqlite3.Row]:
    q = "SELECT * FROM audit WHERE 1=1"
    args: List[Any] = []
    if keyword:
        q += " AND (actor LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ?)"
        k = f"%{keyword}%"
        args += [k, k, k, k]
    if actor_type:
        q += " AND actor_type=?"
        args.append(actor_type)
    if day:
        q += " AND at LIKE ?"
        args.append(f"{day}%")
    q += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    with connect() as conn:
        return list(conn.execute(q, args))


def _fill_days(rows, days: int):
    """일자별 집계에 빠진 날을 0 으로 채워 연속된 시간축을 만든다 (막대 하나만 덩그러니 보이던 문제)."""
    today = _dt.date.today()
    have = {r["d"]: dict(r) for r in rows}
    out = []
    for i in range(days - 1, -1, -1):
        d = (today - _dt.timedelta(days=i)).strftime("%Y-%m-%d")
        out.append(have.get(d) or {"d": d, "c": 0, "h": 0, "cf": 0})
    return out


# ------------------------------------------------------------------ 프로필(룰셋) 변경 이력 · v6.7
def profile_history_add(profile: str, action: str, by: str = "", mode: str = "", before: Any = None, after: Any = None,
                        added: Optional[List[str]] = None, removed: Optional[List[str]] = None, n_before: int = 0, n_after: int = 0,
                        summary: str = "", ruleset: str = "", ip: str = "", bump: bool = True) -> int:
    """룰셋(프로필) 변경관리 — 생성 · 수정 · 삭제 · 활성 변경 · 되돌리기 · 지표 갱신(자동 반영) 을 정의 전/후와 규칙 증감으로 남긴다.
    bump=True 면 프로필의 판(rev)을 올린다(정의가 바뀐 경우). 활성 변경처럼 정의가 그대로면 bump=False."""
    try:
        with connect() as conn:
            row = conn.execute("SELECT COALESCE(MAX(rev),0) AS r FROM profile_history WHERE profile=?", (profile,)).fetchone()
            rev = int(row["r"] or 0) + (1 if bump else 0)
            cur = conn.execute("INSERT INTO profile_history(at, by, profile, action, rev, mode, before, after, added, removed, n_before, n_after, summary, ruleset, ip)"
                               " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (now(), by[:80], profile[:80], action[:40], rev, mode[:20],
                                json.dumps(before, ensure_ascii=False) if before else "", json.dumps(after, ensure_ascii=False) if after else "",
                                ",".join(added or []), ",".join(removed or []), int(n_before), int(n_after), summary[:300], ruleset[:40], ip[:64]))
            return int(cur.lastrowid)
    except Exception as exc:                        # noqa: BLE001
        logger.error("server.profile_history", "프로필 변경 이력 저장 실패", exc)
        return 0


def list_profile_history(profile: str = "", limit: int = 100) -> List[sqlite3.Row]:
    q, args = "SELECT * FROM profile_history", []
    if profile:
        q += " WHERE profile=?"
        args.append(profile)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    with connect() as conn:
        return list(conn.execute(q, args))


def profile_history_get(hid: int) -> Optional[sqlite3.Row]:
    with connect() as conn:
        return conn.execute("SELECT * FROM profile_history WHERE id=?", (int(hid),)).fetchone()


def profile_history_count(profile: str = "") -> int:
    with connect() as conn:
        if profile:
            return int(conn.execute("SELECT COUNT(*) AS n FROM profile_history WHERE profile=?", (profile,)).fetchone()["n"])
        return int(conn.execute("SELECT COUNT(*) AS n FROM profile_history").fetchone()["n"])


def audit_stats(days: int = 14) -> Dict[str, Any]:
    with connect() as conn:
        since = (_dt.datetime.now() - _dt.timedelta(days=days)).strftime("%Y-%m-%d")
        by_day = _fill_days(list(conn.execute("SELECT substr(at,1,10) d, COUNT(*) c FROM audit WHERE at>=? GROUP BY d ORDER BY d", (since,))), days)
        by_action = list(conn.execute("SELECT action, COUNT(*) c FROM audit WHERE at>=? GROUP BY action ORDER BY c DESC LIMIT 10", (since,)))
        logins = conn.execute("SELECT COUNT(*) c FROM audit WHERE action='로그인' AND at>=?", (since,)).fetchone()["c"]
        fails = conn.execute("SELECT COUNT(*) c FROM audit WHERE ok=0 AND at>=?", (since,)).fetchone()["c"]
    return {"by_day": by_day, "by_action": by_action, "logins": logins, "fails": fails}


# ------------------------------------------------------------------ clients
def list_clients(status: str = "", keyword: str = "") -> List[sqlite3.Row]:
    q = ("SELECT c.*, (SELECT COUNT(*) FROM client_scans cs WHERE cs.client_id=c.id) scan_count,"
         " (SELECT MAX(uploaded_at) FROM client_scans cs WHERE cs.client_id=c.id) last_upload FROM clients c WHERE 1=1")
    args: List[Any] = []
    if status:
        q += " AND status=?"
        args.append(status)
    if keyword:
        q += " AND (name LIKE ? OR host LIKE ? OR user_name LIKE ? OR dept LIKE ? OR client_uid LIKE ?)"
        k = f"%{keyword}%"
        args += [k, k, k, k, k]
    q += " ORDER BY COALESCE(last_seen, registered_at) DESC"
    with connect() as conn:
        return list(conn.execute(q, args))


def online_since() -> str:
    hb = int(get_setting("heartbeat_minutes") or 5) * 3
    return (_dt.datetime.now() - _dt.timedelta(minutes=hb)).strftime("%Y-%m-%d %H:%M:%S")


def client_summary() -> Dict[str, int]:
    """클라이언트 관리 콘솔 머리 숫자 — 전체 · 온라인 · 승인 대기 · 차단 · 지표 구버전."""
    with connect() as conn:
        c = lambda q, a=(): conn.execute(q, a).fetchone()["c"]        # noqa: E731
        return {"total": c("SELECT COUNT(*) c FROM clients"), "online": c("SELECT COUNT(*) c FROM clients WHERE status='승인' AND last_seen>=?", (online_since(),)),
                "pending": c("SELECT COUNT(*) c FROM clients WHERE status='대기'"), "blocked": c("SELECT COUNT(*) c FROM clients WHERE status='차단'"),
                "stale": c("SELECT COUNT(*) c FROM clients WHERE status='승인' AND rules_version<>?", (_current_rules_version(),))}


def online_clients(limit: int = 50) -> List[sqlite3.Row]:
    with connect() as conn:
        return list(conn.execute("SELECT * FROM clients WHERE status='승인' AND last_seen>=? ORDER BY last_seen DESC LIMIT ?", (online_since(), limit)))


def get_client(client_id: int) -> Optional[sqlite3.Row]:
    with connect() as conn:
        return conn.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()


def get_client_by_uid(uid: str) -> Optional[sqlite3.Row]:
    with connect() as conn:
        return conn.execute("SELECT * FROM clients WHERE client_uid=?", (uid,)).fetchone()


def client_scans(client_id: int, limit: int = 200) -> List[sqlite3.Row]:
    with connect() as conn:
        return list(conn.execute(
            "SELECT s.*, cs.user_name cs_user, cs.uploaded_at, cs.client_scan_no FROM scans s JOIN client_scans cs ON cs.scan_id=s.id"
            " WHERE cs.client_id=? ORDER BY s.id DESC LIMIT ?", (client_id, int(limit))))


def set_client_status(client_id: int, status: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE clients SET status=? WHERE id=?", (status, client_id))


def update_client_note(client_id: int, name: str, dept: str, note: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE clients SET name=?, dept=?, note=? WHERE id=?", (name[:80], dept[:80], note[:500], client_id))


def delete_client(client_id: int) -> None:
    with connect() as conn:
        ids = [r["scan_id"] for r in conn.execute("SELECT scan_id FROM client_scans WHERE client_id=?", (client_id,))]
        for sid in ids:
            conn.execute("DELETE FROM findings WHERE scan_id=?", (sid,))
            conn.execute("DELETE FROM scans WHERE id=?", (sid,))
        conn.execute("DELETE FROM client_scans WHERE client_id=?", (client_id,))
        conn.execute("DELETE FROM clients WHERE id=?", (client_id,))


# ------------------------------------------------------------------ scans (collected + server)
def list_all_scans(limit: int = 500, keyword: str = "", origin: str = "", client_id: int = 0, day: str = "") -> List[sqlite3.Row]:
    q = ("SELECT s.*, cs.client_id, cs.user_name cs_user, cs.uploaded_at, c.name client_name, c.host client_host"
         " FROM scans s LEFT JOIN client_scans cs ON cs.scan_id=s.id LEFT JOIN clients c ON c.id=cs.client_id WHERE 1=1")
    args: List[Any] = []
    if keyword:
        q += " AND (s.target_path LIKE ? OR s.scan_date LIKE ? OR c.name LIKE ? OR c.host LIKE ? OR cs.user_name LIKE ?)"
        k = f"%{keyword}%"
        args += [k, k, k, k, k]
    if origin == "client":
        q += " AND cs.client_id IS NOT NULL"
    elif origin == "server":
        q += " AND cs.client_id IS NULL"
    if client_id:
        q += " AND cs.client_id=?"
        args.append(int(client_id))
    if day:
        q += " AND s.scan_date LIKE ?"
        args.append(f"{day}%")
    q += " ORDER BY s.id DESC LIMIT ?"
    args.append(int(limit))
    with connect() as conn:
        return list(conn.execute(q, args))


def scan_origin(scan_id: int) -> Optional[sqlite3.Row]:
    with connect() as conn:
        return conn.execute("SELECT cs.*, c.name client_name, c.host client_host, c.dept client_dept FROM client_scans cs"
                            " JOIN clients c ON c.id=cs.client_id WHERE cs.scan_id=?", (scan_id,)).fetchone()


def import_client_scan(client: sqlite3.Row, payload: Dict[str, Any]) -> int:
    """클라이언트가 올린 점검 결과(JSON)를 서버 DB 에 넣는다. 공통 스키마(scans · findings)를 그대로 쓴다."""
    sc = payload.get("scan") or {}
    findings = payload.get("findings") or []
    meta = {"ruleset_id": sc.get("ruleset_id"), "ruleset_version": sc.get("ruleset_version"),
            "ruleset_updated": sc.get("ruleset_updated"), "profile": sc.get("profile") or "전체",
            "rule_total": sc.get("rule_total") or sc.get("rule_count") or 0}
    target = f"[{client['name'] or client['host'] or client['client_uid'][:8]}] {sc.get('target_path', '')}"[:500]
    scan_id = db.start_scan(target, meta, int(sc.get("rule_count") or 0))
    clean = []
    for f in findings[:200000]:
        if not isinstance(f, dict) or not f.get("rule_id") or not f.get("file_path"):
            continue
        clean.append({
            "rule_id": str(f.get("rule_id"))[:40], "rule_name": str(f.get("rule_name") or "")[:200],
            "category": str(f.get("category") or "")[:10], "category_name": str(f.get("category_name") or "")[:80],
            "severity": str(f.get("severity") or "정보")[:4], "confidence": str(f.get("confidence") or "검토")[:4],
            "cwe": str(f.get("cwe") or "")[:40], "owasp": str(f.get("owasp") or "")[:80],
            "guidelines": str(f.get("guidelines") or "")[:200], "language": str(f.get("language") or "")[:20],
            "file_path": str(f.get("file_path"))[:1000], "rel_path": str(f.get("rel_path") or "")[:1000],
            "line_no": int(f.get("line_no") or 0), "snippet": str(f.get("snippet") or "")[:2000],
            "description": str(f.get("description") or "")[:4000], "remediation": str(f.get("remediation") or "")[:4000],
        })
    db.save_findings(scan_id, clean)
    counts = {"높음": 0, "중간": 0, "낮음": 0, "정보": 0, "확정": 0, "검토": 0}
    for f in clean:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        counts["확정" if f["confidence"] == "확정" else "검토"] += 1
    stats = dict(counts)
    stats.update({"status": str(sc.get("status") or "완료")[:10], "files_scanned": int(sc.get("files_scanned") or 0),
                  "files_skipped": int(sc.get("files_skipped") or 0), "total_findings": len(clean),
                  "error_count": int(sc.get("error_count") or 0), "duration_sec": float(sc.get("duration_sec") or 0),
                  "report_path": None, "note": json.dumps({"origin": "client", "client_uid": client["client_uid"],
                                                            "client_note": (sc.get("note") or "")[:2000]}, ensure_ascii=False)})
    db.finish_scan(scan_id, stats)
    with connect() as conn:
        if sc.get("started_at"):
            conn.execute("UPDATE scans SET started_at=?, scan_date=?, finished_at=COALESCE(?, finished_at) WHERE id=?",
                         (str(sc["started_at"])[:19], str(sc["started_at"])[:10], (str(sc.get("finished_at") or "")[:19] or None), scan_id))
        conn.execute("INSERT INTO client_scans(scan_id, client_id, user_name, uploaded_at, client_scan_no) VALUES(?,?,?,?,?)",
                     (scan_id, client["id"], str(payload.get("user_name") or client["user_name"] or "")[:80], now(), int(sc.get("scan_id") or 0)))
        conn.execute("UPDATE clients SET last_seen=?, rules_version=COALESCE(?, rules_version) WHERE id=?",
                     (now(), sc.get("ruleset_version"), client["id"]))
    return scan_id


# ------------------------------------------------------------------ dashboard
def dashboard() -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    with connect() as conn:
        out["clients"] = conn.execute("SELECT COUNT(*) c FROM clients").fetchone()["c"]
        out["clients_approved"] = conn.execute("SELECT COUNT(*) c FROM clients WHERE status='승인'").fetchone()["c"]
        hb = int(get_setting("heartbeat_minutes") or 5) * 3
        since = (_dt.datetime.now() - _dt.timedelta(minutes=hb)).strftime("%Y-%m-%d %H:%M:%S")
        out["clients_online"] = conn.execute("SELECT COUNT(*) c FROM clients WHERE status='승인' AND last_seen>=?", (since,)).fetchone()["c"]
        out["scans_total"] = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
        out["scans_client"] = conn.execute("SELECT COUNT(*) c FROM client_scans").fetchone()["c"]
        d7 = (_dt.datetime.now() - _dt.timedelta(days=7)).strftime("%Y-%m-%d")
        out["scans_7d"] = conn.execute("SELECT COUNT(*) c FROM scans WHERE scan_date>=?", (d7,)).fetchone()["c"]
        row = conn.execute("SELECT COALESCE(SUM(cnt_high),0) h, COALESCE(SUM(cnt_medium),0) m, COALESCE(SUM(cnt_low),0) l,"
                           " COALESCE(SUM(cnt_info),0) i, COALESCE(SUM(cnt_confirmed),0) cf, COALESCE(SUM(cnt_review),0) rv FROM scans").fetchone()
        out.update(high=row["h"], medium=row["m"], low=row["l"], info=row["i"], confirmed=row["cf"], review=row["rv"])
        d30 = (_dt.datetime.now() - _dt.timedelta(days=29)).strftime("%Y-%m-%d")
        out["by_day"] = _fill_days(list(conn.execute("SELECT scan_date d, COUNT(*) c, COALESCE(SUM(cnt_high),0) h, COALESCE(SUM(cnt_confirmed),0) cf"
                                                     " FROM scans WHERE scan_date>=? GROUP BY scan_date ORDER BY scan_date", (d30,))), 30)
        out["top_rules"] = list(conn.execute("SELECT rule_id, rule_name, severity, COUNT(*) c FROM findings WHERE confidence='확정'"
                                             " GROUP BY rule_id, rule_name, severity ORDER BY c DESC LIMIT 10"))
        out["by_client"] = list(conn.execute(
            "SELECT c.id, c.name, c.host, c.user_name, c.dept, c.status, c.last_seen, c.app_version, c.rules_version,"
            " COUNT(cs.scan_id) n, COALESCE(SUM(s.cnt_high),0) h, COALESCE(SUM(s.cnt_confirmed),0) cf, MAX(cs.uploaded_at) last_upload"
            " FROM clients c LEFT JOIN client_scans cs ON cs.client_id=c.id LEFT JOIN scans s ON s.id=cs.scan_id"
            " GROUP BY c.id ORDER BY (last_upload IS NULL), last_upload DESC, c.id DESC LIMIT 12"))
        out["recent"] = list(conn.execute(
            "SELECT s.id, s.scan_date, s.started_at, s.target_path, s.status, s.total_findings, s.cnt_high, s.cnt_confirmed, s.ruleset_version,"
            " cs.user_name cs_user, c.name client_name, c.host client_host FROM scans s LEFT JOIN client_scans cs ON cs.scan_id=s.id"
            " LEFT JOIN clients c ON c.id=cs.client_id ORDER BY s.id DESC LIMIT 10"))
        out["errors"] = conn.execute("SELECT COUNT(*) c FROM scan_errors").fetchone()["c"]
        out["jobs_running"] = conn.execute("SELECT COUNT(*) c FROM jobs WHERE status IN ('대기','실행중')").fetchone()["c"]
        out["by_category"] = list(conn.execute("SELECT category, category_name, COUNT(*) c FROM findings GROUP BY category, category_name ORDER BY category"))
        out["stale_rules"] = list(conn.execute("SELECT id, name, host, rules_version FROM clients WHERE status='승인' AND rules_version<>? LIMIT 20",
                                               (_current_rules_version(),)))
    return out


def _current_rules_version() -> str:
    try:
        from app.rules import load_rules
        return str(load_rules().meta.get("ruleset_version") or "")
    except Exception as exc:                               # noqa: BLE001
        logger.quiet("server.store.L369", exc)
        return ""


# ------------------------------------------------------------------ jobs
def add_job(kind: str, title: str, args: Dict[str, Any], created_by: str) -> int:
    with connect() as conn:
        cur = conn.execute("INSERT INTO jobs(kind, title, status, args, created_by, created_at) VALUES(?,?,?,?,?,?)",
                           (kind, title[:200], "대기", json.dumps(args, ensure_ascii=False), created_by, now()))
        return int(cur.lastrowid)


def next_job() -> Optional[sqlite3.Row]:
    with connect() as conn:
        return conn.execute("SELECT * FROM jobs WHERE status='대기' ORDER BY id LIMIT 1").fetchone()


def update_job(job_id: int, status: Optional[str] = None, started_at: Optional[str] = None, finished_at: Optional[str] = None,
               log: Optional[str] = None, result: Optional[str] = None) -> None:
    """바꿀 값만 넘긴다(None 은 그대로). 고정 SQL + 바인딩."""
    with connect() as conn:
        conn.execute("UPDATE jobs SET status=COALESCE(?, status), started_at=COALESCE(?, started_at), finished_at=COALESCE(?, finished_at),"
                     " log=COALESCE(?, log), result=COALESCE(?, result) WHERE id=?", (status, started_at, finished_at, log, result, job_id))


def get_job(job_id: int) -> Optional[sqlite3.Row]:
    with connect() as conn:
        return conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()


def list_jobs(limit: int = 100, kind: str = "") -> List[sqlite3.Row]:
    with connect() as conn:
        if kind:
            return list(conn.execute("SELECT * FROM jobs WHERE kind=? ORDER BY id DESC LIMIT ?", (kind, int(limit))))
        return list(conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (int(limit),)))


def reset_stale_jobs() -> None:
    """서버가 재시작되면 '실행중' 으로 남은 작업은 실패 처리한다."""
    with connect() as conn:
        conn.execute("UPDATE jobs SET status='실패', finished_at=?, log=log||'\n[서버 재시작으로 중단됨]' WHERE status='실행중'", (now(),))


# ------------------------------------------------------------------ 오탐 관리 (v6.0)
def add_fp_mark(scan_id: int, finding, fp: str, scope: str, reason: str, by: str) -> int:
    with connect() as conn:
        cur = conn.execute("INSERT INTO fp_marks(scan_id, finding_id, rule_id, rule_name, rel_path, line_no, snippet, fp, scope, reason, by, at)"
                           " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                           (scan_id, int(finding["id"]), finding["rule_id"], finding["rule_name"], finding["rel_path"] or "", int(finding["line_no"] or 0),
                            (finding["snippet"] or "").strip()[:300], fp, scope, reason[:300], by[:40], now()))
        return int(cur.lastrowid)


def list_fp_marks(limit: int = 500):
    with connect() as conn:
        return list(conn.execute("SELECT * FROM fp_marks ORDER BY id DESC LIMIT ?", (int(limit),)))


def delete_fp_mark(mark_id: int):
    with connect() as conn:
        row = conn.execute("SELECT * FROM fp_marks WHERE id=?", (mark_id,)).fetchone()
        conn.execute("DELETE FROM fp_marks WHERE id=?", (mark_id,))
        return row


def fp_stats() -> Dict[str, Any]:
    """규칙별 발견 건수 대비 오탐 확정 건수 — 정밀도(1 - 오탐률) 를 본다."""
    with connect() as conn:
        total = list(conn.execute("SELECT rule_id, rule_name, severity, COUNT(*) c FROM findings GROUP BY rule_id, rule_name, severity"))
        marks = {r["rule_id"]: r["c"] for r in conn.execute("SELECT rule_id, COUNT(*) c FROM fp_marks GROUP BY rule_id")}
        n_marks = conn.execute("SELECT COUNT(*) c FROM fp_marks").fetchone()["c"]
        n_find = conn.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
        recent = list(conn.execute("SELECT * FROM fp_marks ORDER BY id DESC LIMIT 8"))
    rows = []
    for r in total:
        m = marks.get(r["rule_id"], 0)
        rows.append({"rule_id": r["rule_id"], "rule_name": r["rule_name"], "severity": r["severity"], "total": r["c"], "fp": m,
                     "rate": (100.0 * m / r["c"]) if r["c"] else 0.0})
    rows.sort(key=lambda x: (-x["rate"], -x["total"]))
    return {"rules": rows, "n_marks": n_marks, "n_findings": n_find, "recent": recent,
            "overall_rate": (100.0 * n_marks / n_find) if n_find else 0.0}
