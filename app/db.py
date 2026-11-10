# -*- coding: utf-8 -*-
"""점검 결과 및 이력을 로컬 PC 의 SQLite DB 에 저장/관리한다.

모든 질의는 파라미터 바인딩만 사용한다(도구 자체의 SQL 삽입 방지).
"""
from __future__ import annotations

import datetime as _dt
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from . import config, logger

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_date         TEXT NOT NULL,
    started_at        TEXT NOT NULL,
    finished_at       TEXT,
    target_path       TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT '진행중',
    ruleset_id        TEXT,
    ruleset_version   TEXT,
    ruleset_updated   TEXT,
    rule_count        INTEGER DEFAULT 0,
    files_scanned     INTEGER DEFAULT 0,
    files_skipped     INTEGER DEFAULT 0,
    total_findings    INTEGER DEFAULT 0,
    cnt_high          INTEGER DEFAULT 0,
    cnt_medium        INTEGER DEFAULT 0,
    cnt_low           INTEGER DEFAULT 0,
    cnt_info          INTEGER DEFAULT 0,
    cnt_confirmed     INTEGER DEFAULT 0,
    cnt_review        INTEGER DEFAULT 0,
    error_count       INTEGER DEFAULT 0,
    duration_sec      REAL DEFAULT 0,
    report_path       TEXT,
    note              TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id       TEXT NOT NULL,
    rule_name     TEXT NOT NULL,
    category      TEXT,
    category_name TEXT,
    severity      TEXT NOT NULL,
    confidence    TEXT DEFAULT '검토',
    cwe           TEXT,
    owasp         TEXT,
    guidelines    TEXT,
    language      TEXT,
    file_path     TEXT NOT NULL,
    rel_path      TEXT,
    line_no       INTEGER,
    snippet       TEXT,
    description   TEXT,
    remediation   TEXT
);
CREATE INDEX IF NOT EXISTS idx_find_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_find_sev  ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_find_scan_conf ON findings(scan_id, confidence);

CREATE TABLE IF NOT EXISTS scan_errors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER,
    occurred_at TEXT NOT NULL,
    level       TEXT NOT NULL,
    source      TEXT,
    message     TEXT
);
CREATE INDEX IF NOT EXISTS idx_err_scan ON scan_errors(scan_id);
"""


def connect() -> sqlite3.Connection:
    config.ensure_dirs()
    conn = sqlite3.connect(str(config.DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    try:
        with connect() as conn:
            conn.executescript(_SCHEMA)
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(findings)")}
            if "confidence" not in cols:              # v1.0 DB 호환
                conn.execute("ALTER TABLE findings ADD COLUMN confidence TEXT DEFAULT '검토'")
            scols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
            # ALTER TABLE 은 바인딩이 불가하므로 고정 리터럴 문장만 사용한다
            if "cnt_confirmed" not in scols:
                conn.execute("ALTER TABLE scans ADD COLUMN cnt_confirmed INTEGER DEFAULT 0")
            if "cnt_review" not in scols:
                conn.execute("ALTER TABLE scans ADD COLUMN cnt_review INTEGER DEFAULT 0")
            if "profile" not in scols:
                conn.execute("ALTER TABLE scans ADD COLUMN profile TEXT DEFAULT '전체'")
            if "rule_total" not in scols:
                conn.execute("ALTER TABLE scans ADD COLUMN rule_total INTEGER DEFAULT 0")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_find_scan_conf ON findings(scan_id, confidence)")
            # 결과 화면의 필터·그룹 조회 속도 (v2.1)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_find_scan_sev_cat ON findings(scan_id, severity, category)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_find_scan_path ON findings(scan_id, rel_path)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_find_scan_rule ON findings(scan_id, rule_id)")
    except Exception as exc:                      # noqa: BLE001
        logger.error("db.init_db", "DB 초기화 실패", exc)
        raise


def start_scan(target_path: str, meta: Dict[str, Any], rule_count: int) -> int:
    now = _dt.datetime.now()
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO scans (scan_date, started_at, target_path, status,"
            " ruleset_id, ruleset_version, ruleset_updated, rule_count, profile, rule_total)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (now.strftime("%Y-%m-%d"), now.strftime("%Y-%m-%d %H:%M:%S"),
             target_path, "진행중", meta.get("ruleset_id"), meta.get("ruleset_version"),
             meta.get("ruleset_updated"), rule_count, meta.get("profile", "전체"),
             int(meta.get("rule_total", rule_count) or rule_count)),
        )
        return int(cur.lastrowid)


def save_findings(scan_id: int, findings: Iterable[Dict[str, Any]]) -> None:
    rows = [(
        scan_id, f["rule_id"], f["rule_name"], f.get("category"), f.get("category_name"),
        f["severity"], f.get("confidence", "검토"), f.get("cwe"), f.get("owasp"), f.get("guidelines"), f.get("language"),
        f["file_path"], f.get("rel_path"), f.get("line_no"), f.get("snippet"),
        f.get("description"), f.get("remediation"),
    ) for f in findings]
    if not rows:
        return
    with connect() as conn:
        conn.executemany(
            "INSERT INTO findings (scan_id, rule_id, rule_name, category, category_name,"
            " severity, confidence, cwe, owasp, guidelines, language, file_path, rel_path, line_no,"
            " snippet, description, remediation) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )


def finish_scan(scan_id: int, stats: Dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute(
            "UPDATE scans SET finished_at=?, status=?, files_scanned=?, files_skipped=?,"
            " total_findings=?, cnt_high=?, cnt_medium=?, cnt_low=?, cnt_info=?,"
            " cnt_confirmed=?, cnt_review=?,"
            " error_count=?, duration_sec=?, report_path=?, note=? WHERE id=?",
            (_dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), stats.get("status", "완료"),
             stats.get("files_scanned", 0), stats.get("files_skipped", 0),
             stats.get("total_findings", 0), stats.get("높음", 0), stats.get("중간", 0),
             stats.get("낮음", 0), stats.get("정보", 0),
             stats.get("확정", 0), stats.get("검토", 0), stats.get("error_count", 0),
             stats.get("duration_sec", 0.0), stats.get("report_path"), stats.get("note"),
             scan_id),
        )


def log_error(scan_id: Optional[int], level: str, source: str, message: str) -> None:
    try:
        with connect() as conn:
            conn.execute(
                "INSERT INTO scan_errors (scan_id, occurred_at, level, source, message)"
                " VALUES (?,?,?,?,?)",
                (scan_id, _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                 level, source, message),
            )
    except Exception as exc:                      # noqa: BLE001
        logger.error("db.log_error", "오류 이력 저장 실패", exc)


def list_scans(limit: int = 500, keyword: str = "") -> List[sqlite3.Row]:
    sql = "SELECT * FROM scans"
    params: List[Any] = []
    if keyword:
        sql += " WHERE target_path LIKE ? OR scan_date LIKE ?"
        like = f"%{keyword}%"
        params += [like, like]
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    with connect() as conn:
        return list(conn.execute(sql, params))


def get_scan(scan_id: int) -> Optional[sqlite3.Row]:
    with connect() as conn:
        cur = conn.execute("SELECT * FROM scans WHERE id=?", (int(scan_id),))
        return cur.fetchone()


def get_findings(scan_id: int, severity: str = "", category: str = "",
                 keyword: str = "", confidence: str = "", folder: str = "") -> List[sqlite3.Row]:
    sql = "SELECT * FROM findings WHERE scan_id=?"
    params: List[Any] = [int(scan_id)]
    if folder:
        if folder == "(루트)":
            sql += " AND rel_path NOT LIKE '%/%' AND rel_path NOT LIKE '%\\%'"
        else:
            sql += " AND (rel_path LIKE ? OR rel_path LIKE ?)"
            params += [folder + "/%", folder + "\\%"]
    if severity:
        sql += " AND severity=?"
        params.append(severity)
    if confidence:
        sql += " AND confidence=?"
        params.append(confidence)
    if category:
        sql += " AND category=?"
        params.append(category)
    if keyword:
        sql += " AND (rule_name LIKE ? OR rel_path LIKE ? OR snippet LIKE ?)"
        like = f"%{keyword}%"
        params += [like, like, like]
    sql += (" ORDER BY CASE severity WHEN '높음' THEN 0 WHEN '중간' THEN 1"
            " WHEN '낮음' THEN 2 ELSE 3 END, rel_path, line_no")
    with connect() as conn:
        return list(conn.execute(sql, params))


def get_folders(scan_id: int) -> List[str]:
    """결과 그리드의 폴더 필터용. rel_path 의 첫 폴더 목록(정렬)."""
    with connect() as conn:
        rows = conn.execute("SELECT DISTINCT rel_path FROM findings WHERE scan_id=?", (int(scan_id),))
        tops = set()
        for r in rows:
            p = (r["rel_path"] or "").replace("\\", "/")
            tops.add(p.split("/", 1)[0] if "/" in p else "(루트)")
        return sorted(tops)


def get_errors(scan_id: Optional[int] = None, limit: int = 500) -> List[sqlite3.Row]:
    with connect() as conn:
        if scan_id is None:
            return list(conn.execute(
                "SELECT * FROM scan_errors ORDER BY id DESC LIMIT ?", (int(limit),)))
        return list(conn.execute(
            "SELECT * FROM scan_errors WHERE scan_id=? ORDER BY id DESC LIMIT ?",
            (int(scan_id), int(limit))))


def delete_scan(scan_id: int) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM findings WHERE scan_id=?", (int(scan_id),))
        conn.execute("DELETE FROM scan_errors WHERE scan_id=?", (int(scan_id),))
        conn.execute("DELETE FROM scans WHERE id=?", (int(scan_id),))


def dashboard_stats() -> Dict[str, Any]:
    """대시보드용 요약 통계."""
    out: Dict[str, Any] = {
        "total_scans": 0, "last_scan": None, "sum_high": 0, "sum_medium": 0,
        "sum_low": 0, "sum_info": 0, "sum_confirmed": 0, "sum_review": 0,
        "trend": [], "top_rules": [], "error_count": 0,
    }
    try:
        with connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) c, COALESCE(SUM(cnt_high),0) h, COALESCE(SUM(cnt_medium),0) m,"
                " COALESCE(SUM(cnt_low),0) l, COALESCE(SUM(cnt_info),0) i,"
                " COALESCE(SUM(cnt_confirmed),0) cf, COALESCE(SUM(cnt_review),0) rv FROM scans").fetchone()
            out.update(total_scans=row["c"], sum_high=row["h"], sum_medium=row["m"],
                       sum_low=row["l"], sum_info=row["i"], sum_confirmed=row["cf"], sum_review=row["rv"])
            out["last_scan"] = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            out["trend"] = list(conn.execute(
                "SELECT id, scan_date, started_at, total_findings, cnt_high, cnt_medium,"
                " cnt_confirmed, cnt_review"
                " FROM scans WHERE status='완료' ORDER BY id DESC LIMIT 12"))[::-1]
            out["top_rules"] = list(conn.execute(
                "SELECT rule_id, rule_name, severity, COUNT(*) c FROM findings"
                " GROUP BY rule_id, rule_name, severity ORDER BY c DESC LIMIT 10"))
            out["error_count"] = conn.execute(
                "SELECT COUNT(*) c FROM scan_errors").fetchone()["c"]
    except Exception as exc:                      # noqa: BLE001
        logger.error("db.dashboard_stats", "통계 조회 실패", exc)
    return out
