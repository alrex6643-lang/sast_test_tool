# -*- coding: utf-8 -*-
"""오탐 확정 목록(suppressions) — 사람이 '오탐' 으로 확정한 발견을 다음 점검부터 걸러 낸다 (v6.0 · 오탐 0% 로 가는 장치).

  파일 : rules/fp/suppressions.json  (지표 패키지에 포함되어 서버 → 클라이언트로 함께 배포된다)
  항목 : {"fp": 지문, "rule_id", "rel_path", "line_no", "snippet", "reason", "by", "at", "scope"}
         scope = "snippet" : 같은 규칙 + 같은 코드 줄(공백 정규화)이면 어느 파일이든 오탐 (기본)
                 "file"    : 같은 규칙 + 같은 파일(상대 경로)이면 오탐 (파일 단위 예외 — 자동 생성 코드 등)
                 "rule"    : 이 규칙 전체를 이 프로젝트에서 끔 (관리자만)
  지문 : sha256(rule_id | 공백을 하나로 줄인 코드 줄) 앞 40자 — 줄 번호가 바뀌어도 같은 코드는 같은 지문

원칙 : 오탐은 '사람이 확인해 표시' 한 것만 걸러 낸다(자동 추정 없음). 걸러 낸 건수는 결과에 fp_suppressed 로 남기고
       보고서 머리말에 표시한다. 누가 · 언제 · 왜 오탐으로 봤는지가 항목마다 남아 감사에 쓸 수 있다.
"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import config, logger

SUBDIR = "fp"
FILE = "suppressions.json"
_WS_RX = re.compile(r"\s+")
_cache: Dict[str, Tuple[float, List[Dict]]] = {}


def path(rules_dir: Optional[Path] = None) -> Path:
    return Path(rules_dir or config.RULES_DIR) / SUBDIR / FILE


def fingerprint(rule_id: str, snippet: str) -> str:
    norm = _WS_RX.sub(" ", (snippet or "").strip())
    return hashlib.sha256(f"{rule_id}|{norm}".encode("utf-8")).hexdigest()[:40]


def load(rules_dir: Optional[Path] = None, force: bool = False) -> List[Dict]:
    p = path(rules_dir)
    try:
        mtime = p.stat().st_mtime
    except FileNotFoundError:
        return []
    key = str(p)
    if not force and key in _cache and _cache[key][0] == mtime:
        return _cache[key][1]
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        items = raw.get("items", []) if isinstance(raw, dict) else raw
        items = [x for x in items if isinstance(x, dict) and x.get("rule_id")]
    except Exception as exc:                        # noqa: BLE001
        logger.error("suppress.load", "오탐 확정 목록 읽기 실패", exc)
        items = []
    _cache[key] = (mtime, items)
    return items


def save(items: List[Dict], rules_dir: Optional[Path] = None) -> Path:
    p = path(rules_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"name": "오탐 확정 목록", "updated": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                             "count": len(items), "items": items}, ensure_ascii=False, indent=1), encoding="utf-8")
    _cache.pop(str(p), None)
    return p


def add(rule_id: str, snippet: str, rel_path: str, line_no: int, reason: str, by: str, scope: str = "snippet",
        rules_dir: Optional[Path] = None) -> Dict:
    items = load(rules_dir, force=True)
    fp = fingerprint(rule_id, snippet)
    scope = scope if scope in ("snippet", "file", "rule") else "snippet"
    for it in items:
        if it.get("scope", "snippet") == scope and it.get("rule_id") == rule_id and (
                (scope == "snippet" and it.get("fp") == fp) or (scope == "file" and it.get("rel_path") == rel_path) or scope == "rule"):
            return it
    entry = {"fp": fp, "rule_id": rule_id, "rel_path": (rel_path or "")[:500], "line_no": int(line_no or 0),
             "snippet": (snippet or "").strip()[:300], "reason": (reason or "")[:300], "by": (by or "")[:40],
             "at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "scope": scope}
    items.append(entry)
    save(items, rules_dir)
    return entry


def remove(fp: str, scope: str, rule_id: str, rules_dir: Optional[Path] = None) -> bool:
    items = load(rules_dir, force=True)
    n = len(items)
    items = [it for it in items if not (it.get("fp") == fp and it.get("scope", "snippet") == scope and it.get("rule_id") == rule_id)]
    if len(items) != n:
        save(items, rules_dir)
        return True
    return False


def apply(findings: List[Dict], rules_dir: Optional[Path] = None) -> Tuple[List[Dict], int]:
    """오탐 확정 목록에 걸리는 발견을 뺀다. (남은 목록, 걸러 낸 건수)"""
    items = load(rules_dir)
    if not items or not findings:
        return findings, 0
    by_fp = {it["fp"] for it in items if it.get("scope", "snippet") == "snippet" and it.get("fp")}
    by_file = {(it["rule_id"], it.get("rel_path", "")) for it in items if it.get("scope") == "file"}
    file_globs = [(it["rule_id"], it.get("rel_path", "")) for it in items if it.get("scope") == "file" and any(c in it.get("rel_path", "") for c in "*?[")]
    by_rule = {it["rule_id"] for it in items if it.get("scope") == "rule"}
    kept: List[Dict] = []
    n = 0
    for f in findings:
        rid = f.get("rule_id", "")
        rel = (f.get("rel_path") or "").replace("\\", "/")
        if rid in by_rule or (rid, rel) in by_file or fingerprint(rid, f.get("snippet", "")) in by_fp or \
                any(rid == r and fnmatch.fnmatch(rel, g) for r, g in file_globs):
            n += 1
            continue
        kept.append(f)
    return kept, n


def stats(rules_dir: Optional[Path] = None) -> Dict[str, int]:
    items = load(rules_dir)
    out: Dict[str, int] = {}
    for it in items:
        out[it["rule_id"]] = out.get(it["rule_id"], 0) + 1
    return out
