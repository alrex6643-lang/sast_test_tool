# -*- coding: utf-8 -*-
"""점검 지표 선택(프로필) - 어떤 규칙을 적용해 점검할지 고른다 (v2.1 · v6.7 그룹형 추가).

정합성 원칙
  - 프로필은 '적용할 규칙 id 집합'으로만 표현된다. 화면·CLI·병렬 워커·리포트·DB 가 모두 같은 집합을 쓴다.
  - 내장 프로필은 조건(전체/확정만/위험도/지침)으로 정의되어 지표가 갱신되어 규칙이 늘어도 자동으로 따라간다.
  - 사용자 프로필(목록형 · 기존 방식 = 기본) 은 id 목록으로 저장된다. 지표에서 사라진 id 는 무시하고,
    새로 추가된 규칙은 포함되지 않는다(명시적 선택).
  - 사용자 프로필(그룹형 · v6.7) 은 '적용 가이드(근거 지침) · 영역 · 위험도 · 신뢰도' 의 켬/끔 과 규칙별 예외(항상 적용/제외)로
    저장된다. 지침 갱신으로 규칙이 늘면 그룹 설정에 따라 자동으로 따라가고, 그 변화는 변경 이력에 '지표 갱신' 으로 남는다.
  - 가이드형(v6.8) 은 지침 하나의 항목(행안부 49개 보안약점 번호 · OWASP A01~A10 · 그 밖은 영역) 단위로, 스패로우형(v6.8) 은
    스패로우 체커 단위로 골라 '그 지침(도구) 항목에 대응하는 규칙만' 으로 점검한다(app/rulemap.py 대응표). 정밀 옵션(확정만 · 정보 제외).
  - 자체검증·품질게이트는 항상 전체 지표로 돈다(선택과 무관하게 지표 자체가 건전해야 하므로).
  - 부분 집합 점검 결과는 전체 점검 결과를 그 id 로 거른 것과 같다(품질게이트 '선택 정합성' 항목이 확인).
    단, supersedes(규칙 가족) 관계는 선택된 규칙끼리만 적용된다.

저장 : data/지표선택.json
  {"active": 이름,
   "custom": {이름: {"ids": [...], "desc": ...}                                   ← 목록형(기존)
              이름: {"mode": "group", "desc": ..., "guidelines": [...], "categories": [...],
                     "severities": [...], "confidences": [...], "include": [...], "exclude": [...]}},  ← 그룹형
   "snapshot": {이름: {"ver": 지표버전, "ids": [...]}}}                           ← 지표 갱신 자동 반영 감지용
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Set, Tuple

from . import config, logger
from .rules import RuleSet

STORE = "지표선택.json"
ALL = "전체"
MODE_LIST = "list"          # 기존 방식(기본) : 규칙 목록에서 직접 체크
MODE_GROUP = "group"        # v6.7 : 적용 가이드별 · 적용 그룹별 켬/끔 + 규칙별 예외
MODE_GUIDE = "guide"        # v6.8 : 지침 하나의 '항목' 단위(행안부 49개 보안약점 · OWASP A01~A10 · 그 밖은 영역) 로만 점검
MODE_SPARROW = "sparrow"    # v6.8 : 스패로우(Sparrow SAST) 체커 단위 — 보고서(PDF·CSV·XLSX)에서 체커 자동 선택
MODES = (MODE_LIST, MODE_GROUP, MODE_GUIDE, MODE_SPARROW)
CONFIDENCES = ["확정", "검토"]
AXES = (("guidelines", "적용 가이드(근거 지침)"), ("categories", "영역"), ("severities", "위험도"), ("confidences", "신뢰도"))

BUILTIN: Dict[str, Dict] = {
    ALL:            {"kind": "all", "desc": "표준지표의 모든 규칙"},
    "확정만":        {"kind": "confidence", "values": ["확정"], "desc": "패턴이 결정적인 규칙만 (오탐 최소)"},
    "높음·중간":     {"kind": "severity", "values": ["높음", "중간"], "desc": "위험도 높음·중간 규칙만"},
    "높음만":        {"kind": "severity", "values": ["높음"], "desc": "위험도 높음 규칙만 (긴급 점검)"},
    "KISA 개발보안":  {"kind": "guideline", "values": ["MOIS-KISA-SDS"], "desc": "소프트웨어 개발보안 가이드 근거 규칙만"},
    "OWASP Top 10":  {"kind": "guideline", "values": ["OWASP-T10"], "desc": "OWASP Top 10 근거 규칙만"},
    "행안부 49 정밀":  {"kind": "guide", "guide": "MOIS-KISA-SDS", "strict": True, "no_info": True,
                      "desc": "행안부·KISA 49개 보안약점 항목에 대응하는 확정 규칙만 (정보 등급 제외 · 오탐 최소)"},
    "스패로우 대응":   {"kind": "sparrow", "strict": True, "no_info": True,
                      "desc": "스패로우(Sparrow SAST) 체커와 같은 결함을 찾는 확정 규칙만 (정합성 검증 전 사전 점검용)"},
}


def _path():
    config.ensure_dirs()
    return config.DATA_DIR / STORE


_CACHE: Dict[str, Any] = {}      # v6.9: 같은 파일(수정 시각 동일)은 다시 읽지 않는다 — 프로필 화면이 수십 번 부르므로


def load_state() -> Dict:
    try:
        path = _path()
        try:
            mtime = path.stat().st_mtime_ns
        except FileNotFoundError:
            mtime = None
        if mtime is not None and _CACHE.get("path") == str(path) and _CACHE.get("mtime") == mtime:
            return json.loads(_CACHE["raw"])
        raw = path.read_text(encoding="utf-8")
        d = json.loads(raw)
        if not isinstance(d, dict):
            raise ValueError("형식 오류")
        _CACHE.update({"path": str(path), "mtime": mtime, "raw": raw})
        d.setdefault("active", ALL)
        d.setdefault("custom", {})
        d.setdefault("snapshot", {})
        d.setdefault("guides_off", [])
        return d
    except FileNotFoundError:
        return {"active": ALL, "custom": {}, "snapshot": {}, "guides_off": []}
    except Exception as exc:                        # noqa: BLE001
        logger.error("profiles.load_state", "지표 선택 정보 읽기 실패 - 전체 적용", exc)
        return {"active": ALL, "custom": {}, "snapshot": {}, "guides_off": []}


def save_state(d: Dict) -> None:
    try:
        _CACHE.clear()
        _path().write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as exc:                        # noqa: BLE001
        logger.error("profiles.save_state", "지표 선택 정보 저장 실패", exc)


def names() -> List[str]:
    return list(BUILTIN) + sorted(load_state()["custom"])


def active_name() -> str:
    """대표 활성 프로필(호환용) — v6.9 부터는 켠(ON) 프로필 여러 개의 합집합이 적용되며, 이 이름은 그 중 첫 번째."""
    n = load_state()["active"]
    return n if n in names() else ALL


def active_set(state: Optional[Dict] = None) -> List[str]:
    """켠(ON) 프로필 목록(v6.9). 저장된 것이 없으면 [대표 활성 프로필]. 존재하지 않는 이름은 버린다. 비면 [전체]."""
    d = state or load_state()
    valid = list(BUILTIN) + list(d.get("custom", {}))
    on = d.get("active_set")
    if on is None:
        on = [d.get("active", ALL)]
    on = [n for n in on if n in valid]
    return on or [ALL]


def set_active(name: str) -> None:
    """(호환) 이 프로필 하나만 켠다."""
    d = load_state()
    n = name if name in list(BUILTIN) + list(d["custom"]) else ALL
    d["active"] = n
    d["active_set"] = [n]
    save_state(d)
    logger.info("profiles", f"적용 프로필 변경: {n}")


def set_profile_on(name: str, on: bool) -> List[str]:
    """프로필 켬/끔(v6.9) — 켠 프로필들의 규칙이 합쳐져 적용된다. 마지막 하나는 끌 수 없다(규칙 0개 방지)."""
    d = load_state()
    valid = list(BUILTIN) + list(d["custom"])
    if name not in valid:
        raise ValueError("프로필이 없습니다")
    cur = active_set(d)
    if on and name not in cur:
        cur.append(name)
    if not on:
        if cur == [name]:
            raise ValueError("마지막 켜진 프로필은 끌 수 없습니다 — 다른 프로필을 먼저 켜 주세요.")
        cur = [n for n in cur if n != name]
    d["active_set"] = cur
    d["active"] = cur[0]
    save_state(d)
    logger.info("profiles", f"프로필 {'켬' if on else '끔'}: {name} → 적용 중 {cur}")
    return cur


def active_label(on: Optional[List[str]] = None) -> str:
    on = on if on is not None else active_set()
    return " + ".join(on)


def resolve_active_ids(rs: RuleSet, on: Optional[List[str]] = None) -> Set[str]:
    """켠 프로필들의 규칙 합집합(가이드 제외 반영 전)."""
    ids: Set[str] = set()
    for n in (on if on is not None else active_set()):
        ids |= resolve_ids(n, rs)
    return ids


def describe(name: str) -> str:
    if name in BUILTIN:
        return BUILTIN[name]["desc"]
    return load_state()["custom"].get(name, {}).get("desc", "사용자 지정")


def mode_of(name: str, state: Optional[Dict] = None) -> str:
    """builtin | list | group"""
    if name in BUILTIN:
        return "builtin"
    spec = (state or load_state())["custom"].get(name, {})
    m = spec.get("mode")
    return m if m in MODES else MODE_LIST


def mode_label(mode: str) -> str:
    return {"builtin": "내장", MODE_LIST: "목록형(기본)", MODE_GROUP: "그룹형(가이드·그룹별)", MODE_GUIDE: "가이드형(지침 항목)", MODE_SPARROW: "스패로우형(체커)"}.get(mode, mode)


def spec_of(name: str, state: Optional[Dict] = None) -> Dict[str, Any]:
    """저장된 사용자 프로필 정의(복사본). 내장이면 조건 정의."""
    if name in BUILTIN:
        return dict(BUILTIN[name])
    return json.loads(json.dumps((state or load_state())["custom"].get(name, {})))


# ------------------------------------------------------------------ 축(그룹) 정보
def axis_options(rs: RuleSet) -> Dict[str, List[Tuple[str, str, int]]]:
    """축별 선택지 [(코드, 이름, 규칙 수)] — 화면의 켬/끔 체크 목록."""
    out: Dict[str, List[Tuple[str, str, int]]] = {}
    gl = [(g.get("code", ""), g.get("name", ""), sum(1 for r in rs.rules if g.get("code") in r.guidelines)) for g in rs.guidelines]
    extra = sorted({g for r in rs.rules for g in r.guidelines} - {c for c, _, _ in gl})
    gl += [(g, g, sum(1 for r in rs.rules if g in r.guidelines)) for g in extra]
    out["guidelines"] = [x for x in gl if x[0]]
    out["categories"] = [(c, n, sum(1 for r in rs.rules if r.category == c)) for c, n in rs.categories.items()]
    out["severities"] = [(s, s, sum(1 for r in rs.rules if r.severity == s)) for s in config.SEVERITY_ORDER]
    out["confidences"] = [(c, c, sum(1 for r in rs.rules if r.confidence == c)) for c in CONFIDENCES]
    return out


def full_group_spec(rs: RuleSet, desc: str = "") -> Dict[str, Any]:
    """모든 축을 켠 그룹형 정의(새 프로필의 시작점)."""
    ax = axis_options(rs)
    return {"mode": MODE_GROUP, "desc": desc, "guidelines": [c for c, _, _ in ax["guidelines"]], "categories": [c for c, _, _ in ax["categories"]],
            "severities": [c for c, _, _ in ax["severities"]], "confidences": [c for c, _, _ in ax["confidences"]], "include": [], "exclude": []}


def rule_in_groups(r, spec: Dict[str, Any]) -> bool:
    """그룹 설정만으로 규칙이 포함되는가(예외 적용 전)."""
    gl = set(spec.get("guidelines", []))
    if r.guidelines and not any(g in gl for g in r.guidelines):
        return False
    if r.category not in set(spec.get("categories", [])):
        return False
    if r.severity not in set(spec.get("severities", [])):
        return False
    if r.confidence not in set(spec.get("confidences", [])):
        return False
    return True


def resolve_group(spec: Dict[str, Any], rs: RuleSet) -> Set[str]:
    inc, exc = set(spec.get("include", [])), set(spec.get("exclude", []))
    out = set()
    for r in rs.rules:
        if r.id in exc:
            continue
        if r.id in inc or rule_in_groups(r, spec):
            out.add(r.id)
    return out


def resolve_guide(spec: Dict[str, Any], rs: RuleSet) -> Set[str]:
    """가이드형 — 지침 항목(keys) 에 대응하는 규칙 ∪ 뒤 정밀 옵션."""
    from . import rulemap
    code = spec.get("guide", "")
    keys = spec.get("items")
    if keys is None:                                   # 항목 미지정 = 전체 항목
        keys = [k for k, _n, _i, _t in rulemap.guide_items(code, rs)]
    ids = rulemap.guide_rules_of(code, keys, rs)
    return set(rulemap.apply_precision(ids, rs, bool(spec.get("strict")), bool(spec.get("no_info"))))


def resolve_sparrow(spec: Dict[str, Any], rs: RuleSet) -> Set[str]:
    """스패로우형 — 체커(checkers) 와 같은 결함을 찾는 규칙 ∪ 뒤 정밀 옵션."""
    from . import rulemap
    names = spec.get("checkers")
    if names is None:
        names = [n for n, _no, _i, _c in rulemap.sparrow_checkers(rs)]
    ids = rulemap.sparrow_rules_of(names, rs)
    return set(rulemap.apply_precision(ids, rs, bool(spec.get("strict")), bool(spec.get("no_info"))))


def resolve_ids(name: str, rs: RuleSet) -> Set[str]:
    """프로필 이름 → 적용할 규칙 id 집합 (지표 rs 기준)."""
    spec = BUILTIN.get(name)
    if spec is None:
        cs = load_state()["custom"].get(name, {})
        if cs.get("mode") == MODE_GROUP:
            return resolve_group(cs, rs)
        if cs.get("mode") == MODE_GUIDE:
            return resolve_guide(cs, rs)
        if cs.get("mode") == MODE_SPARROW:
            return resolve_sparrow(cs, rs)
        ids = set(cs.get("ids", []))
        return {r.id for r in rs.rules if r.id in ids}
    kind = spec["kind"]
    if kind == "guide":
        return resolve_guide(spec, rs)
    if kind == "sparrow":
        return resolve_sparrow(spec, rs)
    if kind == "all":
        return {r.id for r in rs.rules}
    if kind == "confidence":
        return {r.id for r in rs.rules if r.confidence in spec["values"]}
    if kind == "severity":
        return {r.id for r in rs.rules if r.severity in spec["values"]}
    if kind == "guideline":
        return {r.id for r in rs.rules if any(g in spec["values"] for g in r.guidelines)}
    return {r.id for r in rs.rules}


def _check_name(name: str) -> str:
    name = name.strip()
    if not name or name in BUILTIN:
        raise ValueError("내장 프로필 이름은 쓸 수 없습니다.")
    return name


def save_custom(name: str, ids, desc: str = "") -> None:
    """목록형(기존 방식) 저장."""
    name = _check_name(name)
    d = load_state()
    d["custom"][name] = {"ids": sorted(set(ids)), "desc": desc or f"사용자 지정 ({len(set(ids))}개)"}
    save_state(d)
    logger.info("profiles", f"사용자 프로필 저장(목록형): {name} ({len(set(ids))}개)")


def save_custom_group(name: str, spec: Dict[str, Any], rs: RuleSet, desc: str = "") -> None:
    """그룹형(v6.7) 저장 — 축 값과 예외 id 는 현재 지표에 있는 것만 남긴다."""
    name = _check_name(name)
    ax = axis_options(rs)
    valid_ids = {r.id for r in rs.rules}
    clean: Dict[str, Any] = {"mode": MODE_GROUP, "desc": desc or "가이드·그룹별 설정"}
    for key, _ in AXES:
        order = [c for c, _, _ in ax[key]]
        clean[key] = [c for c in order if c in {str(v) for v in spec.get(key, [])}]
    clean["include"] = sorted({i for i in spec.get("include", []) if i in valid_ids})
    clean["exclude"] = sorted({i for i in spec.get("exclude", []) if i in valid_ids and i not in clean["include"]})
    d = load_state()
    d["custom"][name] = clean
    save_state(d)
    logger.info("profiles", f"사용자 프로필 저장(그룹형): {name} ({len(resolve_group(clean, rs))}개)")


def save_custom_guide(name: str, guide: str, items, rs: RuleSet, strict: bool = True, no_info: bool = True, desc: str = "") -> None:
    """가이드형(v6.8) 저장 — 항목 키는 그 지침의 항목에 있는 것만."""
    from . import rulemap
    name = _check_name(name)
    if guide not in {g.get("code") for g in rs.guidelines} | {g for r in rs.rules for g in r.guidelines}:
        raise ValueError("알 수 없는 지침 코드")
    allowed = [k for k, _n, _i, _t in rulemap.guide_items(guide, rs)]
    keys = [k for k in allowed if k in set(items)]
    d = load_state()
    d["custom"][name] = {"mode": MODE_GUIDE, "guide": guide, "items": keys, "strict": bool(strict), "no_info": bool(no_info),
                         "desc": desc or f"{guide} 항목 {len(keys)}/{len(allowed)}"}
    save_state(d)
    logger.info("profiles", f"사용자 프로필 저장(가이드형): {name} ({guide} 항목 {len(keys)})")


def save_custom_sparrow(name: str, checkers, rs: RuleSet, strict: bool = True, no_info: bool = True, desc: str = "", source: str = "") -> None:
    """스패로우형(v6.8) 저장 — 체커명은 대응표의 이름으로 맞추고, 표에 없는 이름도 남긴다(대응 규칙 없음 표시)."""
    from . import rulemap
    name = _check_name(name)
    names: List[str] = []
    for c in checkers:
        k = rulemap.sparrow_checker_name(c) or str(c).strip()[:80]
        if k and k not in names:
            names.append(k)
    d = load_state()
    d["custom"][name] = {"mode": MODE_SPARROW, "checkers": names, "strict": bool(strict), "no_info": bool(no_info),
                         "source": source[:120], "desc": desc or f"스패로우 체커 {len(names)}개" + (f" ({source[:40]})" if source else "")}
    save_state(d)
    logger.info("profiles", f"사용자 프로필 저장(스패로우형): {name} (체커 {len(names)})")


def restore_custom(name: str, spec: Optional[Dict[str, Any]]) -> None:
    """변경 이력 되돌리기 — 저장돼 있던 정의를 그대로 복원(None 이면 삭제)."""
    name = _check_name(name)
    d = load_state()
    if spec:
        d["custom"][name] = json.loads(json.dumps(spec))
    elif name in d["custom"]:
        del d["custom"][name]
        if d["active"] == name:
            d["active"] = ALL
    save_state(d)


def delete_custom(name: str) -> None:
    d = load_state()
    if name in d["custom"]:
        del d["custom"][name]
        if d["active"] == name:
            d["active"] = ALL
        d.get("snapshot", {}).pop(name, None)
        save_state(d)


def diff_ids(before: Set[str], after: Set[str]) -> Tuple[List[str], List[str]]:
    """(추가된 id, 빠진 id)"""
    return sorted(after - before), sorted(before - after)


def diff_summary(added: List[str], removed: List[str]) -> str:
    parts = []
    if added:
        parts.append(f"+{len(added)}")
    if removed:
        parts.append(f"-{len(removed)}")
    return " ".join(parts) if parts else "규칙 변화 없음"


def detect_ruleset_changes(rs: RuleSet) -> List[Dict[str, Any]]:
    """지표(지침 갱신)가 바뀌어 프로필의 유효 규칙이 달라졌는지 본다 — 달라진 프로필 목록을 돌려주고 스냅샷을 갱신.
    첫 호출(스냅샷 없음)은 기준만 잡고 변화로 치지 않는다."""
    d = load_state()
    snap = d.setdefault("snapshot", {})
    ver = str(rs.meta.get("ruleset_version", ""))
    changed: List[Dict[str, Any]] = []
    dirty = False
    for name in list(BUILTIN) + sorted(d["custom"]):
        ids = resolve_ids(name, rs)
        prev = snap.get(name)
        if prev is None:
            snap[name] = {"ver": ver, "ids": sorted(ids)}
            dirty = True
            continue
        if set(prev.get("ids", [])) != ids or prev.get("ver") != ver:
            added, removed = diff_ids(set(prev.get("ids", [])), ids)
            if added or removed:
                changed.append({"profile": name, "ver_before": prev.get("ver", ""), "ver_after": ver, "added": added, "removed": removed,
                                "before": len(prev.get("ids", [])), "after": len(ids)})
            snap[name] = {"ver": ver, "ids": sorted(ids)}
            dirty = True
    for name in [n for n in snap if n not in BUILTIN and n not in d["custom"]]:
        del snap[name]
        dirty = True
    if dirty:
        save_state(d)
    return changed


# ------------------------------------------------------------------ 가이드(근거 지침) 적용/제외 · v6.8
def guides_off() -> List[str]:
    """룰셋에서 뺀 가이드 코드 목록(기본: 없음 = 모든 가이드 적용)."""
    return [str(x) for x in load_state().get("guides_off", [])]


def set_guide(code: str, on: bool) -> List[str]:
    d = load_state()
    off = [str(x) for x in d.get("guides_off", [])]
    if on:
        off = [x for x in off if x != code]
    elif code not in off:
        off.append(code)
    d["guides_off"] = off
    save_state(d)
    logger.info("profiles", f"가이드 {'적용' if on else '제외'}: {code} (제외 목록 {off})")
    return off


def apply_guide_filter(ids: Set[str], rs: RuleSet, off: Optional[List[str]] = None) -> Set[str]:
    """제외한 가이드만을 근거로 하는 규칙을 뺀다. 근거 지침 중 하나라도 적용 중이면 남긴다(근거 없는 규칙도 남긴다)."""
    off_set = set(off if off is not None else guides_off())
    if not off_set:
        return set(ids)
    return {r.id for r in rs.rules if r.id in ids and (not r.guidelines or any(g not in off_set for g in r.guidelines))}


def apply(rs: RuleSet, name: Optional[str] = None) -> RuleSet:
    """지정 프로필(점검 때 고른 것) 또는 켠(ON) 프로필들의 합집합을 적용한 유효 지표 (v6.8: 제외한 가이드의 규칙도 뺀다).
    전체면 원본을 그대로 돌려준다."""
    off = guides_off()
    if name:
        ids = resolve_ids(name, rs)
    else:
        on = active_set()
        name = active_label(on)
        ids = resolve_active_ids(rs, on)
    ids = apply_guide_filter(ids, rs, off)
    total = rs.rule_count
    if name == ALL and not off or len(ids) == total:
        out = rs
        if name != ALL:                       # 조건 프로필이 우연히 전체와 같아도 이름은 남긴다
            out = rs.subset(ids)
    else:
        out = rs.subset(ids)
    out.meta = dict(out.meta)
    out.meta["profile"] = name
    out.meta["rule_total"] = total
    out.meta["guides_off"] = list(off)
    return out


def summary(rs_effective: RuleSet) -> str:
    name = rs_effective.meta.get("profile", ALL)
    total = rs_effective.meta.get("rule_total", rs_effective.rule_count)
    off = rs_effective.meta.get("guides_off") or []
    return f"{name} ({rs_effective.rule_count}/{total}개)" + (f" · 가이드 제외 {', '.join(off)}" if off else "")
