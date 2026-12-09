# -*- coding: utf-8 -*-
"""화면(관리) — 지표 관리 · 계정·권한 · 이용 이력 · 오류·환경·서버 설정."""
from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any, Dict, Optional

from app import config, db, logger
from app.rules import guideline_summary, load_rules
from . import auth, jobs, store
from .html import badge, bar_chart, btn, card, csrf, e, form_row, hbar_chart, inp, kpi, kpi_row, layout, num, post_btn, select, sev, table
from .httpd import HttpError, Request, Response, router
from .views import _file_list, _jobs_table, _q, _redirect_msg, require


# ------------------------------------------------------------------ rules
@router.get("/rules")
def rules_page(req: Request) -> Response:
    require(req, "rules.view")
    from app import profiles
    rs = load_rules()
    _ph_sync_ruleset(req, rs)
    kw, cat, sevf, lang, applied = req.q("q"), req.q("cat"), req.q("sev"), req.q("lang"), req.q("applied")
    on_set = profiles.active_set()
    eff_ids = profiles.apply_guide_filter(profiles.resolve_active_ids(rs, on_set), rs)
    rows = []
    langs = sorted({l for r in rs.rules for l in r.languages})
    for r in rs.rules:
        if applied == "1" and r.id not in eff_ids or applied == "0" and r.id in eff_ids:
            continue
        if cat and r.category != cat:
            continue
        if sevf and r.severity != sevf:
            continue
        if lang and lang not in r.languages:
            continue
        if kw and kw.lower() not in (r.id + r.name + (r.cwe or "") + (r.description or "")).lower():
            continue
        rows.append([badge("적용", "#059669") if r.id in eff_ids else badge("미적용", "#9CA3AF"), f'<b>{e(r.id)}</b>', e(r.name), e(rs.categories.get(r.category, r.category)), sev(r.severity), badge(r.confidence, "#059669" if r.confidence == "확정" else "#9CA3AF"),
                     e(r.cwe or ""), e(r.owasp or ""), e(", ".join(r.languages)), e(", ".join(r.guidelines))])
    filt = f"""<form method="get" action="/rules" class="filters">{inp("q", kw, "규칙 · 이름 · CWE 검색")}
{select("cat", [("", "영역 전체")] + [(k, f"{k} {v}") for k, v in rs.categories.items()], cat)}{select("sev", [("", "위험도 전체"), "높음", "중간", "낮음", "정보"], sevf)}
{select("lang", [("", "언어 전체")] + langs, lang)}{select("applied", [("", "적용 여부 전체"), ("1", "적용 중 규칙만"), ("0", "미적용 규칙만")], applied)}<button class="btn ghost small">조회</button><span class="muted small">{len(rows)} / {rs.rule_count}개 · 적용 중 프로필 {e(profiles.active_label(on_set))} → {len(eff_ids)}개</span></form>"""
    head = kpi_row([kpi("규칙", rs.rule_count, "#222222", f"지표 {rs.meta.get('ruleset_version', '')} ({rs.meta.get('ruleset_updated', '')})"),
                    kpi("근거 지침", len(rs.guidelines), "#222222"), kpi("영역", len(rs.categories), "#222222"),
                    kpi("적용 규칙", len(eff_ids), "#059669", f"프로필 {profiles.active_label(on_set)}"),
                    kpi("프로필(룰셋)", len(profiles.names()), "#222222", f"변경 {store.profile_history_count()}건"),
                    kpi("적재 오류", len(rs.load_errors), "#DC2626" if rs.load_errors else "#059669")])
    acts = " ".join([
        btn("표준 대응표", "/rules/standards", "ghost", True), btn("라이선스 고지", "/rules/licenses", "ghost", True), btn("지침 업로드·갱신", "/rules/guideline", "primary", True),
        btn("프로필 · 룰셋 구성(가이드·그룹별)", "/rules/profiles", "ghost", True), btn("룰셋 변경 이력", "/rules/profiles/history", "ghost", True), btn("수동 점검 항목", "/rules/manual", "ghost", True),
        btn("지표 패키지 내려받기", "/rules/package", "ghost", True),
        post_btn(req, "/rules/selftest", "자체검증 실행", "ghost") if auth.can(req.role, "rules.check") else "",
        post_btn(req, "/rules/gate", "품질 게이트 실행", "ghost", confirm="품질 게이트 12항목은 1~3분 걸립니다. 실행할까요?") if auth.can(req.role, "rules.check") else ""])
    g_rows = [[e(g.get("name", "")), e(g.get("issuer", "")), e(g.get("version", "")), e(g.get("published", "")), e(g.get("code", "")), _guide_toggle(req, rs, g.get("code", ""), "/rules")] for g in rs.guidelines]
    hero = _update_hero(req, rs)
    body = hero + head + card("근거 지침 (버전 · 발행일 그대로 표기) · 룰셋 적용/제외", table(["지침", "기관", "버전", "발행일", "코드", "룰셋 적용"], g_rows), "",
                       "[제외] 한 가이드만을 근거로 하는 규칙은 모든 프로필의 점검에서 빠집니다(다른 적용 가이드도 근거인 규칙은 남음). 기본은 전체 적용. 변경은 프로필 변경 이력에 남습니다.") + \
        card("점검 지표 (클라이언트에 배포되는 규칙)", filt + table(["적용", "규칙", "점검 항목", "영역", "위험도", "신뢰도", "CWE", "OWASP", "언어", "근거"], rows), acts,
             "'적용' 열은 [프로필 · 룰셋 구성] 에서 켠 프로필(합집합)과 가이드 적용/제외에 따라 자동으로 바뀝니다 — 서버 점검 기본값. 클라이언트는 [서버 연결 → 지표 동기화] 로 이 지표를 그대로 받아 자체검증을 통과해야 적용합니다.") + \
        card("최근 지표 작업", _jobs_table("selftest", 5) + _jobs_table("gate", 5) + _jobs_table("import", 5))
    return Response.html(layout(req, "지표 관리", body, guideline_summary(rs)[:200], wide=True))


@router.get("/rules/standards")
def rules_standards(req: Request) -> Response:
    require(req, "rules.view")
    from app import standards
    body = card("표준 대응표", standards.html_table(load_rules()), btn("HTML 로 저장", "/rules/standards/download", "ghost", True), "인증 표시가 아니라 지표 파일에서 계산한 근거표입니다.")
    return Response.html(layout(req, "표준 대응표", body, "행안부·KISA 49 · 국정원 · 국정자원 · OWASP · CWE · SARIF · ISO", wide=True))


@router.get("/rules/standards/download")
def rules_standards_download(req: Request) -> Response:
    require(req, "rules.view")
    from app import standards
    rs = load_rules()
    html_ = ('<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>표준 대응표</title>'
             '<style>body{font-family:"Malgun Gothic",sans-serif;font-size:13px;color:#222;margin:24px}table{border-collapse:collapse}th,td{border:1px solid #ddd;padding:6px 8px}th{background:#f4f4f4}</style></head><body>'
             f'<h1>{e(config.APP_NAME)} 표준 대응표</h1><p>지표 {e(str(rs.meta.get("ruleset_version", "")))} · {e(store.now())}</p>' + standards.html_table(rs) + '</body></html>')
    store.audit("user", req.username, "표준 대응표 저장", ip=req.ip)
    return Response(html_.encode("utf-8"), 200, "text/html; charset=utf-8",
                    [("Content-Disposition", "attachment; filename*=UTF-8''" + _q(f"표준대응표_{rs.meta.get('ruleset_version', '')}.html"))])


@router.get("/rules/licenses")
def rules_licenses(req: Request) -> Response:
    require(req, "rules.view")
    from app import licenses
    body = card("라이선스 고지", licenses.html_table(), btn("TXT 로 저장", "/rules/licenses/download", "ghost", True))
    return Response.html(layout(req, "라이선스 고지", body, "지표 · 지침 · 표준 · 사용 소프트웨어의 이용 조건", wide=True))


@router.get("/rules/licenses/download")
def rules_licenses_download(req: Request) -> Response:
    require(req, "rules.view")
    from app import licenses
    store.audit("user", req.username, "라이선스 고지 저장", ip=req.ip)
    return Response(licenses.notice_text().encode("utf-8"), 200, "text/plain; charset=utf-8",
                    [("Content-Disposition", "attachment; filename*=UTF-8''" + _q("라이선스_고지.txt"))])


@router.get("/rules/manual")
def rules_manual(req: Request) -> Response:
    require(req, "rules.view")
    from app import guideline_import, kb_weakness
    items = guideline_import.manual_checks()
    rows = [[e(str(it.get("no", it.get("code", "")))), e(it.get("name", "")), e(it.get("category", "")), e(it.get("reason", it.get("manual", "")))] for it in items]
    if not rows:
        rows = [[str(w.no), e(w.name), e(w.category), e(w.manual)] for w in kb_weakness.WEAKNESSES if w.manual]
    body = card("수동 점검 항목 — 정적 점검으로 잡을 수 없어 사람이 확인해야 하는 보안약점", table(["번호", "보안약점", "영역", "왜 수동인가 · 무엇을 보나"], rows, "수동 점검 항목이 없습니다."),
                help_text="지침에는 있지만 소스 패턴만으로는 판정할 수 없는 항목(설계·운영·설정 성격)입니다. 점검 보고서와 함께 체크리스트로 활용하세요.")
    return Response.html(layout(req, "수동 점검 항목", body, "지침 항목 중 정적 분석 범위 밖 — 사람이 확인", wide=True))


# ------------------------------------------------------------------ 프로필 (적용 규칙 선택 · v5 기능 복원 · v6.7 가이드·그룹별 룰셋 + 변경 이력)
_PH_ACTIONS = {"적용 켬": "#059669", "적용 끔": "#6B7280", "생성": "#2563EB", "수정": "#2563EB", "삭제": "#DC2626", "활성 변경": "#059669", "되돌리기": "#D97706", "지표 갱신": "#7C3AED", "가이드 적용": "#059669", "가이드 제외": "#DC2626"}


def _ph_record(req: Request, profile: str, action: str, mode: str, before: Any, after: Any, ids_before: set, ids_after: set, rs, by: str = "") -> int:
    from app import profiles
    added, removed = profiles.diff_ids(set(ids_before), set(ids_after))
    summary = f"{len(ids_before)} → {len(ids_after)}개 ({profiles.diff_summary(added, removed)})"
    hid = store.profile_history_add(profile, action, by or req.username, mode, before, after, added, removed, len(ids_before), len(ids_after),
                                    summary, str(rs.meta.get("ruleset_version", "")), req.ip if req else "")
    return hid


def _ph_sync_ruleset(req: Request, rs) -> None:
    """지침 갱신으로 규칙이 늘거나 줄어 프로필의 유효 규칙이 달라졌으면 '지표 갱신' 이력으로 남긴다(자동 반영 변경관리)."""
    from app import profiles
    for ch in profiles.detect_ruleset_changes(rs):
        store.profile_history_add(ch["profile"], "지표 갱신", "시스템", profiles.mode_of(ch["profile"]), None, None, ch["added"], ch["removed"],
                                  ch["before"], ch["after"], f"지표 {ch['ver_before']} → {ch['ver_after']} · {ch['before']} → {ch['after']}개 ({profiles.diff_summary(ch['added'], ch['removed'])})",
                                  ch["ver_after"], "", bump=False)


def _ph_rows(rows, rs, with_profile: bool = True, req: Optional[Request] = None, can_apply: bool = False):
    out = []
    for h in rows:
        act = badge(h["action"], _PH_ACTIONS.get(h["action"], "#6B7280"))
        detail = e(h["summary"] or "")
        if h["added"] or h["removed"]:
            detail += f' <a href="/rules/profiles/history/{h["id"]}" class="small">상세</a>'
        revert = ""
        if can_apply and req is not None and h["action"] in ("생성", "수정", "삭제", "되돌리기") and h["profile"] not in _builtin_names():
            revert = post_btn(req, "/rules/profiles/revert", "이 변경 전으로", "ghost", {"hid": str(h["id"])}, f"프로필 '{h['profile']}' 을 {h['at']} 변경 전 상태로 되돌립니다. 되돌린 것도 이력에 남습니다. 계속할까요?")
        plink = f'<a href="/rules/profiles?p={_q(h["profile"])}">{e(h["profile"])}</a>' if h["mode"] != "guides" else f'<a href="/rules">{e(h["profile"])}</a>'
        row = [e(h["at"]), plink, (f"v{h['rev']}" if h["rev"] else "-"), act, e(h["by"] or ""), detail, revert]
        if not with_profile:
            del row[1]
        out.append(row)
    return out


def _builtin_names():
    from app import profiles
    return set(profiles.BUILTIN)


def _rule_rows_grouped(rs, ids: set, spec: Dict[str, Any], mode: str, editable: bool) -> str:
    """영역별로 묶은 규칙 표. 목록형은 체크박스, 그룹형은 예외(기본/항상 적용/제외) 선택 + 적용 여부 미리보기."""
    from app import profiles
    inc, exc = set(spec.get("include", [])), set(spec.get("exclude", []))
    parts = []
    for code, cname in rs.categories.items():
        rules = [r for r in rs.rules if r.category == code]
        if not rules:
            continue
        n_on = sum(1 for r in rules if r.id in ids)
        head = (f'<div class="pf-group" data-cat="{e(code)}"><div class="pf-group-head"><b>{e(code)} {e(cname)}</b> '
                f'<span class="muted small">규칙 {len(rules)}개 · 적용 <span class="pf-gcount">{n_on}</span>개</span>')
        if editable and mode == profiles.MODE_LIST:
            head += (f' <button type="button" class="btn ghost small" data-check-group="{e(code)}" data-on="1">이 영역 모두 켬</button>'
                     f' <button type="button" class="btn ghost small" data-check-group="{e(code)}" data-on="0">모두 끔</button>')
        head += "</div>"
        trs = []
        for r in rules:
            on = r.id in ids
            gattr = (f' data-g="{e(",".join(r.guidelines))}" data-c="{e(r.category)}" data-s="{e(r.severity)}" data-f="{e(r.confidence)}"')
            if mode == profiles.MODE_LIST:
                ctl = (f'<input type="checkbox" name="ids" value="{e(r.id)}"{" checked" if on else ""} aria-label="{e(r.id)} 적용">' if editable
                       else ("●" if on else ""))
                trs.append(f'<tr{gattr}><td>{ctl}</td><td><b>{e(r.id)}</b></td><td>{e(r.name)}</td><td>{sev(r.severity)}</td>'
                           f'<td>{e(r.confidence)}</td><td>{e(", ".join(r.guidelines))}</td><td>{e(", ".join(r.languages))}</td></tr>')
            else:
                ov = "on" if r.id in inc else ("off" if r.id in exc else "")
                if editable:
                    ctl = (f'<select name="ov_{e(r.id)}" class="pf-ov" aria-label="{e(r.id)} 예외"><option value=""{" selected" if not ov else ""}>그룹 설정 따름</option>'
                           f'<option value="on"{" selected" if ov == "on" else ""}>항상 적용</option><option value="off"{" selected" if ov == "off" else ""}>제외</option></select>')
                else:
                    ctl = {"on": "항상 적용", "off": "제외"}.get(ov, "그룹 설정 따름")
                st = f'<span class="pf-st {"on" if on else "off"}">{"적용" if on else "제외"}</span>'
                trs.append(f'<tr{gattr}><td>{st}</td><td>{ctl}</td><td><b>{e(r.id)}</b></td><td>{e(r.name)}</td><td>{sev(r.severity)}</td>'
                           f'<td>{e(r.confidence)}</td><td>{e(", ".join(r.guidelines))}</td><td>{e(", ".join(r.languages))}</td></tr>')
        if mode == profiles.MODE_LIST:
            th = "<th>적용</th><th>규칙</th><th>점검 항목</th><th>위험도</th><th>신뢰도</th><th>근거 지침</th><th>언어</th>"
        else:
            th = "<th>적용 여부</th><th>예외</th><th>규칙</th><th>점검 항목</th><th>위험도</th><th>신뢰도</th><th>근거 지침</th><th>언어</th>"
        parts.append(head + f'<div class="tbl-wrap"><table class="tbl"><thead><tr>{th}</tr></thead><tbody>{"".join(trs)}</tbody></table></div></div>')
    return "".join(parts)


def _axis_boxes(rs, spec: Dict[str, Any], editable: bool) -> str:
    from app import profiles
    ax = profiles.axis_options(rs)
    parts = []
    for key, label in profiles.AXES:
        sel = set(spec.get(key, []))
        items = []
        for code, name, n in ax[key]:
            on = code in sel
            lab = f"{e(code)} {e(name)}" if name and name != code else e(code)
            if editable:
                items.append(f'<label class="pf-ax"><input type="checkbox" name="{key}" value="{e(code)}"{" checked" if on else ""} data-axis="{key}"> {lab} <span class="muted small">({n})</span></label>')
            else:
                items.append(f'<span class="pf-ax {"on" if on else "off"}">{"☑" if on else "☐"} {lab} <span class="muted small">({n})</span></span>')
        tools = ""
        if editable:
            tools = f' <button type="button" class="btn ghost small" data-axis-all="{key}" data-on="1">모두 켬</button> <button type="button" class="btn ghost small" data-axis-all="{key}" data-on="0">모두 끔</button>'
        parts.append(f'<div class="pf-axis"><div class="pf-axis-title"><b>{e(label)}</b>{tools}</div><div class="pf-axis-items">{"".join(items)}</div></div>')
    return '<div class="pf-axes">' + "".join(parts) + "</div>"


def _guide_toggle(req: Request, rs, code: str, back: str) -> str:
    """가이드 옆 [적용]/[제외] 단추(v6.8) — 현재 상태 배지 + 반대 동작 단추. 제외하면 그 가이드만을 근거로 하는 규칙 수를 함께 보여 준다."""
    from app import profiles
    off = code in profiles.guides_off()
    only = sum(1 for r in rs.rules if r.guidelines and all(g == code or g in profiles.guides_off() for g in r.guidelines))
    st = badge("제외", "#DC2626") if off else badge("적용", "#059669")
    if not auth.can(req.role, "rules.apply"):
        return st
    if off:
        return st + " " + post_btn(req, "/rules/guides/toggle", "적용", "primary", {"code": code, "on": "1", "next": back})
    return st + " " + post_btn(req, "/rules/guides/toggle", "제외", "ghost", {"code": code, "on": "0", "next": back},
                               f"가이드 {code} 를 룰셋에서 제외합니다. 이 가이드만을 근거로 하는 규칙 {only}개가 모든 프로필의 점검에서 빠집니다. 계속할까요?" if only else "")


def _guides_strip(req: Request, rs, back: str) -> str:
    from app import profiles
    off = profiles.guides_off()
    items = "".join(f'<span class="pf-guide{" off" if g.get("code") in off else ""}"><b>{e(g.get("code", ""))}</b> <span class="muted small">{e(g.get("name", ""))[:22]}</span> {_guide_toggle(req, rs, g.get("code", ""), back)}</span>' for g in rs.guidelines)
    return card("적용 가이드 (룰셋에 넣을 지침 — 기본: 전체 적용)", f'<div class="pf-guides">{items}</div>',
                help_text="[제외] 한 가이드만을 근거로 하는 규칙은 어떤 프로필로 점검해도 빠집니다. 다른 적용 가이드도 근거인 규칙은 남습니다. 서버 점검·보고서에 '가이드 제외' 로 표기됩니다.")


@router.post("/rules/guides/toggle")
def guides_toggle(req: Request) -> Response:
    require(req, "rules.apply")
    from app import profiles
    code = req.f("code")
    rs = load_rules()
    if code not in {g.get("code") for g in rs.guidelines}:
        raise HttpError(404, "지침이 없습니다")
    on = req.f("on") == "1"
    before = profiles.guides_off()
    ids_before = profiles.apply_guide_filter({r.id for r in rs.rules}, rs, before)
    after = profiles.set_guide(code, on)
    ids_after = profiles.apply_guide_filter({r.id for r in rs.rules}, rs, after)
    added, removed = profiles.diff_ids(ids_before, ids_after)
    store.profile_history_add("가이드 적용 설정", "가이드 적용" if on else "가이드 제외", req.username, "guides", {"guides_off": before}, {"guides_off": after},
                              added, removed, len(ids_before), len(ids_after),
                              f"{code} {'적용' if on else '제외'} · 전체 기준 {len(ids_before)} → {len(ids_after)}개 ({profiles.diff_summary(added, removed)})",
                              str(rs.meta.get("ruleset_version", "")), req.ip)
    store.audit("user", req.username, "가이드 적용" if on else "가이드 제외", target=code, detail=f"제외 목록 {', '.join(after) or '없음'}", ip=req.ip)
    nxt = req.f("next") or "/rules/profiles"
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/rules/profiles"
    return _redirect_msg(nxt, f"가이드 {code} 를 룰셋에 {'적용' if on else '제외'}했습니다" + (f" (이 가이드만 근거인 규칙 {len(removed)}개 제외)." if removed else (f" (규칙 {len(added)}개 복귀)." if added else ".")))


def _rule_tag(rs, rid: str) -> str:
    r = next((x for x in rs.rules if x.id == rid), None)
    if r is None:
        return e(rid)
    col = "#059669" if r.confidence == "확정" else "#9CA3AF"
    return f'<span class="pf-rule" title="{e(r.name)} · {e(r.severity)} · {e(r.confidence)}"><b>{e(rid)}</b> <span class="pf-conf" style="color:{col}">{e(r.confidence)}</span></span>'


def _rule_data(rs, ids) -> str:
    by = {r.id: r for r in rs.rules}
    return ",".join(f"{i}:{by[i].confidence}:{by[i].severity}" for i in ids if i in by)


def _precision_boxes(spec: Dict[str, Any], editable: bool) -> str:
    strict, no_info = bool(spec.get("strict", True)), bool(spec.get("no_info", True))
    if editable:
        return ('<div class="pf-axis pf-prec"><div class="pf-axis-title"><b>정밀 옵션 (오탐 방지)</b></div><div class="pf-axis-items">'
                f'<label class="pf-ax"><input type="checkbox" name="strict" value="1" id="pf-strict"{" checked" if strict else ""}> 확정 규칙만 (패턴이 결정적인 규칙 · 검토 규칙 제외)</label>'
                f'<label class="pf-ax"><input type="checkbox" name="no_info" value="1" id="pf-noinfo"{" checked" if no_info else ""}> 정보(참고) 등급 제외</label></div></div>')
    return ('<div class="pf-axis pf-prec"><div class="pf-axis-title"><b>정밀 옵션</b></div><div class="pf-axis-items">'
            f'<span class="pf-ax {"on" if strict else "off"}">{"☑" if strict else "☐"} 확정 규칙만</span><span class="pf-ax {"on" if no_info else "off"}">{"☑" if no_info else "☐"} 정보 등급 제외</span></div></div>')


def _guide_editor(rs, spec: Dict[str, Any], editable: bool, ids: set) -> str:
    """가이드형 — 지침 선택 + 그 지침의 항목(행안부 49 · OWASP 10 · 영역) 표."""
    from app import rulemap
    from app.interop import GUIDELINE_SHORT
    code = spec.get("guide") or "MOIS-KISA-SDS"
    items = rulemap.guide_items(code, rs)
    sel = set(spec.get("items") if spec.get("items") is not None else [k for k, _n, _i, _t in items])
    opts = [(g.get("code", ""), f'{g.get("code", "")} — {g.get("name", "")} ({sum(1 for r in rs.rules if g.get("code") in r.guidelines)}개 규칙)') for g in rs.guidelines]
    if editable:
        head = (f'<div class="filters"><label class="pf-ax"><b>적용 가이드</b> {select("guide", opts, code)}</label>'
                f'<button class="btn ghost small" name="reload" value="1" formnovalidate>이 가이드의 항목 보기</button>'
                f'<button type="button" class="btn ghost small" data-item-all="1">항목 모두 켬</button> <button type="button" class="btn ghost small" data-item-all="0">모두 끔</button>'
                f'<span class="muted small">항목 {len(items)}개 · 자동 점검 가능 {sum(1 for x in items if x[2])}개</span></div>')
    else:
        head = f'<p><b>적용 가이드</b> {e(code)} — {e(GUIDELINE_SHORT.get(code, code))} · 항목 {len(items)}개</p>'
    head += _precision_boxes(spec, editable)
    trs = []
    for key, label, rids, note in items:
        on = key in sel
        ctl = (f'<input type="checkbox" name="items" value="{e(key)}"{" checked" if on else ""} aria-label="{e(label)} 적용">' if editable else ("●" if on else ""))
        n_on = sum(1 for i in rids if i in ids)
        st = f'<span class="pf-st {"on" if n_on else "off"}">{n_on}</span>' if rids else '<span class="muted small">수동/없음</span>'
        trs.append(f'<tr data-rules="{e(_rule_data(rs, rids))}"><td>{ctl}</td><td><b>{e(label)}</b></td><td>{st}</td>'
                   f'<td>{" ".join(_rule_tag(rs, i) for i in rids) or "<span class=muted>-</span>"}</td><td class="muted small">{e(note)}</td></tr>')
    th = "<th>적용</th><th>지침 항목</th><th>적용 규칙 수</th><th>대응 규칙 (신뢰도)</th><th>비고</th>"
    return head + f'<div class="tbl-wrap"><table class="tbl pf-items"><thead><tr>{th}</tr></thead><tbody>{"".join(trs)}</tbody></table></div>'


def _sparrow_editor(req: Request, rs, spec: Dict[str, Any], editable: bool, ids: set, detected: Optional[Dict[str, int]]) -> str:
    """스패로우형 — 체커 표(행안부 번호순 · 대응 규칙) + 보고서 업로드로 자동 선택."""
    from app import rulemap
    checkers = rulemap.sparrow_checkers(rs)
    known = {n for n, _no, _i, _c in checkers}
    if detected:
        sel = set(detected)
    elif spec.get("checkers") is not None:
        sel = set(spec.get("checkers", []))
    else:
        sel = set(known)
    extra = [n for n in sorted(sel) if n not in known]           # 표에 없는 체커(보고서에만 있음)
    head = ""
    if editable:
        head = (f'<div class="filters"><button type="button" class="btn ghost small" data-item-all="1">체커 모두 켬</button> <button type="button" class="btn ghost small" data-item-all="0">모두 끔</button>'
                f'<button type="button" class="btn ghost small" data-item-detected="1">보고서에 나온 체커만</button>'
                f'<span class="muted small">체커 {len(checkers)}개 · 우리 규칙 대응 {sum(1 for x in checkers if x[2])}개'
                + (f' · 보고서에서 {len(detected)}개 체커 · {sum(detected.values()):,}건 인식' if detected else "") + "</span></div>")
        if detected:
            head += f'<input type="hidden" name="source" value="{e(spec.get("source", ""))}">'
    head += _precision_boxes(spec, editable)
    trs = []
    rows = [(n, no, rids, cat) for n, no, rids, cat in checkers] + [(n, 0, [], "보고서 체커(표 밖)") for n in extra]
    for n, no, rids, cat in rows:
        on = n in sel
        ctl = (f'<input type="checkbox" name="checkers" value="{e(n)}"{" checked" if on else ""} data-detected="{1 if detected and n in detected else 0}" aria-label="{e(n)} 적용">'
               if editable else ("●" if on else ""))
        n_on = sum(1 for i in rids if i in ids)
        st = f'<span class="pf-st {"on" if n_on else "off"}">{n_on}</span>' if rids else '<span class="muted small">대응 없음</span>'
        cnt = f'{detected.get(n, 0):,}' if detected else ""
        trs.append(f'<tr data-rules="{e(_rule_data(rs, rids))}"><td>{ctl}</td><td><b>{e(n)}</b></td><td>{e(cat)}</td><td>{st}</td>'
                   f'<td>{" ".join(_rule_tag(rs, i) for i in rids) or "<span class=muted>-</span>"}</td>' + (f'<td>{cnt}</td>' if detected else "") + '</tr>')
    th = "<th>적용</th><th>스패로우 체커</th><th>분류</th><th>적용 규칙 수</th><th>대응 규칙 (신뢰도)</th>" + ("<th>보고서 건수</th>" if detected else "")
    return head + f'<div class="tbl-wrap"><table class="tbl pf-items"><thead><tr>{th}</tr></thead><tbody>{"".join(trs)}</tbody></table></div>'


def _sparrow_upload_form(req: Request) -> str:
    return card("스패로우 보고서로 체커 자동 선택", f"""<form method="post" action="/rules/profiles/sparrow_detect" enctype="multipart/form-data" class="filters">{csrf(req)}
<input type="file" name="file" accept=".pdf,.csv,.xlsx" required> <button class="btn primary small">보고서 읽어 체커 선택</button>
<span class="muted small">스패로우 분석 보고서 PDF · CSV · XLSX 를 올리면 그 보고서에 나온 체커만 체크된 상태로 아래 편집기가 열립니다(파일은 읽은 뒤 바로 지움 · 인터넷 없음).</span></form>""",
                help_text="스패로우 결과와 우리 점검을 같은 체커 범위로 맞춰 정합성 검증(5) 의 오차를 줄이는 용도입니다. 대응 규칙이 없는 체커(스패로우 자체 체커)는 표에 '대응 없음' 으로 보입니다.")


@router.get("/rules/profiles")
def profiles_page(req: Request) -> Response:
    require(req, "rules.view")
    from app import profiles
    rs = load_rules()
    _ph_sync_ruleset(req, rs)
    st = profiles.load_state()
    active = profiles.active_name()
    sel = req.q("p") or active
    if sel not in profiles.names():
        sel = active
    custom_sel = sel in st.get("custom", {})
    ids = profiles.resolve_ids(sel, rs)
    can_apply = auth.can(req.role, "rules.apply")
    # 편집 방식: 기존 프로필은 저장된 방식, 새로 만들 때는 기본(목록형) — ?mode=group 으로 새 방식
    mode = profiles.mode_of(sel, st) if custom_sel else (req.q("mode") or profiles.MODE_LIST)
    if mode not in profiles.MODES:
        mode = profiles.MODE_LIST
    detected: Optional[Dict[str, int]] = None
    if custom_sel:
        spec = profiles.spec_of(sel, st)
    elif sel in profiles.BUILTIN and profiles.BUILTIN[sel].get("kind") in ("guide", "sparrow") and not req.q("mode"):
        spec = dict(profiles.BUILTIN[sel])
        mode = profiles.MODE_GUIDE if spec["kind"] == "guide" else profiles.MODE_SPARROW
    elif mode == profiles.MODE_GROUP:
        spec = profiles.full_group_spec(rs)
    elif mode == profiles.MODE_GUIDE:
        spec = {"mode": mode, "guide": req.q("guide") or "MOIS-KISA-SDS", "items": None, "strict": True, "no_info": True}
        ids = profiles.resolve_guide(spec, rs)
    elif mode == profiles.MODE_SPARROW:
        spec = {"mode": mode, "checkers": None, "strict": True, "no_info": True}
        if req.q("detect") == "1":
            try:
                d = json.loads(store.get_setting("sparrow_detect:" + req.username) or "{}")
                if d.get("counts"):
                    detected = {str(k): int(v) for k, v in d["counts"].items()}
                    spec["checkers"] = list(detected)
                    spec["source"] = d.get("source", "")
            except (ValueError, TypeError) as exc:
                logger.quiet("profiles.sparrow_detect", exc)
        ids = profiles.resolve_sparrow(spec, rs)
    else:
        spec = {"ids": sorted(ids)}
    last = {h["profile"]: h for h in reversed(store.list_profile_history(limit=500))}
    on_set = profiles.active_set(st)
    eff_ids = profiles.apply_guide_filter(profiles.resolve_active_ids(rs, on_set), rs)
    p_rows = []
    for n in profiles.names():
        custom = n in st.get("custom", {})
        is_on = n in on_set
        if can_apply:
            acts = (badge("적용 중", "#059669") + " " + post_btn(req, "/rules/profiles/toggle", "끔", "ghost", {"name": n, "on": "0"}) if is_on
                    else post_btn(req, "/rules/profiles/toggle", "켬", "primary", {"name": n, "on": "1"}))
            acts += (" " + post_btn(req, "/rules/profiles/active", "이것만", "ghost", {"name": n})) if on_set != [n] else ""
        else:
            acts = badge("적용 중", "#059669") if is_on else ""
        if custom and can_apply:
            acts += " " + post_btn(req, "/rules/profiles/delete", "삭제", "danger", {"name": n}, f"프로필 '{n}' 을 삭제합니다(이력에 남고 되돌릴 수 있음). 계속하시겠습니까?")
        h = last.get(n)
        recent = f'{e(h["at"][:16])} {e(h["action"])} v{h["rev"]}' if h else "-"
        p_rows.append([f'<a href="/rules/profiles?p={_q(n)}"><b>{e(n)}</b></a>' + (" " + badge("보는 중", "#2563EB") if n == sel else ""), e(profiles.describe(n)),
                       num(len(profiles.apply_guide_filter(profiles.resolve_ids(n, rs), rs))), e(profiles.mode_label(profiles.mode_of(n, st))), recent, acts])
    new_btns = ""
    if can_apply:
        new_btns = (btn("새 프로필 — 기본(규칙 목록 체크)", "/rules/profiles?p=" + _q(profiles.ALL) + "&mode=list", "ghost", True) + " " +
                    btn("그룹형(가이드·그룹별)", "/rules/profiles?p=" + _q(profiles.ALL) + "&mode=group", "ghost", True) + " " +
                    btn("가이드형(행안부 49 항목 등)", "/rules/profiles?p=" + _q(profiles.ALL) + "&mode=guide", "primary", True) + " " +
                    btn("스패로우형(체커)", "/rules/profiles?p=" + _q(profiles.ALL) + "&mode=sparrow", "primary", True) + " " +
                    btn("변경 이력 전체", "/rules/profiles/history", "ghost", True))
    else:
        new_btns = btn("변경 이력 전체", "/rules/profiles/history", "ghost", True)
    # ---- 편집기
    editable = can_apply
    name_val = sel if custom_sel else ""
    mode_note = {
        profiles.MODE_LIST: "규칙 목록에서 직접 체크하는 기존 방식(기본)입니다. 영역별로 묶여 있고 [이 영역 모두 켬/끔] 으로 한 번에 고를 수 있습니다. 지침 갱신으로 새 규칙이 추가돼도 자동으로 포함되지 않습니다(명시적 선택).",
        profiles.MODE_GROUP: "적용 가이드(근거 지침) · 영역 · 위험도 · 신뢰도 를 켜고 끄면 조건에 맞는 규칙이 자동으로 골라집니다. 특정 규칙만 [항상 적용]/[제외] 로 예외를 둘 수 있습니다. "
                             "지침 갱신으로 규칙이 늘면 그룹 설정에 따라 자동 반영되고, 그 변화는 변경 이력에 '지표 갱신' 으로 남습니다.",
        profiles.MODE_GUIDE: "지침 하나를 골라 그 지침의 항목(행안부·KISA 49개 보안약점 번호 · OWASP A01~A10 · 그 밖은 영역) 단위로 점검 범위를 정합니다. "
                             "그 항목에 대응하는 우리 규칙만으로 점검하므로 '행안부 49개 항목 기준 점검' 같은 검증이 됩니다. 정밀 옵션(확정 규칙만 · 정보 제외)이 기본으로 켜져 오탐을 최소화합니다.",
        profiles.MODE_SPARROW: "스패로우(Sparrow SAST) 체커 단위로 점검 범위를 정합니다. 체커와 같은 결함을 찾는 우리 규칙만 잇는 대응표(app/rulemap.py)를 쓰며, "
                               "스패로우 보고서를 올리면 그 보고서에 나온 체커만 자동으로 체크됩니다. 정합성 검증(5) 전에 같은 범위로 점검할 때 씁니다.",
    }[mode]
    if editable:
        top = (f'<div class="filters">{inp("name", name_val, "프로필 이름 (예: 우리 부서 Java)", required=True, extra="maxlength=40")}'
               f'{inp("desc", spec.get("desc", "") if custom_sel else "", "설명(선택)", extra="maxlength=120")}'
               f'<input type="hidden" name="mode" value="{e(mode)}">')
    else:
        top = f'<div class="filters"><b>{e(sel)}</b><span class="muted">{e(spec.get("desc", "") if custom_sel else profiles.describe(sel))}</span>'
    if mode == profiles.MODE_LIST and editable:
        top += '<button type="button" class="btn ghost small" data-check="1">모두 켬</button> <button type="button" class="btn ghost small" data-check="0">모두 끔</button>'
    if editable:
        top += f'<button class="btn primary small">{"프로필 저장" if custom_sel else "새 프로필로 저장"}</button>'
    g_off = profiles.guides_off()
    top += (f'<span class="muted small">적용 예정 <b id="pf-count">{len(ids)}</b> / {rs.rule_count}개' + (f' (가이드 제외 {e(", ".join(g_off))} 반영 전)' if g_off else "") + '</span></div>'
            f'<p class="muted small">{e(mode_note)}</p>')
    body_ed = top
    if mode == profiles.MODE_GROUP:
        body_ed += _axis_boxes(rs, spec, editable) + _rule_rows_grouped(rs, ids, spec, mode, editable)
    elif mode == profiles.MODE_GUIDE:
        body_ed += _guide_editor(rs, spec, editable, ids)
    elif mode == profiles.MODE_SPARROW:
        body_ed += _sparrow_editor(req, rs, spec, editable, ids, detected)
    else:
        body_ed += _rule_rows_grouped(rs, ids, spec, mode, editable)
    if editable:
        editor = f'<form method="post" action="/rules/profiles/save" id="pf" data-mode="{e(mode)}">{csrf(req)}{body_ed}</form>'
    else:
        editor = f'<div id="pf" data-mode="{e(mode)}">{body_ed}</div>'
    if not custom_sel and sel in profiles.BUILTIN and not req.q("mode"):
        ed_title = f"규칙 보기 — 내장 프로필 {sel} · {profiles.mode_label(mode)} ({len(ids)} / {rs.rule_count}) · 아래 표를 바꿔 [새 프로필로 저장] 하면 사용자 프로필이 됩니다"
    else:
        ed_title = f"{('프로필 편집' if editable else '프로필 보기') if custom_sel else '새 프로필'} — {profiles.mode_label(mode)} · {sel if custom_sel else '전체 규칙에서 시작'} ({len(ids)} / {rs.rule_count})"
    # ---- 최근 변경 이력
    hist = store.list_profile_history(sel if custom_sel else "", 15)
    h_tbl = table(["일시", "프로필", "판", "동작", "누가", "내용", ""], _ph_rows(hist, rs, True, req, can_apply), "아직 변경 이력이 없습니다.")
    on_card = card(f"적용 중 룰셋 — {profiles.active_label(on_set)} → 규칙 {len(eff_ids)} / {rs.rule_count}개",
                   '<div class="pf-guides">' + "".join(f'<span class="pf-guide"><b>{e(n)}</b> <span class="muted small">{len(profiles.apply_guide_filter(profiles.resolve_ids(n, rs), rs))}개</span></span>' for n in on_set) + "</div>"
                   + '<p class="muted small">켠 프로필의 규칙이 합쳐져(합집합) 서버 점검 기본값이 됩니다. 켜고 끄면 [지표 관리] 규칙 표의 적용/미적용 표시가 바로 연동됩니다' + (f' · 가이드 제외 {e(", ".join(profiles.guides_off()))} 반영' if profiles.guides_off() else "") + '.</p>',
                   btn("규칙 표에서 적용 상태 보기", "/rules?applied=1", "ghost", True), "프로필 목록의 [켬]/[끔] 으로 룰셋에 넣고 뺍니다. [이것만] 은 그 프로필 하나만 켭니다. 마지막 하나는 끌 수 없습니다(규칙 0개 방지).")
    body = on_card + card("프로필 목록 (룰셋)", table(["프로필", "설명", "규칙 수", "종류", "최근 변경", "적용(켬/끔)"], p_rows), new_btns,
                "프로필 = 점검에 쓸 규칙 묶음(룰셋). 내장 프로필은 고정, 사용자 프로필은 네 유형 — 기본(규칙 목록 체크 · 기존 방식) · 그룹형(가이드·영역·위험도·신뢰도 켬/끔) · "
                "가이드형(지침 항목 단위 · 행안부 49 등) · 스패로우형(체커 단위 · 보고서로 자동 선택). 활성 프로필은 서버 점검의 기본값입니다(점검 때 바꿔 고를 수도 있음). 모든 변경은 아래 변경 이력에 남고 되돌릴 수 있습니다.") + \
        _guides_strip(req, rs, "/rules/profiles?p=" + _q(sel)) + \
        (_sparrow_upload_form(req) if mode == profiles.MODE_SPARROW and editable else "") + \
        card(ed_title, editor) + \
        card(f"변경 이력 {'— ' + sel if custom_sel else '(최근 15건)'}", h_tbl, btn("변경 이력 전체", "/rules/profiles/history" + (f"?p={_q(sel)}" if custom_sel else ""), "ghost", True),
             "생성 · 수정 · 삭제 · 활성 변경 · 되돌리기 · 지표 갱신(지침 갱신으로 규칙이 자동 반영된 경우)을 남깁니다. [이 변경 전으로] 를 누르면 그 변경 직전 정의로 되돌아가며, 되돌린 것도 이력이 됩니다.")
    return Response.html(layout(req, "프로필 · 적용 규칙(룰셋)", body, f"적용 중 {profiles.active_label(on_set)} · 규칙 {len(eff_ids)}개", wide=True))


@router.get("/rules/profiles/history")
def profiles_history(req: Request) -> Response:
    require(req, "rules.view")
    rs = load_rules()
    _ph_sync_ruleset(req, rs)
    p = req.q("p")
    rows = store.list_profile_history(p, 500)
    can_apply = auth.can(req.role, "rules.apply")
    from app import profiles
    filt = (f'<form method="get" action="/rules/profiles/history" class="filters">{select("p", [("", "프로필 전체")] + profiles.names() + ["가이드 적용 설정"], p)}'
            f'<button class="btn ghost small">조회</button><span class="muted small">{len(rows)}건</span></form>')
    body = card("프로필(룰셋) 변경 이력", filt + table(["일시", "프로필", "판", "동작", "누가", "내용", ""], _ph_rows(rows, rs, True, req, can_apply), "변경 이력이 없습니다."),
                btn("프로필로 돌아가기", "/rules/profiles", "ghost", True),
                "판(v번호)은 프로필별 변경 횟수입니다. '지표 갱신' 은 지침 갱신으로 규칙이 늘거나 줄어 프로필의 유효 규칙이 자동으로 바뀐 것을 시스템이 기록한 것입니다.")
    return Response.html(layout(req, "프로필 변경 이력", body, "룰셋 변경관리 — 누가 · 언제 · 무엇을", wide=True))


@router.get("/rules/profiles/history/<hid>")
def profiles_history_detail(req: Request) -> Response:
    require(req, "rules.view")
    hid = req.params.get("hid", "")
    if not hid.isdigit():
        raise HttpError(404, "이력이 없습니다")
    h = store.profile_history_get(int(hid))
    if h is None:
        raise HttpError(404, "이력이 없습니다")
    rs = load_rules()
    by_id = {r.id: r for r in rs.rules}

    def _lst(csv: str):
        ids = [x for x in (csv or "").split(",") if x]
        if not ids:
            return '<p class="empty">없음</p>'
        return table(["규칙", "점검 항목", "영역", "위험도"], [[f'<b>{e(i)}</b>', e(by_id[i].name) if i in by_id else "(현재 지표에 없음)",
                                                          e(rs.categories.get(by_id[i].category, "")) if i in by_id else "", sev(by_id[i].severity) if i in by_id else ""] for i in ids])
    info = table(["항목", "내용"], [["일시", e(h["at"])], ["프로필", e(h["profile"])], ["판", f'v{h["rev"]}'], ["동작", badge(h["action"], _PH_ACTIONS.get(h["action"], "#6B7280"))],
                                 ["누가", e(h["by"] or "")], ["방식", e(h["mode"] or "")], ["지표 버전", e(h["ruleset"] or "")], ["요약", e(h["summary"] or "")]])
    defs = ""
    if h["before"] or h["after"]:
        defs = card("정의 전 / 후", f'<div class="grid2"><div><b>전</b><pre class="log" style="max-height:260px">{e(h["before"] or "(없음)")}</pre></div><div><b>후</b><pre class="log" style="max-height:260px">{e(h["after"] or "(없음)")}</pre></div></div>')
    n_add = len([x for x in (h["added"] or "").split(",") if x])
    n_rem = len([x for x in (h["removed"] or "").split(",") if x])
    body = card(f'변경 이력 #{h["id"]}', info, btn("이력 목록", "/rules/profiles/history?p=" + _q(h["profile"]), "ghost", True)) + \
        '<div class="grid2">' + card(f"추가된 규칙 ({n_add})", _lst(h["added"])) + card(f"빠진 규칙 ({n_rem})", _lst(h["removed"])) + '</div>' + defs
    return Response.html(layout(req, "변경 이력 상세", body, f'{h["profile"]} v{h["rev"]} {h["action"]}', wide=True))


@router.post("/rules/profiles/toggle")
def profiles_toggle(req: Request) -> Response:
    """프로필 켬/끔(v6.9) — 켠 프로필의 규칙 합집합이 적용되고, 지표 관리 규칙 표의 적용/미적용 표시가 함께 바뀐다."""
    require(req, "rules.apply")
    from app import profiles
    n = req.f("name")
    on = req.f("on") == "1"
    rs = load_rules()
    before = profiles.active_set()
    ids_before = profiles.apply_guide_filter(profiles.resolve_active_ids(rs, before), rs)
    try:
        after = profiles.set_profile_on(n, on)
    except ValueError as exc:
        return _redirect_msg("/rules/profiles", str(exc), "warn")
    ids_after = profiles.apply_guide_filter(profiles.resolve_active_ids(rs, after), rs)
    added, removed = profiles.diff_ids(ids_before, ids_after)
    store.profile_history_add(n, "적용 켬" if on else "적용 끔", req.username, profiles.mode_of(n), {"active_set": before}, {"active_set": after}, added, removed,
                              len(ids_before), len(ids_after), f"적용 중 {' + '.join(after)} · 규칙 {len(ids_before)} → {len(ids_after)}개 ({profiles.diff_summary(added, removed)})",
                              str(rs.meta.get("ruleset_version", "")), req.ip, bump=False)
    store.audit("user", req.username, "프로필 켬" if on else "프로필 끔", target=n, detail=f"적용 중 {' + '.join(after)} · 규칙 {len(ids_after)}개", ip=req.ip)
    return _redirect_msg("/rules/profiles?p=" + _q(n), f"프로필 '{n}' 을 {'켰' if on else '껐'}습니다 — 적용 중 {' + '.join(after)} · 규칙 {len(ids_before)} → {len(ids_after)}개 (" +
                         (f"+{len(added)}개 적용" if added else "") + (" · " if added and removed else "") + (f"-{len(removed)}개 해제" if removed else "") + ("변화 없음" if not added and not removed else "") + ").")


@router.post("/rules/profiles/active")
def profiles_active(req: Request) -> Response:
    require(req, "rules.apply")
    from app import profiles
    n = req.f("name")
    if n not in profiles.names():
        raise HttpError(404, "프로필이 없습니다")
    rs = load_rules()
    prev = profiles.active_set()
    profiles.set_active(n)
    n_ids = len(profiles.apply_guide_filter(profiles.resolve_ids(n, rs), rs))
    store.profile_history_add(n, "활성 변경", req.username, profiles.mode_of(n), {"active_set": prev}, {"active_set": [n]}, None, None, n_ids, n_ids,
                              f"이것만 적용: {' + '.join(prev)} → {n} ({n_ids}개 규칙)", str(rs.meta.get("ruleset_version", "")), req.ip, bump=False)
    store.audit("user", req.username, "활성 프로필 변경", target=n, detail=f"{' + '.join(prev)} → {n}", ip=req.ip)
    return _redirect_msg("/rules/profiles?p=" + _q(n), f"'{n}' 만 켰습니다 (규칙 {n_ids}개 적용).")


@router.post("/rules/profiles/save")
def profiles_save(req: Request) -> Response:
    require(req, "rules.apply")
    from app import profiles
    if req.f("mode") == profiles.MODE_GUIDE and req.f("reload"):        # [이 가이드의 항목 보기] — 저장하지 않고 편집기만 다시 연다
        return Response.redirect("/rules/profiles?p=" + _q(profiles.ALL) + "&mode=guide&guide=" + _q(req.f("guide")))
    n = req.f("name")[:40]
    if len(n) < 2:
        return _redirect_msg("/rules/profiles", "프로필 이름을 2자 이상 적어 주세요.", "warn")
    if n in profiles.BUILTIN or n == profiles.ALL:
        return _redirect_msg("/rules/profiles", "내장 프로필 이름은 쓸 수 없습니다.", "warn")
    rs = load_rules()
    st = profiles.load_state()
    exists = n in st["custom"]
    before = profiles.spec_of(n, st) if exists else None
    ids_before = profiles.resolve_ids(n, rs) if exists else set()
    mode = req.f("mode") or profiles.MODE_LIST
    desc = req.f("desc")[:120]
    if mode == profiles.MODE_GUIDE:
        if not req.f_all("items"):
            return _redirect_msg("/rules/profiles?p=" + _q(profiles.ALL) + "&mode=guide&guide=" + _q(req.f("guide")), "지침 항목을 하나 이상 체크하세요.", "warn")
        try:
            profiles.save_custom_guide(n, req.f("guide"), req.f_all("items"), rs, req.f("strict") == "1", req.f("no_info") == "1", desc)
        except ValueError as exc:
            return _redirect_msg("/rules/profiles?p=" + _q(profiles.ALL) + "&mode=guide", str(exc), "warn")
    elif mode == profiles.MODE_SPARROW:
        if not req.f_all("checkers"):
            return _redirect_msg("/rules/profiles?p=" + _q(profiles.ALL) + "&mode=sparrow", "체커를 하나 이상 체크하세요.", "warn")
        profiles.save_custom_sparrow(n, req.f_all("checkers"), rs, req.f("strict") == "1", req.f("no_info") == "1", desc, req.f("source"))
    elif mode == profiles.MODE_GROUP:
        spec: Dict[str, Any] = {"include": [], "exclude": []}
        for key, _ in profiles.AXES:
            spec[key] = req.f_all(key)
        for r in rs.rules:
            ov = req.f("ov_" + r.id)
            if ov == "on":
                spec["include"].append(r.id)
            elif ov == "off":
                spec["exclude"].append(r.id)
        if not any(spec[k] for k, _ in profiles.AXES) and not spec["include"]:
            return _redirect_msg("/rules/profiles?p=" + _q(n) + "&mode=group", "적용 가이드 · 영역 · 위험도 · 신뢰도 를 하나 이상 켜 주세요.", "warn")
        profiles.save_custom_group(n, spec, rs, desc)
    else:
        ids = req.f_all("ids")
        valid = {r.id for r in rs.rules}
        ids = [i for i in ids if i in valid]
        if not ids:
            return _redirect_msg("/rules/profiles", "규칙을 하나 이상 체크하세요.", "warn")
        profiles.save_custom(n, ids, desc)
    st2 = profiles.load_state()
    after = profiles.spec_of(n, st2)
    ids_after = profiles.resolve_ids(n, rs)
    if exists and before == after:
        return _redirect_msg("/rules/profiles?p=" + _q(n), f"프로필 '{n}' 은 바뀐 내용이 없습니다 ({len(ids_after)}개 규칙).")
    _ph_record(req, n, "수정" if exists else "생성", mode, before, after, ids_before, ids_after, rs)
    profiles.detect_ruleset_changes(rs)          # 스냅샷 갱신(방금 저장한 변화가 '지표 갱신' 으로 다시 잡히지 않게)
    store.audit("user", req.username, "프로필 저장", target=n, detail=f"{profiles.mode_label(mode)} · {len(ids_after)}개 규칙", ip=req.ip)
    return _redirect_msg("/rules/profiles?p=" + _q(n), f"프로필 '{n}' 을 {'수정' if exists else '생성'}했습니다 ({len(ids_after)}개 규칙 · {profiles.mode_label(mode)}). 변경 이력에 남았습니다.")


@router.post("/rules/profiles/sparrow_detect")
def profiles_sparrow_detect(req: Request) -> Response:
    """스패로우 보고서(PDF·CSV·XLSX)를 읽어 나온 체커를 기억해 두고 스패로우형 편집기를 그 체커만 체크된 상태로 연다. 파일은 읽은 뒤 바로 지운다."""
    require(req, "rules.apply")
    from app import rulemap
    up = req.files.get("file")
    if not up or not up.data:
        return _redirect_msg("/rules/profiles?p=" + _q("전체") + "&mode=sparrow", "보고서 파일을 선택해 주세요.", "warn")
    ext = Path(up.safe_name).suffix.lower()
    if ext not in (".pdf", ".csv", ".xlsx"):
        return _redirect_msg("/rules/profiles?p=" + _q("전체") + "&mode=sparrow", "PDF · CSV · XLSX 만 읽을 수 있습니다.", "warn")
    tmp_dir = config.DATA_DIR / "uploads" / "profiles"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    tmp = tmp_dir / (store.now().replace(":", "").replace(" ", "_") + ext)
    try:
        tmp.write_bytes(up.data)
        names, counts = rulemap.detect_sparrow_checkers(tmp)
    except Exception as exc:                        # noqa: BLE001
        logger.error("profiles.sparrow_detect", "스패로우 보고서 읽기 실패", exc)
        return _redirect_msg("/rules/profiles?p=" + _q("전체") + "&mode=sparrow", "보고서를 읽지 못했습니다 — 스패로우 분석 보고서 PDF 또는 CSV/XLSX 내보내기 파일인지 확인해 주세요.", "warn")
    finally:
        tmp.unlink(missing_ok=True)
    if not names:
        return _redirect_msg("/rules/profiles?p=" + _q("전체") + "&mode=sparrow", "보고서에서 체커를 찾지 못했습니다.", "warn")
    store.set_setting("sparrow_detect:" + req.username, json.dumps({"counts": counts, "source": up.safe_name[:120], "at": store.now()}, ensure_ascii=False))
    store.audit("user", req.username, "스패로우 보고서 체커 인식", target=up.safe_name[:100], detail=f"체커 {len(names)}개 · {sum(counts.values())}건", ip=req.ip)
    return _redirect_msg("/rules/profiles?p=" + _q("전체") + "&mode=sparrow&detect=1", f"보고서 '{up.safe_name}' 에서 체커 {len(names)}개({sum(counts.values()):,}건)를 인식해 체크했습니다. 이름을 넣고 [새 프로필로 저장] 하세요.")


@router.post("/rules/profiles/delete")
def profiles_delete(req: Request) -> Response:
    require(req, "rules.apply")
    from app import profiles
    n = req.f("name")
    st = profiles.load_state()
    if n not in st["custom"]:
        raise HttpError(404, "프로필이 없습니다")
    rs = load_rules()
    before = profiles.spec_of(n, st)
    ids_before = profiles.resolve_ids(n, rs)
    profiles.delete_custom(n)
    _ph_record(req, n, "삭제", profiles.mode_of(n, st), before, None, ids_before, set(), rs)
    store.audit("user", req.username, "프로필 삭제", target=n, ip=req.ip)
    return _redirect_msg("/rules/profiles/history?p=" + _q(n), f"프로필 '{n}' 을 삭제했습니다. 아래 이력의 [이 변경 전으로] 로 되살릴 수 있습니다.")


@router.post("/rules/profiles/revert")
def profiles_revert(req: Request) -> Response:
    require(req, "rules.apply")
    from app import profiles
    h = store.profile_history_get(int(req.f("hid") or 0))
    if h is None:
        raise HttpError(404, "이력이 없습니다")
    n = h["profile"]
    if n in profiles.BUILTIN:
        raise HttpError(400, "내장 프로필은 되돌릴 수 없습니다")
    rs = load_rules()
    st = profiles.load_state()
    cur = profiles.spec_of(n, st) if n in st["custom"] else None
    ids_cur = profiles.resolve_ids(n, rs) if n in st["custom"] else set()
    target = json.loads(h["before"]) if h["before"] else None
    profiles.restore_custom(n, target)
    ids_new = profiles.resolve_ids(n, rs) if target else set()
    _ph_record(req, n, "되돌리기", profiles.mode_of(n), cur, target, ids_cur, ids_new, rs)
    profiles.detect_ruleset_changes(rs)
    store.audit("user", req.username, "프로필 되돌리기", target=n, detail=f'이력 #{h["id"]} ({h["at"]} {h["action"]}) 전으로', ip=req.ip)
    if target:
        return _redirect_msg("/rules/profiles?p=" + _q(n), f"프로필 '{n}' 을 {h['at']} 변경 전 상태(v{h['rev']} 이전)로 되돌렸습니다 ({len(ids_new)}개 규칙).")
    return _redirect_msg("/rules/profiles", f"프로필 '{n}' 은 그 시점에 없던 프로필이라 삭제 상태로 되돌렸습니다.")


@router.get("/rules/package")
def rules_package(req: Request) -> Response:
    require(req, "rules.view")
    from app import guideline_import
    out_dir = config.DATA_DIR / "packages"
    out_dir.mkdir(parents=True, exist_ok=True)
    p = guideline_import.export_package(out_dir)
    store.audit("user", req.username, "지표 패키지 내려받기", target=p.name, ip=req.ip)
    return Response.file(Path(p))


@router.post("/rules/selftest")
def rules_selftest(req: Request) -> Response:
    require(req, "rules.check")
    jid = jobs.submit("selftest", "지표 자체검증", {}, req.username)
    store.audit("user", req.username, "자체검증 요청", ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


@router.post("/rules/gate")
def rules_gate(req: Request) -> Response:
    require(req, "rules.check")
    jid = jobs.submit("gate", "품질 게이트 12항목", {}, req.username)
    store.audit("user", req.username, "품질 게이트 요청", ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


@router.get("/rules/guideline")
def guideline_page(req: Request) -> Response:
    require(req, "rules.view")
    from app import updater
    form = ""
    if auth.can(req.role, "rules.apply"):
        form = f"""<form method="post" action="/rules/guideline" enctype="multipart/form-data">{csrf(req)}
{form_row("지침 문서 · 규칙 표 · 지표 패키지", '<input type="file" name="file" required accept=".pdf,.hwpx,.docx,.txt,.xlsx,.csv,.zip,.json">', "PDF · HWPX · DOCX · TXT · XLSX · CSV · ZIP(지표 패키지) · JSON")}
{btn("① 읽기·인식 → ② 갱신안 → ③ 검증 (검토 화면으로)")}</form><p class="muted small">문서에서 보안약점 이름·번호를 인식 → 갱신안 → 9단계 검증(정규식 성능·예시 검출·오탐 회귀 …) 결과를 먼저 보여 주고, <b>④ [갱신 적용]</b> 을 눌러야 반영됩니다. 이전 지표는 자동 백업. 인터넷 불필요.</p>
<hr>{post_btn(req, "/rules/update/check", "최신 지표 확인 (갱신 URL · rules/packages 폴더)", "primary", small=False)} {post_btn(req, "/rules/online", "최신 지침 온라인 확인", "ghost", confirm="공식 출처(행안부·KISA·국정원·OWASP) 사이트에 접속 가능한지만 확인합니다(내용은 내려받지 않음). 폐쇄망에서는 실패가 정상입니다. 계속할까요?", small=False)}
<span class="muted small">인터넷이 되는 관리 PC 에서만 의미가 있습니다. 새 지침이 있으면 문서를 내려받아 위에 올리세요.</span>"""
    else:
        form = '<p class="muted">지표 적용은 시스템 관리자(admin)만 할 수 있습니다.</p>'
    b_rows = []
    for b in updater.list_backups():
        act = post_btn(req, "/rules/restore", "이 시점으로 되돌리기", "danger", {"folder": b.name}, "지표를 이 백업으로 되돌립니다. 계속하시겠습니까?") if auth.can(req.role, "rules.apply") else ""
        b_rows.append([e(b.name), _dt.datetime.fromtimestamp(b.stat().st_mtime).strftime("%Y-%m-%d %H:%M"), act])
    online = store.get_setting("online_check_result", "")
    if online:
        form += f'<pre class="detail" style="white-space:pre-wrap;margin-top:10px">{e(online)}</pre>'
    body = f'<div class="grid2">{card("지침 업로드 → 지표 최신화 (폐쇄망)", form)}{card("최근 검토 · 갱신 작업", _jobs_table("preview", 6) + _jobs_table("import", 6))}</div>' + \
        card("지표 백업 · 되돌리기", table(["백업", "시각", ""], b_rows, "백업이 없습니다.")) + card("갱신 보고서", _file_list(config.REPORT_DIR / "지표갱신", "*"))
    return Response.html(layout(req, "지침 업로드·갱신", body, "지침 문서를 올리면 검증을 통과한 것만 지표에 반영됩니다"))


@router.post("/rules/guideline")
def guideline_post(req: Request) -> Response:
    require(req, "rules.apply")
    up = req.files.get("file")
    if not up or not up.data:
        raise HttpError(400, "파일을 올려 주세요")
    if Path(up.safe_name).suffix.lower() not in (".pdf", ".hwpx", ".docx", ".txt", ".xlsx", ".csv", ".zip", ".json"):
        raise HttpError(400, "지원하지 않는 파일 형식입니다")
    base = config.DATA_DIR / "uploads" / "guideline"
    base.mkdir(parents=True, exist_ok=True)
    fp = base / f"{_dt.datetime.now():%Y%m%d_%H%M%S}_{up.safe_name}"
    fp.write_bytes(up.data)
    jid = jobs.submit("preview", f"지침 갱신안 검토 ({up.safe_name})", {"file": str(fp)}, req.username)
    store.audit("user", req.username, "지침 업로드 · 갱신안 검토 요청", detail=up.safe_name, ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


@router.post("/rules/guideline/apply")
def guideline_apply(req: Request) -> Response:
    require(req, "rules.apply")
    fp = Path(req.f("file"))
    base = (config.DATA_DIR / "uploads" / "guideline").resolve()
    if not fp.is_file() or base not in fp.resolve().parents:
        raise HttpError(400, "검토한 파일이 없습니다. 다시 올려 주세요.")
    jid = jobs.submit("import", f"지침 갱신 적용 ({fp.name[16:] or fp.name})", {"file": str(fp)}, req.username)
    store.audit("user", req.username, "지침 갱신 적용 요청", detail=fp.name, ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


@router.post("/rules/online")
def rules_online(req: Request) -> Response:
    require(req, "rules.apply")
    from app import updater
    ok, msg = updater.online_check(timeout=5)
    store.set_setting("online_check_result", f"[{store.now()}] {'접속 가능' if ok else '접속 불가'}\n{msg}")
    store.audit("user", req.username, "최신 지침 온라인 확인", detail="접속 가능" if ok else "접속 불가(폐쇄망)", ip=req.ip, ok=True)
    return _redirect_msg("/rules/guideline", "온라인 확인 결과를 아래에 표시했습니다." if ok else "인터넷에 연결할 수 없습니다(폐쇄망에서는 정상). 아래 안내를 참고하세요.", "ok" if ok else "warn")


@router.post("/rules/restore")
def rules_restore(req: Request) -> Response:
    require(req, "rules.apply")
    from app import updater
    name = req.f("folder")
    folder = next((b for b in updater.list_backups() if b.name == name), None)
    if folder is None:
        raise HttpError(404, "백업이 없습니다")
    ok, msg = updater.restore_backup(folder)
    store.audit("user", req.username, "지표 되돌리기", target=name, detail=msg[:200], ip=req.ip, ok=ok)
    return _redirect_msg("/rules/guideline", msg, "ok" if ok else "warn")


# ------------------------------------------------------------------ users
@router.get("/users")
def users_page(req: Request) -> Response:
    require(req, "users.manage")
    rows = []
    for u in auth.list_users():
        locked = u["locked_until"] and u["locked_until"] > store.now()
        acts = post_btn(req, f"/users/{u['id']}/toggle", "비활성" if u["active"] else "활성", "ghost", {"active": "0" if u["active"] else "1"})
        if locked or u["failed"]:
            acts += post_btn(req, f"/users/{u['id']}/unlock", "잠금 해제", "ghost")
        acts += btn("수정", f"/users/{u['id']}", "ghost", True)
        if u["username"] != req.username:
            acts += post_btn(req, f"/users/{u['id']}/delete", "삭제", "danger", {}, f"계정 {u['username']} 을 삭제합니다. 계속하시겠습니까?")
        rows.append([e(u["username"]), badge(auth.ROLE_LABEL.get(u["role"], u["role"]), "#222222" if u["role"] == "admin" else ("#4B5563" if u["role"] == "manager" else "#9CA3AF")),
                     e(u["name"] or ""), e(u["dept"] or ""), badge("활성", "#059669") if u["active"] else badge("비활성", "#9CA3AF"),
                     (badge("잠금", "#DC2626") if locked else "") + (badge("비밀번호 변경 필요", "#F59E0B") if u["must_change"] else ""), e(u["last_login"] or "-"), acts])
    form = f"""<form method="post" action="/users">{csrf(req)}{form_row("아이디", inp("username", required=True, extra='pattern="[A-Za-z0-9_.-]{3,40}"'), "영문·숫자·_ . - 3~40자")}
{form_row("임시 비밀번호", inp("password", typ="password", required=True), "9자 이상 · 2종류 이상. 첫 로그인 때 변경하게 됩니다.")}
{form_row("역할", select("role", [(k, v) for k, v in auth.ROLE_LABEL.items()], "manager"))}{form_row("이름", inp("name"))}{form_row("부서", inp("dept"))}{btn("계정 만들기")}</form>"""
    perm_rows = [[e(perm), *[("●" if auth.can(r, perm) else "") for r in auth.ROLES]] for perm in auth.PERMS]
    sess = [[e(s["username"]), e(auth.ROLE_LABEL.get(s["role"], "")), e(s["ip"] or ""), e(s["created_at"]), e(s["expires_at"])] for s in auth.active_sessions()]
    body = card("계정 목록", table(["아이디", "역할", "이름", "부서", "상태", "표시", "마지막 로그인", ""], rows), help_text="admin 은 계정·권한·설정·지표 적용을, 운영 관리자는 클라이언트·결과·점검·검증을 맡습니다.") + \
        f'<div class="grid2">{card("계정 추가", form)}{card("권한 매트릭스", table(["기능", "admin", "운영 관리자", "조회"], perm_rows))}</div>' + card("접속 중 세션", table(["아이디", "역할", "IP", "로그인", "만료"], sess, "없음"))
    return Response.html(layout(req, "계정 · 권한", body, "admin 계정과 별도 관리자 계정 · 역할별 권한", wide=True))


@router.post("/users")
def users_add(req: Request) -> Response:
    require(req, "users.manage")
    import re
    un = req.f("username")
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{3,40}", un):
        return _redirect_msg("/users", "아이디 형식이 올바르지 않습니다.", "warn")
    pw = req.form.get("password", "")
    prob = auth.password_problem(pw)
    if prob:
        return _redirect_msg("/users", prob, "warn")
    if auth.get_user_by_name(un):
        return _redirect_msg("/users", "이미 있는 아이디입니다.", "warn")
    auth.create_user(un, pw, req.f("role"), req.f("name"), req.f("dept"), must_change=True)
    store.audit("user", req.username, "계정 생성", target=un, detail=req.f("role"), ip=req.ip)
    return _redirect_msg("/users", f"계정 {un} 을 만들었습니다.")


@router.get("/users/<uid>")
def user_edit(req: Request) -> Response:
    require(req, "users.manage")
    u = auth.get_user(int(req.params["uid"]))
    if u is None:
        raise HttpError(404, "계정이 없습니다")
    f1 = f"""<form method="post" action="/users/{u['id']}">{csrf(req)}{form_row("아이디", e(u["username"]))}{form_row("역할", select("role", [(k, v) for k, v in auth.ROLE_LABEL.items()], u["role"]))}
{form_row("이름", inp("name", u["name"] or ""))}{form_row("부서", inp("dept", u["dept"] or ""))}{btn("저장")}</form>"""
    f2 = f"""<form method="post" action="/users/{u['id']}/password">{csrf(req)}{form_row("새 임시 비밀번호", inp("password", typ="password", required=True))}{btn("비밀번호 초기화", kind="danger")}</form>
<p class="muted small">초기화하면 그 계정의 세션이 모두 끊기고 첫 로그인 때 변경하게 됩니다.</p>"""
    body = f'<div class="grid2">{card("계정 정보", f1)}{card("비밀번호 초기화", f2)}</div>'
    return Response.html(layout(req, f"계정 · {u['username']}", body))


@router.post("/users/<uid>")
def user_edit_post(req: Request) -> Response:
    require(req, "users.manage")
    uid = int(req.params["uid"])
    u = auth.get_user(uid)
    if u is None:
        raise HttpError(404, "계정이 없습니다")
    role = req.f("role")
    if u["role"] == "admin" and role != "admin" and auth.count_admins() <= 1:
        return _redirect_msg(f"/users/{uid}", "마지막 admin 의 역할은 바꿀 수 없습니다.", "warn")
    auth.update_user(uid, role=role, name=req.f("name"), dept=req.f("dept"))
    store.audit("user", req.username, "계정 수정", target=u["username"], detail=role, ip=req.ip)
    return _redirect_msg("/users", "저장했습니다.")


@router.post("/users/<uid>/password")
def user_password(req: Request) -> Response:
    require(req, "users.manage")
    uid = int(req.params["uid"])
    u = auth.get_user(uid)
    if u is None:
        raise HttpError(404, "계정이 없습니다")
    prob = auth.password_problem(req.form.get("password", ""))
    if prob:
        return _redirect_msg(f"/users/{uid}", prob, "warn")
    auth.set_password(uid, req.form.get("password", ""), must_change=True)
    store.audit("user", req.username, "비밀번호 초기화", target=u["username"], ip=req.ip)
    return _redirect_msg("/users", f"{u['username']} 비밀번호를 초기화했습니다.")


@router.post("/users/<uid>/toggle")
def user_toggle(req: Request) -> Response:
    require(req, "users.manage")
    uid = int(req.params["uid"])
    u = auth.get_user(uid)
    if u is None:
        raise HttpError(404, "계정이 없습니다")
    on = req.f("active") == "1"
    if not on and u["role"] == "admin" and auth.count_admins() <= 1:
        return _redirect_msg("/users", "마지막 admin 은 비활성화할 수 없습니다.", "warn")
    auth.update_user(uid, active=on)
    store.audit("user", req.username, "계정 활성" if on else "계정 비활성", target=u["username"], ip=req.ip)
    return _redirect_msg("/users", "저장했습니다.")


@router.post("/users/<uid>/unlock")
def user_unlock(req: Request) -> Response:
    require(req, "users.manage")
    uid = int(req.params["uid"])
    auth.update_user(uid, unlock=True)
    store.audit("user", req.username, "계정 잠금 해제", target=str(uid), ip=req.ip)
    return _redirect_msg("/users", "잠금을 해제했습니다.")


@router.post("/users/<uid>/delete")
def user_delete(req: Request) -> Response:
    require(req, "users.manage")
    uid = int(req.params["uid"])
    u = auth.get_user(uid)
    if u is None:
        raise HttpError(404, "계정이 없습니다")
    if u["username"] == req.username:
        return _redirect_msg("/users", "자기 계정은 삭제할 수 없습니다.", "warn")
    if u["role"] == "admin" and auth.count_admins() <= 1:
        return _redirect_msg("/users", "마지막 admin 은 삭제할 수 없습니다.", "warn")
    auth.delete_user(uid)
    store.audit("user", req.username, "계정 삭제", target=u["username"], ip=req.ip)
    return _redirect_msg("/users", "삭제했습니다.")


# ------------------------------------------------------------------ audit
@router.get("/audit")
def audit_page(req: Request) -> Response:
    require(req, "audit.view")
    kw, at, day = req.q("q"), req.q("type"), req.q("day")
    st = store.audit_stats()
    head = kpi_row([kpi("최근 14일 기록", sum(r["c"] for r in st["by_day"]), "#222222"), kpi("로그인", st["logins"], "#222222"), kpi("실패 · 거부", st["fails"], "#DC2626")])
    rows = [[e(r["at"]), badge({"user": "사용자", "client": "클라이언트", "system": "시스템"}.get(r["actor_type"], r["actor_type"]),
                               {"user": "#2563EB", "client": "#059669", "system": "#6B7280"}.get(r["actor_type"], "#6B7280")),
             e(r["actor"]), (e(r["action"]) if r["ok"] else f'<span style="color:#DC2626">{e(r["action"])}</span>'), e(r["target"] or ""), e(r["detail"] or ""), e(r["ip"] or "")]
            for r in store.list_audit(500, kw, at, day)]
    filt = f"""<form method="get" action="/audit" class="filters">{inp("q", kw, "누가 · 무엇을 · 대상 검색")}
{select("type", [("", "주체 전체"), ("user", "사용자"), ("client", "클라이언트"), ("system", "시스템")], at)}{inp("day", day, "일자 (예: 2026-09-22)")}
<button class="btn ghost small">조회</button> {btn("CSV 내려받기", "/audit/csv?q=" + _q(kw) + "&type=" + _q(at) + "&day=" + _q(day), "ghost", True)}</form>"""
    body = head + f'<div class="grid2">{card("일자별 기록 (최근 14일)", bar_chart([(r["d"][5:], r["c"]) for r in st["by_day"]], title="일자별 이용 기록 건수 (최근 14일)"), help_text="하루에 남은 이용 이력 건수(사용자 · 클라이언트 · 시스템 모두). 가장 많은 날은 강조색으로 표시되고, 막대에 마우스를 올리면 값이 보입니다.")}{card("자주 일어난 동작 (상위)", hbar_chart([(r["action"], r["c"]) for r in st["by_action"]], title="자주 일어난 동작"), help_text="최근 14일 동안 가장 많이 기록된 동작. 로그인 실패나 거부가 위에 있으면 원인을 확인하세요.")}</div>' + \
        card("이용 이력", filt + table(["시각", "주체", "누가", "동작", "대상", "내용", "IP"], rows, "기록이 없습니다."), help_text="로그인 · 클라이언트 등록/접속/업로드 · 지표 변경 · 작업 실행 · 권한 거부가 모두 남습니다. 삭제할 수 없습니다.")
    return Response.html(layout(req, "이용 이력", body, "누가 · 언제 · 무엇을 — 사용자 · 클라이언트 · 시스템", wide=True))


@router.get("/audit/csv")
def audit_csv(req: Request) -> Response:
    require(req, "audit.view")
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["시각", "주체", "누가", "동작", "대상", "내용", "IP", "성공"])
    for r in store.list_audit(5000, req.q("q"), req.q("type"), req.q("day")):
        w.writerow([r["at"], r["actor_type"], r["actor"], r["action"], r["target"], r["detail"], r["ip"], r["ok"]])
    store.audit("user", req.username, "이용 이력 내려받기", ip=req.ip)
    return Response(("﻿" + buf.getvalue()).encode("utf-8"), 200, "text/csv; charset=utf-8",
                    [("Content-Disposition", "attachment; filename*=UTF-8''" + _q(f"이용이력_{_dt.datetime.now():%Y%m%d_%H%M}.csv"))])


# ------------------------------------------------------------------ errors / settings
@router.get("/errors")
def errors_page(req: Request) -> Response:
    require(req, "errors.view")
    rows = [[e(r["occurred_at"]), e(r["level"]), e(r["source"] or ""), str(r["scan_id"] or ""), e((r["message"] or "")[:300])] for r in db.get_errors(None, 300)]
    logs = _file_list(config.LOG_DIR, "*.txt", 40)
    import platform
    import sys as _sys
    env = table(["항목", "값"], [["프로그램", f"{e(config.SERVER_NAME)} v{e(config.APP_VERSION)}"], ["Python", e(_sys.version.split()[0])], ["OS", e(platform.platform())],
                                ["데이터 폴더", e(str(config.DATA_DIR))], ["지표 폴더", e(str(config.RULES_DIR))], ["DB", e(str(config.DB_PATH))],
                                ["현재 시각", e(store.now())]])
    settings = ""
    if auth.can(req.role, "settings"):
        s = store.all_settings()
        settings = card("서버 설정", f"""<form method="post" action="/settings">{csrf(req)}
{form_row("세션 유지 시간(시간)", inp("session_hours", s["session_hours"], typ="number", extra='min="1" max="72"'))}
{form_row("로그인 잠금 — 실패 횟수 / 잠금 분", inp("lock_after", s["lock_after"], typ="number", extra='min="3" max="20" style="width:90px"') + " / " + inp("lock_minutes", s["lock_minutes"], typ="number", extra='min="1" max="1440" style="width:90px"'))}
{form_row("클라이언트 상태 보고 주기(분)", inp("heartbeat_minutes", s["heartbeat_minutes"], typ="number", extra='min="1" max="60"'), "이 주기의 3배 안에 보고가 없으면 '오프라인' 으로 봅니다.")}
{form_row("서버 점검 허용 루트 (한 줄에 하나)", f'<textarea name="scan_roots" rows="3">{e(s.get("scan_roots", ""))}</textarea>', "서버 점검·사전점검에서 고를 수 있는 최상위 폴더. 비워 두면 서버 PC 전체(Windows · Program Files · ProgramData · AppData · 휴지통 등 시스템 폴더와 서버 데이터 폴더 제외)를 [📁 폴더 찾기] 로 고를 수 있고, 적으면 그 폴더 안으로만 제한됩니다. 업로드 폴더는 항상 포함.")}
{form_row("지표 갱신 출처 URL (선택)", inp("rules_update_url", s.get("rules_update_url", ""), "예) http://내부배포서버/scanner-rules"), "사내 배포 서버에 latest.json(version · file) 과 지표패키지 ZIP 을 두면 서버가 켜질 때 자동으로 확인해 적용 여부를 묻습니다. 폐쇄망이면 비워 두고 rules/packages 폴더에 ZIP 을 넣으세요.")}
{form_row("접속 허용 범위", f'<label><input type="checkbox" name="allow_public" value="1"{" checked" if s.get("allow_public", "") == "1" else ""}> 사설망(사내 LAN) 밖 주소의 접속도 허용</label>', "기본은 꺼짐 — 사설 IP(10.x · 172.16~31.x · 192.168.x)·루프백에서 온 요청만 받습니다. 폐쇄망 도구이므로 특별한 사유가 없으면 켜지 마세요. (인증 실패가 1분에 20회를 넘는 주소는 5분간 자동 차단)")}
{btn("저장")}</form>""")
    env_act = post_btn(req, "/errors/check", "환경 점검 실행 (16항목)", "primary", confirm="Python · 라이브러리 · 폴더 권한 · DB · 지표 · 예제 점검까지 16항목을 확인합니다(1분 안팎). 실행할까요?") if auth.can(req.role, "settings") else ""
    body = selfcheck_card(req) + f'<div class="grid2">{card("서버 환경", env, env_act + " " + _jobs_table("check", 3), "v5 의 [환경 점검] 과 같은 16항목 체크리스트를 서버에서 실행합니다.")}{settings}</div>' + \
        card("오류 이력 (DB)", table(["시각", "수준", "출처", "점검", "내용"], rows, "오류가 없습니다.")) + card("오류 로그 파일 (TXT)", logs)
    return Response.html(layout(req, "오류 · 환경", body, "오류 로그 · 서버 환경 · 설정", wide=True))


@router.post("/errors/check")
def errors_check(req: Request) -> Response:
    require(req, "settings")
    jid = jobs.submit("check", "환경 점검 (16항목)", {}, req.username)
    store.audit("user", req.username, "환경 점검 요청", ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


@router.post("/settings")
def settings_post(req: Request) -> Response:
    require(req, "settings")
    for k in ("session_hours", "lock_after", "lock_minutes", "heartbeat_minutes"):
        v = req.f(k)
        if not v.isdigit():
            return _redirect_msg("/errors", f"{k} 값은 숫자여야 합니다.", "warn")
        store.set_setting(k, str(int(v)))
    roots = "\n".join(x.strip() for x in req.form.get("scan_roots", "").splitlines() if x.strip())[:4000]
    store.set_setting("scan_roots", roots)
    url = req.f("rules_update_url")[:500]
    if url and not (url.startswith("http://") or url.startswith("https://")):
        return _redirect_msg("/errors", "지표 갱신 출처 URL 은 http:// 또는 https:// 로 시작해야 합니다.", "warn")
    store.set_setting("rules_update_url", url)
    allow_public = "1" if req.form.get("allow_public") == "1" else ""
    if allow_public != str(store.get_setting("allow_public", "")):
        store.audit("user", req.username, "접속 허용 범위 변경", detail="사설망 밖 허용" if allow_public else "사설망 전용", ip=req.ip)
    store.set_setting("allow_public", allow_public)
    store.audit("user", req.username, "서버 설정 변경", detail=f"roots={roots[:100]}", ip=req.ip)
    return _redirect_msg("/errors", "설정을 저장했습니다.")


# ------------------------------------------------------------------ 최신 지표 자동 확인 · 적재 (v6.2)
_pending_update: Dict[str, Any] = {}


def _update_hero(req: Request, rs) -> str:
    """v7.0 지표 관리 맨 위 '최신 지표 확인·적용' 강조 패널 — 현재 지표 버전 · 마지막 확인 · 새 버전 여부 · 큰 단추 하나."""
    info = pending_rules_update() or {}
    cur = str(rs.meta.get("ruleset_version", ""))
    upd = str(rs.meta.get("ruleset_updated", ""))
    newer = info.get("version") and info.get("version") > cur
    checked = info.get("checked") or "-"
    can = auth.can(req.role, "rules.apply")
    if newer:
        st = f'<span class="hero-badge new">새 지표 v{e(info["version"])} 있음</span><span class="muted small">출처 {e(str(info.get("source", ""))[:60])}</span>'
        btn_main = post_btn(req, "/rules/update/now", "⟳ 최신 지표 지금 적용 (검토 → 적용)", "primary", small=False) if can else badge("관리자(admin)만 적용 가능", "#9CA3AF")
    else:
        st = f'<span class="hero-badge ok">현재 최신 ✓</span><span class="muted small">마지막 확인 {e(str(checked))}' + (f' · 출처 오류: {e(str(info.get("url_error"))[:60])}' if info.get("url_error") else "") + "</span>"
        btn_main = post_btn(req, "/rules/update/now", "⟳ 최신 지표 확인·적용", "primary", small=False) if auth.can(req.role, "rules.view") else ""
    sub = (btn("지표 패키지 직접 올리기", "/rules/guideline", "ghost", True) + " " + btn("갱신 출처(URL·폴더) 설정", "/settings", "ghost", True))
    return (f'<section class="card hero-update"><div class="hero-l"><div class="hero-title">최신 지표 적용</div>'
            f'<div class="hero-ver">지표 <b>{e(cur)}</b> <span class="muted">({e(upd)}) · 규칙 {rs.rule_count}개 · 근거 지침 {len(rs.guidelines)}종</span></div>'
            f'<div class="hero-st">{st}</div></div><div class="hero-r">{btn_main}<div class="hero-sub">{sub}</div></div></section>')


@router.post("/rules/update/now")
def rules_update_now(req: Request) -> Response:
    """v7.0 원클릭: 출처(사내 URL · rules/packages 폴더)를 다시 확인하고 새 지표가 있으면 바로 내려받아 검토 작업으로 넘긴다.
    적용은 여전히 검토 결과를 보고 관리자가 [④ 갱신 적용] 을 눌러야 반영된다(지표가 자동으로 바뀌는 일은 없음)."""
    require(req, "rules.view")
    info = check_rules_update(force=True)
    store.audit("user", req.username, "최신 지표 확인·적용", detail=info.get("version", "없음") if info else "없음", ip=req.ip)
    if info and info.get("version") and auth.can(req.role, "rules.apply"):
        return rules_update_apply(req)
    if info and info.get("version"):
        return _redirect_msg("/rules", f"새 지표 {info['version']} 을 찾았습니다 — 적용은 시스템 관리자(admin)가 할 수 있습니다.", "warn")
    p = pending_rules_update()
    return _redirect_msg("/rules", "현재 지표가 최신입니다." + (f" (갱신 출처 접속 오류: {p['url_error']})" if p.get("url_error") else "") + " 새 패키지가 생기면 사내 갱신 출처 URL 또는 rules\\packages 폴더에서 자동으로 찾습니다.", "ok")


def _pkg_version(zp: Path) -> str:
    """지표 패키지 ZIP 안의 ruleset_kr.json 에서 버전을 읽는다 (ZIP 이 아니면 '')."""
    import zipfile
    try:
        with zipfile.ZipFile(zp) as z:
            for n in z.namelist():
                if n.endswith("ruleset_kr.json"):
                    return str(json.loads(z.read(n).decode("utf-8")).get("ruleset_version") or "")
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.rules_update.pkg", exc)
    return ""


def check_rules_update(force: bool = False) -> Dict[str, Any]:
    """새 지표 패키지를 찾는다. 출처 ① 관리자가 설정한 갱신 URL(사내 서버 · {url}/latest.json) ② rules/packages · data_server/uploads/packages 폴더의 ZIP.
    현재 지표보다 버전 문자열이 큰 것만 후보. 내용은 자동 적용하지 않고 관리자가 확인(검토 → 적용)한다."""
    global _pending_update
    cur = store._current_rules_version()
    best: Dict[str, Any] = {}
    for d in (config.RULES_DIR / "packages", config.DATA_DIR / "uploads" / "packages"):
        if d.is_dir():
            for zp in sorted(d.glob("*.zip")):
                v = _pkg_version(zp)
                if v and v > cur and v > best.get("version", ""):
                    best = {"version": v, "source": "폴더 " + str(d), "file": str(zp), "kind": "local"}
    url = store.get_setting("rules_update_url", "").strip().rstrip("/")
    if url:
        try:
            import urllib.request
            if not url.startswith(("http://", "https://")):
                raise ValueError("갱신 출처 URL 은 http/https 만 허용")
            with urllib.request.urlopen(urllib.request.Request(url + "/latest.json", headers={"User-Agent": "SecurityScanner/" + config.APP_VERSION}), timeout=8) as r:
                meta = json.loads(r.read(1024 * 64).decode("utf-8"))
            v = str(meta.get("version") or "")
            if v and v > cur and v > best.get("version", ""):
                best = {"version": v, "source": url, "file": url + "/" + str(meta.get("file") or f"지표패키지_v{v}.zip"), "kind": "url", "updated": str(meta.get("updated") or "")}
        except Exception as exc:                               # noqa: BLE001
            logger.quiet("server.rules_update.url", exc)
            best.setdefault("url_error", f"{exc.__class__.__name__}: {exc}")
    best["current"] = cur
    best["checked"] = store.now()
    best["ignored"] = bool(best.get("version")) and store.get_setting("rules_update_ignore", "") == best.get("version")
    _pending_update = best
    store.set_setting("rules_update_last", json.dumps(best, ensure_ascii=False))
    return best if best.get("version") and not best["ignored"] else {}


def pending_rules_update() -> Dict[str, Any]:
    if not _pending_update:
        try:
            return json.loads(store.get_setting("rules_update_last", "") or "{}")
        except Exception:                                      # noqa: BLE001
            return {}
    return _pending_update


@router.post("/rules/update/check")
def rules_update_check(req: Request) -> Response:
    require(req, "rules.view")
    info = check_rules_update(force=True)
    store.audit("user", req.username, "최신 지표 확인", detail=info.get("version", "없음"), ip=req.ip)
    if info:
        return _redirect_msg("/", f"새 지표 {info['version']} 을 찾았습니다 (현재 {info['current']}). 아래 안내에서 적용 여부를 정하세요.")
    p = pending_rules_update()
    return _redirect_msg("/rules/guideline", "현재 지표가 최신입니다." + (f" (출처 오류: {p['url_error']})" if p.get("url_error") else "") + " 갱신 출처 폴더: rules\\packages", "ok")


@router.post("/rules/update/apply")
def rules_update_apply(req: Request) -> Response:
    """새 지표 패키지를 내려받아(또는 폴더에서) 검토 작업(preview)으로 넘긴다 — 관리자가 결과를 보고 [④ 갱신 적용] 을 눌러야 반영."""
    require(req, "rules.apply")
    info = pending_rules_update()
    if not info.get("version"):
        return _redirect_msg("/", "적용할 새 지표가 없습니다.", "warn")
    base = config.DATA_DIR / "uploads" / "guideline"
    base.mkdir(parents=True, exist_ok=True)
    dest = base / f"{_dt.datetime.now():%Y%m%d_%H%M%S}_지표패키지_v{info['version']}.zip"
    if info.get("kind") == "url":
        import urllib.request
        if not str(info["file"]).startswith(("http://", "https://")):
            raise ValueError("지표 패키지 주소는 http/https 만 허용")
        with urllib.request.urlopen(urllib.request.Request(info["file"], headers={"User-Agent": "SecurityScanner/" + config.APP_VERSION}), timeout=30) as r:
            data = r.read(200 * 1024 * 1024)
        dest.write_bytes(data)
    else:
        import shutil
        shutil.copy2(info["file"], dest)
    if _pkg_version(dest) != info["version"]:
        return _redirect_msg("/", "내려받은 패키지의 버전이 안내와 다릅니다. 적용하지 않았습니다.", "warn")
    jid = jobs.submit("preview", f"새 지표 검토 (v{info['version']})", {"file": str(dest)}, req.username)
    store.audit("user", req.username, "새 지표 검토 요청", detail=info["version"], ip=req.ip)
    return Response.redirect(f"/jobs/{jid}")


@router.post("/rules/update/ignore")
def rules_update_ignore(req: Request) -> Response:
    require(req, "rules.apply")
    v = req.f("version")
    store.set_setting("rules_update_ignore", v)
    store.audit("user", req.username, "새 지표 건너뜀", detail=v, ip=req.ip)
    _pending_update["ignored"] = True
    return _redirect_msg("/", f"지표 {v} 안내를 더 이상 보이지 않습니다. (지표 관리 → 최신 지표 확인으로 다시 볼 수 있음)")


@router.post("/rules/popup/seen")
def rules_popup_seen(req: Request) -> Response:
    require(req, "dashboard")
    store.set_setting("rules_popup_seen", store._current_rules_version())
    return Response.redirect("/")


def rules_update_popup(req: Request) -> str:
    """대시보드 팝업 — ① 새 지표가 있으면 적용 여부 ② 처음 구동이면 현재 지표·갱신 출처 안내 (한 번만)."""
    info = pending_rules_update()
    cur = store._current_rules_version()
    can = auth.can(req.role, "rules.apply")
    if info.get("version") and not info.get("ignored") and can:
        body = (f'<h2>새 점검 지표가 있습니다</h2><p>현재 <b>{e(cur)}</b> → 새 지표 <b>{e(info["version"])}</b>'
                f'<br><span class="muted small">출처: {e(info.get("source", ""))}{(" · " + e(info.get("updated", ""))) if info.get("updated") else ""}</span></p>'
                '<p>적용하면 ① 읽기·인식 ② 갱신안 ③ 9단계 검증 결과를 먼저 보여 주고, 확인한 뒤 ④ [갱신 적용] 을 눌러야 반영됩니다. 이전 지표는 자동 백업되고, 클라이언트는 자동 동기화로 받습니다.</p>'
                f'<div class="filters">{post_btn(req, "/rules/update/apply", "검토 후 적용하기", "primary", small=False)} {post_btn(req, "/rules/update/ignore", "이 버전 건너뛰기", "ghost", {"version": info["version"]}, small=False)} '
                '<a class="btn ghost" href="#" data-close="1">나중에</a></div>')
        return f'<div class="modal auto" id="rules-update"><div class="modal-b">{body}</div></div>'
    if store.get_setting("rules_popup_seen", "") != cur and can:
        chk = " · 갱신 출처(URL): " + e(store.get_setting("rules_update_url", "")) if store.get_setting("rules_update_url", "") else " · 갱신 출처(URL) 미설정"
        body = (f'<h2>점검 지표 상태</h2><p>현재 지표 <b>{e(cur)}</b> — 서버가 켜질 때 새 지표를 자동으로 확인했고, 지금은 최신입니다.{chk}</p>'
                '<p class="muted small">새 지표는 ① [오류·환경 → 서버 설정] 의 갱신 URL(사내 배포 서버 · latest.json) ② rules\\packages 폴더에 넣은 지표패키지 ZIP ③ [지표 관리 → 지침 업로드] 세 가지로 들어옵니다. '
                '발견되면 이 창이 다시 떠서 적용 여부를 묻습니다. 폐쇄망이라 기관 사이트에서 자동으로 내려받지는 않습니다.</p>'
                f'<div class="filters">{post_btn(req, "/rules/popup/seen", "확인", "primary", small=False)} {btn("최신 지표 확인 · 지침 업로드", "/rules/guideline", "ghost")} <a class="btn ghost" href="#" data-close="1">나중에</a></div>')
        return f'<div class="modal auto" id="rules-update"><div class="modal-b">{body}</div></div>'
    return ""


# ------------------------------------------------------------------ 서버 운영 환경 자동 점검 (v6.2)
@router.post("/errors/selfcheck")
def errors_selfcheck(req: Request) -> Response:
    require(req, "errors.view")
    from . import selfcheck
    r = selfcheck.run(req.h.server.server_port, req.h.use_tls)
    store.audit("user", req.username, "운영 환경 자체점검", detail=r.summary()[:200], ip=req.ip, ok=r.passed)
    return _redirect_msg(req.f("back") if req.f("back").startswith("/") else "/errors", r.summary(), "ok" if r.passed else "warn")


def selfcheck_card(req: Request, compact: bool = False) -> str:
    from . import selfcheck
    r = selfcheck.last()
    act = post_btn(req, "/errors/selfcheck", "다시 점검", "ghost", {"back": req.path if req.path != "/" else "/"})
    if r is None:
        return card("서버 운영 환경 자동 점검", '<p class="empty">아직 점검하지 않았습니다 (서버가 켜지고 2초 뒤 자동 실행).</p>', act)
    rows = [[str(i.no), e(i.name), badge("정상", "#059669") if i.ok else (badge("경고", "#F59E0B") if i.warn else badge("실패", "#DC2626")), e(i.detail)] for i in r.items]
    head = f'<div class="flash {"ok" if r.passed else "warn"}" style="margin-bottom:10px">{e(r.summary())} · {e(r.started)}</div>'
    if compact:
        bad = [i for i in r.items if not i.ok]
        rows = [[str(i.no), e(i.name), badge("경고", "#F59E0B") if i.warn else badge("실패", "#DC2626"), e(i.detail)] for i in bad]
        body = head + (table(["#", "항목", "결과", "내용"], rows) if rows else '<p class="muted small" style="margin:0">12항목 모두 정상입니다. 자세한 내용은 [11 오류·환경].</p>')
    else:
        body = head + table(["#", "항목", "결과", "내용"], rows)
    return card("서버 운영 환경 자동 점검 (12항목)", body, act, "서버가 켜질 때와 [다시 점검] 을 누를 때 데이터 폴더 · DB · 지표 · 자체검증 · 오탐 목록 · 작업 실행기 · 엔진 명령 · PDF · 화면 파일 · 디스크 · LAN · API 를 확인합니다.")


# ------------------------------------------------------------------ 오탐 관리 (v6.0 · 오탐 0% 로 가는 서버 기능)
@router.get("/fp")
def fp_page(req: Request) -> Response:
    require(req, "rules.check")
    from app import suppress
    st = store.fp_stats()
    items = suppress.load(force=True)
    head = kpi_row([kpi("오탐 확정(배포 목록)", len(items), "#222222", "rules/fp/suppressions.json → 클라이언트 지표 동기화로 배포"),
                    kpi("오탐 표시 누적", st["n_marks"], "#F59E0B", f"전체 발견 {num(st['n_findings'])}건 중"),
                    kpi("전체 오탐률", f"{st['overall_rate']:.1f}%", "#DC2626" if st["overall_rate"] > 5 else "#059669", "사람이 확정한 오탐 ÷ 발견"),
                    kpi("정밀도", f"{100 - st['overall_rate']:.1f}%", "#059669", "목표 100% (오탐 0%)")])
    r_rows = [[e(r["rule_id"]), e(r["rule_name"]), sev(r["severity"]), num(r["total"]), num(r["fp"]),
               f'<b style="color:{"#DC2626" if r["rate"] > 20 else ("#F59E0B" if r["rate"] > 0 else "#059669")}">{r["rate"]:.1f}%</b>'] for r in st["rules"][:60]]
    s_rows = []
    can_apply = auth.can(req.role, "rules.apply")
    for it in items[::-1][:300]:
        act = post_btn(req, "/fp/remove", "해제", "danger", {"fp": it.get("fp", ""), "scope": it.get("scope", "snippet"), "rule_id": it["rule_id"]},
                       "이 오탐 확정을 해제하면 다음 점검부터 다시 보고됩니다. 계속하시겠습니까?") if can_apply else ""
        s_rows.append([e(it["rule_id"]), badge({"snippet": "코드 줄", "file": "파일", "rule": "규칙 전체"}.get(it.get("scope", "snippet"), it.get("scope", "")), "#2563EB"),
                       f'<span class="path">{e(it.get("rel_path", ""))}</span>', f'<code class="snip">{e(it.get("snippet", "")[:120])}</code>',
                       e(it.get("reason", "")), e(it.get("by", "")), e(it.get("at", "")), act])
    how = ("<p>① 점검 결과 화면에서 항목을 펼쳐 <b>[오탐으로 확정]</b> 을 누르면 사유와 함께 여기 목록에 들어옵니다. "
           "② 목록은 지표 패키지(rules/fp/suppressions.json)에 포함되어 <b>클라이언트의 [지표 동기화]</b> 로 배포되고, 서버·클라이언트 모두 다음 점검부터 그 항목을 보고하지 않습니다. "
           "③ 같은 규칙에서 오탐이 반복되면 지표 자체(정규식·문맥 조건)를 고쳐야 합니다 — 위 '규칙별 오탐률' 이 높은 규칙부터 [지표 관리] 에서 손봅니다. "
           "④ 자동 추정은 없습니다. 사람이 확인한 것만 오탐이며 누가·언제·왜 가 남습니다.</p>")
    body = head + card("오탐 0% 로 가는 절차", how) + \
        f'<div class="grid2">{card("규칙별 오탐률 (높은 순)", table(["규칙", "점검 항목", "위험도", "발견", "오탐 확정", "오탐률"], r_rows, "발견이 없습니다."))}' \
        f'{card("최근 오탐 표시", table(["규칙", "파일", "행", "사유", "누가", "시각"], [[e(r["rule_id"]), e(r["rel_path"]), str(r["line_no"]), e(r["reason"]), e(r["by"]), e(r["at"])] for r in st["recent"]], "아직 없습니다."))}</div>' + \
        card("배포되는 오탐 확정 목록 (rules/fp/suppressions.json)", table(["규칙", "범위", "파일", "코드", "사유", "누가", "시각", ""], s_rows, "오탐으로 확정한 항목이 없습니다."),
             btn("지표 패키지 내려받기", "/rules/package", "ghost", True), "이 목록에 걸린 발견은 결과에서 빠지고, 보고서 머리말에 '오탐 확정 목록으로 제외 n건' 으로 표시됩니다.")
    return Response.html(layout(req, "오탐 관리", body, "사람이 확정한 오탐을 서버가 배포 — 정밀도를 100% 로 끌어올리는 장치", wide=True))


@router.post("/scans/<sid>/fp")
def fp_mark(req: Request) -> Response:
    require(req, "rules.check")
    from app import suppress
    sid = int(req.params["sid"])
    fid = int(req.f("finding_id") or 0)
    with store.connect() as conn:
        f = conn.execute("SELECT * FROM findings WHERE id=? AND scan_id=?", (fid, sid)).fetchone()
    if f is None:
        raise HttpError(404, "발견 항목이 없습니다")
    scope = req.f("scope") or "snippet"
    if scope == "rule" and not auth.can(req.role, "rules.apply"):
        raise HttpError(403, "규칙 전체 끄기는 시스템 관리자만 할 수 있습니다")
    reason = req.f("reason")
    if len(reason) < 2:
        return _redirect_msg(f"/scans/{sid}", "오탐 사유를 적어 주세요(2자 이상).", "warn")
    entry = suppress.add(f["rule_id"], f["snippet"] or "", (f["rel_path"] or "").replace("\\", "/"), int(f["line_no"] or 0), reason, req.username, scope)
    store.add_fp_mark(sid, f, entry["fp"], scope, reason, req.username)
    store.audit("user", req.username, "오탐 확정", target=f"{f['rule_id']} {f['rel_path']}:{f['line_no']}", detail=f"{scope} · {reason}", ip=req.ip)
    return _redirect_msg(f"/scans/{sid}", f"{f['rule_id']} 항목을 오탐으로 확정했습니다. 다음 점검부터 제외됩니다(클라이언트는 지표 동기화 후).")


@router.post("/fp/remove")
def fp_remove(req: Request) -> Response:
    require(req, "rules.apply")
    from app import suppress
    ok = suppress.remove(req.f("fp"), req.f("scope") or "snippet", req.f("rule_id"))
    store.audit("user", req.username, "오탐 확정 해제", target=req.f("rule_id"), detail=req.f("fp")[:12], ip=req.ip, ok=ok)
    return _redirect_msg("/fp", "해제했습니다." if ok else "해당 항목이 없습니다.", "ok" if ok else "warn")


# ------------------------------------------------------------------ AI 연동 (v7.0) — 클로드 · GPT · 제미나이 · 그록 · (v7.0.4) 로컬 sLLM(LM Studio)
def _ai_local_card(req: Request, ai, st: dict, is_admin: bool) -> str:
    """v7.0.4 로컬 sLLM(LM Studio) 연결 화면 — 주소 · 모델 · 토큰 · 한도 · [모델 목록 불러오기] · [연결 확인] · 모델 표 · 준비 순서."""
    on, url = ai.local_on(), ai.local_url() or ai.LOCAL_URL_DEFAULT
    models = ai.cached_local_models()
    llm = [m for m in models if m.get("type") == "llm"]
    chosen = store.get_setting(f"ai_model_{ai.LOCAL}", "").strip()
    last = store.get_setting("ai_local_last", "")
    last_ok = last.startswith("정상")
    state = (badge("연결 확인됨", "#059669") if last_ok else badge("연결 실패", "#DC2626") if last else badge("아직 확인 안 함", "#9CA3AF"))
    head = (f'<div class="ai-prov-h" style="--pc:{ai.PROVIDERS[ai.LOCAL]["color"]}"><span class="ai-dot"></span><b>LM Studio 로컬 서버</b> '
            + (badge("사용", "#059669") if on else badge("꺼짐", "#9CA3AF")) + " " + state + (" " + badge("기본", "#2563EB") if st["provider"] == ai.LOCAL and on else "")
            + f'</div><p class="muted small ai-local-last">{e(last) if last else "LM Studio 서버를 켠 뒤 [모델 목록 불러오기] → [연결 확인] 을 눌러 주세요."}</p>')
    steps = ('<ol class="ai-local-steps"><li><b>LM Studio</b> 를 열고 쓸 모델을 내려받아 <b>로드</b>합니다.</li>'
             '<li>왼쪽 <b>Developer</b> 탭 → <b>Start server</b> 를 켭니다(기본 주소 <code>http://127.0.0.1:1234</code> · 명령으로는 <code>lms server start</code>).</li>'
             '<li>이 화면에서 주소를 확인하고 <b>[저장]</b> → <b>[모델 목록 불러오기]</b> → 모델 선택 → <b>[연결 확인]</b>.</li>'
             '<li>위 <b>AI 연동 켜기</b> 가 켜져 있으면 오른쪽 아래 <b>[AI 도우미]</b> 봇창에서 「로컬 sLLM」 을 골라 질문합니다.</li></ol>'
             '<p class="muted small">LM Studio 가 <b>다른 PC</b> 에 있으면 그 PC 의 LM Studio 에서 <b>Serve on Local Network</b> 를 켜고 사내망 주소(예: http://192.168.0.20:1234)를 적습니다. '
             '이 PC 와 사내망(10.x · 172.16~31.x · 192.168.x) 주소만 받으며 외부(공인) 주소는 거부합니다. LM Studio 에서 <b>Require Authentication</b> 을 켰다면 API 토큰을 넣어 주세요.</p>')
    if is_admin:
        opts = [("", "자동 — 로드된 모델 사용")] + [(m["id"], m["id"] + (" · 로드됨" if m.get("loaded") else "")) for m in llm]
        if chosen and chosen not in [m["id"] for m in llm]:
            opts.append((chosen, chosen + " (직접 입력)"))
        tok_hint = ai.key_hint(ai.LOCAL)
        form = f"""<form method="post" action="/ai/local/save" class="ai-prov-f ai-local-f">{csrf(req)}
<label class="pf-ax"><input type="checkbox" name="on" value="1"{" checked" if on else ""}> <b>로컬 sLLM 사용</b> <span class="muted small">(봇창 · 클라이언트 AI 도우미의 제공사 목록에 「로컬 sLLM」 이 나타납니다)</span></label>
{form_row("서버 주소", inp("url", url, ai.LOCAL_URL_DEFAULT, required=True), "LM Studio 의 Developer 탭에 보이는 주소입니다. 이 PC(127.0.0.1 · localhost) 또는 사내망 주소만 쓸 수 있습니다. 뒤의 /v1 은 적지 않아도 됩니다.")}
{form_row("모델", select("model", opts, chosen), "[모델 목록 불러오기] 를 누르면 LM Studio 가 가진 대화용 모델이 여기에 나옵니다. '자동' 은 LM Studio 에 로드되어 있는 모델을 씁니다.")}
{form_row("", inp("model_custom", "", "목록에 없으면 모델 이름을 직접 적기 (예: qwen2.5-7b-instruct)"))}
{form_row("API 토큰 (선택)", inp("token", "", (tok_hint + "  (바꾸려면 새 토큰 입력 · 비우면 유지)") if tok_hint else "LM Studio 에서 인증을 켠 경우에만", typ="password"), "LM Studio 0.4.0 이상에서 Require Authentication 을 켰을 때만 필요합니다. 이 서버 PC 의 설정 DB 에만 저장됩니다.")}
<div class="ai-local-nums">{form_row("응답 제한 시간(초)", inp("timeout", str(ai.local_timeout()), "120", typ="number", extra=f'min="{ai.LOCAL_TIMEOUT_MIN}" max="{ai.LOCAL_TIMEOUT_MAX}"'), "로컬 모델은 외부 서비스보다 느릴 수 있어 따로 둡니다. 10~180초.")}
{form_row("최대 답 길이(토큰)", inp("max_tokens", str(ai.local_max_tokens()), "1500", typ="number", extra=f'min="{ai.LOCAL_TOKENS_MIN}" max="{ai.LOCAL_TOKENS_MAX}"'), "길수록 답이 길어지고 오래 걸립니다. 64~8000.")}
{form_row("창의성(temperature)", inp("temp", f"{ai.local_temperature():.1f}", "0.3", typ="number", extra='min="0" max="2" step="0.1"'), "낮을수록 일정하고 사실 위주의 답을 냅니다. 보안 안내에는 0.2~0.4 를 권장합니다.")}</div>
<div class="filters"><button class="btn primary small">저장</button></div></form>
<div class="filters">{post_btn(req, "/ai/local/models", "모델 목록 불러오기", "ghost")} {post_btn(req, "/ai/test", "연결 확인", "ghost", {"provider": ai.LOCAL})} {post_btn(req, "/ai/default", "기본으로", "ghost", {"provider": ai.LOCAL}) if on and st["provider"] != ai.LOCAL else ""} {post_btn(req, "/ai/clear", "토큰 삭제", "danger", {"provider": ai.LOCAL}, "저장된 API 토큰을 삭제합니다. 계속할까요?") if tok_hint else ""}</div>"""
    else:
        form = f'<p class="muted small">주소 {e(url)} · 모델 {e(ai.model_of(ai.LOCAL))} · {"사용" if on else "꺼짐"}</p>'
    rows = [(e(m["id"]), "대화용" if m.get("type") == "llm" else ("임베딩" if m.get("type") == "embedding" else e(str(m.get("type")))),
             badge("로드됨", "#059669") if m.get("loaded") else ("-" if m.get("loaded") is None else badge("대기", "#9CA3AF")),
             f'{int(m.get("ctx") or 0):,}' if m.get("ctx") else "-", e(str(m.get("quant") or "-")),
             badge("선택됨", "#2563EB") if m["id"] == chosen else "") for m in models]
    tbl = table(["모델", "종류", "상태", "컨텍스트 길이", "양자화", ""], rows, "아직 불러온 모델이 없습니다 — LM Studio 서버를 켜고 [모델 목록 불러오기] 를 누르세요.")
    return (f'<div class="ai-local"><div class="ai-prov ai-local-set">{head}{form}</div>'
            f'<div class="ai-prov ai-local-info"><div class="ai-prov-h"><b>준비 순서</b></div>{steps}<div class="ai-prov-h" style="margin-top:10px"><b>LM Studio 의 모델</b> <span class="muted small">({len(models)}개)</span></div>{tbl}</div></div>')


@router.post("/ai/local/save")
def ai_local_save(req: Request) -> Response:
    require(req, "settings")
    from . import ai
    tok = req.form.get("token", "").strip()
    if tok and (len(tok) < 4 or any(ch.isspace() for ch in tok)):
        return _redirect_msg("/ai", "API 토큰 형식이 올바르지 않습니다.", "warn")
    model = (req.f("model_custom") or req.f("model")).strip()
    ok, msg = ai.save_local(req.f("url"), req.f("on") == "1", model, tok or None, req.f("timeout"), req.f("max_tokens"), req.f("temp"))
    if not ok:
        return _redirect_msg("/ai", "로컬 sLLM 설정을 저장하지 못했습니다 — " + msg, "warn")
    if ai.local_on() and store.get_setting("ai_provider", "") not in ai.configured():
        store.set_setting("ai_provider", ai.LOCAL)
    store.audit("user", req.username, "AI 제공사 설정", target=ai.LOCAL,
                detail=f"{'사용' if ai.local_on() else '꺼짐'} · {msg} · 모델 {model or '자동'}" + (" · 토큰 변경" if tok else ""), ip=req.ip)
    return _redirect_msg("/ai", "로컬 sLLM 설정을 저장했습니다. [모델 목록 불러오기] → [연결 확인] 으로 점검하세요.")


@router.post("/ai/local/models")
def ai_local_models(req: Request) -> Response:
    require(req, "settings")
    from . import ai
    if not ai.local_url():
        return _redirect_msg("/ai", "먼저 서버 주소를 저장하세요.", "warn")
    ok, msg, _models = ai.refresh_local_models()
    store.audit("user", req.username, "AI 로컬 모델 목록", target=ai.LOCAL, detail=msg[:200], ip=req.ip, ok=ok)
    return _redirect_msg("/ai", ("LM Studio 에서 불러왔습니다 — " if ok else "불러오지 못했습니다 — ") + msg, "ok" if ok else "warn")


@router.get("/ai")
def ai_page(req: Request) -> Response:
    require(req, "dashboard")
    from . import ai
    st = ai.status()
    is_admin = auth.can(req.role, "settings")
    cards = []
    for p in ai.ORDER:
        if p == ai.LOCAL:                                       # 로컬 sLLM 은 아래 전용 화면에서
            continue
        info = ai.PROVIDERS[p]
        has = p in st["configured"]
        hint = ai.key_hint(p)
        head = (f'<div class="ai-prov-h" style="--pc:{info["color"]}"><span class="ai-dot"></span><b>{e(info["name"])}</b> '
                + (badge("키 등록됨", "#059669") if has else badge("미등록", "#9CA3AF")) + (" " + badge("기본", "#2563EB") if st["provider"] == p else "") + "</div>")
        if is_admin:
            form = f"""<form method="post" action="/ai/save" class="ai-prov-f">{csrf(req)}<input type="hidden" name="provider" value="{e(p)}">
{form_row("API 키", inp("key", "", (hint + "  (바꾸려면 새 키 입력 · 비우면 유지)") if has else info["key_hint"], typ="password", extra='autocomplete="off"'), "키는 이 서버 PC 의 설정 DB 에만 저장되고 화면에는 끝 4자리만 보입니다. 클라이언트로는 전달되지 않습니다.")}
{form_row("모델", select("model", [(m, m) for m in info["models"]] + ([(ai.model_of(p), ai.model_of(p) + " (직접 입력)")] if ai.model_of(p) not in info["models"] else []), ai.model_of(p)))}
{form_row("", inp("model_custom", "", "다른 모델 이름을 직접 적으려면 여기에"), "제공사가 새 모델을 내면 이름을 직접 적어 쓸 수 있습니다.")}
<div class="filters"><button class="btn primary small">저장</button></div></form>
<div class="filters">{post_btn(req, "/ai/test", "연결 확인", "ghost", {"provider": p}) if has else ""} {post_btn(req, "/ai/default", "기본으로", "ghost", {"provider": p}) if has and st["provider"] != p else ""} {post_btn(req, "/ai/clear", "키 삭제", "danger", {"provider": p}, f"{info['short']} 키를 삭제합니다. 계속할까요?") if has else ""}</div>"""
        else:
            form = f'<p class="muted small">모델 {e(ai.model_of(p))} · {"사용 가능" if has else "키 미등록"}</p>'
        cards.append(f'<div class="ai-prov">{head}{form}</div>')
    if is_admin:
        master = f"""<form method="post" action="/ai/master" class="ai-master">{csrf(req)}
<label class="pf-ax"><input type="checkbox" name="enabled" value="1"{" checked" if st["enabled"] else ""}> <b>AI 연동 켜기</b> <span class="muted small">(끄면 봇창이 안내만 보이고 아무것도 보내지 않습니다)</span></label>
<label class="pf-ax"><input type="checkbox" name="client" value="1"{" checked" if st["client_allowed"] else ""}> 클라이언트 PC 의 [AI 도우미] 허용 <span class="muted small">(클라이언트는 서버를 거쳐 질문 · 키는 서버에만)</span></label>
<label class="pf-ax"><input type="checkbox" name="context" value="1"{" checked" if st["context"] else ""}> 질문에 '현재 화면 이름' 을 함께 보냄 <span class="muted small">(화면 제목·메뉴 이름만 · 점검 결과·소스는 절대 포함하지 않음)</span></label>
<button class="btn primary small">설정 저장</button></form>"""
    else:
        master = f'<p>{"켜짐" if st["enabled"] else "꺼짐"} · 기본 제공사 {e(ai.PROVIDERS[st["provider"]]["short"])} · 모델 {e(st["model"])}</p>'
    n_calls = store.audit_count_action("AI 질의") if hasattr(store, "audit_count_action") else "-"
    head = kpi_row([kpi("AI 연동", "켜짐" if st["enabled"] else "꺼짐", "#059669" if st["enabled"] else "#9CA3AF", f"기본 {ai.PROVIDERS[st['provider']]['short']} · {st['model']}"),
                    kpi("쓸 수 있는 제공사", len(st["configured"]), "#2563EB", " · ".join(ai.PROVIDERS[p]["short"] for p in st["configured"]) or "없음"),
                    kpi("로컬 sLLM", "사용" if st.get("local") else "꺼짐", "#7C3AED" if st.get("local") else "#9CA3AF", "LM Studio · 사내망 안에서만"),
                    kpi("클라이언트 허용", "예" if st["client_allowed"] else "아니오", "#2563EB"),
                    kpi("AI 질의 누적", n_calls, "#2563EB", "이용 이력 기준")])
    policy = ("<ul class=\"ai-policy\"><li><b>무엇을 보내나</b> — 사용자가 봇창에 직접 적은 질문과 그 대화의 앞 3턴만. 점검 결과 · 소스 코드 · 파일 경로 · 계정 정보는 프로그램이 자동으로 붙이지 않습니다.</li>"
              "<li><b>어디로</b> — 선택한 제공사의 공식 주소(https 고정)로만. 사내 프록시가 필요하면 서버 PC 의 시스템 프록시 설정을 따릅니다.</li>"
              "<li><b>로컬 sLLM</b> — LM Studio 주소는 이 PC 와 사내망 주소만 받고, 프록시를 거치지 않으며 다른 주소로 넘기는 응답은 따르지 않습니다. 질문이 사내망 밖으로 나가지 않으므로 폐쇄망에서도 쓸 수 있습니다.</li>"
              "<li><b>기록</b> — 모든 질의는 이용 이력에 제공사 · 모델 · 글자 수 · 소요 · 성공 여부로 남습니다(질문·답 본문은 저장하지 않음).</li>"
              "<li><b>점검과 분리</b> — 점검 엔진은 여전히 네트워크가 차단된 채 돕니다(netguard). AI 연동을 켜도 점검 데이터가 밖으로 나가는 경로는 없습니다.</li>"
              "<li><b>한도</b> — 사용자당 분당 20회 · 질문 4,000자 · 답 8,000자 · 30초. 폐쇄망이면 연결 확인이 실패하는 것이 정상입니다.</li></ul>")
    body = head + card("AI 연동 사용 설정", master, "", "기본은 꺼짐입니다. 공공기관 폐쇄망 운영 원칙상 외부 AI 연결은 기관 보안 담당자의 승인 뒤에 켜 주세요.") + \
        card("로컬 sLLM 연결 — LM Studio", _ai_local_card(req, ai, st, is_admin), "", "이 PC 나 사내망의 LM Studio 로컬 서버에 연결합니다. 인터넷이 없어도 되고 질문이 밖으로 나가지 않습니다.") + \
        card("외부 제공사 API 키 · 모델", '<div class="ai-provs">' + "".join(cards) + "</div>") + \
        card("보내는 정보 · 기록 · 한도 (정책)", policy) + \
        card("봇창 사용법", "<p>모든 화면 오른쪽 아래 <b>[AI 도우미]</b> 단추를 누르면 오른쪽에 확장 봇창이 열립니다. 질문을 적고 Enter(줄바꿈은 Shift+Enter). 봇창 위에서 제공사를 바꿔 가며 물을 수 있고, [지우기] 로 대화를 비웁니다. 대화는 이 브라우저 안에만 남습니다.</p>")
    return Response.html(layout(req, "AI 연동", body, "로컬 sLLM(LM Studio) · 클로드 · GPT · 제미나이 · 그록 — 오른쪽 확장 봇창으로 실시간 질의", wide=True))


@router.post("/ai/master")
def ai_master(req: Request) -> Response:
    require(req, "settings")
    on = req.f("enabled") == "1"
    store.set_setting("ai_enabled", "1" if on else "0")
    store.set_setting("ai_client_allowed", "1" if req.f("client") == "1" else "0")
    store.set_setting("ai_context", "1" if req.f("context") == "1" else "0")
    store.audit("user", req.username, "AI 연동 설정", detail=f"{'켜짐' if on else '꺼짐'} · 클라이언트 {'허용' if req.f('client') == '1' else '불허'} · 화면 문맥 {'포함' if req.f('context') == '1' else '제외'}", ip=req.ip)
    return _redirect_msg("/ai", "AI 연동 설정을 저장했습니다." + ("" if on else " (꺼짐 — 아무것도 보내지 않습니다)"))


@router.post("/ai/save")
def ai_save(req: Request) -> Response:
    require(req, "settings")
    from . import ai
    p = req.f("provider")
    if p not in ai.PROVIDERS or p == ai.LOCAL:
        raise HttpError(400, "알 수 없는 제공사")
    key = req.form.get("key", "").strip()
    if key:
        if len(key) < 8 or any(ch.isspace() for ch in key):
            return _redirect_msg("/ai", "API 키 형식이 올바르지 않습니다.", "warn")
        ai.set_key(p, key)
    model = (req.f("model_custom") or req.f("model")).strip()[:80]
    if model:
        store.set_setting(f"ai_model_{p}", model)
    if not store.get_setting("ai_provider", "") and ai.get_key(p):
        store.set_setting("ai_provider", p)
    store.audit("user", req.username, "AI 제공사 설정", target=p, detail=("키 변경 · " if key else "") + f"모델 {model}", ip=req.ip)
    return _redirect_msg("/ai", f"{ai.PROVIDERS[p]['short']} 설정을 저장했습니다." + (" [연결 확인] 으로 키를 점검하세요." if key else ""))


@router.post("/ai/clear")
def ai_clear(req: Request) -> Response:
    require(req, "settings")
    from . import ai
    p = req.f("provider")
    if p in ai.PROVIDERS:
        ai.set_key(p, "")
        store.audit("user", req.username, "AI 키 삭제", target=p, ip=req.ip)
    return _redirect_msg("/ai", "키를 삭제했습니다.")


@router.post("/ai/default")
def ai_default(req: Request) -> Response:
    require(req, "settings")
    from . import ai
    p = req.f("provider")
    if p not in ai.configured():
        return _redirect_msg("/ai", "쓸 수 있는(키 등록 · 로컬 sLLM 사용) 제공사만 기본으로 할 수 있습니다.", "warn")
    store.set_setting("ai_provider", p)
    store.audit("user", req.username, "AI 기본 제공사 변경", target=p, ip=req.ip)
    return _redirect_msg("/ai", f"기본 제공사를 {ai.PROVIDERS[p]['short']} 으로 바꿨습니다.")


@router.post("/ai/test")
def ai_test(req: Request) -> Response:
    require(req, "settings")
    from . import ai
    ok, msg = ai.test_connection(req.f("provider"), req.username, req.ip)
    return _redirect_msg("/ai", ("연결 확인 " if ok else "연결 실패 — ") + msg, "ok" if ok else "warn")


@router.post("/ai/chat")
def ai_chat(req: Request) -> Response:
    """봇창 질의(서버 화면). 폼 전송(_csrf 포함) → JSON. 대화 앞 3턴은 브라우저가 history(JSON)로 보낸다."""
    require(req, "dashboard")
    from . import ai
    try:
        hist = json.loads(req.f("history") or "[]")
        if not isinstance(hist, list):
            hist = []
    except ValueError:
        hist = []
    out = ai.chat(req.username, req.f("q"), hist, req.f("provider"), req.f("context")[:200], "server", req.ip)
    return Response.json(out)


@router.get("/ai/status")
def ai_status(req: Request) -> Response:
    require(req, "dashboard")
    from . import ai
    st = ai.status()
    st["providers"] = [{"id": p, "name": ai.PROVIDERS[p]["short"], "model": ai.model_of(p)} for p in st["configured"]]
    return Response.json(st)
