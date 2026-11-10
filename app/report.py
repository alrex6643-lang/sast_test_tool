# -*- coding: utf-8 -*-
"""일자별 · 영역별 점검 리포트(HTML/CSV) 생성."""
from __future__ import annotations

import csv
import datetime as _dt
import html
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Sequence

from . import config, logger
from .rules import RuleSet

_E = html.escape          # 리포트 내 모든 값은 이스케이프하여 출력(자체 XSS 방지)


def _guideline_table(rs: RuleSet) -> str:
    rows = "".join(
        f"<tr><td>{_E(str(g.get('name','')))}</td><td>{_E(str(g.get('issuer','')))}</td>"
        f"<td>{_E(str(g.get('version','')))}</td><td>{_E(str(g.get('published','')))}</td></tr>"
        for g in rs.guidelines)
    return (
        "<table class='tbl'><thead><tr><th>지침명</th><th>발행기관</th>"
        "<th>버전</th><th>발행일</th></tr></thead><tbody>" + rows + "</tbody></table>")


def _sev_badge(sev: str) -> str:
    color = config.SEVERITY_COLOR.get(sev, "#616a6b")
    return f"<span class='badge' style='background:{color}'>{_E(sev)}</span>"


def build_html(scan_info: Dict[str, Any], findings: Sequence[Dict[str, Any]],
               ruleset: RuleSet) -> str:
    counts = Counter(f["severity"] for f in findings)
    conf = Counter(f.get("confidence", "검토") for f in findings)
    by_cat: Dict[str, List[Dict]] = defaultdict(list)
    for f in findings:
        by_cat[f.get("category_name") or f.get("category") or "기타"].append(f)

    cat_rows = "".join(
        f"<tr><td>{_E(cat)}</td><td class='num'>{len(items)}</td>"
        f"<td class='num'>{sum(1 for x in items if x['severity']=='높음')}</td>"
        f"<td class='num'>{sum(1 for x in items if x['severity']=='중간')}</td>"
        f"<td class='num'>{sum(1 for x in items if x['severity']=='낮음')}</td>"
        f"<td class='num'>{sum(1 for x in items if x['severity']=='정보')}</td></tr>"
        for cat, items in sorted(by_cat.items(), key=lambda kv: -len(kv[1])))

    sections = []
    for cat, items in sorted(by_cat.items(), key=lambda kv: -len(kv[1])):
        items = sorted(items, key=lambda x: (config.SEVERITY_ORDER.get(x["severity"], 9),
                                             x.get("rel_path", ""), x.get("line_no", 0)))
        rows = "".join(
            "<tr>"
            f"<td>{_sev_badge(f['severity'])}<br><span class='muted'>{_E(f.get('confidence','검토'))}</span></td>"
            f"<td><b>{_E(f['rule_name'])}</b><br><span class='muted'>{_E(f['rule_id'])} · "
            f"{_E(f.get('cwe',''))} · {_E(f.get('owasp',''))}</span></td>"
            f"<td class='path'>{_E(f.get('rel_path',''))}<br>"
            f"<span class='muted'>{_E(str(f.get('line_no','')))} 행</span></td>"
            f"<td><code>{_E(f.get('snippet',''))}</code></td>"
            f"<td>{_E(f.get('remediation',''))}<br>"
            f"<span class='muted'>근거: {_E(f.get('guidelines',''))}</span></td>"
            "</tr>" for f in items)
        sections.append(
            f"<h3>{_E(cat)} <span class='muted'>({len(items)}건)</span></h3>"
            "<table class='tbl'><thead><tr><th style='width:76px'>위험도<br><span class='muted'>신뢰도</span></th>"
            "<th style='width:230px'>점검 항목</th><th style='width:220px'>위치</th>"
            "<th>발견된 코드</th><th style='width:280px'>조치 방안</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>")

    if not findings:
        sections.append("<p class='ok'>발견된 취약점이 없습니다.</p>")

    meta = ruleset.meta
    return f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8">
<title>[{_E(config.APP_ORG)}] 보안 취약점 점검 리포트 - {_E(str(scan_info.get('scan_date','')))}</title>
<style>
 body{{font-family:'Malgun Gothic','맑은 고딕',sans-serif;margin:0;padding:28px;
      background:#f4f6f8;color:#1b2631;font-size:15px;line-height:1.6}}
 h1{{font-size:26px;margin:0 0 6px}} h2{{font-size:20px;margin:28px 0 10px;
      border-left:6px solid #1a5276;padding-left:10px}}
 h3{{font-size:17px;margin:22px 0 8px;color:#1a5276}}
 .card{{background:#fff;border:1px solid #d5dbdb;border-radius:10px;padding:18px 22px;
      margin-bottom:18px}}
 .tbl{{width:100%;border-collapse:collapse;background:#fff;margin-bottom:14px}}
 .tbl th{{background:#eaf0f6;border:1px solid #cfd8dc;padding:9px;text-align:left;
      font-size:14px}}
 .tbl td{{border:1px solid #e0e6e8;padding:9px;vertical-align:top;font-size:14px}}
 .num{{text-align:right}}
 .badge{{color:#fff;padding:3px 10px;border-radius:12px;font-size:13px;
      display:inline-block;white-space:nowrap}}
 .muted{{color:#7b8a8b;font-size:12.5px}}
 code{{background:#f4f6f7;border:1px solid #e5e8e8;border-radius:4px;padding:2px 5px;
      font-family:Consolas,monospace;font-size:13px;word-break:break-all;
      display:inline-block;max-width:100%}}
 .path{{word-break:break-all}}
 .kpi{{display:flex;gap:14px;flex-wrap:wrap}}
 .kpi div{{flex:1;min-width:130px;background:#fff;border:1px solid #d5dbdb;
      border-radius:10px;padding:14px;text-align:center}}
 .kpi b{{display:block;font-size:30px;margin-top:4px}}
 .ok{{color:#1e8449;font-size:17px;font-weight:bold}}
 @media print{{body{{background:#fff}}}}
</style></head><body>
<div class="card">
  <h1>[{_E(config.APP_ORG)}] 보안 취약점 점검 리포트</h1>
  <p class="muted">생성일시 {_E(_dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</p>
  <table class="tbl"><tbody>
    <tr><th style="width:150px">점검 일자</th><td>{_E(str(scan_info.get('scan_date','')))}</td>
        <th style="width:150px">점검 번호</th><td>{_E(str(scan_info.get('scan_id','')))}</td></tr>
    <tr><th>점검 대상</th><td colspan="3">{_E(str(scan_info.get('target_path','')))}</td></tr>
    <tr><th>점검 범위</th><td>{_E(str(scan_info.get('files_scanned',0)))} 개 파일 ·
        {_E(f"{int(scan_info.get('lines_scanned',0)):,}")} 줄
        (제외 {_E(str(scan_info.get('files_skipped',0)))} 개)</td>
        <th>소요 시간</th><td>{_E(f"{float(scan_info.get('duration_sec',0)):.1f}")} 초</td></tr>
    <tr><th>오탐 억제</th><td colspan="3">{_E(str(scan_info.get('suppressed',0)))} 건
        <span class="muted">(주석 영역, 파일 내 안전장치 확인, 근접 조건 미충족, 메소드 범위 조건, 데이터 흐름 분석 {_E(str(scan_info.get('flow_suppressed',0)))}건, 규칙 가족 정리로 제외)</span>
        {('· <b>테스트 코드 ' + _E(str(scan_info.get('test_findings',0))) + '건</b> <span class="muted">(테스트 경로의 파일 — 신뢰도 검토로 표시)</span>') if scan_info.get('test_findings') else ''}
        {('· <b>오탐 확정 목록으로 제외 ' + _E(str(scan_info.get('fp_suppressed',0))) + '건</b> <span class="muted">(사람이 오탐으로 확정해 서버가 배포한 목록 rules/fp/suppressions.json)</span>') if scan_info.get('fp_suppressed') else ''}
        {('<br><b>서드파티 라이브러리 제외 ' + _E(str(len(scan_info.get('vendor_skipped') or []))) + '개</b> <span class="muted">(jQuery·CKEditor·압축 파일 등 우리 코드가 아닌 파일): '
          + _E(' · '.join(str(x) for x in (scan_info.get('vendor_skipped') or [])[:40])) + (' …' if len(scan_info.get('vendor_skipped') or []) > 40 else '') + '</span>')
         if scan_info.get('vendor_skipped') else ''}
        {('· <b>파일당 상한 도달 ' + _E(str(scan_info.get('truncated',0))) + '곳</b> <span class="muted">(규칙당 '
          + _E(str(config.MAX_PER_RULE_PER_FILE)) + '건 초과분은 생략 - 자동생성 코드 여부 확인)</span>')
         if scan_info.get('truncated') else ''}</td></tr>
    <tr><th>점검 지표</th><td colspan="3">{_E(str(meta.get('ruleset_name','')))}
        · 버전 <b>{_E(str(meta.get('ruleset_version','')))}</b>
        · 갱신일 <b>{_E(str(meta.get('ruleset_updated','')))}</b>
        · 규칙 {_E(str(ruleset.rule_count))}개
        · 적용 프로필 <b>{_E(str(meta.get('profile', '전체')))}</b> ({_E(str(ruleset.rule_count))}/{_E(str(meta.get('rule_total', ruleset.rule_count)))}개)</td></tr>
  </tbody></table>
</div>

<div class="card">
  <h2>1. 점검 결과 요약</h2>
  <div class="kpi">
    <div style="border-top:5px solid #c0392b">높음<b style="color:#c0392b">{counts.get('높음',0)}</b></div>
    <div style="border-top:5px solid #d68910">중간<b style="color:#d68910">{counts.get('중간',0)}</b></div>
    <div style="border-top:5px solid #2471a3">낮음<b style="color:#2471a3">{counts.get('낮음',0)}</b></div>
    <div style="border-top:5px solid #616a6b">정보<b style="color:#616a6b">{counts.get('정보',0)}</b></div>
    <div style="border-top:5px solid #1a5276">합계<b>{len(findings)}</b></div>
  </div>
  <p class="muted" style="margin-top:12px">신뢰도 구분 : <b>확정</b> {conf.get('확정',0)}건
     (패턴 자체가 결정적) · <b>검토</b> {conf.get('검토',0)}건 (문맥 판단이 필요한 코딩 관행 항목).
     조치 우선순위는 위험도 → 신뢰도 순으로 정하십시오.</p>
</div>

<div class="card">
  <h2>2. 영역별 집계</h2>
  <table class="tbl"><thead><tr><th>점검 영역</th><th class="num">합계</th>
    <th class="num">높음</th><th class="num">중간</th><th class="num">낮음</th>
    <th class="num">정보</th></tr></thead>
    <tbody>{cat_rows or '<tr><td colspan="6">해당 없음</td></tr>'}</tbody></table>
</div>

<div class="card">
  <h2>3. 영역별 상세 결과</h2>
  {''.join(sections)}
</div>

<div class="card">
  <h2>4. 적용된 취약점 지침 (버전 · 발행일)</h2>
  {_guideline_table(ruleset)}
  <p class="muted">본 리포트는 위 지침을 기준으로 사전 등록된 점검 지표에 따라
     인터넷 연결 없이 로컬에서 수행된 결과입니다.</p>
</div>
<p class="muted" style="text-align:center;margin-top:18px">{_E(config.copyright_text())}</p>
</body></html>"""


def save_reports(scan_info: Dict[str, Any], findings: Sequence[Dict[str, Any]],
                 ruleset: RuleSet) -> Dict[str, str]:
    """일자별 폴더에 HTML/CSV 리포트를 저장하고 경로를 반환한다."""
    config.ensure_dirs()
    day = str(scan_info.get("scan_date") or _dt.date.today().isoformat())
    out_dir = config.REPORT_DIR / day
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"점검리포트_{day}_{scan_info.get('scan_id', 0):04d}"
    paths: Dict[str, str] = {}

    try:
        html_path = out_dir / f"{stem}.html"
        html_path.write_text(build_html(scan_info, findings, ruleset), encoding="utf-8")
        paths["html"] = str(html_path)
    except Exception as exc:                      # noqa: BLE001
        logger.error("report.save_reports", "HTML 리포트 저장 실패", exc)

    try:
        csv_path = out_dir / f"{stem}.csv"
        with open(csv_path, "w", encoding="utf-8-sig", newline="") as fp:
            w = csv.writer(fp)
            w.writerow(["위험도", "신뢰도", "영역", "점검항목ID", "점검항목", "CWE", "OWASP",
                        "근거지침", "파일", "행", "코드", "조치방안"])
            for f in sorted(findings, key=lambda x: (
                    config.SEVERITY_ORDER.get(x["severity"], 9), x.get("rel_path", ""))):
                w.writerow([f["severity"], f.get("confidence", "검토"), f.get("category_name", ""), f["rule_id"],
                            f["rule_name"], f.get("cwe", ""), f.get("owasp", ""),
                            f.get("guidelines", ""), f.get("rel_path", ""),
                            f.get("line_no", ""), f.get("snippet", ""),
                            f.get("remediation", "")])
        paths["csv"] = str(csv_path)
    except Exception as exc:                      # noqa: BLE001
        logger.error("report.save_reports", "CSV 리포트 저장 실패", exc)

    try:                                          # v3.0: DOCX 도 자동 (워드로 바로 보고서 편집)
        paths["docx"] = str(save_docx(scan_info, findings, ruleset, out_dir / f"{stem}.docx"))
    except Exception as exc:                      # noqa: BLE001
        logger.error("report.save_reports", "DOCX 리포트 저장 실패", exc)

    return paths


def save_docx(scan_info: Dict[str, Any], findings: Sequence[Dict[str, Any]], ruleset: RuleSet, path: Path) -> Path:
    """(v3.0) 점검 리포트 DOCX — 개요 · 위험도/신뢰도 · 영역별 · 규칙별 · 파일별 · 전체 목록."""
    from collections import Counter
    from .doc_export import Docx
    meta = ruleset.meta if hasattr(ruleset, "meta") else {}
    sev_c = Counter(f["severity"] for f in findings)
    conf_c = Counter(f.get("confidence", "검토") for f in findings)
    d = Docx(f"{config.APP_NAME} — 보안 취약점 점검 리포트",
             f"점검번호 {scan_info.get('scan_id')} · 점검 일자 {scan_info.get('scan_date')} · 대상 {scan_info.get('target_path')}")
    d.h("1. 점검 개요", 1)
    vs = scan_info.get("vendor_skipped") or []
    d.table(["항목", "내용"], [
        ["점검 범위", f"{scan_info.get('files_scanned', 0)}개 파일 · {int(scan_info.get('lines_scanned', 0)):,}줄 (제외 {scan_info.get('files_skipped', 0)}개"
                     + (f", 서드파티 라이브러리 {len(vs)}개 포함" if vs else "") + ")"],
        ["소요 시간", f"{float(scan_info.get('duration_sec', 0)):.1f}초"],
        ["점검 지표", f"{meta.get('ruleset_name', '')} · 버전 {meta.get('ruleset_version', '')} · 갱신일 {meta.get('ruleset_updated', '')} · 규칙 {getattr(ruleset, 'rule_count', '')}개 · 프로필 {meta.get('profile', '전체')}"],
        ["오탐 억제", f"{scan_info.get('suppressed', 0)}건 (데이터 흐름 분석 {scan_info.get('flow_suppressed', 0)}건)"
                     + (f" · 테스트 코드 {scan_info.get('test_findings', 0)}건은 신뢰도 '검토'" if scan_info.get("test_findings") else "")],
        ["발견 합계", f"{len(findings)}건 — 높음 {sev_c.get('높음', 0)} · 중간 {sev_c.get('중간', 0)} · 낮음 {sev_c.get('낮음', 0)} · 정보 {sev_c.get('정보', 0)} (확정 {conf_c.get('확정', 0)} / 검토 {conf_c.get('검토', 0)})"],
        ["프로그램", f"{config.APP_NAME} v{config.APP_VERSION}"],
    ], [1, 4], size=9)
    gl = list(getattr(ruleset, "guidelines", None) or [])
    if gl:
        d.h("1-1. 적용 지침 (버전 · 발행일)", 2)
        d.table(["지침명", "발행기관", "버전", "발행일"], [[g.get("name", ""), g.get("issuer", ""), g.get("version", ""), g.get("published", "")] for g in gl], [3, 1.6, 1, 1], size=8)
    d.h("2. 결과 요약", 1)
    d.table(["위험도", "건수", "확정", "검토"], [[sv, sev_c.get(sv, 0), sum(1 for f in findings if f["severity"] == sv and f.get("confidence") == "확정"),
                                             sum(1 for f in findings if f["severity"] == sv and f.get("confidence") != "확정")] for sv in ("높음", "중간", "낮음", "정보")], size=9)
    cat_c = Counter((f.get("category", ""), f.get("category_name", "")) for f in findings)
    d.h("2-1. 영역별", 2)
    d.table(["영역", "건수"], [[f"{k[0]} {k[1]}", n] for k, n in sorted(cat_c.items())], [3, 1], size=9)
    rule_c = Counter((f["rule_id"], f["rule_name"], f["severity"]) for f in findings)
    d.h("2-2. 점검 항목(규칙)별", 2)
    d.table(["항목ID", "점검 항목", "위험도", "건수"], [[k[0], k[1], k[2], n] for k, n in sorted(rule_c.items(), key=lambda kv: (config.SEVERITY_ORDER.get(kv[0][2], 9), -kv[1]))], [1, 3.2, 0.7, 0.6], size=8)
    file_c = Counter(f.get("rel_path", "") for f in findings)
    d.h("2-3. 파일별 (많은 순)", 2)
    d.table(["파일", "건수"], [[k, n] for k, n in sorted(file_c.items(), key=lambda kv: -kv[1])[:200]], [4, 0.8], size=8)
    d.h("3. 발견 목록 (위험도 순)", 1)
    rows = []
    for f in sorted(findings, key=lambda x: (config.SEVERITY_ORDER.get(x["severity"], 9), x.get("rel_path", ""), x.get("line_no") or 0)):
        flow = [ln for ln in str(f.get("description") or "").split("\n") if ln.startswith("[")]
        rows.append([f["severity"], f.get("confidence", "검토"), f["rule_id"] + "\n" + f["rule_name"], f"{f.get('rel_path', '')}:{f.get('line_no', '')}",
                     str(f.get("snippet") or "")[:200] + (("\n" + flow[0][:160]) if flow else ""), f.get("remediation", "")])
    d.table(["위험도", "신뢰도", "점검 항목", "파일:행", "발견된 코드 · 근거", "조치 방안"], rows, [0.55, 0.55, 1.6, 1.8, 2.6, 2.2], size=7)
    if vs:
        d.h("부록. 점검에서 제외한 서드파티 라이브러리 파일", 1)
        d.table(["파일", "판단 근거"], [[x.rsplit(" · ", 1)[0], x.rsplit(" · ", 1)[-1]] for x in vs[:200]], [4, 1.2], size=7.5)
    return d.save(path)
