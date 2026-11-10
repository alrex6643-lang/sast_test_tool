# -*- coding: utf-8 -*-
"""표준 대응표 (v2.8) — 이 도구가 어떤 국제·국내 표준을 어떤 방식으로 따르는지 한 표로 보여 준다.

'인증을 받았다'는 뜻이 아니라, 결과 형식·지표·품질 관리가 각 표준의 요구에 대응(mapping)됨을
실제 데이터(규칙·CWE·내보내기 형식·자체검증)로 계산해 보여 주는 것이다. 감리·검수 때 근거로 쓴다.
모든 계산은 로컬 지표 파일만 읽는다(네트워크 없음).
"""
from __future__ import annotations

import html
from typing import Any, Dict, List

# ISO/IEC 5055:2021 (자동화 소스코드 품질 측정 — 보안 약점 목록) 에 포함된 CWE 중 이 도구가 다루는 범위의 주요 항목
ISO5055_SECURITY_CWES = {
    22, 23, 36, 77, 78, 79, 88, 89, 90, 91, 99, 117, 119, 120, 134, 259, 284, 295, 321, 327, 328, 330, 352,
    359, 362, 366, 367, 377, 401, 404, 434, 476, 494, 502, 521, 532, 601, 606, 611, 732, 754, 772, 798, 918,
}
# OWASP Top 10 : 2025 항목
OWASP_2025 = {
    "A01": "Broken Access Control", "A02": "Security Misconfiguration", "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures", "A05": "Injection", "A06": "Insecure Design",
    "A07": "Authentication Failures", "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures", "A10": "Mishandling of Exceptional Conditions",
}
# ISO/IEC 25010:2023 보안(Security) 하위 특성 ↔ 점검 영역(C1~C8)
ISO25010_SECURITY = [
    ("기밀성 Confidentiality", "C2 보안기능(암호·비밀번호) · C7 API 오용 · C8 설정(비밀 노출)"),
    ("무결성 Integrity", "C1 입력데이터 검증 및 표현(삽입·경로 조작) · C3 시간 및 상태"),
    ("부인방지 Non-repudiation", "C4 에러처리(감사 로그) · C8 설정(로그 부족)"),
    ("책임추적성 Accountability", "C4 에러처리 · C8 설정 및 배포보안(감사 기록)"),
    ("인증성 Authenticity", "C2 보안기능(인증·세션·토큰)"),
    ("저항성 Resistance", "C1 삽입 계열 · C5 코드오류 · C6 캡슐화(공유 자원)"),
]


def _cwe_no(s: str) -> int:
    try:
        return int(str(s).upper().replace("CWE-", "").strip() or 0)
    except ValueError:
        return 0


def table(rs) -> List[Dict[str, str]]:
    """표준별 대응 상태 행 목록. rs: RuleSet (없으면 형식 항목만)."""
    rules = list(getattr(rs, "rules", []) or [])
    cwes = {_cwe_no(r.cwe) for r in rules if r.cwe}
    cwes.discard(0)
    iso_hit = sorted(cwes & ISO5055_SECURITY_CWES)
    owasp_hit = sorted({(r.owasp or "")[:3] for r in rules if (r.owasp or "").startswith("A")})
    try:
        from .interop import kisa_nos_of_rule
        kisa_covered = len({no for r in rules for no in kisa_nos_of_rule(r.id, r.cwe)} & set(range(1, 50)))
    except Exception:                                  # noqa: BLE001
        kisa_covered = 0
    n_taint = sum(1 for r in rules if getattr(r, "taint", ""))
    rows = [
        {"std": "행정안전부·KISA 소프트웨어 개발보안 가이드 (49개 보안약점, 2021 개정판)", "kind": "국내 · 공공 필수",
         "how": "모든 규칙이 49개 보안약점 번호에 대응, 결과 보고서 2-2 '기준 지표별 진단 결과' · 정합성 검증의 기준 지표",
         "status": f"49항목 중 {kisa_covered}항목 자동 점검 (나머지는 수동 점검 항목으로 보고서에 표기)"},
        {"std": "행정안전부 소프트웨어 보안약점 진단가이드 (2021)", "kind": "국내 · 공공 필수",
         "how": "진단 기준(적합·부적합·수동 점검)과 조치 방법을 규칙의 설명·조치 방안에 반영", "status": "대응"},
        {"std": "국가정보원 국가 사이버보안 기본지침 (2026 개정) · KCMVP", "kind": "국내 · 공공",
         "how": "검증되지 않은 암호 알고리즘(MD5·SHA-1·DES·ECB) · 난수 · 키 길이 규칙(C2 보안기능)", "status": "대응"},
        {"std": "국가정보자원관리원 정보시스템 보안 운영기준", "kind": "국내 · 공공",
         "how": "운영 설정·배포 보안(C8) · 로그·예외 처리(C4) 규칙, 기준 지표 밖 추가 지표는 '[추가]' 로 표기하고 근거를 기록",
         "status": "대응"},
        {"std": "OWASP Top 10 : 2025", "kind": "국제 · 사실상 표준",
         "how": "모든 규칙에 OWASP 항목 태그, 결과 보고서·정합성 검증 그리드에 표기",
         "status": f"10항목 중 {len(owasp_hit)}항목에 규칙 대응 ({', '.join(owasp_hit)})"},
        {"std": "MITRE CWE (Common Weakness Enumeration)", "kind": "국제 · 사실상 표준",
         "how": "모든 규칙에 CWE 번호, 타 도구 결과와 CWE 기준으로 대조(정합성 검증)",
         "status": f"규칙 {len(rules)}개 · 서로 다른 CWE {len(cwes)}개"},
        {"std": "OASIS SARIF 2.1.0 (정적 분석 결과 교환 형식)", "kind": "국제 표준 (OASIS)",
         "how": "결과를 SARIF 2.1.0 으로 내보내기 · SARIF 파일 불러와 대조 (GitHub·Azure DevOps·SonarQube 호환)",
         "status": "내보내기 · 불러오기 지원"},
        {"std": "ISO/IEC 5055:2021 (소스코드 품질 자동 측정 — 보안 약점 CWE 목록)", "kind": "국제 표준 (ISO)",
         "how": "ISO 5055 보안 약점 목록의 CWE 를 규칙으로 점검",
         "status": f"ISO 5055 보안 CWE 중 {len(iso_hit)}개 대응 (CWE-{', CWE-'.join(str(x) for x in iso_hit[:12])}{' …' if len(iso_hit) > 12 else ''})"},
        {"std": "ISO/IEC 25010:2023 · KS X ISO/IEC 25010 (제품 품질 모델 — 보안)", "kind": "국제 · 국내(KS) 표준",
         "how": "보안 하위 특성(기밀성·무결성·부인방지·책임추적성·인증성·저항성) 을 점검 영역 C1~C8 에 대응",
         "status": "대응 (아래 표)"},
        {"std": "ISO/IEC 27001 부속서 A 8.25~8.29 (보안 개발 수명주기 · 시큐어 코딩 · 보안 시험)", "kind": "국제 표준 (ISO)",
         "how": "개발 단계 정적 점검 · 점검 이력·오류 로그 보존(증적) · 품질 게이트 결과 보고서", "status": "증적 산출 대응"},
        {"std": "정적 분석 정밀도 관리 (데이터 흐름 분석 · 자체검증 · 품질 게이트)", "kind": "도구 자체 품질",
         "how": f"삽입 계열 규칙 {n_taint}개에 경량 데이터 흐름 분석(taint-lite) 적용 · 자체검증 7종 · 품질 게이트 G1~G11",
         "status": "매 실행 자동 검증"},
    ]
    return rows


def unified_table(rs) -> List[Dict[str, Any]]:
    """기준 지표(KISA 49) 하나마다 한 줄 — 국내(행안부·KISA 번호) · 국제(CWE · OWASP 2025 · ISO/IEC 5055) 대응과 우리 규칙을
    한 표로 정리한다(v2.9 '지표 통합표'). 같은 약점이 두 줄로 겹치지 않게 KISA 번호가 기준 키이며, KISA 49 밖 추가 지표는 뒤에 붙는다."""
    from . import kb_weakness as KB
    from .interop import kisa_nos_of_rule, guideline_tag
    rules = list(getattr(rs, "rules", []) or [])
    by_no: Dict[int, List] = {}
    extra: List = []
    for r in rules:
        nos = kisa_nos_of_rule(r.id, r.cwe)
        if nos:
            for no in nos:
                by_no.setdefault(no, []).append(r)
        else:
            extra.append(r)
    out: List[Dict[str, Any]] = []
    for w in sorted(KB.WEAKNESSES, key=lambda x: x.no):
        if w.no >= 100:
            continue
        rs_ = by_no.get(w.no, [])
        cwes = sorted({_cwe_no(w.cwe)} | {_cwe_no(r.cwe) for r in rs_}) if w.cwe or rs_ else []
        cwes = [c for c in cwes if c]
        owasp = sorted({(r.owasp or "")[:3] for r in rs_ if r.owasp} | ({w.owasp[:3]} if w.owasp else set()))
        srcs = sorted({guideline_tag(g) for r in rs_ for g in r.guidelines})
        langs = sorted({l for r in rs_ for l in r.languages})
        out.append({"no": w.no, "name": w.name, "cat": w.category, "cwe": cwes, "owasp": owasp,
                    "iso5055": any(c in ISO5055_SECURITY_CWES for c in cwes), "sources": srcs,
                    "rules": [r.id for r in rs_], "langs": langs,
                    "mode": "자동 점검" if rs_ else ("수동 점검" if w.manual else "미대응"),
                    "taint": any(getattr(r, "taint", "") for r in rs_)})
    for r in extra:
        c = _cwe_no(r.cwe)
        out.append({"no": 0, "name": r.name, "cat": r.category, "cwe": [c] if c else [], "owasp": [(r.owasp or "")[:3]] if r.owasp else [],
                    "iso5055": c in ISO5055_SECURITY_CWES, "sources": sorted({guideline_tag(g) for g in r.guidelines}),
                    "rules": [r.id], "langs": sorted(r.languages), "mode": "자동 점검(추가 지표)", "taint": bool(getattr(r, "taint", ""))})
    return out


def html_table(rs) -> str:
    rows = table(rs)
    h = ["<h3 style='margin:4px 0 8px 0;color:#17324d'>표준 대응표 — 이 도구가 따르는 국제·국내 표준</h3>",
         "<p style='color:#5d6d7e;font-size:13px;margin:0 0 8px 0'>인증 표시가 아니라, 결과 형식·지표·품질 관리가 각 표준의 요구에 어떻게 대응하는지를 지표 파일에서 계산한 근거표입니다.</p>",
         "<table border='1' cellspacing='0' cellpadding='6' style='border-collapse:collapse;font-size:13px;width:100%'>",
         "<tr style='background:#eaf0f6'><th>표준 · 지침</th><th>구분</th><th>이 도구의 대응 방식</th><th>상태</th></tr>"]
    for r in rows:
        h.append(f"<tr><td><b>{html.escape(r['std'])}</b></td><td>{html.escape(r['kind'])}</td><td>{html.escape(r['how'])}</td>"
                 f"<td style='color:#1e8449'>{html.escape(r['status'])}</td></tr>")
    h.append("</table>")
    h.append("<h4 style='margin:14px 0 6px 0;color:#17324d'>ISO/IEC 25010 보안 하위 특성 ↔ 점검 영역</h4>")
    h.append("<table border='1' cellspacing='0' cellpadding='6' style='border-collapse:collapse;font-size:13px'>"
             "<tr style='background:#eaf0f6'><th>보안 하위 특성</th><th>대응 점검 영역</th></tr>")
    for a, b in ISO25010_SECURITY:
        h.append(f"<tr><td>{html.escape(a)}</td><td>{html.escape(b)}</td></tr>")
    h.append("</table>")
    u = unified_table(rs)
    n_auto = sum(1 for x in u if x["no"] and x["mode"] == "자동 점검")
    h.append(f"<h4 style='margin:14px 0 6px 0;color:#17324d'>지표 통합표 — 기준 지표(행안부·KISA 49) 하나마다 국제 표준(CWE · OWASP 2025 · ISO/IEC 5055)과 우리 규칙을 한 줄로 (자동 {n_auto}/49 · 추가 지표 {sum(1 for x in u if not x['no'])}개)</h4>")
    h.append("<p style='color:#5d6d7e;font-size:12px;margin:0 0 6px 0'>국내·국제 표준의 같은 약점은 KISA 번호 하나로 묶여 중복 없이 한 번만 나타납니다. '흐름' = 데이터 흐름 분석 적용.</p>")
    h.append("<table border='1' cellspacing='0' cellpadding='4' style='border-collapse:collapse;font-size:12px;width:100%'>"
             "<tr style='background:#eaf0f6'><th>KISA</th><th>보안약점</th><th>영역</th><th>CWE</th><th>OWASP 2025</th><th>ISO 5055</th><th>지표 원천</th><th>우리 규칙</th><th>언어</th><th>점검</th></tr>")
    for x in u:
        h.append(f"<tr><td>{x['no'] or '추가'}</td><td>{html.escape(x['name'])}</td><td>{html.escape(x['cat'])}</td>"
                 f"<td>{html.escape(', '.join('CWE-' + str(c) for c in x['cwe']))}</td><td>{html.escape(', '.join(x['owasp']))}</td>"
                 f"<td style='text-align:center'>{'●' if x['iso5055'] else ''}</td><td>{html.escape(' · '.join(x['sources']))}</td>"
                 f"<td>{html.escape(', '.join(x['rules']))}</td><td>{html.escape(', '.join(x['langs']))}</td>"
                 f"<td>{html.escape(x['mode'])}{' · 흐름' if x['taint'] else ''}</td></tr>")
    h.append("</table>")
    return "\n".join(h)
