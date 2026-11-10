# -*- coding: utf-8 -*-
"""점검 이력 → PDF 상세 조치 보고서 (v2.2).

개발자가 "무엇을 · 어디를 · 어떻게" 고칠지 바로 알 수 있도록 구성한다.

  표지
  목차 (쪽 번호)
  1. 점검 개요            대상·일시·적용 지표(버전·갱신일)·적용 지침(버전·발행일)·프로필·파일 수
  2. 결과 요약            위험도별·신뢰도별·영역별 건수, 보고서 읽는 법(조치 순서)
  3. 조치 우선순위        규칙별 건수 표(위험도 → 신뢰도 → 건수 순) + 상세 절 번호
  4. 항목별 조치 가이드   규칙마다: 왜 위험한가 / 어떻게 고치나 / 취약 예시 → 안전 예시 / 발견 위치(조치 확인란)
  5. 파일별 조치 목록     파일 담당자용: 파일 → 행 → 항목
  6. 수동 점검·점검 한계  정적 분석으로 확정할 수 없는 항목, 점검 제외 선언 파일, 오탐 처리 방법
  7. 부록                 위험도·신뢰도 정의, 용어, 생성 정보
  8. 찾아보기             규칙 ID·파일 → 쪽 (v2.3) + PDF 책갈피(장·절·규칙) + 목차 클릭 링크

PDF 는 PySide6 의 QTextDocument + QPdfWriter 로 만든다(추가 라이브러리 없음 · 인터넷 불필요 · 글꼴 내장).
QTextDocument 가 지원하는 HTML 부분집합만 쓴다(table/td bgcolor/pre/h1~h3/p/span style/img/a name/page-break).
목차 쪽 번호는 두 번 배치(placeholder 로 배치 → 각 절 머리글의 쪽을 계산 → 실제 번호로 재배치)해 넣는다.
"""
from __future__ import annotations

import datetime as _dt
import html
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import config, logger
from .rules import RuleSet

_E = html.escape

SUBDIR = "PDF보고서"
MAX_LOC_PER_RULE = 300          # 규칙별 발견 위치 표 상한 (나머지는 CSV 안내)
MAX_FILE_ROWS = 3000            # 파일별 목록 상한
CODE_FONT = "Consolas, 'D2Coding', 'NanumGothicCoding', 'Courier New', monospace"
BODY_FONT = "'Malgun Gothic', '맑은 고딕', 'Noto Sans CJK KR', 'NanumGothic', sans-serif"

SEV_DESC = {
    "높음": "공격에 바로 악용될 수 있는 결함. 배포 전 반드시 조치.",
    "중간": "특정 조건에서 악용 가능. 이번 릴리스 안에 조치.",
    "낮음": "직접 피해는 작지만 방어 깊이를 낮추는 결함. 계획적으로 조치.",
    "정보": "결함이 아니라 확인이 필요한 사항(점검 제외 선언 등).",
}


# ----------------------------------------------------------------------- 데이터 준비
def _row(r) -> Dict[str, Any]:
    return dict(r) if not isinstance(r, dict) else r


def _short_path(p: str, n: int = 70) -> str:
    p = str(p or "")
    return p if len(p) <= n else "…" + p[-(n - 1):]


def _sev_color(sev: str) -> str:
    return config.SEVERITY_COLOR.get(sev, "#616a6b")


def _badge(sev: str) -> str:
    return (f"<span style='background-color:{_sev_color(sev)};color:#ffffff;font-weight:bold;"
            f"font-size:8.5pt'>&nbsp;{_E(sev)}&nbsp;</span>")


def _code_box(code: str, title: str = "", bg: str = "#f4f6f7", bar: str = "#95a5a6") -> str:
    code = (code or "").rstrip("\n")
    if not code.strip():
        return ""
    lines = code.splitlines()
    if len(lines) > 40:
        lines = lines[:40] + ["… (이하 생략)"]
    body = "<br>".join(_E(ln).replace(" ", "&nbsp;") or "&nbsp;" for ln in lines)
    head = (f"<p style='margin:0 0 2px 0;font-size:8.5pt;color:#34495e'><b>{_E(title)}</b></p>" if title else "")
    return (head +
            f"<table width='100%' cellpadding='6' cellspacing='0' bgcolor='{bg}' style='border-left:3px solid {bar}'>"
            f"<tr><td style=\"font-family:{CODE_FONT};font-size:8pt;line-height:120%\">{body}</td></tr></table>")


def _tbl(head: Sequence[str], rows: Sequence[Sequence[str]], widths: Optional[Sequence[str]] = None,
         font_pt: float = 9.0, zebra: bool = True) -> str:
    th = "".join(
        f"<td bgcolor='#dfe6ec'{(' width=' + repr(widths[i])) if widths else ''}><b>{h}</b></td>"
        for i, h in enumerate(head))
    trs = []
    for i, r in enumerate(rows):
        bg = "#f8fafb" if (zebra and i % 2) else "#ffffff"
        trs.append("<tr>" + "".join(f"<td bgcolor='{bg}'>{c}</td>" for c in r) + "</tr>")
    return (f"<table width='100%' cellpadding='4' cellspacing='0' border='1' bordercolor='#cfd8dc' "
            f"style='font-size:{font_pt}pt'><tr>{th}</tr>{''.join(trs)}</table>")


def _h(level: int, text: str, anchor: str = "") -> str:
    size = {1: 16, 2: 13, 3: 11}[level]
    color = {1: "#17324d", 2: "#1f4e79", 3: "#2c3e50"}[level]
    pb = " page-break-before:always;" if level == 1 else ""
    a = f"<a name='{anchor}'></a>" if anchor else ""
    return (f"<p style='font-size:{size}pt;font-weight:bold;color:{color};margin-top:{14 if level > 1 else 0}px;"
            f"margin-bottom:6px;{pb}'>{a}{text}</p>")


def _p(text: str, size: float = 9.5, color: str = "#2c3e50", extra: str = "") -> str:
    return f"<p style='font-size:{size}pt;color:{color};margin:2px 0 4px 0;line-height:135%;{extra}'>{text}</p>"


def _rule_index(rs: Optional[RuleSet]) -> Dict[str, Any]:
    return {r.id: r for r in (rs.rules if rs else [])}


# ----------------------------------------------------------------------- 본문 HTML
class _Doc:
    """보고서 한 부의 데이터 + HTML 생성. pages(절 제목 → 쪽) 가 있으면 목차에 쪽 번호를 넣는다."""

    def __init__(self, scan: Dict[str, Any], findings: Sequence[Dict[str, Any]], rs: Optional[RuleSet],
                 manual_checks: Sequence[Dict[str, Any]] = ()):
        self.scan = scan
        self.findings = [_row(f) for f in findings]
        self.rs = rs
        self.rules = _rule_index(rs)
        self.manual_checks = list(manual_checks)
        self.generated = _dt.datetime.now()
        self.sections: List[Tuple[str, str]] = []          # (anchor, title)  목차용
        self.subs: List[Tuple[str, str]] = []              # (부모 anchor, 제목)  책갈피(하위)용
        self.file_keys: List[str] = []                     # 5장 파일 머리행 텍스트 (찾아보기용)
        # 집계
        self.counts = Counter(f["severity"] for f in self.findings)
        self.conf = Counter(f.get("confidence") or "검토" for f in self.findings)
        self.by_rule: Dict[str, List[Dict]] = defaultdict(list)
        for f in self.findings:
            self.by_rule[f["rule_id"]].append(f)
        self.rule_order = sorted(self.by_rule, key=lambda rid: self._rule_sort_key(rid))
        self.by_cat: Dict[str, List[Dict]] = defaultdict(list)
        for f in self.findings:
            self.by_cat[f.get("category_name") or f.get("category") or "기타"].append(f)
        self.by_file: Dict[str, List[Dict]] = defaultdict(list)
        for f in self.findings:
            self.by_file[f.get("rel_path") or f.get("file_path") or ""].append(f)

    # -- 정렬: 위험도 → 확정 먼저 → 건수 많은 순 → id
    def _rule_sort_key(self, rid: str):
        items = self.by_rule[rid]
        f0 = items[0]
        return (config.SEVERITY_ORDER.get(f0["severity"], 9), 0 if (f0.get("confidence") or "검토") == "확정" else 1,
                -len(items), rid)

    def _sec(self, anchor: str, title: str) -> str:
        self.sections.append((anchor, title))
        return _h(1, title, anchor)

    def _sub(self, parent: str, title: str, anchor: str = "") -> str:
        self.subs.append((parent, title))
        return _h(2, title, anchor)

    # ---------------------------------------------------------------- 표지
    def cover(self) -> str:
        s = self.scan
        total = len(self.findings)
        boxes = "".join(
            f"<td width='25%' bgcolor='{_sev_color(sev)}' align='center' style='color:#ffffff'>"
            f"<p style='font-size:9pt;color:#ffffff;margin:4px 0 0 0'>{sev}</p>"
            f"<p style='font-size:20pt;font-weight:bold;color:#ffffff;margin:0 0 6px 0'>{self.counts.get(sev, 0)}</p></td>"
            for sev in ("높음", "중간", "낮음", "정보"))
        return (
            "<p style='margin:0'><img src='ci:wordmark' width='150'></p>"
            "<p style='font-size:9pt;color:#7f8c8d;margin-top:40px'>" + _E(config.APP_NAME) + " v" + _E(config.APP_VERSION) + "</p>"
            "<p style='font-size:26pt;font-weight:bold;color:#17324d;margin:6px 0 4px 0'>소스코드 보안 취약점<br>상세 조치 보고서</p>"
            "<p style='font-size:11pt;color:#34495e;margin:4px 0 24px 0'>개발자 조치 가이드 · 국정원 · 국정자원 · KISA · OWASP 지침 기준</p>"
            "<table width='100%' cellpadding='6' cellspacing='0' style='font-size:10pt'>"
            f"<tr><td width='22%' bgcolor='#eef2f5'><b>점검 대상</b></td><td>{_E(s.get('target_path', ''))}</td></tr>"
            f"<tr><td bgcolor='#eef2f5'><b>점검 일시</b></td><td>{_E(s.get('started_at', ''))} ~ {_E(s.get('finished_at', '') or '')}"
            f" &nbsp;(소요 {float(s.get('duration_sec') or 0):.1f}초 · 상태 {_E(s.get('status', ''))})</td></tr>"
            f"<tr><td bgcolor='#eef2f5'><b>적용 지표</b></td><td>{_E(str(s.get('ruleset_version', '')))} (갱신일 {_E(str(s.get('ruleset_updated', '')))})"
            f" · 프로필 <b>{_E(str(s.get('profile') or '전체'))}</b> ({s.get('rule_count', 0)}/{s.get('rule_total') or s.get('rule_count', 0)}개 규칙)</td></tr>"
            f"<tr><td bgcolor='#eef2f5'><b>점검 파일</b></td><td>{int(s.get('files_scanned') or 0):,}개 (건너뜀 {int(s.get('files_skipped') or 0):,}개)</td></tr>"
            f"<tr><td bgcolor='#eef2f5'><b>발견 합계</b></td><td><b>{total:,}건</b> (확정 {self.conf.get('확정', 0):,} · 검토 {self.conf.get('검토', 0):,})</td></tr>"
            f"<tr><td bgcolor='#eef2f5'><b>보고서 생성</b></td><td>{self.generated:%Y-%m-%d %H:%M:%S} · 점검번호 {s.get('id', '')}</td></tr>"
            "</table>"
            "<p style='margin-top:26px'></p>"
            f"<table width='100%' cellpadding='4' cellspacing='6'><tr>{boxes}</tr></table>"
            "<p style='font-size:8.5pt;color:#7f8c8d;margin-top:40px'>이 보고서는 로컬 PC 에서 인터넷 연결 없이 정적 분석(SAST)으로 만든 것입니다. "
            "'검토' 항목은 문맥 확인이 필요한 코딩 관행 항목이며, 개발자의 판단으로 오탐을 가릴 수 있습니다. "
            "취약점 점검 결과는 모의해킹·공격 도구가 아닌 소스 정적 분석 결과입니다.</p>"
            f"<p style='font-size:8.5pt;color:#7f8c8d'>{_E(config.copyright_text())}</p>"
        )

    # ---------------------------------------------------------------- 목차
    def toc(self, pages: Dict[str, int]) -> str:
        rows = []
        for i, (anchor, title) in enumerate(self.sections, start=1):
            pg = pages.get(anchor)
            rows.append(f"<tr><td style='font-size:11pt'>{title}</td>"
                        f"<td width='12%' align='right' style='font-size:11pt'>{pg if pg else '&nbsp;&nbsp;'}</td></tr>")
        return (_h(1, "목차", "toc") +
                "<table width='100%' cellpadding='6' cellspacing='0' border='1' bordercolor='#e5e8eb'>" + "".join(rows) + "</table>" +
                _p("4장은 규칙(점검 항목)마다 '왜 위험한가 · 어떻게 고치나 · 취약/안전 예시 · 발견 위치(조치 확인란)'을 담고 있어 "
                   "개발자가 순서대로 고치면 됩니다. 5장은 파일 담당자별로 나누어 조치할 때 씁니다.", 9.5, "#5d6d7e"))

    # ---------------------------------------------------------------- 1. 개요
    def sec_overview(self) -> str:
        s = self.scan
        rs = self.rs
        g_rows = [[_E(str(g.get("name", ""))), _E(str(g.get("issuer", ""))), _E(str(g.get("version", ""))), _E(str(g.get("published", "")))]
                  for g in (rs.guidelines if rs else [])]
        out = self._sec("s1", "1. 점검 개요")
        try:
            import json as _json
            note = _json.loads(str(s.get("note") or "{}")) if str(s.get("note") or "").startswith("{") else {}
        except Exception:                                 # noqa: BLE001
            note = {}
        out += _tbl(["항목", "내용"], [
            ["점검 대상 경로", _E(s.get("target_path", ""))],
            ["점검 일시", f"{_E(s.get('started_at', ''))} ~ {_E(s.get('finished_at', '') or '')} (소요 {float(s.get('duration_sec') or 0):.1f}초)"],
            ["점검 상태", _E(s.get("status", ""))],
            ["적용 지표", f"{_E(str(s.get('ruleset_id') or ''))} {_E(str(s.get('ruleset_version', '')))} · 갱신일 {_E(str(s.get('ruleset_updated', '')))}"],
            ["적용 프로필", f"{_E(str(s.get('profile') or '전체'))} — 규칙 {s.get('rule_count', 0)}개 / 전체 {s.get('rule_total') or s.get('rule_count', 0)}개"],
            ["점검 파일", f"{int(s.get('files_scanned') or 0):,}개 점검 · {int(s.get('files_skipped') or 0):,}개 건너뜀(바이너리·대용량·해당 언어 규칙 없음·서드파티 라이브러리)"
                        + (f" · 서드파티 라이브러리 제외 {len(note.get('vendor_skipped') or [])}개 (jQuery·CKEditor·압축 파일 등 — 부록 참조)" if note.get("vendor_skipped") else "")
                        + (f" · 테스트 코드 경로 {note.get('test_findings')}건은 신뢰도 '검토'" if note.get("test_findings") else "")],
            ["발견 합계", f"{len(self.findings):,}건 — 높음 {self.counts.get('높음', 0)} · 중간 {self.counts.get('중간', 0)} · 낮음 {self.counts.get('낮음', 0)} · 정보 {self.counts.get('정보', 0)}"],
            ["점검 방식", "로컬 정적 분석(SAST): 주석/문자열 분리 → 규칙 정규식 → 파일 단위 억제/전제 → 근접 판정 → 메소드 범위 분석 → 경량 데이터 흐름 분석(외부 입력이 싱크에 닿는지 추적, v2.8) → 규칙 가족 정리. 네트워크 접근 차단 상태에서 수행."],
            ["표준 대응", "행안부·KISA 49개 보안약점 · 국정원 기본지침 · 국정자원 운영기준 · OWASP Top 10 2025 · MITRE CWE · OASIS SARIF 2.1.0 · ISO/IEC 5055 · ISO/IEC 25010 (자세한 대응표는 프로그램 [지표 관리 → 표준 대응표])"],
            ["프로그램", f"{_E(config.APP_NAME)} v{_E(config.APP_VERSION)}"],
        ], widths=["22%", "78%"])
        out += self._sub("s1", "1-1. 적용 지침 (버전 · 발행일)")
        out += _tbl(["지침명", "발행기관", "버전", "발행일"], g_rows or [["(지표에 지침 정보 없음)", "", "", ""]],
                    widths=["46%", "24%", "14%", "16%"])
        out += self._sub("s1", "1-2. 지표 구성 — 기준 지표(KISA 49)와 원천")
        try:
            from . import interop
            n_kisa = 0
            src_cnt: Counter = Counter()
            extra = []
            for r in (rs.rules if rs else []):
                nos = interop.kisa_nos_of_rule(r.id, r.cwe)
                if nos:
                    n_kisa += 1
                else:
                    extra.append(r)
                for c in r.guidelines:
                    src_cnt[c] += 1
            covered = len({n for r in (rs.rules if rs else []) for n in interop.kisa_nos_of_rule(r.id, r.cwe)})
            rows = [[_E(interop.guideline_short(c)), _E(interop.guideline_full(c, rs)), str(n)] for c, n in src_cnt.most_common()]
            out += _p(f"규칙 {len(rs.rules) if rs else 0}개 중 {n_kisa}개는 행안부·KISA 「소프트웨어 개발보안 가이드」 49개 보안약점(기준 지표) {covered}/49 항목에 대응하고, "
                      f"{len(extra)}개는 국정자원·KISA 기반시설·OWASP 근거의 추가 지표입니다. 국정원·국정자원·OWASP 지침은 모두 이 49개 항목 체계로 정리되어 타 도구(스패로우 등) 결과와 같은 번호로 대조됩니다.", 9.5)
            out += _tbl(["원천", "지침 (발행기관 · 버전)", "근거로 삼은 규칙 수"], rows, widths=["22%", "62%", "16%"], font_pt=8.5)
            if extra:
                out += _tbl(["추가 지표(KISA 49 밖)", "근거"], [[f"{_E(r.id)} {_E(r.name)}", _E(r.origin or ' · '.join(interop.guideline_short(c) for c in r.guidelines))] for r in extra],
                            widths=["44%", "56%"], font_pt=8)
            n_taint = sum(1 for r in (rs.rules if rs else []) if getattr(r, "taint", ""))
            n_flow = sum(1 for f in self.findings if "[데이터 흐름]" in (f.get("description") or ""))
            if n_taint:
                out += _p(f"<b>정밀도 관리(v2.8)</b> — 삽입·경로 조작·XSS·SSRF 등 {n_taint}개 규칙은 경량 데이터 흐름 분석을 거칩니다: 요청 파라미터·헤더·본문·환경변수·표준입력 같은 외부 입력이 "
                          f"대입·결합·append 를 거쳐 위험한 호출(싱크)에 닿으면 '확정', 상수·리터럴만 쓰이면 보고하지 않으며, 정화 함수(인코딩·검증·형 변환)를 거친 값은 안전으로 봅니다. "
                          f"이번 결과 중 {n_flow}건에 흐름 근거가 붙어 있습니다(4장 각 항목의 [데이터 흐름] 줄).", 9.5)
        except Exception as exc:                        # noqa: BLE001
            logger.quiet("pdf.sources", exc)
        return out

    # ---------------------------------------------------------------- 2. 요약
    def sec_summary(self) -> str:
        out = self._sec("s2", "2. 결과 요약")
        out += self._sub("s2", "2-1. 위험도별 · 신뢰도별")
        rows = []
        for sev in ("높음", "중간", "낮음", "정보"):
            items = [f for f in self.findings if f["severity"] == sev]
            rows.append([_badge(sev), str(len(items)), str(sum(1 for f in items if (f.get("confidence") or "검토") == "확정")),
                         str(sum(1 for f in items if (f.get("confidence") or "검토") != "확정")), _E(SEV_DESC[sev])])
        rows.append(["<b>합계</b>", f"<b>{len(self.findings)}</b>", f"<b>{self.conf.get('확정', 0)}</b>", f"<b>{self.conf.get('검토', 0)}</b>", ""])
        out += _tbl(["위험도", "건수", "확정", "검토", "의미"], rows, widths=["10%", "9%", "9%", "9%", "63%"])
        out += self._sub("s2", "2-2. 기준 지표(KISA 49 보안약점)별 진단 결과")
        try:
            from . import interop
            by_no: Dict[int, List[Dict]] = {}
            extra_items: List[Dict] = []
            for f in self.findings:
                no = interop.kisa_no_of_rule(f["rule_id"], f.get("cwe") or "")
                (by_no.setdefault(no, []) if no else extra_items).append(f)
            cats = dict(self.rs.categories) if self.rs else {}
            rows_k = []
            last_area = None
            for no in range(1, 50):
                w = interop.kisa_weakness(no)
                if w is None:
                    continue
                items = by_no.get(no, [])
                vul = [f for f in items if f["severity"] != "정보"]
                area = cats.get(w.category, w.category)
                rids = interop._kisa_tables()["rule_nos"]
                rule_ids = [r.id for r in (self.rs.rules if self.rs else []) if no in interop.kisa_nos_of_rule(r.id, r.cwe)]
                srcs = []
                for r in (self.rs.rules if self.rs else []):
                    if r.id in rule_ids:
                        for c in r.guidelines:
                            if c not in srcs:
                                srcs.append(c)
                verdict = ("<span style='color:#c0392b'><b>부적합</b></span>" if vul else
                           ("<span style='color:#1e8449'>적합</span>" if rule_ids else "<span style='color:#7f8c8d'>수동 점검</span>"))
                rows_k.append([_E(area) if area != last_area else "", f"{no}. {_E(w.name)}", _E(" · ".join(interop.guideline_tag(c) for c in srcs)) or "-",
                               str(len(vul)) if vul else "0", (f"+{len(items) - len(vul)} 참고" if len(items) - len(vul) else ""), verdict])
                last_area = area
            out += _p("행안부·KISA 49개 보안약점(중분류 → 소분류) 기준으로 결함 개수와 적합 여부를 정리했습니다(스패로우 등 타 도구의 '레퍼런스별 진단 결과'와 같은 체계). "
                      "'참고'는 정보 등급(코딩 관행) 건수로 적합 판정에 넣지 않습니다.", 9.5, "#5d6d7e")
            out += _tbl(["중분류(영역)", "소분류(보안약점)", "지표 원천", "결함", "참고", "결과"], rows_k,
                        widths=["17%", "41%", "20%", "7%", "8%", "7%"], font_pt=8)
            if extra_items:
                c2 = Counter(f["rule_id"] + " " + f["rule_name"] for f in extra_items)
                out += _p("<b>추가 지표(KISA 49 밖 · 국정자원·KISA 기반시설·OWASP 근거)</b> : " +
                          " · ".join(f"{_E(k)} {v}건" for k, v in c2.most_common()), 9, "#5d6d7e")
        except Exception as exc:                        # noqa: BLE001
            logger.quiet("pdf.kisa_table", exc)
        out += self._sub("s2", "2-3. 영역별")
        cat_rows = []
        for cat, items in sorted(self.by_cat.items(), key=lambda kv: -len(kv[1])):
            c = Counter(f["severity"] for f in items)
            cat_rows.append([_E(cat), str(len(items)), str(c.get("높음", 0)), str(c.get("중간", 0)), str(c.get("낮음", 0)), str(c.get("정보", 0)),
                             str(len({f.get('rel_path') for f in items}))])
        out += _tbl(["영역", "합계", "높음", "중간", "낮음", "정보", "파일 수"], cat_rows or [["(발견 없음)", "0", "0", "0", "0", "0", "0"]],
                    widths=["34%", "11%", "11%", "11%", "11%", "11%", "11%"])
        out += self._sub("s2", "2-4. 이 보고서로 조치하는 순서")
        out += _p("① <b>3장 조치 우선순위</b>에서 위험도 '높음'·신뢰도 '확정' 항목부터 고릅니다. "
                  "② <b>4장</b>의 해당 절에서 '왜 위험한가'와 '어떻게 고치나'를 읽고, 취약 예시 → 안전 예시를 참고해 코드를 바꿉니다. "
                  "③ 같은 절의 '발견 위치' 표에서 파일·행을 찾아 고치고 조치 확인란(☐)에 표시합니다. "
                  "④ '검토' 항목은 문맥을 확인해 실제 위험이 없으면 근거를 남기고 제외합니다(6장 오탐 처리). "
                  "⑤ 조치 후 같은 폴더를 다시 점검해 건수가 0 이 되었는지(또는 근거 있는 검토 항목만 남았는지) 확인합니다.")
        return out

    # ---------------------------------------------------------------- 3. 우선순위
    def sec_priority(self) -> str:
        out = self._sec("s3", "3. 조치 우선순위 (무엇부터 고칠까)")
        out += _p("위험도 → 신뢰도(확정 먼저) → 건수 순으로 정렬했습니다. '상세' 열의 절 번호가 4장의 조치 가이드입니다.", 9.5, "#5d6d7e")
        rows = []
        for i, rid in enumerate(self.rule_order, start=1):
            items = self.by_rule[rid]
            f0 = items[0]
            rows.append([str(i), _badge(f0["severity"]), _E(f0.get("confidence") or "검토"), _E(rid),
                         f"<b>{_E(f0['rule_name'])}</b><br><span style='color:#7f8c8d;font-size:8pt'>{_E(f0.get('category_name') or '')}</span>",
                         str(len(items)), str(len({f.get('rel_path') for f in items})), f"4-{i}"])
        out += _tbl(["순위", "위험도", "신뢰도", "항목ID", "점검 항목", "건수", "파일", "상세"],
                    rows or [["-", "", "", "", "발견된 취약점이 없습니다.", "0", "0", ""]],
                    widths=["6%", "9%", "8%", "12%", "41%", "8%", "8%", "8%"], font_pt=8.5)
        return out

    # ---------------------------------------------------------------- 4. 규칙별 가이드
    def sec_rules(self) -> str:
        out = self._sec("s4", "4. 항목별 조치 가이드")
        if not self.rule_order:
            return out + _p("발견된 취약점이 없습니다. 6장의 수동 점검 항목을 확인하십시오.")
        out += _p("각 항목은 <b>왜 위험한가 → 어떻게 고치나 → 취약 예시/안전 예시 → 발견 위치</b> 순서입니다. "
                  "예시 코드는 표준지표에 담긴 실행 가능한 예시(자체검증에서 실제로 검증됨)입니다.", 9.5, "#5d6d7e")
        for i, rid in enumerate(self.rule_order, start=1):
            items = sorted(self.by_rule[rid], key=lambda f: (f.get("rel_path") or "", int(f.get("line_no") or 0)))
            f0 = items[0]
            rule = self.rules.get(rid)
            if i > 1:
                out += "<p style='margin:10px 0 0 0'></p><hr><p style='margin:0'></p>"
            out += self._sub("s4", f"4-{i}. [{rid}] {f0['rule_name']}", f"r{i}")
            out += _tbl(["위험도", "신뢰도", "영역", "CWE", "OWASP", "건수 / 파일"], [[
                _badge(f0["severity"]), _E(f0.get("confidence") or "검토"), _E(f0.get("category_name") or ""),
                _E(f0.get("cwe") or "-"), _E(f0.get("owasp") or "-"), f"{len(items)}건 / {len({f.get('rel_path') for f in items})}개",
            ]], widths=["10%", "10%", "26%", "14%", "20%", "20%"], font_pt=8.5, zebra=False)
            try:
                from . import interop
                codes = [c.strip() for c in str(f0.get("guidelines") or (", ".join(rule.guidelines) if rule else "")).split(",") if c.strip()]
                nos = interop.kisa_nos_of_rule(rid, f0.get("cwe") or "")
                basis = ("기준 지표 " + " · ".join(f"KISA {n}. {interop.kisa_weakness(n).name}" for n in nos if interop.kisa_weakness(n))) if nos else "추가 지표 (KISA 49 밖)"
                out += _p(f"<b>지표 원천</b> : {_E(' · '.join(interop.guideline_full(c, self.rs) for c in codes) or '-')}<br><b>{_E(basis)}</b>"
                          + (f"<br><b>추가·조정 근거</b> : {_E(rule.origin)}" if rule and rule.origin else ""), 8.5, "#5d6d7e")
            except Exception:                                 # noqa: BLE001
                out += _p(f"<b>근거 지침</b> : {_E(f0.get('guidelines') or (', '.join(rule.guidelines) if rule else '-'))}", 8.5, "#5d6d7e")
            out += _h(3, "왜 위험한가")
            out += _p(_E((f0.get("description") or (rule.description if rule else "")).split("\n")[0]))
            out += _h(3, "어떻게 고치나")
            out += _p(_E(f0.get("remediation") or (rule.remediation if rule else "")))
            if rule and (rule.bad.strip() or rule.good.strip()):
                out += _h(3, "취약 예시 → 안전 예시")
                out += _code_box(rule.bad, "✗ 취약한 코드 (이렇게 쓰면 걸립니다)", "#fdf2f0", "#c0392b")
                out += "<p style='margin:3px'></p>"
                out += _code_box(rule.good, "✓ 안전한 코드 (이렇게 고칩니다)", "#eef8f1", "#1e8449")
            out += _h(3, f"발견 위치 ({len(items)}건)")
            rows = []
            for n, f in enumerate(items[:MAX_LOC_PER_RULE], start=1):
                snip = _E(str(f.get("snippet") or "")[:160])
                iid = f"{int(self.scan.get('id') or 0)}-{int(f.get('id') or 0) or n}"
                flow = [ln for ln in str(f.get("description") or "").split("\n") if ln.startswith("[데이터 흐름]")]
                flow_html = (f"<br><span style=\"font-size:7pt;color:#1f4e79\">{_E(flow[0])}</span>" if flow else "")
                rows.append([_E(iid), _E(_short_path(f.get("rel_path") or "", 56)), str(f.get("line_no") or ""), _E(f.get("confidence") or "검토"),
                             f"<span style=\"font-family:{CODE_FONT};font-size:7.5pt\">{snip}</span>{flow_html}", "☐"])
            out += _tbl(["이슈 ID", "파일", "행", "신뢰도", "코드", "조치"], rows, widths=["9%", "30%", "6%", "8%", "41%", "6%"], font_pt=8)
            if len(items) > MAX_LOC_PER_RULE:
                out += _p(f"… 이하 {len(items) - MAX_LOC_PER_RULE}건은 같은 점검의 CSV 리포트(data\\reports\\일자\\)를 참조하십시오.", 8.5, "#7f8c8d")
        return out

    # ---------------------------------------------------------------- 5. 파일별
    def sec_files(self) -> str:
        out = self._sec("s5", "5. 파일별 조치 목록 (담당자 배정용)")
        out += _p("파일마다 고칠 곳을 행 순서로 나열했습니다. 높음·중간 건수가 많은 파일이 먼저 나옵니다. 항목ID 의 절 번호는 3장 표를 참조하십시오.",
                  9.5, "#5d6d7e")
        sec_no = {rid: f"4-{i}" for i, rid in enumerate(self.rule_order, start=1)}
        files = sorted(self.by_file.items(),
                       key=lambda kv: (-sum(1 for f in kv[1] if f["severity"] in ("높음", "중간")), -len(kv[1]), kv[0]))
        rows = []
        n_rows = 0
        for path, items in files:
            c = Counter(f["severity"] for f in items)
            self.file_keys.append(path)
            rows.append([f"<b>{_E(path)}</b>", "", f"<b>{len(items)}건</b> (높음 {c.get('높음', 0)} · 중간 {c.get('중간', 0)} · 낮음 {c.get('낮음', 0)})", ""])
            for f in sorted(items, key=lambda x: int(x.get("line_no") or 0)):
                rows.append(["", str(f.get("line_no") or ""), f"{_badge(f['severity'])} {_E(f['rule_id'])} {_E(f['rule_name'])}", sec_no.get(f["rule_id"], "")])
                n_rows += 1
                if n_rows >= MAX_FILE_ROWS:
                    break
            if n_rows >= MAX_FILE_ROWS:
                rows.append(["…", "", f"이하 생략 (전체 {len(self.findings):,}건은 CSV 리포트 참조)", ""])
                break
        out += _tbl(["파일", "행", "항목", "상세"], rows or [["(발견 없음)", "", "", ""]], widths=["40%", "8%", "44%", "8%"], font_pt=8)
        return out

    # ---------------------------------------------------------------- 6. 수동 점검 · 한계
    def sec_manual(self) -> str:
        out = self._sec("s6", "6. 수동 점검 항목 · 점검 한계 · 오탐 처리")
        out += self._sub("s6", "6-1. 정적 분석으로 확정할 수 없는 보안약점 (수동 점검)")
        mc = [[_E(str(x.get("no", ""))), _E(str(x.get("name", ""))), _E(str(x.get("cwe", ""))), _E(str(x.get("reason", "")))] for x in self.manual_checks]
        out += _tbl(["번호", "보안약점", "CWE", "이유 · 확인 방법"], mc or [["-", "(지표에 수동 점검 항목 없음)", "", ""]],
                    widths=["8%", "26%", "12%", "54%"], font_pt=8.5)
        ign = [f for f in self.findings if f["rule_id"] == "SYS-IGNORE"]
        out += self._sub("s6", "6-2. 점검 제외를 선언한 파일")
        if ign:
            out += _p("아래 파일은 첫 줄에서 점검 제외를 선언했습니다. 취약 예시를 데이터로 담은 파일 등에만 허용되므로 사유가 타당한지 반드시 확인하십시오.", 9.5, "#5d6d7e")
            out += _tbl(["파일", "선언 내용"], [[_E(f.get("rel_path") or ""), _E(str(f.get("snippet") or ""))] for f in ign], widths=["40%", "60%"], font_pt=8.5)
        else:
            out += _p("없음.")
        out += self._sub("s6", "6-3. 점검 한계와 오탐 처리")
        out += _p("• <b>확정</b> 항목은 패턴 자체가 결정적이라 원칙적으로 모두 조치 대상입니다. "
                  "<b>검토</b> 항목은 문맥 판단이 필요한 코딩 관행 항목이므로 실제 위험이 없다고 판단되면 그 근거(입력 검증 위치, 사용되지 않는 코드 등)를 코드 리뷰 기록에 남기고 제외합니다.<br>"
                  "• 파일 어딘가에 안전장치(예: XXE 방어 설정, PreparedStatement 사용)가 있으면 도구가 자동으로 억제하므로, 안전장치를 같은 파일에 두면 다음 점검부터 걸리지 않습니다.<br>"
                  "• 정적 분석은 실행 흐름·설정 파일·런타임 환경을 보지 못하므로, 6-1 의 수동 점검 항목과 인증·권한·세션 설계는 별도로 확인해야 합니다.<br>"
                  "• 이 도구는 소스 정적 분석만 수행하며 어떤 형태의 공격·모의해킹도 실행하지 않습니다.")
        return out

    # ---------------------------------------------------------------- 7. 부록
    def sec_appendix(self) -> str:
        out = self._sec("s7", "7. 부록")
        out += self._sub("s7", "7-1. 위험도 · 신뢰도 정의")
        out += _tbl(["구분", "값", "의미"], [
            ["위험도", _badge("높음"), _E(SEV_DESC["높음"])], ["위험도", _badge("중간"), _E(SEV_DESC["중간"])],
            ["위험도", _badge("낮음"), _E(SEV_DESC["낮음"])], ["위험도", _badge("정보"), _E(SEV_DESC["정보"])],
            ["신뢰도", "확정", "패턴 자체가 결정적 - 발견되면 조치"], ["신뢰도", "검토", "문맥 판단이 필요한 코딩 관행 - 확인 후 조치 또는 근거를 남기고 제외"],
        ], widths=["14%", "12%", "74%"])
        out += self._sub("s7", "7-2. 용어")
        out += _tbl(["용어", "설명"], [
            ["CWE", "Common Weakness Enumeration - 소프트웨어 보안약점의 국제 표준 분류 번호"],
            ["OWASP Top 10", "OWASP 재단이 발표하는 웹 애플리케이션 10대 보안 위험 목록"],
            ["SAST", "Static Application Security Testing - 소스코드를 실행하지 않고 정적으로 분석하는 보안 점검"],
            ["프로필", "이번 점검에 적용한 규칙 집합(전체 · 확정만 · 위험도별 · 지침별 · 사용자 지정)"],
        ], widths=["18%", "82%"])
        try:
            import json as _json
            note = _json.loads(str(self.scan.get("note") or "{}")) if str(self.scan.get("note") or "").startswith("{") else {}
        except Exception:                                 # noqa: BLE001
            note = {}
        if note.get("vendor_skipped"):
            vs = list(note["vendor_skipped"])
            out += self._sub("s7", f"7-2-1. 점검에서 제외한 서드파티 라이브러리 파일 ({len(vs)}개)")
            out += _p("jQuery·CKEditor·Bootstrap 같은 공개 라이브러리와 압축(minified) 파일은 우리 코드가 아니므로 결과에서 뺐습니다(상용 도구와 같은 기준). "
                      "라이브러리 자체의 취약점은 의존성 버전 관리(공급망 영역)로 다룹니다.", 9, "#5d6d7e")
            out += _tbl(["파일", "판단 근거"], [[_E(_short_path(x.rsplit(" · ", 1)[0], 90)), _E(x.rsplit(" · ", 1)[-1])] for x in vs[:120]],
                        widths=["74%", "26%"], font_pt=7.5)
            if len(vs) > 120:
                out += _p(f"… 이하 {len(vs) - 120}개는 HTML 리포트 머리말을 참조하십시오.", 8.5, "#7f8c8d")
        out += self._sub("s7", "7-3. 생성 정보")
        out += _tbl(["항목", "내용"], [
            ["프로그램", f"{_E(config.APP_NAME)} v{_E(config.APP_VERSION)}"],
            ["점검번호", _E(str(self.scan.get("id", "")))],
            ["보고서 생성 일시", f"{self.generated:%Y-%m-%d %H:%M:%S}"],
            ["저작권", _E(config.copyright_text())],
        ], widths=["22%", "78%"])
        return out

    # ---------------------------------------------------------------- 8. 찾아보기
    def sec_index(self, pages: Dict[str, int]) -> str:
        """규칙 ID·항목명 → 4장 쪽, 파일 → 5장 쪽. PDF 책갈피와 함께 '바로 찾아가기' 용도."""
        out = self._sec("s8", "8. 찾아보기 (규칙 · 파일 → 쪽)")
        out += self._sub("s8", "8-1. 규칙(점검 항목) 찾아보기")
        rows = []
        for i, rid in enumerate(self.rule_order, start=1):
            f0 = self.by_rule[rid][0]
            pg = pages.get(f"r{i}")
            rows.append([_E(rid), _E(f0["rule_name"]), _badge(f0["severity"]), str(len(self.by_rule[rid])), f"4-{i}", str(pg) if pg else ""])
        rows.sort(key=lambda r: r[0])
        out += _tbl(["항목ID", "점검 항목", "위험도", "건수", "절", "쪽"], rows or [["-", "(발견 없음)", "", "", "", ""]],
                    widths=["14%", "46%", "10%", "8%", "10%", "12%"], font_pt=8.5)
        out += self._sub("s8", "8-2. 파일 찾아보기")
        frows = []
        for path in sorted(self.file_keys):
            pg = pages.get("f:" + path)
            frows.append([_E(path), str(len(self.by_file.get(path, []))), str(pg) if pg else ""])
        out += _tbl(["파일", "건수", "쪽"], frows or [["(발견 없음)", "", ""]], widths=["70%", "14%", "16%"], font_pt=8.5)
        out += _p("PDF 뷰어의 책갈피(목차 창)에서도 장·절·규칙 단위로 바로 이동할 수 있고, 2쪽 목차의 각 줄을 누르면 해당 장으로 이동합니다.", 8.5, "#7f8c8d")
        return out

    def html(self, pages: Optional[Dict[str, int]] = None) -> str:
        self.sections = []
        self.subs = []
        self.file_keys = []
        pages = pages or {}
        body_parts = [self.sec_overview(), self.sec_summary(), self.sec_priority(), self.sec_rules(),
                      self.sec_files(), self.sec_manual(), self.sec_appendix()]
        body_parts.append(self.sec_index(pages))
        body = "".join(body_parts)
        toc = self.toc(pages)
        return (f"<html><body style=\"font-family:{BODY_FONT};font-size:9.5pt;color:#2c3e50\">"
                + self.cover() + toc + body + "</body></html>")


# ----------------------------------------------------------------------- PDF 렌더링 (PySide6)
def default_path(scan: Dict[str, Any]) -> Path:
    day = str(scan.get("scan_date") or _dt.date.today().isoformat())
    out_dir = config.REPORT_DIR / SUBDIR
    out_dir.mkdir(parents=True, exist_ok=True)
    tgt = Path(str(scan.get("target_path") or "대상")).name or "대상"
    safe = "".join(ch if ch.isalnum() or ch in "-_.가-힣" else "_" for ch in tgt)[:40]
    return out_dir / f"상세조치보고서_{day}_{int(scan.get('id') or 0):04d}_{safe}.pdf"


def find_existing(scan: Dict[str, Any]) -> Optional[Path]:
    """v3.2: 이 점검의 PDF 상세 조치 보고서가 data\\reports\\PDF보고서\\ 에 이미 있으면 그 경로를 돌려준다(없으면 None).

    기본 경로 파일이 없으면 같은 일자·점검번호로 시작하는 파일(대상 폴더 이름이 바뀐 경우)도 찾는다.
    폴더를 만들거나 파일을 쓰지 않는 조회 전용 함수 — 점검 이력 화면의 [보고서 열기] 버튼이 쓴다."""
    out_dir = config.REPORT_DIR / SUBDIR
    if not out_dir.is_dir():
        return None
    day = str(scan.get("scan_date") or "")
    sid = int(scan.get("id") or 0)
    tgt = Path(str(scan.get("target_path") or "대상")).name or "대상"
    safe = "".join(ch if ch.isalnum() or ch in "-_.가-힣" else "_" for ch in tgt)[:40]
    p = out_dir / f"상세조치보고서_{day}_{sid:04d}_{safe}.pdf"
    if p.is_file():
        return p
    try:
        cands = sorted(out_dir.glob(f"상세조치보고서_{day}_{sid:04d}_*.pdf"),
                       key=lambda q: q.stat().st_mtime, reverse=True)
    except OSError:
        cands = []
    return cands[0] if cands else None


def _load_inputs(scan_id: int, rs: Optional[RuleSet]):
    from . import db
    from .guideline_import import manual_checks
    scan = db.get_scan(int(scan_id))
    if scan is None:
        raise ValueError(f"점검번호 {scan_id} 를 찾을 수 없습니다.")
    findings = [dict(r) for r in db.get_findings(int(scan_id))]
    if rs is None:
        from .rules import load_rules
        rs = load_rules()
    return dict(scan), findings, rs, manual_checks()


def render(scan_id: int, out_path: Optional[Path] = None, rs: Optional[RuleSet] = None,
           progress=None) -> Path:
    """점검 이력 → PDF. QGuiApplication(또는 QApplication)이 살아 있어야 한다. 반환: 저장 경로."""
    from PySide6.QtCore import QMarginsF, QRectF, QSizeF, QUrl, Qt
    from PySide6.QtGui import (QAbstractTextDocumentLayout, QFont, QImage, QPageLayout, QPageSize, QPainter,
                               QPdfWriter, QTextDocument, QColor, QPen)

    scan, findings, rs, mc = _load_inputs(scan_id, rs)
    out_path = Path(out_path) if out_path else default_path(scan)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc_b = _Doc(scan, findings, rs, mc)

    writer = QPdfWriter(str(out_path))
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(16, 14, 16, 14), QPageLayout.Unit.Millimeter)
    writer.setResolution(96)
    writer.setTitle(f"소스코드 보안 취약점 상세 조치 보고서 - 점검번호 {scan.get('id')}")
    writer.setCreator(f"{config.APP_NAME} v{config.APP_VERSION}")

    page = writer.pageLayout().paintRectPixels(96)
    W, H = float(page.width()), float(page.height())
    HEAD, FOOT = 26.0, 24.0
    body_h = H - HEAD - FOOT

    def make_doc(pages: Dict[str, int]) -> QTextDocument:
        d = QTextDocument()
        d.setDocumentMargin(0)
        f = QFont("Malgun Gothic", 10)
        f.setStyleHint(QFont.StyleHint.SansSerif)
        d.setDefaultFont(f)
        try:
            from .ui.ci import wordmark_bytes
            img = QImage()
            img.loadFromData(wordmark_bytes(), "PNG")
            d.addResource(QTextDocument.ResourceType.ImageResource, QUrl("ci:wordmark"), img)
        except Exception as exc:                        # noqa: BLE001
            logger.quiet("pdf_report.logo", exc)
        d.setHtml(doc_b.html(pages))
        d.setPageSize(QSizeF(W, body_h))
        return d

    def heading_pages(d: QTextDocument) -> Dict[str, int]:
        """블록 제목 → 쪽 번호. 키: 절 anchor(s1..), 규칙 anchor(r1..), 하위 제목("t:제목"), 파일("f:경로").
        같은 제목이 목차·찾아보기 칸에도 나오므로 본문(머리글)의 첫 등장을 쓰되 목차 칸(2쪽)은 제외한다."""
        titles = {title: anchor for anchor, title in doc_b.sections}
        rule_titles = {}
        for i, rid in enumerate(doc_b.rule_order, start=1):
            rule_titles[f"4-{i}. [{rid}] {doc_b.by_rule[rid][0]['rule_name']}"] = f"r{i}"
        sub_titles = {title for _, title in doc_b.subs}
        file_keys = set(doc_b.file_keys)
        lay = d.documentLayout()
        out: Dict[str, int] = {}
        cur = ""                                          # 지금 지나가는 절 anchor (파일명은 5장 안에서만 기록)
        blk = d.begin()
        while blk.isValid():
            t = blk.text().strip()
            pg = int(lay.blockBoundingRect(blk).top() // body_h) + 1
            if t in titles:
                if pg > 2 or titles[t] not in out:       # 2쪽(목차)의 칸보다 본문 머리글(3쪽 이후)이 우선
                    out[titles[t]] = pg
                if pg > 2:
                    cur = titles[t]
            elif t in rule_titles and rule_titles[t] not in out:
                out[rule_titles[t]] = pg
            elif t in sub_titles and ("t:" + t) not in out:
                out["t:" + t] = pg
            elif cur == "s5" and t in file_keys and ("f:" + t) not in out:
                out["f:" + t] = pg
            blk = blk.next()
        return out

    def toc_rects(d: QTextDocument) -> List[Tuple[str, int, float, float, float, float]]:
        """목차 표의 제목 칸 위치 → (anchor, 쪽 index, x, y, w, h) (문서 좌표, 쪽 안 y)."""
        titles = {title: anchor for anchor, title in doc_b.sections}
        lay = d.documentLayout()
        out = []
        seen = set()
        blk = d.begin()
        while blk.isValid():
            t = blk.text().strip()
            if t in titles and titles[t] not in seen:
                r = lay.blockBoundingRect(blk)
                pg = int(r.top() // body_h)
                out.append((titles[t], pg, r.left(), r.top() - pg * body_h, W - r.left(), r.height()))
                seen.add(titles[t])
            blk = blk.next()
        return out

    if progress:
        progress("문서를 배치하는 중…")
    d = make_doc({})
    pages = heading_pages(d)
    d = make_doc(pages)
    pages2 = heading_pages(d)
    if pages2 != pages:                                  # 쪽 번호 자릿수 때문에 밀린 경우 한 번 더
        d = make_doc(pages2)
    n_pages = max(1, d.pageCount())

    if progress:
        progress(f"PDF 로 저장하는 중… ({n_pages}쪽)")
    painter = QPainter(writer)
    try:
        lay = d.documentLayout()
        head_font = QFont("Malgun Gothic", 8)
        title_txt = f"{config.APP_NAME}  ·  소스코드 보안 취약점 상세 조치 보고서"
        tgt_txt = _short_path(str(scan.get("target_path") or ""), 60)
        foot_txt = f"{config.copyright_text()}   ·   생성 {doc_b.generated:%Y-%m-%d %H:%M}"
        for i in range(n_pages):
            if i > 0:
                writer.newPage()
            painter.save()
            if i > 0:                                    # 표지에는 머리글을 그리지 않는다
                painter.setFont(head_font)
                painter.setPen(QColor("#7f8c8d"))
                painter.drawText(QRectF(0, 0, W * 0.62, HEAD - 8), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, title_txt)
                painter.drawText(QRectF(W * 0.62, 0, W * 0.38, HEAD - 8), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, tgt_txt)
                painter.setPen(QPen(QColor("#cfd8dc"), 1))
                painter.drawLine(0, int(HEAD - 6), int(W), int(HEAD - 6))
            painter.setFont(head_font)
            painter.setPen(QColor("#7f8c8d"))
            painter.drawText(QRectF(0, H - FOOT + 6, W * 0.75, FOOT - 6), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, foot_txt)
            painter.drawText(QRectF(W * 0.75, H - FOOT + 6, W * 0.25, FOOT - 6), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                             f"{i + 1} / {n_pages}")
            painter.restore()
            painter.save()
            painter.translate(0, HEAD - i * body_h)
            ctx = QAbstractTextDocumentLayout.PaintContext()
            ctx.clip = QRectF(0, i * body_h, W, body_h)
            ctx.palette.setColor(ctx.palette.ColorRole.Text, QColor("#2c3e50"))
            painter.setClipRect(QRectF(0, i * body_h, W, body_h))
            lay.draw(painter, ctx)
            painter.restore()
    finally:
        painter.end()
    try:                                                  # 책갈피(outline) + 목차 링크 - pypdf 가 있을 때만(없으면 PDF 자체는 그대로)
        _add_navigation(out_path, doc_b, pages2 if pages2 != pages else pages, toc_rects(d), n_pages, HEAD, body_h)
    except Exception as exc:                              # noqa: BLE001
        logger.warn("pdf_report", f"책갈피·링크 추가 생략: {exc}")
    logger.info("pdf_report", f"PDF 보고서 저장: {out_path} ({n_pages}쪽 · {len(findings)}건)")
    return out_path


def _add_navigation(pdf_path: Path, doc_b: "_Doc", pages: Dict[str, int], toc_rects, n_pages: int,
                    head_px: float, body_h: float) -> None:
    """pypdf 로 PDF 책갈피(장 → 절/규칙)와 목차 줄 클릭 링크를 넣는다. 좌표: 96dpi px → pt, 여백 16/14mm."""
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from pypdf import PdfReader, PdfWriter
            from pypdf.annotations import Link
    except Exception:                                     # noqa: BLE001
        logger.info("pdf_report", "pypdf 가 없어 책갈피·링크 없이 저장")
        return
    reader = PdfReader(str(pdf_path))
    writer = PdfWriter()
    writer.append(reader)
    total = len(writer.pages)

    def pidx(pg: Optional[int]) -> Optional[int]:
        return (pg - 1) if pg and 1 <= pg <= total else None

    # 책갈피 : 표지 · 목차 · 장(하위: 절 제목, 4장은 규칙)
    writer.add_outline_item("표지", 0, is_open=True)
    if total > 1:
        writer.add_outline_item("목차", 1, is_open=True)
    parents = {}
    for anchor, title in doc_b.sections:
        i = pidx(pages.get(anchor))
        if i is not None:
            parents[anchor] = writer.add_outline_item(title, i, is_open=True)   # 펼친 상태로
    for parent, title in doc_b.subs:
        key = None
        for j, rid in enumerate(doc_b.rule_order, start=1):
            if title.startswith(f"4-{j}. [{rid}]"):
                key = f"r{j}"
                break
        i = pidx(pages.get(key) if key else pages.get("t:" + title))
        if i is not None and parent in parents:
            writer.add_outline_item(title, i, parent=parents[parent])
    # 목차 줄 링크
    LEFT_PT, TOP_PT, PAGE_H_PT = 16 * 72 / 25.4, 14 * 72 / 25.4, 841.89
    k = 72.0 / 96.0
    for anchor, pg0, x, y, w, h in toc_rects:
        tgt = pidx(pages.get(anchor))
        if tgt is None or pg0 >= total:
            continue
        x1 = LEFT_PT + x * k
        top = TOP_PT + (head_px + y) * k
        rect = (x1, PAGE_H_PT - top - h * k, x1 + w * k, PAGE_H_PT - top)
        writer.add_annotation(page_number=pg0, annotation=Link(rect=rect, target_page_index=tgt))
    writer.page_mode = "/UseOutlines"                     # 열자마자 책갈피 창 표시 (Acrobat·Foxit·한컴 PDF 등 표준 뷰어)
    writer.page_layout = "/SinglePage"
    with open(pdf_path, "wb") as fp:
        writer.write(fp)
