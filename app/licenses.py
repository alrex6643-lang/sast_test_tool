# -*- coding: utf-8 -*-
"""라이선스 고지 (v5.0.2).

이 도구가 쓰는 것들의 출처와 이용 조건을 한 곳에 정리한다. 화면 [3 지표 관리] → [라이선스 고지] 와
배포판의 `라이선스_고지.txt`, 프로그램 정의서가 모두 이 파일을 원천으로 쓴다.

점검 지표(rules/*.json)는 회사가 직접 작성한 저작물이다. 지침·표준은 "무엇을 점검하는가"(보안약점 이름·번호·
분류·CWE 번호)만 참조하고, 지침 본문(설명·예제 코드)은 프로그램에 담지 않는다. 정규식·설명·조치 방법·예시는 모두
자체 작성이며 타 도구(Semgrep·SonarQube·Bandit·스패로우 등)의 규칙 파일을 복사하거나 변환하지 않았다.
"""
from __future__ import annotations

import html
from typing import Dict, List

from . import config

# (구분, 이름, 저작권자/발행처, 이용 조건, 이 도구에서 쓰는 방식, 우리 판단)
ITEMS: List[Dict[str, str]] = [
    # ---- 지표의 근거 지침 · 표준 --------------------------------------------------------------
    {"kind": "지침", "name": "소프트웨어 개발보안 가이드 (49개 보안약점) 2021 개정판", "owner": "행정안전부 · KISA",
     "terms": "공공데이터포털 등록 자료 — 이용허락범위 제한 없음 (공공누리 자유이용)",
     "use": "보안약점 이름·일련번호·7개 유형 분류만 참조 (KISA 1~49번). 가이드 본문·예제 코드는 담지 않음",
     "verdict": "문제 없음 — 출처 표기 유지"},
    {"kind": "지침", "name": "소프트웨어 보안약점 진단가이드 2021", "owner": "행정안전부",
     "terms": "공공데이터포털 등록 자료 — 공공저작물 자유이용 (제0유형)",
     "use": "진단 항목 이름·번호 참조", "verdict": "문제 없음 — 출처 표기 유지"},
    {"kind": "지침", "name": "주요정보통신기반시설 기술적 취약점 분석·평가 상세가이드 2025 · SW 공급망 보안 가이드라인 1.0", "owner": "과학기술정보통신부 · KISA",
     "terms": "KISA 공개 자료 (공공누리 — 유형은 각 문서 판권지 확인)",
     "use": "점검 항목 이름·분류만 참조 (설정·공급망 지표의 근거). 본문 미수록",
     "verdict": "문제 없음 — 본문을 인용하는 기능을 추가할 때는 해당 문서의 공공누리 유형(변경 금지·상업적 이용 여부) 확인"},
    {"kind": "지침", "name": "국가 사이버보안 기본지침 · KCMVP 검증 기준", "owner": "국가정보원",
     "terms": "공개 지침 (ncsc.go.kr)", "use": "암호 알고리즘·키 길이 등 항목 기준만 참조", "verdict": "문제 없음"},
    {"kind": "지침", "name": "정보시스템 보안 운영기준", "owner": "국가정보자원관리원",
     "terms": "공개 운영 기준", "use": "설정·로그·계정 지표의 근거로 항목만 참조", "verdict": "문제 없음"},
    {"kind": "표준", "name": "OWASP Top 10:2025", "owner": "OWASP Foundation",
     "terms": "Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0)",
     "use": "범주 이름(A01~A10)과 대응 관계만 표기. 문서 본문은 담지 않음",
     "verdict": "문제 없음 — 이 고지로 출처 표기(BY) 충족. 본문을 번역·수록하면 동일 조건 공유(SA) 의무 발생하므로 하지 않음"},
    {"kind": "표준", "name": "CWE (Common Weakness Enumeration)", "owner": "The MITRE Corporation",
     "terms": "CWE Terms of Use — 출처 표기 조건으로 무료 이용 (CWE™ 는 MITRE 의 상표)",
     "use": "CWE 번호·이름 대응만 표기", "verdict": "문제 없음 — 출처 표기 유지"},
    {"kind": "표준", "name": "SARIF 2.1.0", "owner": "OASIS Open",
     "terms": "OASIS 표준 — 구현 자유 (로열티 없음)", "use": "결과 내보내기·불러오기 형식", "verdict": "문제 없음"},
    {"kind": "표준", "name": "ISO/IEC 5055:2021 · ISO/IEC 25010:2023 · ISO/IEC 27001 (부속서 A 8.25~8.29)", "owner": "ISO/IEC (국내: KS X ISO/IEC 25010)",
     "terms": "표준 문서 본문은 유료·저작권 보호",
     "use": "조항 번호·특성 이름과 ISO 5055 보안 약점 CWE 목록(CISQ 공개 목록)만 대응표에 표기. 표준 본문 미수록",
     "verdict": "문제 없음 — 본문 인용 금지 유지"},
    # ---- 프로그램이 쓰는 소프트웨어 ------------------------------------------------------------
    {"kind": "소프트웨어", "name": "Python 3.10~3.14", "owner": "Python Software Foundation",
     "terms": "PSF License (BSD 계열, 상업 이용 자유)", "use": "실행 환경 (배포판에 런타임 포함)", "verdict": "문제 없음"},
    {"kind": "소프트웨어", "name": "PySide6 / Qt 6 (6.9.1 · 6.11.2)", "owner": "The Qt Company",
     "terms": "LGPL-3.0 (또는 GPL, 상용 라이선스 중 택일) — 이 도구는 LGPL-3.0 으로 사용",
     "use": "화면(Qt Widgets)·PDF 생성(QPdfWriter). 배포판은 onedir 방식이라 Qt DLL 이 별도 파일로 들어가고(동적 링크) 사용자가 교체 가능",
     "verdict": "문제 없음 — LGPL 조건(라이선스 고지 · 동적 링크 · 교체 가능)을 지킴. Qt 소스 수정 없음. 상용 판매 시에도 LGPL 준수로 충분하나, 한 파일(onefile)로 묶거나 Qt 를 정적 링크하면 조건이 달라지므로 금지"},
    {"kind": "소프트웨어", "name": "pypdf", "owner": "Mathieu Fenniak 외 기여자",
     "terms": "BSD-3-Clause", "use": "지침 PDF · 타 도구 보고서 PDF 읽기", "verdict": "문제 없음 — 고지 유지"},
    {"kind": "소프트웨어", "name": "PyInstaller", "owner": "PyInstaller Development Team",
     "terms": "GPL-2.0 + 예외 조항 (만들어진 실행 파일에는 GPL 이 적용되지 않음)",
     "use": "EXE 만들기 도구 (개발 PC 에서만 사용, 배포판에 포함되지 않음)", "verdict": "문제 없음"},
    {"kind": "소프트웨어", "name": "SQLite", "owner": "Public Domain", "terms": "퍼블릭 도메인",
     "use": "점검 이력 DB (Python 표준 라이브러리 sqlite3)", "verdict": "문제 없음"},
    {"kind": "글꼴", "name": "Pretendard · Malgun Gothic(맑은 고딕) · Noto Sans KR", "owner": "길형진(Pretendard, SIL OFL 1.1) · Microsoft(Windows 시스템 글꼴) · Google(SIL OFL 1.1)",
     "terms": "글꼴 파일을 배포판에 넣지 않음 — 사용자 PC 에 설치된 글꼴을 이름으로 참조하고 없으면 다음 글꼴로 대체",
     "use": "화면·PDF 글꼴", "verdict": "문제 없음 — 글꼴 파일 미포함"},
    # ---- 자체 저작물 -------------------------------------------------------------------------
    {"kind": "자체 저작물", "name": "점검 지표 rules/ruleset_kr.json (90개 규칙) · rules/pentest/pentest_rules_kr.json (12개) · 자체검증 코퍼스 · 지식베이스(kb_weakness.py) · 프로그램 소스 전체",
     "owner": f"{config.APP_AUTHOR}",
     "terms": "회사 자산 (All rights reserved). 정규식·설명·조치 방법·예시 코드 모두 자체 작성",
     "use": "타 도구의 규칙 파일·시그니처를 복사·변환하지 않음. 실제 오픈소스 6종(WebGoat 등)은 개발 PC 의 오탐 대조용으로만 쓰고 배포판·지표에 그 소스를 담지 않음",
     "verdict": "회사 IP — 상용화 시 그대로 자산화 가능"},
]


def notice_text() -> str:
    L = [f"[{config.APP_ORG}] 보안 취약점 자동점검 도구 v{config.APP_VERSION} — 라이선스 고지", "=" * 70, "",
         "점검 지표(rules 폴더의 JSON)는 회사가 직접 작성한 저작물입니다. 지침·표준은 '무엇을 점검하는가'",
         "(보안약점 이름·번호·분류·CWE 번호)만 참조하고, 지침 본문(설명·예제 코드)은 프로그램에 담지 않습니다.", ""]
    kind = None
    for it in ITEMS:
        if it["kind"] != kind:
            kind = it["kind"]
            L += ["", f"■ {kind}", "-" * 70]
        L += [f"· {it['name']}", f"    저작권자/발행처 : {it['owner']}", f"    이용 조건        : {it['terms']}",
              f"    이 도구의 사용   : {it['use']}", f"    판단            : {it['verdict']}"]
    L += ["", "-" * 70,
          "Qt (PySide6) 는 LGPL-3.0 으로 사용합니다. 라이선스 전문은 https://www.gnu.org/licenses/lgpl-3.0.html 및",
          "배포판 _internal 폴더의 PySide6 패키지 안 LICENSES 폴더에 있습니다. Qt 라이브러리는 별도 DLL 파일로 들어 있어",
          "사용자가 같은 계열의 다른 버전으로 교체할 수 있습니다.",
          "CWE™ is a trademark of The MITRE Corporation. OWASP Top 10 © OWASP Foundation, CC BY-SA 4.0.",
          "", config.copyright_text()]
    return "\n".join(L) + "\n"


def html_table() -> str:
    e = html.escape
    h = [f"<h3 style='margin:0 0 6px 0;color:#0F2A4A'>라이선스 고지 — v{e(config.APP_VERSION)}</h3>",
         "<p style='color:#374151'>점검 지표(rules 폴더의 JSON)는 회사가 직접 작성한 저작물입니다. 지침·표준은 <b>무엇을 점검하는가</b>"
         "(보안약점 이름·번호·분류·CWE 번호)만 참조하고, 지침 본문(설명·예제 코드)은 프로그램에 담지 않습니다. "
         "타 도구의 규칙 파일을 복사·변환하지 않았습니다.</p>",
         "<table border='0' cellpadding='6' cellspacing='0' width='100%' style='font-size:12px;border-collapse:collapse'>",
         "<tr style='background:#F7F9FC;color:#0F2A4A'><th align='left'>구분</th><th align='left'>이름</th><th align='left'>저작권자 · 발행처</th>"
         "<th align='left'>이용 조건</th><th align='left'>이 도구의 사용</th><th align='left'>판단</th></tr>"]
    for i, it in enumerate(ITEMS):
        bg = "#FFFFFF" if i % 2 == 0 else "#FAFBFD"
        ok = it["verdict"].startswith("문제 없음") or it["verdict"].startswith("회사 IP")
        col = "#059669" if ok else "#F59E0B"
        h.append(f"<tr style='background:{bg};border-bottom:1px solid #E3E8F0'><td>{e(it['kind'])}</td><td><b>{e(it['name'])}</b></td>"
                 f"<td>{e(it['owner'])}</td><td>{e(it['terms'])}</td><td>{e(it['use'])}</td><td style='color:{col}'>{e(it['verdict'])}</td></tr>")
    h.append("</table>")
    h.append("<p style='color:#6B7280;font-size:11px'>Qt(PySide6) 는 LGPL-3.0 — 배포판은 onedir(동적 링크·교체 가능) 방식만 허용. "
             "CWE™ is a trademark of The MITRE Corporation. OWASP Top 10 © OWASP Foundation, CC BY-SA 4.0.</p>")
    return "".join(h)


def summary_rows() -> List[List[str]]:
    """프로그램 정의서 부록용 (구분·이름·이용 조건·판단)."""
    return [[it["kind"], it["name"], it["terms"], it["verdict"]] for it in ITEMS]
