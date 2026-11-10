# -*- coding: utf-8 -*-
"""타 도구 연동 - 내보내기 · 가져오기 · 정합성 비교 (v2.4).

내보내기 (점검 이력 → 다른 도구가 읽는 형식)
  sonar        SonarQube Generic Issue Import Format (JSON)  → sonar.externalIssuesReportPaths 로 가져오기
  sarif        SARIF 2.1.0 (JSON)                            → SonarQube(sonar.sarifReportPaths)·GitHub·VS Code 등
  sparrow-csv  스패로우(Sparrow SAST) 결과표 호환 CSV (UTF-8 BOM, 엑셀에서 바로 열림)
  sparrow-xlsx 같은 표를 XLSX 로 (openpyxl 없이 직접 작성)

가져오기 (다른 도구 결과 → 공통 형식 ExtFinding)
  SonarQube  : api/issues/search 응답 JSON({"issues":[{rule, component, line, severity, message, ...}]}),
               Generic Issue JSON({"issues":[{ruleId, primaryLocation:{filePath,textRange}}]}), SARIF, CSV
  스패로우    : 결과 내보내기 CSV / XLSX  (열 이름을 자동 인식: 파일·라인·체크리스트/취약점·위험도·CWE ...)
  이 프로그램이 내보낸 4가지 형식은 모두 다시 읽힌다(왕복 정합성 - 품질 게이트 G10).

비교 (같은 소스 · 같은 기준)
  두 결과를 (파일 경로 정규화, 줄 번호 허용 오차, CWE/약점 가족) 기준으로 짝지어
    정확 일치 : 같은 파일 · 줄 오차 안 · 같은 CWE(또는 같은 약점)
    유사 일치 : 같은 파일 · 줄 오차 안 · 같은 약점 가족(예: CWE-89/564 SQL)
    위치 일치 : 같은 파일 · 줄 오차 안 · 종류 다름
    우리만 / 타 도구만
  로 나누고 일치율·파일별·규칙별·위험도 교차표·불일치 목록을 HTML/CSV 로 남긴다.
  속도 : 타 도구 결과를 (정규화 경로 → 정렬된 줄 목록) 색인으로 만들어 bisect 로 창을 찾는다. O((n+m) log m).
"""
from __future__ import annotations

import csv
import datetime as _dt
import html
import io
import json
import re
import struct
import zipfile
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import config, logger

_E = html.escape
REPORT_SUBDIR = "비교"
EXPORT_SUBDIR = "내보내기"
ENGINE_ID = "solideo-sast"
FORMATS = {"sonar": ".json", "sarif": ".sarif", "sparrow-csv": ".csv", "sparrow-xlsx": ".xlsx"}
FORMAT_LABEL = {"sonar": "SonarQube 이슈(JSON)", "sarif": "SARIF 2.1.0", "sparrow-csv": "스패로우 호환 CSV", "sparrow-xlsx": "스패로우 호환 XLSX"}

# ----------------------------------------------------------------------- 등급 · CWE 가족
SEV_TO_SONAR = {"높음": "CRITICAL", "중간": "MAJOR", "낮음": "MINOR", "정보": "INFO"}
SEV_TO_IMPACT = {"높음": "HIGH", "중간": "MEDIUM", "낮음": "LOW", "정보": "LOW"}
SEV_TO_SARIF = {"높음": "error", "중간": "warning", "낮음": "note", "정보": "note"}
SEV_TO_SPARROW = {"높음": "상", "중간": "중", "낮음": "하", "정보": "정보"}
SEV_FROM_ANY = {
    "blocker": "높음", "critical": "높음", "high": "높음", "상": "높음", "높음": "높음", "치명": "높음", "심각": "높음", "error": "높음",
    "매우위험": "높음", "위험": "높음", "very high": "높음", "veryhigh": "높음",     # 스패로우 5단계(매우위험·위험·높음·보통·낮음)
    "보통": "낮음", "normal": "낮음",
    "major": "중간", "medium": "중간", "중": "중간", "중간": "중간", "warning": "중간", "moderate": "중간",
    "minor": "낮음", "low": "낮음", "하": "낮음", "낮음": "낮음", "note": "낮음", "경미": "낮음",
    "info": "정보", "정보": "정보", "informational": "정보", "none": "정보",
}
# 같은 '약점 가족'으로 볼 CWE 묶음 (도구마다 세부 CWE 를 다르게 붙이는 경우를 흡수)
CWE_FAMILIES = [
    {"89", "564", "943"}, {"78", "77", "88"}, {"79", "80", "116"}, {"22", "23", "36", "73"}, {"327", "328", "326", "329", "325"},
    {"798", "259", "321", "256"}, {"502", "915"}, {"611", "827", "776"}, {"918"}, {"601"}, {"94", "95", "96"}, {"90"}, {"643"},
    {"352"}, {"434"}, {"209", "497", "215"}, {"532"}, {"489"}, {"295", "297", "599"}, {"319", "5", "311", "312", "523"}, {"330", "338", "337"},
    {"1004", "614"}, {"284", "285", "862", "863", "250", "732", "269"}, {"942"}, {"362", "367"}, {"835"}, {"390", "391", "396"}, {"755"}, {"476"}, {"404", "772"},
    {"488"}, {"546", "615"}, {"176"}, {"1088", "400", "770"}, {"377"}, {"113"}, {"190"}, {"347"}, {"494", "1104"}, {"1327", "668"}, {"16", "200"},
]
_FAMILY_OF: Dict[str, int] = {}
for _i, _fam in enumerate(CWE_FAMILIES):
    for _c in _fam:
        _FAMILY_OF[_c] = _i

# SonarQube 보안 규칙 키 → CWE (대표적인 것. 나머지는 메시지·태그·이름으로 추정)
SONAR_RULE_CWE = {
    "S2077": "89", "S3649": "89", "S2076": "78", "S5131": "79", "S5696": "79", "S2078": "90", "S2083": "22", "S6096": "22",
    "S5144": "918", "S2068": "798", "S6437": "798", "S4790": "327", "S5542": "327", "S5547": "327", "S4423": "326", "S4426": "326",
    "S4830": "295", "S5527": "297", "S2755": "611", "S5135": "502", "S1523": "95", "S4507": "489", "S5122": "942", "S2245": "330",
    "S5443": "377", "S2091": "643", "S3330": "1004", "S2092": "614", "S5332": "319", "S4502": "352", "S2612": "732", "S5445": "377",
    "S5146": "601", "S5334": "94", "S6350": "78", "S5145": "117", "S2631": "1333", "S5852": "1333", "S4036": "426", "S1313": "798",
    "S6418": "798", "S4433": "287", "S5301": "601", "S6287": "1275", "S3329": "329", "S5344": "916", "S2053": "759", "S4787": "327",
    "S5659": "347", "S6096": "22", "S2384": "374", "S2094": "1120",
}
_KW_CWE = [   # 이름·메시지에서 약점 추정 (한/영) - 구체적인 것을 먼저
    (("권한 부여", "과도한 권한", "grant all", "privilege", "최소 권한", "excessive permission"), "250"),
    (("인터페이스 바인딩", "0.0.0.0", "bind all", "모든 인터페이스"), "1327"),
    (("actuator", "관리 엔드포인트", "management endpoint", "엔드포인트 노출"), "16"),
    (("timeout", "타임아웃"), "1088"),
    (("bare except", "예외 무시", "빈 예외", "empty catch", "예외 처리", "exception handling"), "755"),
    (("sql injection", "sql 삽입", "sql인젝션", "쿼리 삽입", "sql"), "89"),
    (("os command", "command injection", "명령어 삽입", "명령 삽입", "runtime.exec", "shell"), "78"),
    (("xss", "cross-site script", "크로스사이트", "크로스 사이트", "script inject"), "79"),
    (("path traversal", "경로 조작", "자원 삽입", "directory traversal", "zip slip", "디렉터리 순회"), "22"),
    (("ldap",), "90"), (("xpath",), "643"), (("xxe", "xml external", "외부 개체", "external entity"), "611"),
    (("ssrf", "server-side request", "서버사이드 요청", "서버 사이드 요청"), "918"),
    (("open redirect", "url 재지정", "리다이렉트", "redirect"), "601"),
    (("deserial", "역직렬화"), "502"), (("eval", "code injection", "코드 삽입", "동적 코드"), "94"),
    (("hard-coded", "hardcoded", "하드코드", "하드코딩", "credential", "password", "비밀번호", "인증키", "secret", "api key"), "798"),
    (("weak hash", "md5", "sha-1", "sha1", "취약한 해시", "weak crypt", "취약한 암호", "cipher", "ecb", "des"), "327"),
    (("certificate", "인증서", "hostname verif", "ssl verif", "tls verif"), "295"),
    (("cleartext", "평문", "http://", "plaintext"), "319"), (("debug", "디버그"), "489"),
    (("stack trace", "스택트레이스", "스택 트레이스", "error message", "오류 메시지", "정보 노출", "information exposure"), "209"),
    (("csrf", "cross-site request", "요청 위조"), "352"), (("file upload", "파일 업로드", "업로드"), "434"),
    (("random", "난수"), "330"), (("cookie", "쿠키", "httponly", "secure flag"), "1004"), (("cors",), "942"),
    (("race", "toctou", "경쟁", "검사 시점"), "367"), (("infinite loop", "무한 루프", "무한루프"), "835"),
    (("null", "널"), "476"), (("resource", "자원 해제", "미해제", "leak"), "404"), (("integer overflow", "정수 오버플로", "정수형"), "190"),
    (("jwt", "signature", "서명 검증"), "347"), (("dependency", "의존성", "공급망", "supply"), "494"),
    (("permission", "권한", "privilege"), "284"), (("log", "로그", "로깅"), "532"), (("thread", "스레드", "동기화"), "362"), (("temp", "임시 파일"), "377"),
]


_CWE_NUM_RX = re.compile(r"(\d{1,4})")
_LINE_NUM_RX = re.compile(r"(\d[\d,]*)")


def _line_num(s: Any) -> int:
    """줄 번호 파싱 — 자리수 제한 없음(v6.1: 1만 줄 넘는 압축 JS 에서 4자리로 잘리던 문제 수정), '10,582' · '10582:7' 도 허용."""
    m = _LINE_NUM_RX.search(str(s or ""))
    if not m:
        return 0
    try:
        return int(m.group(1).replace(",", ""))
    except ValueError:
        return 0


def _cwe_num(s: Any) -> str:
    m = _CWE_NUM_RX.search(str(s or ""))
    return m.group(1) if m else ""


def _norm_sev(s: Any) -> str:
    return SEV_FROM_ANY.get(str(s or "").strip().lower(), SEV_FROM_ANY.get(str(s or "").strip(), "중간"))


def _kb_matcher():
    """지식베이스(KISA 49 + OWASP) 이름·별칭 → CWE 표. 스패로우 결과의 한글 취약점명 인식용."""
    out: List[Tuple[str, str]] = []
    try:
        from . import kb_weakness as KB
        for w in KB.WEAKNESSES:
            c = _cwe_num(w.cwe)
            if not c:
                continue
            for nm in [w.name] + list(w.aliases):
                out.append((re.sub(r"[\s\-_·()]", "", nm).lower(), c))
    except Exception as exc:                                # noqa: BLE001
        logger.quiet("interop.kb", exc)
    out.sort(key=lambda t: -len(t[0]))
    return out


_KB = None


def guess_cwe(rule: str, name: str, message: str, tags: Iterable[str] = ()) -> str:
    """타 도구 결과에서 CWE 번호를 최대한 알아낸다: 태그/규칙 키/이름·메시지 순."""
    global _KB
    for t in tags:
        c = _cwe_num(t) if "cwe" in str(t).lower() else ""
        if c:
            return c
    if "cwe" in (rule or "").lower():
        c = _cwe_num(rule)
        if c:
            return c
    m = re.search(r"\bS(\d{3,5})\b", rule or "")
    if m and ("S" + m.group(1)) in SONAR_RULE_CWE:
        return SONAR_RULE_CWE["S" + m.group(1)]
    m = re.search(r"CWE[-_ ]?(\d{1,4})", f"{name} {message}", re.I)
    if m:
        return m.group(1)
    if _KB is None:
        _KB = _kb_matcher()
    text = re.sub(r"[\s\-_·()]", "", f"{name} {message} {rule}").lower()
    for key, c in _KB:
        if len(key) >= 4 and key in text:
            return c
    low = f"{rule} {name} {message}".lower()
    for kws, c in _KW_CWE:
        if any(k in low for k in kws):
            return c
    return ""


# ----------------------------------------------------------------------- 공통 결과
@dataclass
class ExtFinding:
    path: str                 # 원문 경로
    line: int
    rule: str = ""
    name: str = ""
    severity: str = "중간"    # 높음|중간|낮음|정보
    cwe: str = ""             # 숫자만
    message: str = ""
    tool: str = ""
    npath: str = ""           # 정규화 경로 (소문자 · / 구분)
    kisa: int = 0             # 행안부·KISA 49개 보안약점 번호 (기준 지표) · 0 = 대응 없음

    def key_path(self) -> str:
        return self.npath or norm_path(self.path)


# ----------------------------------------------------------------------- 지표 원천(근거 지침) 표기
GUIDELINE_SHORT = {
    "MOIS-KISA-SDS": "행안부·KISA 개발보안가이드", "MOIS-DIAG": "행안부 진단가이드", "KISA-CII": "KISA 기반시설 가이드",
    "KISA-SCS": "KISA 공급망 가이드", "NIS-ISBG": "국정원 기본지침", "NIRS-SEC": "국정자원 운영기준", "OWASP-T10": "OWASP Top10",
}


GUIDELINE_TAG = {"MOIS-KISA-SDS": "행안부·KISA", "MOIS-DIAG": "행안부 진단", "KISA-CII": "KISA 기반시설", "KISA-SCS": "KISA 공급망",
                 "NIS-ISBG": "국정원", "NIRS-SEC": "국정자원", "OWASP-T10": "OWASP"}


def guideline_short(code: str) -> str:
    return GUIDELINE_SHORT.get(code, code)


def guideline_tag(code: str) -> str:
    """표 칸에 들어갈 짧은 원천 표기."""
    return GUIDELINE_TAG.get(code, code)


def guideline_full(code: str, rs=None) -> str:
    """지침 코드 → '발행기관 · 지침명 · 버전(발행일)'."""
    try:
        for g in (getattr(rs, "guidelines", None) or []):
            if (g.get("id") or g.get("code")) == code:
                return f"{g.get('issuer', '')} · {g.get('name', '')} · {g.get('version', '')} ({g.get('published', '')})"
    except Exception as exc:                                # noqa: BLE001
        logger.quiet("interop.guideline_full", exc)
    return guideline_short(code)


# ----------------------------------------------------------------------- 기준 지표 (행안부·KISA 49개 보안약점)
_KISA_CACHE: Dict[str, Any] = {}


def _kisa_tables() -> Dict[str, Any]:
    """KISA 49 지식베이스에서 (CWE → 번호), (행안부 코드 'NN.MM' → 번호), (번호 → 약점), (규칙 id → 번호) 표를 만든다.
    행안부 코드는 '중분류.소분류' 로, 소분류 순번은 가이드의 일련번호를 유형별로 다시 센 것이다(01.03 = 3, 02.16 = 33, 05.01 = 39)."""
    if _KISA_CACHE:
        return _KISA_CACHE
    by_cwe: Dict[str, int] = {}
    by_code: Dict[str, int] = {}
    by_no: Dict[int, Any] = {}
    rule_no: Dict[str, int] = {}
    rule_nos: Dict[str, List[int]] = {}
    try:
        from . import kb_weakness as KB
        ws = [w for w in KB.WEAKNESSES if w.no < 100]
        cat_order = ["C1", "C2", "C3", "C4", "C5", "C6", "C7"]
        seq: Dict[str, int] = {}
        for w in sorted(ws, key=lambda w: w.no):
            by_no[w.no] = w
            c = _cwe_num(w.cwe)
            if c:
                by_cwe.setdefault(c, w.no)
            if w.category in cat_order:
                seq[w.category] = seq.get(w.category, 0) + 1
                by_code[f"{cat_order.index(w.category) + 1:02d}.{seq[w.category]:02d}"] = w.no
            for rid in list(w.covered_by) + [t["id"] for t in w.templates]:
                rule_no.setdefault(rid, w.no)                 # 첫 항목이 대표(그룹 기준)
                rule_nos.setdefault(rid, []).append(w.no)     # 한 규칙이 여러 항목을 함께 다루는 경우(예: LDAP/XPath 삽입)
    except Exception as exc:                                # noqa: BLE001
        logger.quiet("interop.kisa", exc)
    _KISA_CACHE.update({"by_cwe": by_cwe, "by_code": by_code, "by_no": by_no, "rule_no": rule_no, "rule_nos": rule_nos})
    return _KISA_CACHE


def kisa_no_of_cwe(cwe: str) -> int:
    """CWE(숫자) → KISA 49 번호. 같은 CWE 가 없으면 같은 약점 가족의 항목을 찾는다."""
    t = _kisa_tables()
    c = _cwe_num(cwe)
    if not c:
        return 0
    if c in t["by_cwe"]:
        return t["by_cwe"][c]
    fam = _FAMILY_OF.get(c)
    if fam is not None:
        for c2, no in t["by_cwe"].items():
            if _FAMILY_OF.get(c2) == fam:
                return no
    return 0


def kisa_no_of_rule(rule_id: str, cwe: str = "") -> int:
    t = _kisa_tables()
    return t["rule_no"].get(rule_id) or kisa_no_of_cwe(cwe)


def kisa_nos_of_rule(rule_id: str, cwe: str = "") -> List[int]:
    """규칙이 다루는 KISA 항목 전부 (대응표용)."""
    t = _kisa_tables()
    nos = list(t["rule_nos"].get(rule_id, []))
    if not nos:
        n = kisa_no_of_cwe(cwe)
        if n:
            nos = [n]
    return nos


def kisa_no_of_code(code: str) -> int:
    """행안부 보안약점 코드('01.03') → KISA 49 번호."""
    return _kisa_tables()["by_code"].get(str(code or "").strip(), 0)


def kisa_weakness(no: int):
    return _kisa_tables()["by_no"].get(int(no or 0))


# 스패로우(Sparrow SAST) Java/JSP 체커명 → KISA 49 번호. 체커명은 스패로우 보고서 부록 '체커 목록' 기준이며,
# 행안부 코드가 없는 CSV/XLSX 내보내기에서도 같은 기준 지표에 붙이기 위한 표. (같은 항목을 여러 체커가 나눠 찾는다)
SPARROW_CHECKER_KISA: Dict[str, int] = {
    "SQL 삽입": 1, "Hibernate에서의 SQL 삽입": 1, "J2EE Persistence API에서의 SQL 삽입": 1, "JDO API에서의 SQL 삽입": 1,
    "동적 코드 조작 취약점": 2, "확인되지 않은 OGNL 식": 2, "확인되지 않은 SpEL 식": 2,
    "경로 조작": 3, "자원 삽입": 3, "리소스 삽입": 3,
    "크로스 사이트 스크립팅": 4, "크로스 사이트 스크립트": 4, "Android 크로스 사이트 스크립트": 4, "DOM 기반 크로스 사이트 스크립팅": 4,
    "escapeXml 설정으로 인한 크로스 사이트 스크립팅": 4, "에러 메시지를 통한 크로스 사이트 스크립팅": 4, "요청의 속성을 통한 크로스 사이트 스크립팅": 4,
    "명령어 삽입": 5, "제한되지 않은 파일 업로드": 6, "신뢰할 수 없는 사이트로의 리다이렉션": 7,
    "부적절한 XML 외부개체 참조": 8, "취약한 XML 변환 보안": 8,
    "XPath 삽입": 9, "XQuery 삽입": 9, "LDAP 삽입": 10, "사이트 간 요청 위조": 11, "서버측 요청 변조": 12, "HTTP 응답 분할": 13,
    "정수 오버플로우": 14, "신뢰할 수 없는 입력에 의존한 보안 결정": 15, "포맷 스트링 삽입": 17,
    "중요 기능에 대해 누락된 인증": 18, "부적절한 인증": 18, "위험한 메소드 노출": 19, "중요한 리소스에 대한 잘못된 권한 할당": 20,
    "취약한 암호화 알고리즘": 21, "부적절한 RSA 패딩": 21,
    "민감한 정보의 일반 텍스트 전송": 22, "암호화 없이 비밀번호 저장": 22, "안전하지 않은 쿠키": 22, "주소창을 통한 비밀번호 노출": 22,
    "하드코드된 사용자 이름과 비밀번호": 23, "하드코드된 암호화 키": 23, "불충분한 암호화 키 길이": 24,
    "부적절한 난수 생성": 25, "예측 가능한 난수 생성": 25, "취약한 비밀번호 요구 조건": 26, "부적절한 전자서명 확인": 27,
    "취약한 서버 인증서 검증": 28, "안드로이드에서 안전하지 않은 호스트 이름 확인": 28, "영속적인 쿠키": 29,
    "주석문 안의 비밀번호": 30, "서블릿 주석문 안의 비밀번호": 30, "솔트 없는 해쉬 사용": 31, "무결성 검사 없는 코드 다운로드": 32,
    "누락된 로그인 제어": 33, "TOCTOU 경쟁 조건": 34, "파일 이름 TOCTOU 경쟁 조건": 34, "무한 반복": 35, "무한 재귀 호출": 35,
    "시스템 정보 노출": 36, "빈 catch 블록": 37, "부적절한 예외 처리": 38,
    "널 반환 값 역참조": 39, "널 역참조": 39, "누락된 널 값 검사": 39, "표준 라이브러리의 널 반환 값 역참조": 39,
    "자원 누수": 40, "해제된 자원 사용": 41, "초기화되지 않은 값": 42,
    "신뢰할 수 없는 데이터의 역직렬화": 43, "안전하지 않은 Jackson 역직렬화": 43, "안전하지 않은 XStream 역직렬화": 43,
    "세션 간 데이터 누출": 44, "남은 디버그 코드": 45,
    "public 메소드에 의해 반환된 private 컬렉션": 46, "private 배열에 저장된 public 데이터": 47, "DNS lookup에 의존한 보안 결정": 48,
    "금지된 함수 사용": 49, "System.exit 메소드 사용": 49, "소켓의 직접 사용": 49, "EJB에서의 서버 소켓 사용": 49, "연결의 직접 관리": 49,
}
_SPARROW_NORM = {re.sub(r"[\s_\-·()]", "", k).lower(): v for k, v in SPARROW_CHECKER_KISA.items()}
# 스패로우 CSV 의 '체커 키'(영문 식별자) → KISA 번호
SPARROW_KEY_KISA: Dict[str, int] = {
    "SQL_INJECTION": 1, "HIBERNATE_SQL_INJECTION": 1, "JPA_SQL_INJECTION": 1, "JDO_SQL_INJECTION": 1, "CODE_INJECTION": 2, "OGNL_INJECTION": 2, "SPEL_INJECTION": 2,
    "PATH_TRAVERSAL": 3, "PATH_MANIPULATION": 3, "RESOURCE_INJECTION": 3, "XSS": 4, "CROSS_SITE_SCRIPTING": 4, "DOM_XSS": 4, "COMMAND_INJECTION": 5, "OS_COMMAND_INJECTION": 5,
    "UNRESTRICTED_FILE_UPLOAD": 6, "OPEN_REDIRECT": 7, "UNVALIDATED_REDIRECT": 7, "IMPROPER_REFERENCE_XML_EXTERNAL_ENTITY": 8, "XXE": 8, "XPATH_INJECTION": 9, "XQUERY_INJECTION": 9,
    "LDAP_INJECTION": 10, "CSRF": 11, "SSRF": 12, "HTTP_RESPONSE_SPLITTING": 13, "INTEGER_OVERFLOW": 14, "UNTRUSTED_INPUT_SECURITY_DECISION": 15, "FORMAT_STRING": 17,
    "MISSING_AUTHENTICATION": 18, "IMPROPER_AUTHENTICATION": 18, "IMPROPER_AUTHORIZATION": 19, "INCORRECT_PERMISSION_ASSIGNMENT": 20, "WEAK_CRYPTO": 21, "WEAK_ENCRYPTION": 21,
    "PLAINTEXT_TRANSMISSION": 22, "CLEARTEXT_STORAGE": 22, "INSECURE_COOKIE": 22, "HARDCODED_PASSWORD": 23, "HARDCODED_CREDENTIAL": 23, "HARDCODED_KEY": 23,
    "INSUFFICIENT_KEY_SIZE": 24, "WEAK_RANDOM": 25, "PREDICTABLE_RANDOM": 25, "WEAK_PASSWORD_REQUIREMENT": 26, "IMPROPER_SIGNATURE_VERIFICATION": 27,
    "IMPROPER_CERTIFICATE_VALIDATION": 28, "PERSISTENT_COOKIE": 29, "PASSWORD_IN_COMMENT": 30, "UNSALTED_HASH": 31, "DOWNLOAD_WITHOUT_INTEGRITY_CHECK": 32,
    "MISSING_LOGIN_CONTROL": 33, "TOCTOU": 34, "INFINITE_LOOP": 35, "INFINITE_RECURSION": 35, "EXPOSURE_OF_SYSTEM_DATA": 36, "EMPTY_CATCH": 37,
    "IMPROPER_CHECK_FOR_UNUSUAL_OR_EXCEPTIONAL_CONDITION": 38, "NULL_RETURN": 39, "NULL_RETURN_STD": 39, "NULL_DEREF": 39, "MISSING_NULL_CHECK": 39,
    "RESOURCE_LEAK": 40, "USE_AFTER_FREE": 41, "UNINITIALIZED_VALUE": 42, "UNSAFE_DESERIALIZATION": 43, "DATA_LEAK_BETWEEN_SESSIONS": 44, "LEFTOVER_DEBUG_CODE": 45,
    "PUBLIC_METHOD_RETURNS_PRIVATE": 46, "PRIVATE_ARRAY_PUBLIC_DATA": 47, "DNS_LOOKUP_SECURITY_DECISION": 48, "FORBIDDEN_FUNCTION": 49, "SYSTEM_EXIT": 49, "DIRECT_SOCKET": 49,
}


def kisa_no_of_checker(name: str) -> int:
    """타 도구 체커명·체커 키(스패로우 등) → KISA 49 번호. 체커 키 → 정확히 같은 이름 → 포함 관계 → 지식베이스 별칭 순."""
    key = str(name or "").strip().upper()
    if key in SPARROW_KEY_KISA:
        return SPARROW_KEY_KISA[key]
    n = re.sub(r"[\s_\-·()]", "", str(name or "")).lower()
    if not n:
        return 0
    if n in _SPARROW_NORM:
        return _SPARROW_NORM[n]
    best = 0
    best_len = 0
    for k, v in _SPARROW_NORM.items():
        if len(k) >= 4 and (k in n or n in k) and len(k) > best_len:
            best, best_len = v, len(k)
    if best:
        return best
    return kisa_no_of_cwe(guess_cwe("", str(name or ""), ""))


_DRIVE_RX = re.compile(r"^[A-Za-z]:/")


def norm_path(p: str) -> str:
    """경로 정규화: 역슬래시 → /, 드라이브 문자 제거, 앞의 ./ 와 / 제거, 소문자."""
    p = str(p or "").strip().replace("\\", "/")
    if len(p) > 2 and p[1] == ":":
        p = _DRIVE_RX.sub("", p)
    while p.startswith("./") or p.startswith("/"):
        p = p[2:] if p.startswith("./") else p[1:]
    return p.lower()


def _path_matches(a: str, b: str) -> bool:
    """도구마다 루트가 다르므로 뒤에서부터 같은지 본다(짧은 쪽이 긴 쪽의 접미 경로)."""
    if a == b:
        return True
    if not a or not b:
        return False
    if a.endswith("/" + b) or b.endswith("/" + a):
        return True
    return False


# ----------------------------------------------------------------------- 내보내기
def _findings_of(scan_id: int):
    from . import db
    scan = db.get_scan(int(scan_id))
    if scan is None:
        raise ValueError(f"점검번호 {scan_id} 를 찾을 수 없습니다.")
    return dict(scan), [dict(r) for r in db.get_findings(int(scan_id))]


def _relp(f: Dict) -> str:
    return str(f.get("rel_path") or Path(str(f.get("file_path") or "")).name).replace("\\", "/")


def export_sonar(scan: Dict, findings: Sequence[Dict]) -> str:
    rules: Dict[str, Dict] = {}
    issues = []
    for f in findings:
        rid = f["rule_id"]
        if rid not in rules:
            rules[rid] = {
                "id": rid, "name": f["rule_name"], "description": (f.get("description") or "") + ("\n조치: " + f["remediation"] if f.get("remediation") else ""),
                "engineId": ENGINE_ID, "cleanCodeAttribute": "TRUSTWORTHY",
                "impacts": [{"softwareQuality": "SECURITY", "severity": SEV_TO_IMPACT.get(f["severity"], "LOW")}],
            }
        issues.append({
            "ruleId": rid, "engineId": ENGINE_ID, "severity": SEV_TO_SONAR.get(f["severity"], "MINOR"),
            "type": "CODE_SMELL" if f["severity"] == "정보" else "VULNERABILITY",
            "primaryLocation": {"message": f"[{rid}] {f['rule_name']} ({f.get('cwe') or '-'}) {f.get('description') or ''}"[:500],
                                "filePath": _relp(f), "textRange": {"startLine": int(f.get("line_no") or 1)}},
            "effortMinutes": {"높음": 60, "중간": 30, "낮음": 15}.get(f["severity"], 5),
        })
    return json.dumps({"rules": list(rules.values()), "issues": issues}, ensure_ascii=False, indent=1)


def export_sarif(scan: Dict, findings: Sequence[Dict]) -> str:
    rules: Dict[str, Dict] = {}
    results = []
    for f in findings:
        rid = f["rule_id"]
        if rid not in rules:
            cwe = _cwe_num(f.get("cwe"))
            rules[rid] = {
                "id": rid, "name": f["rule_name"],
                "shortDescription": {"text": f["rule_name"]},
                "fullDescription": {"text": f.get("description") or f["rule_name"]},
                "help": {"text": f.get("remediation") or ""},
                "defaultConfiguration": {"level": SEV_TO_SARIF.get(f["severity"], "note")},
                "properties": {"tags": ["security"] + ([f"CWE-{cwe}"] if cwe else []) + ([f.get("owasp")] if f.get("owasp") else []),
                               "security-severity": {"높음": "8.0", "중간": "5.0", "낮음": "3.0", "정보": "1.0"}.get(f["severity"], "1.0"),
                               "precision": "high" if (f.get("confidence") or "") == "확정" else "medium",
                               "cwe": f"CWE-{cwe}" if cwe else "", "guidelines": f.get("guidelines") or ""},
            }
        results.append({
            "ruleId": rid, "level": SEV_TO_SARIF.get(f["severity"], "note"),
            "message": {"text": f"{f['rule_name']} — {f.get('description') or ''}"[:800]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": _relp(f), "uriBaseId": "%SRCROOT%"},
                                                "region": {"startLine": int(f.get("line_no") or 1), "snippet": {"text": (f.get("snippet") or "")[:300]}}}}],
            "partialFingerprints": {"primaryLocationLineHash": f"{rid}:{_relp(f)}:{f.get('line_no')}"},
            "properties": {"severity": f["severity"], "confidence": f.get("confidence") or "", "cwe": f.get("cwe") or "", "owasp": f.get("owasp") or ""},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": config.APP_NAME, "version": config.APP_VERSION, "organization": config.APP_ORG,
                                "informationUri": "https://www.solideo.co.kr", "rules": list(rules.values())}},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": Path(str(scan.get("target_path") or ".")).as_uri() if str(scan.get("target_path") or "").startswith(("/", "C:", "D:")) else "file:///"}},
            "results": results,
            "properties": {"scan_id": scan.get("id"), "ruleset_version": scan.get("ruleset_version"), "profile": scan.get("profile")},
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=1)


SPARROW_HEADER = ["번호", "취약점명", "체크리스트ID", "위험도", "파일", "라인", "코드", "CWE", "OWASP", "설명", "조치방안", "근거지침", "신뢰도", "영역"]


def _sparrow_rows(findings: Sequence[Dict]) -> List[List[str]]:
    rows = []
    for i, f in enumerate(findings, start=1):
        rows.append([str(i), f["rule_name"], f["rule_id"], SEV_TO_SPARROW.get(f["severity"], f["severity"]), _relp(f),
                     str(f.get("line_no") or ""), (f.get("snippet") or "")[:300], f.get("cwe") or "", f.get("owasp") or "",
                     f.get("description") or "", f.get("remediation") or "", f.get("guidelines") or "", f.get("confidence") or "",
                     f.get("category_name") or ""])
    return rows


def export_sparrow_csv(scan: Dict, findings: Sequence[Dict]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(SPARROW_HEADER)
    for r in _sparrow_rows(findings):
        w.writerow(r)
    return ("﻿" + buf.getvalue()).encode("utf-8")


def _xlsx_bytes(sheet_name: str, rows: Sequence[Sequence[str]]) -> bytes:
    """openpyxl 없이 최소 XLSX (inline 문자열, 첫 행 굵게)."""
    def col(n: int) -> str:
        s = ""
        while n:
            n, r = divmod(n - 1, 26)
            s = chr(65 + r) + s
        return s

    def esc(v: str) -> str:
        v = "".join(ch for ch in str(v) if ch == "\t" or ch == "\n" or ord(ch) >= 32)
        return _E(v, quote=True)
    body = []
    for ri, row in enumerate(rows, start=1):
        cells = []
        for ci, v in enumerate(row, start=1):
            s = f' s="1"' if ri == 1 else ""
            if ri > 1 and isinstance(v, str) and re.fullmatch(r"-?\d{1,15}", v or ""):
                cells.append(f'<c r="{col(ci)}{ri}"{s}><v>{v}</v></c>')
            else:
                cells.append(f'<c r="{col(ci)}{ri}" t="inlineStr"{s}><is><t xml:space="preserve">{esc(v)}</t></is></c>')
        body.append(f'<row r="{ri}">{"".join(cells)}</row>')
    ncol = max((len(r) for r in rows), default=1)
    widths = "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in
                     enumerate([6, 34, 12, 8, 40, 7, 50, 10, 24, 50, 50, 24, 8, 16][:ncol], start=1))
    sheet = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             f'<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
             f'<cols>{widths}</cols><sheetData>{"".join(body)}</sheetData>'
             f'<autoFilter ref="A1:{col(ncol)}{max(1, len(rows))}"/></worksheet>')
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
              '<fonts count="2"><font><sz val="10"/><name val="Malgun Gothic"/></font><font><b/><sz val="10"/><name val="Malgun Gothic"/></font></fonts>'
              '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
              '<fill><patternFill patternType="solid"><fgColor rgb="FFEAF0F6"/></patternFill></fill></fills>'
              '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
              '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
              '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs></styleSheet>')
    wb = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          f'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="{esc(sheet_name)}" sheetId="1" r:id="rId1"/></sheets></workbook>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    wbrels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
              '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
              '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
          '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>')
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("xl/workbook.xml", wb)
        z.writestr("xl/_rels/workbook.xml.rels", wbrels)
        z.writestr("xl/styles.xml", styles)
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return out.getvalue()


def export_sparrow_xlsx(scan: Dict, findings: Sequence[Dict]) -> bytes:
    return _xlsx_bytes("점검결과", [SPARROW_HEADER] + _sparrow_rows(findings))


def default_export_path(scan: Dict, fmt: str) -> Path:
    out_dir = config.REPORT_DIR / EXPORT_SUBDIR
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = {"sonar": "sonarqube", "sarif": "sarif", "sparrow-csv": "sparrow", "sparrow-xlsx": "sparrow"}[fmt]
    return out_dir / f"점검결과_{scan.get('scan_date')}_{int(scan.get('id') or 0):04d}_{tag}{FORMATS[fmt]}"


def export(scan_id: int, fmt: str, out_path: Optional[Path] = None, data: Optional[Tuple[Dict, List[Dict]]] = None) -> Path:
    """점검번호(DB) 또는 data=(scan 메타, 발견 목록) 을 지정 형식 파일로 내보낸다. data 는 품질 게이트처럼 DB 를 거치지 않을 때 쓴다."""
    if fmt not in FORMATS:
        raise ValueError(f"지원하지 않는 형식: {fmt} (sonar · sarif · sparrow-csv · sparrow-xlsx)")
    scan, findings = data if data is not None else _findings_of(scan_id)
    findings = sorted(findings, key=lambda f: (_relp(f), int(f.get("line_no") or 0), f["rule_id"]))
    out = Path(out_path) if out_path else default_export_path(scan, fmt)
    out.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "sonar":
        out.write_text(export_sonar(scan, findings), encoding="utf-8")
    elif fmt == "sarif":
        out.write_text(export_sarif(scan, findings), encoding="utf-8")
    elif fmt == "sparrow-csv":
        out.write_bytes(export_sparrow_csv(scan, findings))
    else:
        out.write_bytes(export_sparrow_xlsx(scan, findings))
    logger.info("interop.export", f"{FORMAT_LABEL[fmt]} 내보내기: {out} ({len(findings)}건)")
    return out


# ----------------------------------------------------------------------- 가져오기
MAX_IMPORT_BYTES = 200 * 1024 * 1024


def _read_text(path: Path) -> str:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp949", "euc-kr", "utf-16"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _parse_sonar_search(d: Dict) -> List[ExtFinding]:
    out = []
    for it in d.get("issues", []):
        comp = str(it.get("component") or "")
        path = comp.split(":", 1)[1] if ":" in comp and not re.match(r"^[A-Za-z]:[\\/]", comp) else comp
        line = int(it.get("line") or (it.get("textRange") or {}).get("startLine") or 0)
        rule = str(it.get("rule") or "")
        tags = it.get("tags") or []
        sev = it.get("severity") or ((it.get("impacts") or [{}])[0].get("severity") if it.get("impacts") else "")
        msg = str(it.get("message") or "")
        out.append(ExtFinding(path, line, rule, msg[:80], _norm_sev(sev), guess_cwe(rule, "", msg, tags), msg, "SonarQube"))
    return out


def _parse_sonar_generic(d: Dict) -> List[ExtFinding]:
    rules = {r.get("id"): r for r in d.get("rules", []) if isinstance(r, dict)}
    out = []
    for it in d.get("issues", []):
        loc = it.get("primaryLocation") or {}
        rid = str(it.get("ruleId") or "")
        r = rules.get(rid, {})
        sev = it.get("severity") or ((r.get("impacts") or [{}])[0].get("severity") if r.get("impacts") else "")
        msg = str(loc.get("message") or "")
        name = str(r.get("name") or "")
        cwe = _cwe_num(re.search(r"CWE-\d+", f"{msg} {r.get('description', '')}").group(0)) if re.search(r"CWE-\d+", f"{msg} {r.get('description', '')}") else guess_cwe(rid, name, msg)
        out.append(ExtFinding(str(loc.get("filePath") or ""), int((loc.get("textRange") or {}).get("startLine") or 0), rid, name or msg[:80],
                              _norm_sev(sev), cwe, msg, "SonarQube(Generic)"))
    return out


def _parse_sarif(d: Dict) -> List[ExtFinding]:
    out = []
    for run in d.get("runs", []):
        drv = (run.get("tool") or {}).get("driver") or {}
        tool = str(drv.get("name") or "SARIF")
        rules = {}
        for r in drv.get("rules", []) or []:
            rules[r.get("id")] = r
        for res in run.get("results", []) or []:
            rid = str(res.get("ruleId") or "")
            r = rules.get(rid, {})
            props = dict(r.get("properties") or {})
            props.update(res.get("properties") or {})
            tags = list(props.get("tags") or [])
            if props.get("cwe"):
                tags.append(str(props["cwe"]))
            msg = str((res.get("message") or {}).get("text") or "")
            name = str((r.get("shortDescription") or {}).get("text") or r.get("name") or "")
            sev = props.get("severity") or res.get("level") or (r.get("defaultConfiguration") or {}).get("level") or ""
            for loc in res.get("locations") or [{}]:
                ph = loc.get("physicalLocation") or {}
                uri = str((ph.get("artifactLocation") or {}).get("uri") or "")
                line = int((ph.get("region") or {}).get("startLine") or 0)
                out.append(ExtFinding(uri, line, rid, name or msg[:80], _norm_sev(sev), guess_cwe(rid, name, msg, tags), msg, tool))
    return out


_COL_KEYS = {
    "path": ("파일경로", "파일명", "파일", "경로", "file path", "filepath", "file", "path", "source", "component", "소스"),
    "line": ("라인", "줄", "행", "line", "lineno", "line no", "line number", "위치"),
    "rule": ("체크리스트id", "체크리스트 id", "규칙id", "규칙 id", "rule id", "ruleid", "rule key", "checker id", "checker key", "체커 id", "체커id", "체커 키", "체커키", "rule", "규칙", "항목id", "항목 id"),
    "name": ("체커명", "체커 명", "체커", "checker", "checker name", "취약점명", "취약점 명", "취약점", "체크리스트", "점검항목", "점검 항목", "항목명", "항목",
             "보안약점명", "보안약점", "약점", "vulnerability", "weakness", "name", "title", "category", "분류", "유형", "issue"),
    "severity": ("위험도", "심각도", "등급", "severity", "risk", "priority", "level", "중요도"),
    "cwe": ("cwe", "cwe id", "cwe-id"),
    "ref": ("행안부 보안약점", "행안부보안약점", "행안부", "레퍼런스", "reference", "국정원 취약점", "보안약점 기준", "기준", "가이드", "소분류", "표준", "standard"),
    "dir": ("디렉터리", "디렉토리", "폴더", "directory", "folder", "패키지", "package", "파일 경로", "경로"),
    "status": ("상태", "이슈 상태", "status", "처리 상태"),
    "message": ("설명", "메시지", "내용", "description", "message", "detail", "상세"),
}
# 이 말이 든 열은 '이름'으로 쓰지 않는다 (스패로우 CSV 의 '이슈 상태(신규/기존)' · '체커 타입(보안/품질)' · 'ID' 열 등)
_NOT_NAME = ("상태", "status", "타입", "type", "유형", "id", "번호", "언어", "language", "담당", "assignee", "일시", "date", "분석")


def _map_columns(header: Sequence[str], sample: Optional[Sequence[Sequence[str]]] = None) -> Dict[str, int]:
    """열 이름을 자동 인식한다(한/영 · 대소문자 · 공백 무시). 같은 뜻의 열이 여럿이면 앞에 나온 것.
    sample(값 몇 줄)을 주면 값의 생김새로 보정한다: 경로 열은 구분자·확장자가 있는 열, 이름 열은 상태/타입 값이 아닌 열."""
    norm = [re.sub(r"[\s_\-]", "", str(h or "")).lower() for h in header]
    raw = [str(h or "").strip().lower() for h in header]
    found: Dict[str, int] = {}

    def col_values(i: int) -> List[str]:
        return [str(r[i]).strip() for r in (sample or []) if i < len(r) and str(r[i]).strip()]

    for key, cands in _COL_KEYS.items():
        for cand in cands:
            c = re.sub(r"[\s_\-]", "", cand).lower()
            for i, h in enumerate(norm):
                if h == c and i not in found.values():
                    if key == "name" and any(x in raw[i] for x in _NOT_NAME):
                        continue
                    found[key] = i
                    break
            if key in found:
                break
    # 값 기반 보정 ① 경로: 구분자(/ \)나 소스 확장자가 있는 열이 따로 있으면 그것을 쓴다
    def one_pathish(v: str) -> bool:
        if re.search(r"\.(java|jsp|jspx|js|ts|py|xml|properties|yml|yaml|html|htm|sql|json|kt|cs|c|cpp|h|php|vue|go|rb)$", v, re.I):
            return True
        if ("/" in v or "\\" in v) and (len(v) > 20 or "." in v.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]):
            return True                                      # 'Java/JSP' 같은 언어 표기는 경로가 아니다
        return False

    def pathish(vals: List[str]) -> float:
        if not vals:
            return 0.0
        if len(vals) >= 5 and len(set(vals)) <= 2:
            return 0.0                                       # 값이 한두 가지뿐이면 언어·프로젝트 열
        return sum(1 for v in vals if one_pathish(v)) / len(vals)
    if sample:
        best_i, best_s = None, 0.0
        for i in range(len(header)):
            if i in found.values() and found.get("path") != i and found.get("dir") != i:
                continue
            sc = pathish(col_values(i))
            vals = col_values(i)
            if sc > 0.6 and vals:
                sep = sum(1 for v in vals if "/" in v or "\\" in v) / len(vals)
                sc += sep                                  # 전체 경로 열을 파일명만 있는 열보다 우선
                if sc > best_s:
                    best_i, best_s = i, sc
        if best_i is not None and best_i != found.get("path"):
            if "path" in found and pathish(col_values(found["path"])) > 0.6:
                # 둘 다 경로처럼 보이면 구분자가 있는 쪽이 전체 경로, 없는 쪽은 파일명
                found.setdefault("basename", found["path"])
            found["path"] = best_i
    # 값 기반 보정 ② 이름: 값이 상태/타입처럼 몇 가지 짧은 값만 반복되면 이름이 아니다 → 체커명처럼 보이는 열을 찾는다
    if sample:
        def namey(i: int) -> float:
            vals = col_values(i)
            if not vals:
                return 0.0
            uniq = {v for v in vals}
            statusy = {"신규", "기존", "해결", "확인", "제외", "오탐", "보류", "보안", "품질", "new", "open", "closed", "fixed", "security", "quality", "true", "false"}
            if uniq <= statusy or (len(uniq) <= 2 and len(vals) >= 5 and all(len(v) <= 4 for v in uniq)):
                return 0.0
            hit = sum(1 for v in vals if kisa_no_of_checker(v) or guess_cwe("", v, ""))
            return hit / len(vals)
        cur = found.get("name")
        if cur is None or namey(cur) < 0.3:
            best_i, best_s = None, 0.0
            for i in range(len(header)):
                if i in (found.get("path"), found.get("line"), found.get("dir"), found.get("severity"), found.get("basename")):
                    continue
                if any(x in raw[i] for x in _NOT_NAME):
                    continue
                sc = namey(i)
                if sc > best_s:
                    best_i, best_s = i, sc
            if best_i is not None and best_s >= 0.3:
                found["name"] = best_i
    if "path" not in found:                                 # 부분 일치 재시도
        for i, h in enumerate(norm):
            if any(c in h for c in ("path", "file", "파일", "경로")) and i not in found.values():
                found["path"] = i
                break
    if "line" not in found:
        for i, h in enumerate(norm):
            if ("line" in h or h.endswith("라인") or h.endswith("행")) and i not in found.values():
                found["line"] = i
                break
    if "name" not in found:
        for i, h in enumerate(norm):
            if any(c in h for c in ("취약", "약점", "체크", "체커", "rule", "규칙", "항목", "vuln", "issue")) and i not in found.values() and not any(x in raw[i] for x in _NOT_NAME):
                found["name"] = i
                break
    if "ref" not in found and sample:                       # 값에 '01.03.' 같은 행안부 코드가 있는 열
        for i in range(len(header)):
            if i in found.values():
                continue
            vals = col_values(i)
            if vals and sum(1 for v in vals if re.match(r"^\d{2}\.\d{2}\.?\s*\S", v)) / len(vals) > 0.6:
                found["ref"] = i
                break
    return found


def _parse_table(rows: List[List[str]], tool: str) -> Tuple[List[ExtFinding], Dict[str, int]]:
    rows = [r for r in rows if any(str(c).strip() for c in r)]
    if not rows:
        return [], {}
    # 머리글 행: 파일·라인 열을 인식할 수 있는 첫 행(스패로우 엑셀은 위에 제목 행이 있을 수 있다)
    hidx, cols = 0, {}
    for i, r in enumerate(rows[:10]):
        c = _map_columns(r, rows[i + 1:i + 40])
        if "path" in c and "line" in c:
            hidx, cols = i, c
            break
    if not cols:
        raise ValueError("파일 경로·라인 열을 찾지 못했습니다. 첫 행에 '파일'·'라인' 같은 열 이름이 있어야 합니다.")
    header = [str(x).strip() for x in rows[hidx]]
    logger.info("interop.import", "표 열 인식: " + ", ".join(f"{k}='{header[v] if v < len(header) else v}'" for k, v in cols.items()))
    out = []
    skipped_status = 0
    # 스패로우 위험도 5단계(매우위험·위험·높음·보통·낮음)가 보이면 우리 4단계로 통째로 맞춘다
    sev_i = cols.get("severity")
    sev_vals = {str(r[sev_i]).strip() for r in rows[hidx + 1:] if sev_i is not None and sev_i < len(r)} if sev_i is not None else set()
    sparrow_scale = bool(sev_vals & {"매우위험", "위험", "보통"})
    sev_map = {"매우위험": "높음", "위험": "높음", "높음": "중간", "보통": "낮음", "낮음": "정보"} if sparrow_scale else {}
    for r in rows[hidx + 1:]:
        def g(k):
            i = cols.get(k)
            return str(r[i]).strip() if i is not None and i < len(r) else ""
        path = g("path")
        if not path:
            continue
        d = g("dir")
        if d and ("/" not in path and "\\" not in path) and d != path:
            path = d.rstrip("/\\") + "/" + path             # 디렉터리 열 + 파일명 열
        st = g("status")
        if st and st.strip().lower() in ("제외", "제외됨", "excluded", "오탐", "false positive", "무시", "ignored", "닫힘", "closed", "해결", "resolved", "fixed"):
            skipped_status += 1
            continue
        line = _line_num(g("line"))
        rule, name, sev, msg, ref = g("rule"), g("name"), g("severity"), g("message"), g("ref")
        kno = 0
        m = re.match(r"^(\d{2}\.\d{2})\.?\s*(.*)$", ref) if ref else None
        if m:
            kno = kisa_no_of_code(m.group(1))
            if not rule:
                rule = f"{m.group(1)} {m.group(2)}".strip()
        cwe = _cwe_num(g("cwe"))
        if not kno and rule in _kisa_tables()["rule_nos"]:
            kno = kisa_no_of_rule(rule)                  # 우리 규칙 id (왕복·우리 형식)
        if not kno and cwe:
            kno = kisa_no_of_cwe(cwe)
        if not kno:
            kno = kisa_no_of_checker(rule) or kisa_no_of_checker(name)
        if not cwe:
            w = kisa_weakness(kno) if kno else None
            cwe = _cwe_num(getattr(w, "cwe", "")) if w else guess_cwe(rule, name, msg)
        out.append(ExtFinding(path, int(line), rule, name or msg[:80], sev_map.get(sev, _norm_sev(sev) if sev else "중간"), cwe, msg, tool, kisa=kno))
    cols = dict(cols)
    cols["_header"] = header
    cols["_skipped_status"] = skipped_status
    return out, cols


_SPARROW_KEYS = ("위험도", "체커 타입", "파일", "라인", "이슈 ID")


def _pdf_text_pages(path: Path) -> List[str]:
    """pypdf 로 쪽별 텍스트를 뽑는다 (외부 프로그램 없이 · 오프라인)."""
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from pypdf import PdfReader
        rd = PdfReader(str(path))
        return [(pg.extract_text() or "") for pg in rd.pages]


def _parse_sparrow_pdf(path: Path) -> Tuple[List[ExtFinding], Dict[str, Any]]:
    """스패로우(Sparrow SAST) '분석 보고서' PDF 의 '상세 결과' 를 읽는다.
    각 이슈는  '이슈 ID 언어 체커명' 머리글 다음 줄 '40956 Java/JSP 경로 조작', 이어서 '위험도 …' '체커 타입 …' '파일 …' '라인 n' 으로 나온다.
    섹션 머리(2.x 체커명 : 언어(n)) 아래의 '행안부 보안약점 2021 / 01.03. 경로 조작 및 자원 삽입' 을 그 이슈의 기준 지표로 쓴다.
    '3. 제외 정보' 이후(제외 목록)는 건수에 넣지 않는다."""
    pages = _pdf_text_pages(path)
    total = len(pages)
    lines: List[str] = []
    for pg in pages:
        for ln in pg.splitlines():
            t = ln.strip()
            if not t or t.startswith("Sparrow SAST 분석 보고서") or re.fullmatch(r"\d+\s*/\s*(\d+)?", t) or t == str(total):
                continue                                    # 쪽머리 · 쪽번호('5 /' · '41') 제거 (pypdf 버전에 따라 총 쪽수가 따로 나오거나 다음 줄에 붙는다)
            if t.startswith(str(total)) and len(t) > len(str(total)):
                rest = t[len(str(total)):]
                if rest[:1] in ("위", "체", "파", "라", "이", "2", "3", "예", "해", "행", "국") and not re.match(r"^\d+\s*/", t):
                    t = rest.lstrip()
            lines.append(t)
    meta: Dict[str, Any] = {"format": "Sparrow SAST 분석 보고서(PDF)", "project": "", "analysis_id": "", "checker_group": "", "total": 0}
    for ln in lines[:80]:
        m = re.match(r"^(프로젝트명|프로젝트 키|분석 ID|체커 그룹|총 이슈|분석 일시|파일 확장자|소스 파일 수|빌드 라인)\s+(.+)$", ln)
        if m:
            k, v = m.group(1), m.group(2).strip()
            meta[{"프로젝트명": "project", "프로젝트 키": "project_key", "분석 ID": "analysis_id", "체커 그룹": "checker_group",
                  "총 이슈": "total", "분석 일시": "analyzed", "파일 확장자": "extensions", "소스 파일 수": "files", "빌드 라인": "lines"}[k]] = v
    out: List[ExtFinding] = []
    section = ""          # 체커명 (2.x 제목)
    ref_code, ref_name = "", ""
    desc = ""
    excluded = 0
    i = 0
    n = len(lines)
    sev_map = {"매우위험": "높음", "위험": "높음", "높음": "중간", "보통": "낮음", "낮음": "정보"}   # 스패로우 5단계 → 우리 4단계
    while i < n:
        ln = lines[i]
        if re.match(r"^3\.\s*제외 정보", ln) or re.match(r"^3\.3\s*제외 목록", ln):
            excluded = sum(1 for k in range(i, n) if re.sub(r"\s+", " ", lines[k]) == "이슈 ID 언어 체커명")
            break
        m = re.match(r"^\d+\.\d+\s+(.+?)\s*:\s*([A-Za-z/#+.]+)\s*\((\d+)\)\s*$", ln)
        if m:
            section = m.group(1).strip()
            ref_code, ref_name, desc = "", "", ""
            if i + 1 < n and not re.match(r"^(행안부|국정원|예시|이슈 ID)", lines[i + 1]):
                desc = lines[i + 1]
            i += 1
            continue
        if re.match(r"^(행안부 보안약점|국정원 취약점|행안부 보안 약점)", ln):
            j = i + 1
            while j < n and j < i + 4:
                m2 = re.match(r"^(\d{2}\.\d{2})\.?\s*(.+)$", lines[j])
                if m2:
                    ref_code, ref_name = m2.group(1), m2.group(2).strip()
                    break
                j += 1
            i += 1
            continue
        if re.sub(r"\s+", " ", ln) == "이슈 ID 언어 체커명" and i + 1 < n:
            m3 = None
            k = i + 1
            for k in range(i + 1, min(n, i + 4)):           # 쪽이 넘어가면 값 줄 앞에 쪽머리 찌꺼기가 끼어들 수 있다
                m3 = re.match(r"^(\d{3,})\s+(\S+)\s+(.+)$", lines[k])
                if m3:
                    break
            if not m3:
                i += 1
                continue
            iid, lang, checker = m3.group(1), m3.group(2), m3.group(3).strip()
            sev, ctype, fpath, lno = "", "", "", 0
            j = k + 1
            while j < n and j < i + 40:
                t = lines[j]
                if re.sub(r"\s+", " ", t) == "이슈 ID 언어 체커명" or re.match(r"^\d+\.\d+\s+.+:\s*\S+\(\d+\)$", t):
                    break
                if t.startswith("위험도"):
                    sev = t[3:].strip()
                elif t.startswith("체커 타입"):
                    ctype = t[5:].strip()
                elif t.startswith("파일"):
                    fpath = t[2:].strip()
                    k2 = j + 1
                    while k2 < n and not lines[k2].startswith(_SPARROW_KEYS) and not re.match(r"^\d+\.", lines[k2]):
                        if re.match(r"^[\w\-.\\/:$]+$", lines[k2]):
                            fpath += lines[k2].strip()      # 긴 경로는 줄이 넘어갈 수 있다
                            k2 += 1
                            continue
                        break
                    j = k2 - 1
                elif re.match(r"^라인\s+\d+", t):
                    lno = int(re.match(r"^라인\s+(\d+)", t).group(1))
                    if fpath:
                        break
                j += 1
            if fpath:
                name = ref_name or checker
                cwe = guess_cwe("", name, "") or guess_cwe("", checker, section)
                kno = kisa_no_of_code(ref_code) or kisa_no_of_checker(checker) or kisa_no_of_cwe(cwe)
                if kno:
                    w = kisa_weakness(kno)
                    cwe = _cwe_num(getattr(w, "cwe", "")) if w else cwe
                rule = f"{ref_code} {ref_name}".strip() if ref_code else checker
                msg = f"체커 {checker} · 위험도 {sev} · 체커 타입 {ctype}" + (f" · {desc}" if desc else "")
                out.append(ExtFinding(fpath, lno, rule, checker if ref_name and checker != ref_name else name,
                                      sev_map.get(sev.strip(), _norm_sev(sev)), cwe, msg, "스패로우(Sparrow SAST)", kisa=kno))
            i = j
            continue
        i += 1
    if not out:
        raise ValueError("스패로우 분석 보고서 PDF 에서 '이슈 ID · 파일 · 라인' 항목을 찾지 못했습니다. (상세 결과가 포함된 보고서인지 확인하세요)")
    meta["count"] = len(out)
    meta["excluded"] = excluded
    return out, meta


def import_results(path: Path) -> Tuple[List[ExtFinding], str, Dict[str, Any]]:
    """파일 종류를 판별해 공통 형식으로 읽는다. 반환: (결과, 도구 이름, 정보)."""
    path = Path(path)
    if path.stat().st_size > MAX_IMPORT_BYTES:
        raise ValueError("파일이 너무 큽니다 (200MB 초과)")
    ext = path.suffix.lower()
    info: Dict[str, Any] = {"file": str(path), "format": ""}
    if ext in (".json", ".sarif"):
        d = json.loads(_read_text(path))
        if not isinstance(d, dict):
            raise ValueError("JSON 최상위가 객체가 아닙니다.")
        if "runs" in d and ("$schema" in d or "version" in d):
            info["format"] = "SARIF"
            fs = _parse_sarif(d)
        elif "issues" in d and d["issues"] and isinstance(d["issues"][0], dict) and "primaryLocation" in d["issues"][0]:
            info["format"] = "SonarQube Generic Issue"
            fs = _parse_sonar_generic(d)
        elif "issues" in d:
            info["format"] = "SonarQube issues/search"
            fs = _parse_sonar_search(d)
        else:
            raise ValueError("SonarQube 이슈 JSON(issues) · Generic Issue · SARIF 형식이 아닙니다.")
    elif ext in (".csv", ".xlsx"):
        from .guideline_import import _csv_rows, _xlsx_rows
        fs, cols = _parse_table(_csv_rows(path) if ext == ".csv" else _xlsx_rows(path), "CSV" if ext == ".csv" else "XLSX")
        header = cols.pop("_header", [])
        info["skipped_status"] = cols.pop("_skipped_status", 0)
        info["format"] = "CSV 표" if ext == ".csv" else "XLSX 표"
        info["columns"] = {k: v for k, v in cols.items() if not k.startswith("_")}
        info["columns_named"] = {k: (header[v] if v < len(header) else str(v)) for k, v in info["columns"].items()}
        info["header"] = header
    elif ext == ".pdf":
        fs, meta = _parse_sparrow_pdf(path)
        info.update(meta)
    else:
        raise ValueError(f"지원하지 않는 파일: {ext} (json · sarif · csv · xlsx · pdf)")
    tools = Counter(f.tool for f in fs)
    tool = tools.most_common(1)[0][0] if tools else info["format"]
    if info["format"].startswith(("CSV", "XLSX")):
        tool = "스패로우(표 형식)"
    elif ext == ".pdf":
        tool = "스패로우(Sparrow SAST)"
    for f in fs:
        f.npath = norm_path(f.path)
        f.tool = f.tool or tool
        if not f.kisa:
            f.kisa = kisa_no_of_rule(f.rule, f.cwe) if f.rule else kisa_no_of_cwe(f.cwe)   # 우리 규칙 id(왕복) → CWE 순
    info["count"] = len(fs)
    info["kisa_items"] = len({f.kisa for f in fs if f.kisa})
    return fs, tool, info


# ----------------------------------------------------------------------- 비교
KINDS = ("exact", "family", "file", "location", "ours_only", "theirs_only", "scope", "info")
KIND_KO = {"exact": "정확 일치", "family": "유사 일치", "file": "파일 일치", "location": "위치 일치", "ours_only": "우리만", "theirs_only": "타 도구만",
           "scope": "범위 밖", "info": "참고 (정보)"}


@dataclass
class Pair:
    ours: Optional[Dict]
    theirs: Optional[ExtFinding]
    kind: str            # exact | family | location | ours_only | theirs_only
    reason: str = ""
    verdict: str = ""    # (v3.0) '우리만' 정밀 판정: 확정(타 도구 미탐) · 데이터 흐름 확정 · 검토 필요(오탐 가능) · 테스트 코드 · 타 도구 대응 체커 없음


# '우리만' 정밀 판정 순서 — 상용 도구가 하듯 '우리 결과가 오탐인가, 타 도구가 못 본 것인가'를 근거와 함께 나눈다.
VERDICT_ORDER = ["데이터 흐름 확정(타 도구 미탐)", "확정(타 도구 미탐)", "타 도구 대응 체커 없음", "테스트 코드(검토)", "검토 필요(오탐 가능)"]
VERDICT_DESC = {
    "데이터 흐름 확정(타 도구 미탐)": "외부 입력이 이 줄까지 흘러온 것을 데이터 흐름 분석으로 확인 — 오탐이 아니라 타 도구 미탐으로 본다",
    "확정(타 도구 미탐)": "패턴 자체가 결정적인 규칙(신뢰도 확정) — 타 도구의 체커 범위·설정 차이일 가능성이 크다",
    "타 도구 대응 체커 없음": "이 기준 지표를 다루는 타 도구 체커가 알려져 있지 않음 — 비교 범위 밖(우리 결과는 그대로 유효)",
    "테스트 코드(검토)": "테스트 경로의 파일 — 배포 대상이 아니면 참고, 위험도는 그대로",
    "검토 필요(오탐 가능)": "문맥 판단이 필요한 규칙(신뢰도 검토) 또는 값의 출처가 메소드 안에 없음 — 사람이 확인 후 조치·제외",
}


def ours_only_verdict(f: Dict, tool: str = "") -> str:
    """'우리만' 항목 하나의 정밀 판정."""
    desc = str(f.get("description") or "")
    conf = str(f.get("confidence") or "검토")
    if "[테스트 코드]" in desc:
        return "테스트 코드(검토)"
    if "[데이터 흐름] 외부 입력이 이 줄까지" in desc:
        return "데이터 흐름 확정(타 도구 미탐)"
    try:
        nos = kisa_nos_of_rule(str(f.get("rule_id") or ""), str(f.get("cwe") or ""))
        if "sparrow" in (tool or "").lower() or "스패로우" in (tool or ""):
            known = set(SPARROW_CHECKER_KISA.values())
            if nos and not any(n in known for n in nos):
                return "타 도구 대응 체커 없음"
    except Exception as exc:                            # noqa: BLE001
        logger.quiet("interop.verdict", exc)
    if conf == "확정":
        return "확정(타 도구 미탐)"
    return "검토 필요(오탐 가능)"


@dataclass
class CompareResult:
    scan: Dict
    tool: str
    file: str
    tolerance: int
    pairs: List[Pair] = field(default_factory=list)
    n_ours: int = 0
    n_theirs: int = 0
    started: str = ""
    duration: float = 0.0
    info: Dict = field(default_factory=dict)          # 가져오기 정보 (형식·열·프로젝트 …)
    scope_exts: List[str] = field(default_factory=list)   # 타 도구가 분석한 파일 형식

    def counts(self) -> Dict[str, int]:
        c = Counter(p.kind for p in self.pairs)
        return {k: c.get(k, 0) for k in KINDS}

    @property
    def n_ours_in_scope(self) -> int:
        return self.n_ours - sum(1 for p in self.pairs if p.ours is not None and p.kind in ("scope", "info"))

    @property
    def n_theirs_in_scope(self) -> int:
        return self.n_theirs - sum(1 for p in self.pairs if p.ours is None and p.kind == "info")

    def rate(self) -> float:
        """일치율 = (정확+유사+파일) ÷ 비교 범위 안의 두 결과 중 적은 쪽."""
        c = self.counts()
        base = max(1, min(self.n_ours_in_scope, self.n_theirs_in_scope))
        return 100.0 * (c["exact"] + c["family"] + c["file"]) / base

    # ---- (v3.0) 확정 기준 — 신뢰도 '확정'(데이터 흐름 확정 포함) 결과만으로 본 일치율과 '우리만' 정밀 판정 집계
    @property
    def n_ours_confirmed(self) -> int:
        return sum(1 for p in self.pairs if p.ours is not None and p.kind not in ("scope", "info") and str(p.ours.get("confidence") or "") == "확정")

    def rate_confirmed(self) -> float:
        """확정 기준 = 우리 '확정' 결과 가운데 타 도구도 같은 곳(정확·유사·파일)에서 찾은 비율."""
        m = sum(1 for p in self.pairs if p.ours is not None and p.kind in ("exact", "family", "file") and str(p.ours.get("confidence") or "") == "확정")
        return 100.0 * m / max(1, self.n_ours_confirmed)

    def verdict_counts(self) -> Dict[str, int]:
        c = Counter(p.verdict for p in self.pairs if p.kind == "ours_only")
        return {k: c.get(k, 0) for k in VERDICT_ORDER}

    def ours_only_review(self) -> int:
        """'우리만' 중 사람이 확인해야 하는 건수(검토 필요 + 테스트 코드)."""
        v = self.verdict_counts()
        return v["검토 필요(오탐 가능)"] + v["테스트 코드(검토)"]

    def summary(self) -> str:
        c = self.counts()
        scope = (f" · 범위 밖 {c['scope']}" if c["scope"] else "") + (f" · 참고(정보) 제외 {c['info']}" if c["info"] else "")
        v = self.verdict_counts()
        return (f"정확 {c['exact']} · 유사 {c['family']} · 파일 {c['file']} · 위치만 {c['location']} · 우리만 {c['ours_only']}"
                f"(확정 {v['확정(타 도구 미탐)'] + v['데이터 흐름 확정(타 도구 미탐)']} · 검토 {self.ours_only_review()}) · 타 도구만 {c['theirs_only']}{scope}"
                f" · 일치율 {self.rate():.1f}% · 우리 확정 중 확인 {self.rate_confirmed():.1f}% (우리 {self.n_ours_in_scope}건 / {self.tool} {self.n_theirs_in_scope}건)")


def _ours_ext(f: Dict) -> Tuple[str, int, str]:
    return norm_path(_relp(f)), int(f.get("line_no") or 0), _cwe_num(f.get("cwe"))


def _hungarian(cost: List[List[float]]) -> List[int]:
    """최소 비용 할당(Hungarian/Kuhn-Munkres). cost[i][j] 가 큰 값(INF)이면 짝지을 수 없음.
    행(우리) 마다 열(타 도구) 인덱스를 돌려주며 -1 은 짝 없음. 블록(같은 파일·같은 지표) 단위로만 쓰므로 크기가 작다."""
    n, m = len(cost), len(cost[0]) if cost else 0
    if n == 0 or m == 0:
        return [-1] * n
    size = max(n, m)
    INF = float("inf")
    a = [[cost[i][j] if i < n and j < m else 0.0 for j in range(size)] for i in range(size)]   # 정방 행렬로 채움(더미 = 0)
    u = [0.0] * (size + 1)
    v = [0.0] * (size + 1)
    pj = [0] * (size + 1)          # 열 j 에 배정된 행
    way = [0] * (size + 1)
    for i in range(1, size + 1):
        pj[0] = i
        j0 = 0
        minv = [INF] * (size + 1)
        used = [False] * (size + 1)
        while True:
            used[j0] = True
            i0 = pj[j0]
            delta = INF
            j1 = 0
            for j in range(1, size + 1):
                if not used[j]:
                    cur = a[i0 - 1][j - 1] - u[i0] - v[j]
                    if cur < minv[j]:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta:
                        delta = minv[j]
                        j1 = j
            for j in range(size + 1):
                if used[j]:
                    u[pj[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if pj[j0] == 0:
                break
        while True:
            j1 = way[j0]
            pj[j0] = pj[j1]
            j0 = j1
            if j0 == 0:
                break
    out = [-1] * n
    for j in range(1, size + 1):
        i = pj[j]
        if 1 <= i <= n and j <= m and a[i - 1][j - 1] < 1e8:
            out[i - 1] = j - 1
    return out


def _ext_of(path: str) -> str:
    p = str(path or "").replace("\\", "/").rsplit("/", 1)[-1]
    return p.rsplit(".", 1)[-1].lower() if "." in p else ""


def compare(scan_id: int, ext_path: Path, tolerance: int = 2, rs=None, data: Optional[Tuple[Dict, List[Dict]]] = None,
            align_scope: bool = True, skip_info: bool = True) -> CompareResult:
    """우리 결과(점검번호 또는 data=(scan 메타, 발견 목록))와 타 도구 결과 파일을 짝짓는다 (v2.6 알고리즘).

    ① 기준 지표 통일 : 양쪽 결과를 KISA 49 번호(없으면 CWE 가족)에 붙인다.
    ② 범위 맞추기    : 타 도구가 분석하지 않은 파일 형식(예: yml)에서 나온 우리 결과는 '범위 밖'으로, '정보' 등급(코딩 관행 참고)은 '참고'로 빼서 우리만/일치율에 세지 않는다.
    ③ 블록 최적 할당 : (같은 파일, 같은 기준 지표) 블록마다 |줄 차이| 를 비용으로 헝가리안 알고리즘으로 1:1 최적 짝짓기
                      — 허용 오차 안이면 정확(같은 CWE)/유사(같은 지표·CWE 다름), 밖이면 '파일 일치'.
    ④ 위치 일치      : 남은 것끼리 같은 파일·허용 오차 안이면 지표가 달라도 '위치 일치'(분류 차이).
    ⑤ 나머지         : 우리만 / 타 도구만 (타 도구가 같은 위치를 체커 2개로 중복 보고한 경우 사유 표시)."""
    import time
    t0 = time.time()
    scan, ours = data if data is not None else _findings_of(scan_id)
    ours = [f for f in ours if f["rule_id"] != "SYS-IGNORE"]
    theirs, tool, info = import_results(Path(ext_path))
    res = CompareResult(scan=scan, tool=tool, file=str(ext_path), tolerance=tolerance, n_ours=len(ours), n_theirs=len(theirs),
                        started=_dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    res.info = info
    # ① 기준 지표
    _ext_cache = {id(f): _ours_ext(f) for f in ours}          # v2.9: 항목당 한 번만 계산 (2만 건 기준 5배 절약)
    ours_sorted = sorted(ours, key=lambda f: (_ext_cache[id(f)][0], _ext_cache[id(f)][1], f["rule_id"]))
    o_path = [_ext_cache[id(f)][0] for f in ours_sorted]
    o_line = [_ext_cache[id(f)][1] for f in ours_sorted]
    o_cwe = [_ext_cache[id(f)][2] for f in ours_sorted]
    o_kisa = [kisa_no_of_rule(f["rule_id"], f.get("cwe") or "") for f in ours_sorted]

    def item_key_o(i: int) -> str:
        return f"kisa:{o_kisa[i]}" if o_kisa[i] else _group_key(o_cwe[i])

    def item_key_t(t: ExtFinding) -> str:
        return f"kisa:{t.kisa}" if t.kisa else _group_key(t.cwe)

    # ② 범위 맞추기: 타 도구가 분석한 파일 형식 (보고서 메타 > 결과에 나온 확장자)
    scope_exts: set = set()
    meta_ext = str(info.get("extensions") or "")
    if meta_ext:
        scope_exts = {e.strip().lower().lstrip(".") for e in re.split(r"[,\s]+", meta_ext) if e.strip()}
    elif theirs:
        scope_exts = {_ext_of(t.path) for t in theirs if _ext_of(t.path)}
    res.scope_exts = sorted(scope_exts)
    out_of_scope = [False] * len(ours_sorted)
    is_info = [False] * len(ours_sorted)
    if align_scope and scope_exts:
        for i, f in enumerate(ours_sorted):
            e = _ext_of(o_path[i])
            if e and e not in scope_exts:
                out_of_scope[i] = True
    if skip_info:
        for i, f in enumerate(ours_sorted):
            if str(f.get("severity") or "") == "정보" and not out_of_scope[i]:
                is_info[i] = True
                out_of_scope[i] = True                 # 짝짓기 대상에서 제외 (아래에서 kind 만 'info' 로 구분)
    # 경로 색인 (타 도구 경로 키 → 인덱스들), 접미 경로 매칭 캐시
    by_path: Dict[str, List[int]] = defaultdict(list)
    for j, t in enumerate(theirs):
        by_path[t.key_path()].append(j)
    by_name: Dict[str, List[str]] = defaultdict(list)
    for k in by_path:
        by_name[k.rsplit("/", 1)[-1]].append(k)
    suffix_cache: Dict[str, List[str]] = {}

    def cand_paths(p: str) -> List[str]:
        if p in suffix_cache:
            return suffix_cache[p]
        if p in by_path:
            out = [p]
        else:
            out = [k for k in by_name.get(p.rsplit("/", 1)[-1], []) if _path_matches(p, k)]
        suffix_cache[p] = out
        return out

    used = [False] * len(theirs)
    pairs: Dict[int, Pair] = {}
    BIG = 1e9
    info_theirs: List[int] = []
    if skip_info:
        for j, t in enumerate(theirs):
            if t.severity == "정보":
                used[j] = True                          # 타 도구의 '정보' 등급도 비교에서 제외 (왕복 정합성)
                info_theirs.append(j)
    # ③ 블록 최적 할당: (우리 경로, 기준 지표) → 우리 인덱스들 / 타 도구 인덱스들
    blocks: Dict[Tuple[str, str], List[int]] = defaultdict(list)
    for i in range(len(ours_sorted)):
        if not out_of_scope[i]:
            blocks[(o_path[i], item_key_o(i))].append(i)
    t_blocks: Dict[Tuple[str, str], List[int]] = defaultdict(list)
    for j, t in enumerate(theirs):
        t_blocks[(t.key_path(), item_key_t(t))].append(j)
    for (p, key), o_idx in blocks.items():
        t_idx: List[int] = []
        for k in cand_paths(p):
            t_idx += [j for j in t_blocks.get((k, key), []) if not used[j]]
        if not t_idx:
            continue
        cost = []
        for i in o_idx:
            row = []
            for j in t_idx:
                d = abs(theirs[j].line - o_line[i])
                if d <= tolerance:
                    row.append(float(d) + (0.0 if (o_cwe[i] and theirs[j].cwe == o_cwe[i]) else 0.5))
                else:
                    row.append(1000.0 + d)                 # 같은 파일·같은 지표, 줄 다름
            cost.append(row)
        assign = _hungarian(cost)
        for r_i, c_j in enumerate(assign):
            if c_j < 0:
                continue
            i, j = o_idx[r_i], t_idx[c_j]
            c = cost[r_i][c_j]
            used[j] = True
            t = theirs[j]
            d = abs(t.line - o_line[i])
            kno = o_kisa[i]
            if c < 1000.0:
                if o_cwe[i] and t.cwe == o_cwe[i]:
                    pairs[i] = Pair(ours_sorted[i], t, "exact", f"같은 기준 지표{(' KISA ' + str(kno)) if kno else ''} · 같은 CWE-{o_cwe[i]} · 줄 차이 {d}")
                else:
                    pairs[i] = Pair(ours_sorted[i], t, "family", f"같은 기준 지표{(' KISA ' + str(kno)) if kno else ''} (우리 CWE-{o_cwe[i] or '?'} / 타 도구 CWE-{t.cwe or '?'}) · 줄 차이 {d}")
            else:
                pairs[i] = Pair(ours_sorted[i], t, "file", f"같은 파일 · 같은 기준 지표{(' KISA ' + str(kno)) if kno else ''} · 줄 다름 (우리 {o_line[i]} / 타 도구 {t.line})")
    # ④ 위치 일치: 남은 것끼리 같은 파일 · 허용 오차 안 (지표 다름)
    rest_by_path: Dict[str, List[int]] = defaultdict(list)
    for i in range(len(ours_sorted)):
        if i not in pairs and not out_of_scope[i]:
            rest_by_path[o_path[i]].append(i)
    for p, o_idx in rest_by_path.items():
        t_idx = [j for k in cand_paths(p) for j in by_path[k] if not used[j]]
        if not t_idx:
            continue
        cost = [[(float(abs(theirs[j].line - o_line[i])) if abs(theirs[j].line - o_line[i]) <= tolerance else BIG) for j in t_idx] for i in o_idx]
        assign = _hungarian(cost)
        for r_i, c_j in enumerate(assign):
            if c_j < 0 or cost[r_i][c_j] >= BIG:
                continue
            i, j = o_idx[r_i], t_idx[c_j]
            used[j] = True
            t = theirs[j]
            pairs[i] = Pair(ours_sorted[i], t, "location",
                            f"같은 위치이나 기준 지표 다름 (우리 {('KISA ' + str(o_kisa[i])) if o_kisa[i] else 'CWE-' + (o_cwe[i] or '?')} / 타 도구 {('KISA ' + str(t.kisa)) if t.kisa else 'CWE-' + (t.cwe or '?')})")
    # ⑤ 나머지
    item_theirs: Dict[str, int] = Counter(item_key_t(t) for t in theirs)
    for i in range(len(ours_sorted)):
        if i in pairs:
            continue
        f = ours_sorted[i]
        if is_info[i]:
            pairs[i] = Pair(f, None, "info", "정보 등급(코딩 관행·참고 항목) — 취약점 비교에서 제외")
            continue
        if out_of_scope[i]:
            pairs[i] = Pair(f, None, "scope", f"타 도구가 분석하지 않은 파일 형식(.{_ext_of(o_path[i])}) — 비교 범위 밖")
            continue
        key = item_key_o(i)
        if not cand_paths(o_path[i]):
            why = "타 도구 결과에 이 파일이 없음"
        else:
            why = f"같은 파일에 같은 기준 지표·±{tolerance}줄 안의 결과 없음"
        if item_theirs.get(key):
            why += f" (타 도구도 같은 지표를 다른 곳에서 {item_theirs[key]}건 검출 → 지표 수준 일치)"
        pairs[i] = Pair(f, None, "ours_only", why, ours_only_verdict(f, res.tool))
    res.pairs = [pairs[i] for i in range(len(ours_sorted))]
    for j in info_theirs:
        res.pairs.append(Pair(None, theirs[j], "info", "타 도구 정보 등급 — 비교 제외"))
    item_ours: Dict[str, int] = Counter(item_key_o(i) for i in range(len(ours_sorted)) if not out_of_scope[i])
    matched_keys = {(t.key_path(), t.line, item_key_t(t)) for t in (pp.theirs for pp in res.pairs if pp.theirs)}
    for j, t in enumerate(theirs):
        if not used[j]:
            if (t.key_path(), t.line, item_key_t(t)) in matched_keys:
                why = "타 도구가 같은 위치·같은 지표를 체커 2개 이상으로 중복 보고 (한 건은 이미 짝지어짐)"
            else:
                why = "우리 결과에 짝이 없음" + ("" if (t.cwe or t.kisa) else " (기준 지표 미상)")
                if item_ours.get(item_key_t(t)):
                    why += f" (우리도 같은 지표를 다른 곳에서 {item_ours[item_key_t(t)]}건 검출 → 지표 수준 일치)"
            res.pairs.append(Pair(None, t, "theirs_only", why))
    res.duration = time.time() - t0
    logger.info("interop.compare", f"비교 완료: {res.summary()} · {res.duration:.2f}초")
    return res


# ----------------------------------------------------------------------- 영역 · 지표별 그룹 대조 (v2.5)
@dataclass
class IndicatorGroup:
    """같은 소스의 같은 지표(약점 CWE 가족)를 영역별로 묶어 양쪽 건수를 나란히 놓은 한 줄."""
    area: str                 # 영역(우리 규칙의 영역 이름, 우리 지표에 없으면 '미대응 지표')
    key: str                  # 그룹 키 (family:n 또는 cwe:n 또는 name:...)
    cwes: List[str]           # 이 그룹에 속한 CWE 번호들
    label: str                # 표시 이름 (예: SQL 삽입)
    ours: int = 0
    theirs: int = 0
    exact: int = 0
    family: int = 0
    file: int = 0
    location: int = 0
    ours_only: int = 0
    theirs_only: int = 0
    pairs: List[int] = field(default_factory=list)   # CompareResult.pairs 의 인덱스
    kisa_no: int = 0                                 # KISA 49개 보안약점 번호 (0 = 해당 없음)
    has_rule: bool = True                            # 우리 지표(규칙)에 이 약점의 규칙이 있는가
    manual: str = ""                                 # 규칙이 없을 때: 수동 점검 사유
    basis: str = "KISA 49"                           # 'KISA 49' (기준 지표) · '추가 (국정자원·OWASP)' · '기준 외'
    rule_ids: List[str] = field(default_factory=list)   # 이 지표에 속한 우리 규칙
    checkers: List[str] = field(default_factory=list)   # 이 지표로 분류된 타 도구 체커 이름
    sources: List[str] = field(default_factory=list)    # 우리 규칙의 근거 지침 코드(원천) 합집합
    origins: List[str] = field(default_factory=list)    # 우리 규칙이 들어온 근거(템플릿·지침 업로드·타 도구 대조 보강 …)

    def source_label(self) -> str:
        return " · ".join(guideline_tag(c) for c in self.sources) if self.sources else ("-" if self.ours or self.rule_ids else "타 도구 체커")

    @property
    def common(self) -> bool:
        return self.ours > 0 and self.theirs > 0

    @property
    def matched(self) -> int:
        return self.exact + self.family

    @property
    def verdict(self) -> str:
        if not self.common:
            if self.ours:
                return "우리 지표만"
            return "타 도구만" if self.has_rule else "규칙 없음"
        if self.ours_only == 0 and self.theirs_only == 0 and self.location == 0 and self.file == 0:
            return "일치"
        if self.matched == 0 and self.file == 0:
            return "지표 일치 (위치 다름)"        # 같은 기준 지표를 양쪽 다 검출했지만 짚은 위치가 다름 — 탐지 방식 차이
        return "부분 일치"

    @property
    def rate(self) -> float:
        """지표 안에서의 일치율 = 일치 ÷ 양쪽 중 많은 쪽 (한쪽이 더 찾은 만큼 깎인다)."""
        return 100.0 * (self.matched + self.file) / max(1, self.ours, self.theirs) if self.common else 0.0

    def cwe_label(self) -> str:
        return " · ".join(f"CWE-{c}" for c in self.cwes) if self.cwes else "CWE 미상"


def _group_key(cwe: str) -> str:
    if not cwe:
        return "cwe:?"
    fam = _FAMILY_OF.get(cwe)
    return f"family:{fam}" if fam is not None else f"cwe:{cwe}"


def group_by_indicator(res: CompareResult, rs=None) -> List[IndicatorGroup]:
    """비교 결과를 '기준 지표' 단위로 묶는다 (v2.5.2).
    기준 지표 = 행안부·KISA 「소프트웨어 개발보안 가이드」 49개 보안약점 — 국정원·국정자원·OWASP 지침도 이 항목으로 정리되며
    스패로우의 '행안부 보안약점 2021' 분류와 같다. 우리 규칙은 규칙→KISA 번호 표(지식베이스 covered_by/템플릿) 또는 CWE 로,
    타 도구 결과는 행안부 코드('01.03') 또는 CWE 로 같은 번호에 붙는다. 49항목 밖의 우리 규칙(국정자원·OWASP 추가 항목)은 basis='추가' 로 따로 묶는다.
    반환 순서: 양쪽 다 있는 기준 지표 → 한쪽만 있는 기준 지표(타 도구만·규칙 없음·우리만) → 기준 외 추가 지표."""
    if rs is None:
        from .rules import load_rules
        rs = load_rules()
    cats = dict(getattr(rs, "categories", {}) or {})
    rules_by_no: Dict[int, List[str]] = defaultdict(list)
    rule_name: Dict[str, str] = {}
    rule_area: Dict[str, str] = {}
    rule_cwe: Dict[str, str] = {}
    rule_src: Dict[str, List[str]] = {}
    rule_org: Dict[str, str] = {}
    for r in rs.rules:
        rule_name[r.id] = r.name
        rule_area[r.id] = r.category_name or r.category
        rule_cwe[r.id] = _cwe_num(getattr(r, "cwe", ""))
        rule_src[r.id] = list(getattr(r, "guidelines", []) or [])
        rule_org[r.id] = str(getattr(r, "origin", "") or "")
        no = kisa_no_of_rule(r.id, getattr(r, "cwe", ""))
        if no:
            rules_by_no[no].append(r.id)
    groups: Dict[str, IndicatorGroup] = {}

    def fill_sources(g: IndicatorGroup) -> None:
        for rid in g.rule_ids:
            for c in rule_src.get(rid, []):
                if c not in g.sources:
                    g.sources.append(c)
            o = rule_org.get(rid, "")
            if o and o not in g.origins:
                g.origins.append(o)
        order = list(GUIDELINE_SHORT)
        g.sources.sort(key=lambda c: order.index(c) if c in order else 99)

    def get_kisa(no: int) -> IndicatorGroup:
        k = f"kisa:{no}"
        g = groups.get(k)
        if g is None:
            w = kisa_weakness(no)
            g = IndicatorGroup(cats.get(w.category, w.category) if w else "-", k, [], w.name if w else f"KISA {no}",
                               kisa_no=no, has_rule=bool(rules_by_no.get(no)), manual=(getattr(w, "manual", "") or "") if w else "")
            g.basis = "KISA 49"
            g.rule_ids = list(rules_by_no.get(no, []))
            c = _cwe_num(getattr(w, "cwe", "")) if w else ""
            if c:
                g.cwes.append(c)
            groups[k] = g
        return g

    def get_extra(cwe: str, rid: str = "", fallback: str = "") -> IndicatorGroup:
        k = _group_key(cwe) if cwe else f"name:{fallback}"
        g = groups.get(k)
        if g is None:
            area = rule_area.get(rid) or ("기준 외 지표" if cwe else "CWE 미상")
            name = rule_name.get(rid) or fallback or (f"CWE-{cwe}" if cwe else "CWE 미상")
            g = IndicatorGroup(area, k, [], name, kisa_no=0, has_rule=bool(rid))
            g.basis = "추가 (국정자원·OWASP)" if rid else "기준 외"
            groups[k] = g
        if cwe and cwe not in g.cwes:
            g.cwes.append(cwe)
        if rid and rid not in g.rule_ids:
            g.rule_ids.append(rid)
        return g

    for i, p in enumerate(res.pairs):
        if p.kind in ("scope", "info"):
            continue                                   # 비교 범위 밖·참고(정보) 항목은 지표 대조에 넣지 않는다
        if p.ours is not None:
            rid = str(p.ours.get("rule_id") or "")
            cwe = _cwe_num(p.ours.get("cwe")) or rule_cwe.get(rid, "")
            no = kisa_no_of_rule(rid, cwe)
            g = get_kisa(no) if no else get_extra(cwe, rid, str(p.ours.get("rule_name") or ""))
            g.ours += 1
            g.pairs.append(i)
            setattr(g, p.kind, getattr(g, p.kind) + 1)
            if p.theirs is not None:
                g.theirs += 1                       # 짝지어진 타 도구 결과는 (종류가 달라도) 같은 줄에서 대조되게 우리 쪽 그룹에 센다
                if p.theirs.name and p.theirs.name not in g.checkers:
                    g.checkers.append(p.theirs.name)
        else:
            t = p.theirs
            no = t.kisa or kisa_no_of_cwe(t.cwe)
            g = get_kisa(no) if no else get_extra(t.cwe, "", t.name or t.rule)
            g.theirs += 1
            g.theirs_only += 1
            g.pairs.append(i)
            if t.name and t.name not in g.checkers:
                g.checkers.append(t.name)
    out = list(groups.values())
    for g in out:
        g.cwes.sort(key=lambda x: (len(x), x))
        fill_sources(g)
    kisa = [g for g in out if g.basis == "KISA 49"]
    extra = [g for g in out if g.basis != "KISA 49"]
    common = [g for g in kisa if g.common]
    diff = [g for g in kisa if not g.common]
    common.sort(key=lambda g: (g.kisa_no,))
    diff.sort(key=lambda g: ((0 if g.has_rule else 1) if g.theirs else 2, g.kisa_no))
    extra.sort(key=lambda g: (0 if g.theirs else 1, g.area, -(g.ours + g.theirs)))
    return common + diff + extra


def kisa_basis_table(res: CompareResult, groups: List[IndicatorGroup], rs=None) -> List[Dict[str, Any]]:
    """기준 지표 대응표: KISA 49항목 전부에 대해 우리 규칙·양쪽 건수·판정. '동일 기준인가'를 한눈에 보이기 위한 표."""
    if rs is None:
        from .rules import load_rules
        rs = load_rules()
    cats = dict(getattr(rs, "categories", {}) or {})
    rules_by_no: Dict[int, List[str]] = defaultdict(list)
    rule_src: Dict[str, List[str]] = {r.id: list(getattr(r, "guidelines", []) or []) for r in rs.rules}
    rule_org: Dict[str, str] = {r.id: str(getattr(r, "origin", "") or "") for r in rs.rules}
    for r in rs.rules:
        for no in kisa_nos_of_rule(r.id, getattr(r, "cwe", "")):
            rules_by_no[no].append(r.id)
    by_no = {g.kisa_no: g for g in groups if g.kisa_no}
    rows = []
    for no in range(1, 50):
        w = kisa_weakness(no)
        if w is None:
            continue
        g = by_no.get(no)
        rids = rules_by_no.get(no, [])
        if g is not None:
            verdict = g.verdict
        elif rids:
            verdict = "양쪽 0건"
        else:
            verdict = "규칙 없음 · 양쪽 0건"
        srcs: List[str] = []
        orgs: List[str] = []
        for rid in rids:
            for c in rule_src.get(rid, []):
                if c not in srcs:
                    srcs.append(c)
            o = rule_org.get(rid, "")
            if o and o not in orgs:
                orgs.append(o)
        rows.append({"no": no, "area": cats.get(w.category, w.category), "name": w.name, "cwe": w.cwe, "rules": rids,
                     "sources": srcs, "origins": orgs,
                     "manual": bool(getattr(w, "manual", "")), "ours": g.ours if g else 0, "theirs": g.theirs if g else 0,
                     "matched": (g.matched + g.file) if g else 0, "verdict": verdict, "checkers": (g.checkers if g else [])})
    return rows


def groups_table_html(groups: List[IndicatorGroup]) -> str:
    """보고서용 기준 지표 대조표 (KISA 49 공통 / KISA 49 한쪽만 / 기준 외 추가 지표)."""
    def row(g: IndicatorGroup) -> str:
        cls = {"일치": "ok", "부분 일치": "warn", "지표 일치 (위치 다름)": "ok4", "불일치": "theirs", "우리 지표만": "ours", "타 도구만": "theirs", "규칙 없음": "ours"}.get(g.verdict, "muted")
        no = f"KISA {g.kisa_no}. " if g.kisa_no else ""
        sub = " · ".join(x for x in [g.cwe_label(), ("규칙 " + ", ".join(g.rule_ids)) if g.rule_ids else "", ("체커 " + ", ".join(g.checkers)) if g.checkers else ""] if x)
        org = ("<br><span class='muted'>근거: " + _E(" / ".join(g.origins)) + "</span>") if g.origins else ""
        return (f"<tr><td>{_E(g.area)}</td><td>{_E(no + g.label)}<br><span class='muted'>{_E(sub)}</span></td><td>{_E(g.source_label())}{org}</td>"
                f"<td>{g.ours}</td><td>{g.theirs}</td><td>{g.matched}</td><td>{g.file}</td><td>{g.location}</td><td>{g.ours_only}</td><td>{g.theirs_only}</td>"
                f"<td><span class='k {cls}'>{_E(g.verdict)}</span>{(' ' + format(g.rate, '.0f') + '%') if g.common else ''}</td></tr>")
    head = "<tr><th>영역</th><th>기준 지표 (약점 · 우리 규칙 · 타 도구 체커)</th><th>지표 원천 (근거 지침)</th><th>우리</th><th>타 도구</th><th>일치</th><th>파일</th><th>위치만</th><th>우리만</th><th>타 도구만</th><th>판정</th></tr>"
    kisa = [g for g in groups if g.basis == "KISA 49"]
    extra = [g for g in groups if g.basis != "KISA 49"]
    common = [g for g in kisa if g.common]
    diff = [g for g in kisa if not g.common]
    h = ("<p class='note'>기준 지표 = 행안부·KISA 「소프트웨어 개발보안 가이드」 49개 보안약점. 국정원·국정자원·OWASP 지침과 스패로우의 '행안부 보안약점' 분류가 모두 이 항목으로 정리되므로 "
         "양쪽 결과를 같은 번호의 항목에 붙여 대조한다. 판정의 차이는 기준이 달라서가 아니라 <b>같은 기준 항목을 찾는 탐지 방식(규칙·체커)과 결과</b>가 다르기 때문이다.</p>")
    h += f"<h2>기준 지표(KISA 49) 대조 — 양쪽 다 찾은 항목 ({len(common)}개)</h2><table class='tbl'><thead>{head}</thead><tbody>" + "".join(row(g) for g in common) + "</tbody></table>"
    h += f"<h2>기준 지표(KISA 49) — 한쪽만 찾은 항목 ({len(diff)}개 · 타 도구만 = 우리 미탐 후보 · 규칙 없음 = 수동 점검 · 우리 지표만 = 타 도구 미탐/오탐 후보)</h2><table class='tbl'><thead>{head}</thead><tbody>" + "".join(row(g) for g in diff) + "</tbody></table>"
    if extra:
        h += f"<h2>기준 외 추가 지표 — 국정자원·OWASP 에서 더한 항목 ({len(extra)}개 · KISA 49 밖이라 타 도구 체커 그룹에 없을 수 있음)</h2><table class='tbl'><thead>{head}</thead><tbody>" + "".join(row(g) for g in extra) + "</tbody></table>"
    return h


def kisa_basis_html(rows: List[Dict[str, Any]]) -> str:
    vc = {"일치": "ok", "부분 일치": "warn", "지표 일치 (위치 다름)": "ok4", "불일치": "theirs", "우리 지표만": "ours", "타 도구만": "theirs", "규칙 없음": "ours", "양쪽 0건": "muted", "규칙 없음 · 양쪽 0건": "muted"}
    body = "".join(f"<tr><td>{r['no']}</td><td>{_E(r['area'])}</td><td>{_E(r['name'])}<br><span class='muted'>{_E(r['cwe'])}</span></td>"
                   f"<td>{_E(', '.join(r['rules'])) if r['rules'] else ('<span class=muted>없음(수동 점검)</span>' if r['manual'] else '<span class=muted>없음</span>')}</td>"
                   f"<td>{_E(' · '.join(guideline_short(c) for c in r['sources']))}{('<br><span class=muted>' + _E(' / '.join(r['origins'])) + '</span>') if r['origins'] else ''}</td>"
                   f"<td>{_E(', '.join(r['checkers']))}</td><td>{r['ours']}</td><td>{r['theirs']}</td><td>{r['matched']}</td>"
                   f"<td><span class='k {vc.get(r['verdict'], 'muted')}'>{_E(r['verdict'])}</span></td></tr>" for r in rows)
    n_rule = sum(1 for r in rows if r["rules"])
    return (f"<h2>부록. 기준 지표 대응표 — KISA 49개 보안약점 전체 (우리 규칙 대응 {n_rule}/49 · 타 도구 결과 {sum(1 for r in rows if r['theirs'])}항목)</h2>"
            "<table class='tbl'><thead><tr><th>번호</th><th>영역</th><th>보안약점 (기준 지표)</th><th>우리 규칙</th><th>지표 원천 (근거 지침 · 추가 근거)</th><th>타 도구 체커</th><th>우리</th><th>타 도구</th><th>일치</th><th>판정</th></tr></thead>"
            f"<tbody>{body}</tbody></table>")


# ----------------------------------------------------------------------- 비교 보고서
def _sev_of(p: Pair) -> Tuple[str, str]:
    return (p.ours["severity"] if p.ours else "-", p.theirs.severity if p.theirs else "-")


PDF_MAX_PAIRS = 400                  # 비교 보고서 PDF 상세 목록 상한 (v6.6)


def save_compare_report(res: CompareResult, out_dir: Optional[Path] = None) -> Dict[str, str]:
    out_dir = out_dir or (config.REPORT_DIR / REPORT_SUBDIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"비교보고서_{res.scan.get('scan_date')}_{int(res.scan.get('id') or 0):04d}_{_dt.datetime.now():%Y%m%d_%H%M%S}"
    c = res.counts()
    matched = c["exact"] + c["family"] + c["file"]
    rate = res.rate()
    rate_o = 100.0 * (matched + c["location"]) / max(1, res.n_ours_in_scope)
    rate_t = 100.0 * (matched + c["location"]) / max(1, res.n_theirs_in_scope)
    kind_ko = KIND_KO
    # 파일별 · 규칙별 · 위험도 교차
    by_file: Dict[str, Counter] = defaultdict(Counter)
    by_rule: Dict[str, Counter] = defaultdict(Counter)
    sev_mat: Counter = Counter()
    for p in res.pairs:
        fkey = _relp(p.ours) if p.ours else (p.theirs.path if p.theirs else "")
        by_file[fkey][p.kind] += 1
        rkey = f"{p.ours['rule_id']} {p.ours['rule_name']}" if p.ours else f"[{res.tool}] {p.theirs.rule or p.theirs.name}"
        by_rule[rkey][p.kind] += 1
        if p.ours and p.theirs:
            sev_mat[(p.ours["severity"], p.theirs.severity)] += 1
    sevs = ["높음", "중간", "낮음", "정보"]
    # CSV
    csv_path = out_dir / f"{stem}.csv"
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as fp:
        w = csv.writer(fp)
        w.writerow(["구분", "정밀 판정", "사유", "우리 규칙", "우리 항목", "우리 위험도", "우리 신뢰도", "우리 파일", "우리 행", "우리 CWE",
                    "타 도구", "타 도구 규칙", "타 도구 항목", "타 도구 위험도", "타 도구 파일", "타 도구 행", "타 도구 CWE"])
        for p in res.pairs:
            o, t = p.ours, p.theirs
            w.writerow([kind_ko[p.kind], p.verdict, p.reason,
                        o["rule_id"] if o else "", o["rule_name"] if o else "", o["severity"] if o else "", (o.get("confidence") or "") if o else "", _relp(o) if o else "", o.get("line_no") if o else "", o.get("cwe") if o else "",
                        t.tool if t else "", t.rule if t else "", t.name if t else "", t.severity if t else "", t.path if t else "", t.line if t else "", f"CWE-{t.cwe}" if t and t.cwe else ""])
    # HTML
    def tbl(head, rows):
        return ("<table class='tbl'><thead><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr></thead><tbody>" +
                "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")
    kind_cls = {"exact": "ok", "family": "ok2", "file": "ok3", "location": "warn", "ours_only": "ours", "theirs_only": "theirs", "scope": "scope", "info": "scope"}
    rows_pairs = []
    order = {"theirs_only": 0, "ours_only": 1, "location": 2, "file": 3, "family": 4, "exact": 5, "scope": 6, "info": 7}
    for p in sorted(res.pairs, key=lambda x: (order[x.kind], (_relp(x.ours) if x.ours else x.theirs.path), (x.ours.get("line_no") if x.ours else x.theirs.line))):
        o, t = p.ours, p.theirs
        rows_pairs.append([f"<span class='k {kind_cls[p.kind]}'>{kind_ko[p.kind]}</span>" + (f"<br><span class='muted'>{_E(p.verdict)}</span>" if p.verdict else ""), _E(p.reason),
                           f"{_E(o['rule_id'])}<br><span class='muted'>{_E(o['rule_name'])} · {_E(o['severity'])}</span>" if o else "-",
                           f"{_E(_relp(o))}:{o.get('line_no')}" if o else "-",
                           f"{_E(t.rule)}<br><span class='muted'>{_E(t.name)} · {_E(t.severity)}{(' · CWE-' + t.cwe) if t.cwe else ''}</span>" if t else "-",
                           f"{_E(t.path)}:{t.line}" if t else "-"])
    file_rows = [[_E(k), str(v["exact"]), str(v["family"]), str(v["file"]), str(v["location"]), str(v["ours_only"]), str(v["theirs_only"])]
                 for k, v in sorted(by_file.items(), key=lambda kv: -(kv[1]["ours_only"] + kv[1]["theirs_only"]))]
    rule_rows = [[_E(k), str(v["exact"]), str(v["family"]), str(v["file"]), str(v["location"]), str(v["ours_only"]), str(v["theirs_only"])]
                 for k, v in sorted(by_rule.items(), key=lambda kv: -sum(kv[1].values()))]
    sev_rows = [[s] + [str(sev_mat.get((s, u), 0)) for u in sevs] for s in sevs]
    diag = sum(sev_mat.get((s, s), 0) for s in sevs)
    tot = sum(sev_mat.values())
    html_doc = f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>{_E(config.APP_NAME)} - 타 도구 결과 비교</title>
<style>body{{font-family:'Malgun Gothic',sans-serif;margin:24px;color:#2c3e50}} h1{{font-size:22px;color:#17324d}} h2{{font-size:17px;color:#1f4e79;margin-top:26px}}
.tbl{{border-collapse:collapse;width:100%;font-size:13px}} .tbl th{{background:#eaf0f6;text-align:left;padding:6px 8px;border:1px solid #cfd8dc}} .tbl td{{padding:5px 8px;border:1px solid #e3e8ec;vertical-align:top}}
.kpi{{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}} .kpi div{{border:1px solid #cfd8dc;border-radius:8px;padding:10px 16px;min-width:130px}} .kpi b{{font-size:22px;display:block}}
.k{{padding:2px 6px;border-radius:4px;color:#fff;font-size:12px;white-space:nowrap}} .ok{{background:#1e8449}} .ok2{{background:#2471a3}} .ok3{{background:#5b7fa6}} .ok4{{background:#148f77}} .warn{{background:#d68910}} .ours{{background:#7f8c8d}} .theirs{{background:#c0392b}} .scope{{background:#bdc3c7}}
.muted{{color:#7f8c8d;font-size:12px}} .k.muted{{background:#bdc3c7;color:#fff}} .note{{background:#e8f1f8;padding:10px 14px;border-radius:8px;font-size:13px}}</style></head><body>
<h1>{_E(config.APP_NAME)} v{_E(config.APP_VERSION)} — 타 도구 결과 정합성 비교</h1>
<div class="note">점검번호 {res.scan.get('id')} · 대상 {_E(str(res.scan.get('target_path')))} · 지표 {_E(str(res.scan.get('ruleset_version')))} · 프로필 {_E(str(res.scan.get('profile') or '전체'))}<br>
비교 대상 : <b>{_E(res.tool)}</b> — {_E(res.file)} · 줄 허용 오차 ±{res.tolerance} · 비교 {res.started} · {res.duration:.2f}초</div>
<div class="kpi"><div>우리 결과<b>{res.n_ours_in_scope}</b><span class="muted">범위 밖 {c['scope']} · 참고(정보) {c['info']} 제외</span></div><div>{_E(res.tool)} 결과<b>{res.n_theirs}</b></div><div>정확 일치<b>{c['exact']}</b></div><div>유사 일치<b>{c['family']}</b></div>
<div>파일 일치<b>{c['file']}</b></div><div>위치 일치<b>{c['location']}</b></div><div>우리만<b>{c['ours_only']}</b></div><div>타 도구만<b>{c['theirs_only']}</b></div>
<div>일치율<b>{rate:.1f}%</b><span class="muted">(정확+유사+파일)/작은 쪽</span></div><div>우리 확정 결과 중 타 도구 확인<b>{res.rate_confirmed():.1f}%</b><span class="muted">우리 확정 {res.n_ours_confirmed}건 기준</span></div><div>우리 결과 중 확인됨<b>{rate_o:.1f}%</b></div><div>타 도구 결과 중 확인됨<b>{rate_t:.1f}%</b></div></div>
{ours_only_verdict_html(res)}
<p class="muted">정확 일치 = 같은 파일 · ±{res.tolerance}줄 · 같은 CWE. 유사 일치 = 같은 약점 가족(예: CWE-89/564). 파일 일치 = 같은 파일 · 같은 약점이나 줄이 다름(도구마다 원인 줄/사용 줄을 다르게 보고). 위치 일치 = 같은 곳이지만 종류가 다름(두 도구의 분류 차이 또는 한쪽 오탐).
우리만 = 이 프로그램만 발견(타 도구 미탐 또는 우리 오탐 후보) · 타 도구만 = 타 도구만 발견(우리 미탐 후보 → 규칙 보강 검토). 아래 표를 위에서부터 검토하십시오.</p>
{groups_table_html(_g := group_by_indicator(res))}
<h2>위험도 교차표 (짝지어진 {tot}건 · 등급 일치 {diag}건)</h2>{tbl(['우리 ＼ 타 도구'] + sevs, sev_rows)}
<h2>규칙별</h2>{tbl(['규칙 / 항목', '정확', '유사', '파일', '위치', '우리만', '타 도구만'], rule_rows)}
<h2>파일별</h2>{tbl(['파일', '정확', '유사', '파일 일치', '위치', '우리만', '타 도구만'], file_rows)}
<h2>상세 목록 (타 도구만 → 우리만 → 위치 → 파일 → 유사 → 정확 순)</h2><!--PAIRS-->{tbl(['구분', '사유', '우리 규칙', '우리 위치', '타 도구 규칙', '타 도구 위치'], rows_pairs)}<!--/PAIRS-->
{kisa_basis_html(kisa_basis_table(res, _g))}
<p class="muted">{_E(config.copyright_text())} · CSV : {_E(csv_path.name)}</p></body></html>"""
    html_path = out_dir / f"{stem}.html"
    html_path.write_text(html_doc, encoding="utf-8")
    out = {"html": str(html_path), "csv": str(csv_path)}
    print(f"[진행] HTML · CSV 저장 — DOCX 만드는 중 ({len(rows_pairs):,}건)", flush=True)
    # (v3.0) PDF · DOCX 도 함께 — 실패해도 HTML·CSV 는 이미 저장됐으므로 조용히 기록만
    try:
        out["docx"] = str(compare_docx(res, out_dir / f"{stem}.docx", _g, by_rule, by_file, sevs, sev_mat))
    except Exception as exc:                        # noqa: BLE001
        logger.error("interop.save_compare_report", "비교 보고서 DOCX 저장 실패", exc)
    print(f"[진행] PDF 만드는 중 (상세 목록 최대 {PDF_MAX_PAIRS}건 · 전체는 HTML·CSV)", flush=True)
    try:
        from .doc_export import html_to_pdf
        body = html_doc.split("<body>", 1)[-1].rsplit("</body>", 1)[0]
        body = re.sub(r"<div class=\"kpi\">.*?</div></div>", lambda m: _kpi_table_for_pdf(res), body, count=1, flags=re.S)
        # v6.6: PDF 는 상세 목록을 PDF_MAX_PAIRS 건으로 제한 — 수천 건을 Qt 로 조판하면 수 분~수십 분 걸려 '실행중'에 멈춘 것처럼 보였다(전체는 HTML·CSV)
        if len(rows_pairs) > PDF_MAX_PAIRS:
            note = (f"<p class='note'>상세 목록 {len(rows_pairs):,}건 중 검토 우선순위가 높은 앞 {PDF_MAX_PAIRS:,}건만 PDF 에 실었습니다"
                    f"(타 도구만 → 우리만 → 위치 → 파일 → 유사 → 정확 순). 전체 목록은 같은 이름의 HTML · CSV 파일을 보십시오.</p>")
            body = re.sub(r"<!--PAIRS-->.*?<!--/PAIRS-->", lambda m: note + tbl(['구분', '사유', '우리 규칙', '우리 위치', '타 도구 규칙', '타 도구 위치'], rows_pairs[:PDF_MAX_PAIRS]), body, count=1, flags=re.S)
        html_to_pdf(_PDF_CSS + body, out_dir / f"{stem}.pdf", "정합성 검증 보고서", f"점검번호 {res.scan.get('id')} ↔ {res.tool}")
        out["pdf"] = str(out_dir / f"{stem}.pdf")
    except Exception as exc:                        # noqa: BLE001
        logger.error("interop.save_compare_report", "비교 보고서 PDF 저장 실패", exc)
    return out


_PDF_CSS = ("<style>body{font-family:'Malgun Gothic';font-size:9pt;color:#2c3e50} h1{font-size:15pt;color:#17324d} h2{font-size:11.5pt;color:#1f4e79;margin-top:14px}"
            "table.tbl{border-collapse:collapse;width:100%;font-size:7.5pt} table.tbl th{background:#eaf0f6;border:1px solid #cfd8dc;padding:3px 4px;text-align:left}"
            "table.tbl td{border:1px solid #e3e8ec;padding:2px 4px;vertical-align:top} .muted{color:#7f8c8d;font-size:7pt} .note{background:#e8f1f8;padding:6px 8px;font-size:8.5pt}"
            ".k{color:#fff;padding:1px 4px;font-size:7pt} .ok{background:#1e8449} .ok2{background:#2471a3} .ok3{background:#5b7fa6} .warn{background:#d68910} .ours{background:#7f8c8d} .theirs{background:#c0392b} .scope{background:#bdc3c7}</style>")


def _kpi_table_for_pdf(res: CompareResult) -> str:
    c = res.counts()
    head = ["우리 결과", f"{res.tool} 결과", "정확", "유사", "파일", "위치", "우리만", "타 도구만", "범위 밖", "참고", "일치율", "확정 중 확인"]
    vals = [res.n_ours_in_scope, res.n_theirs, c["exact"], c["family"], c["file"], c["location"], c["ours_only"], c["theirs_only"], c["scope"], c["info"],
            f"{res.rate():.1f}%", f"{res.rate_confirmed():.1f}%"]
    return ("<table class='tbl'><tr>" + "".join(f"<th>{_E(h)}</th>" for h in head) + "</tr><tr>" + "".join(f"<td><b>{v}</b></td>" for v in vals) + "</tr></table>")


def ours_only_verdict_html(res: CompareResult) -> str:
    """(v3.0) '우리만' 정밀 판정 표 — 왜 우리만 찾았는지를 근거로 나눈다."""
    v = res.verdict_counts()
    if not sum(v.values()):
        return ""
    rows = "".join(f"<tr><td><b>{_E(k)}</b></td><td>{n}</td><td class='muted'>{_E(VERDICT_DESC.get(k, ''))}</td></tr>" for k, n in v.items() if n)
    return (f"<h2>'우리만' 정밀 판정 ({sum(v.values())}건)</h2>"
            "<p class='muted'>우리만 찾은 항목을 '오탐 가능'과 '타 도구 미탐'으로 나눈 근거입니다. 사람이 확인해야 하는 것은 '검토 필요'·'테스트 코드'뿐이며, 확정·데이터 흐름 확정은 패턴 또는 외부 입력 도달이 확인된 결과입니다.</p>"
            f"<table class='tbl'><tr><th>판정</th><th>건수</th><th>뜻</th></tr>{rows}</table>")


def compare_docx(res: CompareResult, path: Path, groups, by_rule, by_file, sevs, sev_mat) -> Path:
    """(v3.0) 정합성 비교 보고서 DOCX."""
    from .doc_export import Docx
    c = res.counts()
    d = Docx(f"{config.APP_NAME} — 타 도구 결과 정합성 비교 보고서",
             f"점검번호 {res.scan.get('id')} · 대상 {res.scan.get('target_path')} · 지표 {res.scan.get('ruleset_version')} · 비교 대상 {res.tool} ({Path(res.file).name}) · 줄 허용 오차 ±{res.tolerance} · {res.started}")
    d.h("1. 요약", 1)
    d.table(["우리 결과", f"{res.tool} 결과", "정확", "유사", "파일", "위치", "우리만", "타 도구만", "범위 밖", "참고", "일치율", "확정 중 확인"],
            [[res.n_ours_in_scope, res.n_theirs, c["exact"], c["family"], c["file"], c["location"], c["ours_only"], c["theirs_only"], c["scope"], c["info"],
              f"{res.rate():.1f}%", f"{res.rate_confirmed():.1f}%"]], size=8)
    d.p("일치율 = (정확+유사+파일) ÷ 비교 범위 안의 두 결과 중 적은 쪽 · 확정 중 확인 = 우리 '확정' 결과 가운데 타 도구도 같은 곳에서 찾은 비율. 정확 = 같은 파일·줄·CWE, 유사 = 같은 약점 가족, 파일 = 같은 파일·같은 약점(줄 다름), 위치 = 같은 곳·다른 종류.", "5D6D7E", size=8.5)
    v = res.verdict_counts()
    if sum(v.values()):
        d.h("2. '우리만' 정밀 판정", 1)
        d.table(["판정", "건수", "뜻"], [[k, n, VERDICT_DESC.get(k, "")] for k, n in v.items() if n], [1.4, 0.4, 3.2], size=8)
    d.h("3. 기준 지표(KISA 49)별 대조", 1)
    rows = []
    for g in groups:
        rows.append([("[추가] " if g.basis != "KISA 49" else "") + g.area, (f"KISA {g.kisa_no}. " if g.kisa_no else "") + g.label, g.source_label(),
                     g.ours, g.theirs, g.matched, g.file, g.location, g.ours_only, g.theirs_only, (f"{g.verdict} {g.rate:.0f}%" if g.common else g.verdict)])
    d.table(["영역", "지표", "원천", "우리", "타 도구", "일치", "파일", "위치", "우리만", "타 도구만", "판정"], rows, [1.1, 2.0, 1.1, 0.4, 0.5, 0.4, 0.4, 0.4, 0.5, 0.6, 1.0], size=7.5)
    d.h("4. 위험도 교차표", 1)
    d.table(["우리 ＼ 타 도구"] + sevs, [[s_] + [sev_mat.get((s_, u), 0) for u in sevs] for s_ in sevs], size=8)
    d.h("5. 규칙별", 1)
    d.table(["규칙 / 항목", "정확", "유사", "파일", "위치", "우리만", "타 도구만"],
            [[k, v_["exact"], v_["family"], v_["file"], v_["location"], v_["ours_only"], v_["theirs_only"]] for k, v_ in sorted(by_rule.items(), key=lambda kv: -sum(kv[1].values()))],
            [3.2, 0.5, 0.5, 0.5, 0.5, 0.6, 0.7], size=7.5)
    d.h("6. 파일별", 1)
    d.table(["파일", "정확", "유사", "파일 일치", "위치", "우리만", "타 도구만"],
            [[k, v_["exact"], v_["family"], v_["file"], v_["location"], v_["ours_only"], v_["theirs_only"]] for k, v_ in sorted(by_file.items(), key=lambda kv: -(kv[1]["ours_only"] + kv[1]["theirs_only"]))],
            [3.2, 0.5, 0.5, 0.6, 0.5, 0.6, 0.7], size=7.5)
    d.h("7. 상세 목록 (타 도구만 → 우리만 → 위치 → 파일 → 유사 → 정확 순)", 1)
    order = {"theirs_only": 0, "ours_only": 1, "location": 2, "file": 3, "family": 4, "exact": 5, "scope": 6, "info": 7}
    rows = []
    for p in sorted(res.pairs, key=lambda x: (order[x.kind], (_relp(x.ours) if x.ours else x.theirs.path), (x.ours.get("line_no") if x.ours else x.theirs.line))):
        o, t = p.ours, p.theirs
        rows.append([KIND_KO[p.kind] + (("\n" + p.verdict) if p.verdict else ""), p.reason,
                     (o['rule_id'] + "\n" + f"{o['rule_name']} · {o['severity']}/{o.get('confidence') or ''}") if o else "-", f"{_relp(o)}:{o.get('line_no')}" if o else "-",
                     (t.rule + "\n" + f"{t.name} · {t.severity}" + (f" · CWE-{t.cwe}" if t.cwe else "")) if t else "-", f"{t.path}:{t.line}" if t else "-"])
    if len(rows) > PDF_MAX_PAIRS:                            # v6.6: DOCX 도 상세 목록 상한(전체는 CSV·HTML)
        d.p(f"상세 목록 {len(rows):,}건 중 검토 우선순위가 높은 앞 {PDF_MAX_PAIRS:,}건만 실었습니다. 전체 목록은 같은 이름의 HTML · CSV 파일을 보십시오.")
        rows = rows[:PDF_MAX_PAIRS]
    d.table(["구분", "사유", "우리 규칙", "우리 위치", "타 도구 규칙", "타 도구 위치"], rows, [0.9, 1.6, 1.5, 1.6, 1.4, 1.6], size=7)
    d.h("8. 기준 지표 대응표 (KISA 49)", 1)
    brows = kisa_basis_table(res, groups)
    d.table(["번호", "영역", "보안약점", "CWE", "우리 규칙", "원천", "타 도구 체커", "우리", "타 도구", "일치", "판정"],
            [[b.get("no"), b.get("area"), b.get("name"), b.get("cwe"), ", ".join(b.get("rules") or []), " · ".join(guideline_tag(x) for x in (b.get("sources") or [])),
              ", ".join(b.get("checkers") or []) if isinstance(b.get("checkers"), list) else b.get("checkers", ""), b.get("ours"), b.get("theirs"), b.get("matched", ""), b.get("verdict", "")] for b in brows],
            [0.4, 0.9, 1.6, 0.6, 1.2, 0.9, 1.2, 0.4, 0.5, 0.4, 0.9], size=7)
    return d.save(path)
