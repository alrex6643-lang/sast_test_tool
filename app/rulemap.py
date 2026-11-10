# -*- coding: utf-8 -*-
"""가이드 항목 · 타 도구(스패로우) 체커 → 우리 규칙 대응표 (v6.8 프로필 '가이드형' · '스패로우형' 의 원천).

  guide_items(code, rs)      : 지침 하나의 '항목' 목록 [(항목키, 표시명, 대응 규칙 id 목록, 비고)]
                                 - MOIS-KISA-SDS : 행안부·KISA 49개 보안약점 (번호 1~49 · kb_weakness + interop.kisa_nos_of_rule)
                                 - OWASP-T10     : A01~A10 (규칙의 owasp 태그)
                                 - 그 밖의 지침   : 그 지침을 근거로 하는 규칙을 영역(C1~C9)별로
  sparrow_checkers(rs)       : 스패로우 체커 목록 [(체커명, KISA 번호, 대응 규칙 id 목록, 비고)]
  SPARROW_CHECKER_RULES      : 체커 → 우리 규칙 (결함의 '동일성' 기준으로 손질한 표 — 번호가 같다고 다 넣지 않는다)

정확도 원칙(오탐 방지)
  - 항목 → 규칙은 kb_weakness.covered_by(명시 대응) 를 먼저 쓰고, CWE 로만 이어지는 규칙은 같은 결함일 때만 포함한다.
  - 체커 → 규칙은 스패로우 체커가 찾는 결함과 같은 것을 찾는 규칙만 잇는다(예: '부정확한 hashCode' 는 07.02 이지만
    우리 C7 규칙(임시파일·타임아웃·문자셋)과 다른 결함이라 대응 없음으로 둔다).
  - '참고(정보)' 등급 규칙과 '검토' 규칙은 프로필 옵션(정밀: 확정만 · 정보 제외)으로 뺄 수 있다(가이드형·스패로우형 기본 켬).
"""
from __future__ import annotations

import re
from typing import Dict, List, Sequence, Tuple

# 스패로우(Sparrow SAST) 체커명 → 같은 결함을 찾는 우리 규칙. 빈 목록 = 우리 지표에 같은 결함이 없음(스패로우 전용 · 수동 확인).
SPARROW_CHECKER_RULES: Dict[str, List[str]] = {
    # ---- 행안부 49 대응 체커
    "SQL 삽입": ["KR-C1-001", "KR-C1-002", "KR-C1-003", "KR-C1-004", "KR-C1-005", "KR-C1-006", "KR-C1-007"],
    "Hibernate에서의 SQL 삽입": ["KR-C1-001", "KR-C1-005"], "J2EE Persistence API에서의 SQL 삽입": ["KR-C1-001", "KR-C1-005"], "JDO API에서의 SQL 삽입": ["KR-C1-001", "KR-C1-005"],
    "동적 코드 조작 취약점": ["KR-C5-001", "KR-C5-005"], "확인되지 않은 OGNL 식": ["KR-C5-001"], "확인되지 않은 SpEL 식": ["KR-C5-001"],
    "경로 조작": ["KR-C1-030", "KR-C1-032", "KR-C1-033"], "자원 삽입": ["KR-C1-030"], "리소스 삽입": ["KR-C1-030"],
    "크로스 사이트 스크립팅": ["KR-C1-010", "KR-C1-011", "KR-C1-012", "KR-C1-013"], "크로스 사이트 스크립트": ["KR-C1-010", "KR-C1-011", "KR-C1-012", "KR-C1-013"],
    "Android 크로스 사이트 스크립트": [], "DOM 기반 크로스 사이트 스크립팅": ["KR-C1-011", "KR-C1-012"],
    "escapeXml 설정으로 인한 크로스 사이트 스크립팅": ["KR-C1-010"], "에러 메시지를 통한 크로스 사이트 스크립팅": ["KR-C1-013", "KR-C4-003"], "요청의 속성을 통한 크로스 사이트 스크립팅": ["KR-C1-010", "KR-C1-013"],
    "명령어 삽입": ["KR-C1-020", "KR-C1-021", "KR-C1-022"], "제한되지 않은 파일 업로드": ["KR-C1-070", "KR-C1-071"], "신뢰할 수 없는 사이트로의 리다이렉션": ["KR-C1-042"],
    "부적절한 XML 외부개체 참조": ["KR-C1-050"], "취약한 XML 변환 보안": ["KR-C1-050"],
    "XPath 삽입": ["KR-C1-051"], "XQuery 삽입": ["KR-C1-051"], "LDAP 삽입": ["KR-C1-051"], "사이트 간 요청 위조": ["KR-C1-040"],
    "서버측 요청 변조": ["KR-C1-041", "KR-C1-046"], "HTTP 응답 분할": ["KR-C1-043"],
    "정수 오버플로우": ["KR-C1-060"], "신뢰할 수 없는 입력에 의존한 보안 결정": ["KR-C1-073"], "포맷 스트링 삽입": ["KR-C1-074"],
    "중요 기능에 대해 누락된 인증": ["KR-C2-032"], "부적절한 인증": ["KR-C2-032"], "위험한 메소드 노출": ["KR-C2-032", "KR-C2-033"],
    "중요한 리소스에 대한 잘못된 권한 할당": ["KR-C2-040"],
    "취약한 암호화 알고리즘": ["KR-C2-010", "KR-C2-011", "KR-C2-012"], "부적절한 RSA 패딩": ["KR-C2-011"],
    "민감한 정보의 일반 텍스트 전송": ["KR-C2-021"], "암호화 없이 비밀번호 저장": ["KR-C8-001"], "안전하지 않은 쿠키": ["KR-C2-030"], "주소창을 통한 비밀번호 노출": [],
    "하드코드된 사용자 이름과 비밀번호": ["KR-C2-001"], "하드코드된 암호화 키": ["KR-C2-002", "KR-C2-003", "KR-C2-004", "KR-C2-014"], "불충분한 암호화 키 길이": ["KR-C2-041"],
    "부적절한 난수 생성": ["KR-C2-013"], "예측 가능한 난수 생성": ["KR-C2-013"], "취약한 비밀번호 요구 조건": ["KR-C2-042"],
    "부적절한 전자서명 확인": ["KR-C2-031", "KR-C2-043"], "취약한 서버 인증서 검증": ["KR-C2-020"], "안드로이드에서 안전하지 않은 호스트 이름 확인": [],
    "영속적인 쿠키": ["KR-C2-044", "KR-C2-030"], "주석문 안의 비밀번호": ["KR-C6-002"], "서블릿 주석문 안의 비밀번호": ["KR-C6-002"],
    "솔트 없는 해쉬 사용": ["KR-C2-045"], "무결성 검사 없는 코드 다운로드": ["KR-C2-046", "KR-C9-001"], "누락된 로그인 제어": ["KR-C2-034"],
    "TOCTOU 경쟁 조건": ["KR-C3-002"], "파일 이름 TOCTOU 경쟁 조건": ["KR-C3-002"], "무한 반복": ["KR-C3-003"], "무한 재귀 호출": ["KR-C3-003"],
    "시스템 정보 노출": ["KR-C4-002", "KR-C4-003"], "빈 catch 블록": ["KR-C4-001"], "부적절한 예외 처리": ["KR-C4-005", "KR-C4-010"],
    "널 반환 값 역참조": ["KR-C5-006"], "널 역참조": ["KR-C5-006"], "누락된 널 값 검사": ["KR-C5-006"], "표준 라이브러리의 널 반환 값 역참조": ["KR-C5-006"],
    "자원 누수": ["KR-C5-004", "KR-C5-007"], "해제된 자원 사용": [], "초기화되지 않은 값": [],
    "신뢰할 수 없는 데이터의 역직렬화": ["KR-C5-002"], "안전하지 않은 Jackson 역직렬화": ["KR-C5-002"], "안전하지 않은 XStream 역직렬화": ["KR-C5-002"],
    "세션 간 데이터 누출": ["KR-C6-001", "KR-C6-004"], "남은 디버그 코드": ["KR-C4-004", "KR-C6-002"],
    "public 메소드에 의해 반환된 private 컬렉션": ["KR-C6-010"], "private 배열에 저장된 public 데이터": ["KR-C6-011"], "DNS lookup에 의존한 보안 결정": ["KR-C7-010"],
    "금지된 함수 사용": ["KR-C7-003"], "System.exit 메소드 사용": [], "소켓의 직접 사용": ["KR-C7-002"], "EJB에서의 서버 소켓 사용": [], "연결의 직접 관리": [],
    # ---- 스패로우 자체 체커 (행안부 49 밖 · 보고서 '임시검증(9.21.)' 에 나온 것)
    "공유 데이터에 대한 비동기화된 접근": ["KR-C3-001"], "final 한정자 없는 중요 public 변수": [], "public static final 배열 사용": [],
    "누락된 부모 클래스 메소드 호출": [], "동적 클래스 로딩 사용": [], "민감한 데이터를 포함하는 내부 클래스": [], "부분적으로 초기화 된 객체": [],
    "부정확한 hashCode 및 equals 오버라이딩": [], "비밀번호 필드에 적용된 자동완성": [], "신뢰 범위 위반": [], "안전하지 않은 JNI의 직접 사용": [],
    "안전하지 않은 직접 객체 참조": [], "오버로딩된 equals 메소드": [], "케이스 구문에서 누락된 break 구문": [], "크로스 도큐먼트 메시징": [],
}

# 이 표에서 KISA 번호가 없는(49 밖) 체커의 분류 표시
_SPARROW_OWN = {"공유 데이터에 대한 비동기화된 접근": "C3", "final 한정자 없는 중요 public 변수": "C6", "public static final 배열 사용": "C6",
                "누락된 부모 클래스 메소드 호출": "C5", "동적 클래스 로딩 사용": "C5", "민감한 데이터를 포함하는 내부 클래스": "C6", "부분적으로 초기화 된 객체": "C5",
                "부정확한 hashCode 및 equals 오버라이딩": "C7", "비밀번호 필드에 적용된 자동완성": "C2", "신뢰 범위 위반": "C1", "안전하지 않은 JNI의 직접 사용": "C7",
                "안전하지 않은 직접 객체 참조": "C2", "오버로딩된 equals 메소드": "C7", "케이스 구문에서 누락된 break 구문": "C5", "크로스 도큐먼트 메시징": "C1"}


def _norm(s: str) -> str:
    return re.sub(r"[\s_\-·()]", "", str(s or "")).lower()


_SPARROW_NORM = {_norm(k): k for k in SPARROW_CHECKER_RULES}


def sparrow_checker_name(name: str) -> str:
    """보고서에 적힌 체커명(언어 접미 · 공백 차이 포함)을 표의 이름으로 맞춘다. 없으면 ''."""
    n = _norm(re.sub(r"\s*:\s*(Java/JSP|Javascript|HTML|Python|C/C\+\+|Kotlin|Android)\s*(\(\d+\))?\s*$", "", str(name or ""), flags=re.I))
    if not n:
        return ""
    if n in _SPARROW_NORM:
        return _SPARROW_NORM[n]
    best, best_len = "", 0
    for k, v in _SPARROW_NORM.items():
        if len(k) >= 4 and (k in n or n in k) and len(k) > best_len:
            best, best_len = v, len(k)
    return best


def sparrow_checkers(rs) -> List[Tuple[str, int, List[str], str]]:
    """[(체커명, KISA 번호(0=49 밖), 대응 규칙 id(현재 지표에 있는 것만), 분류)] — 49 번호순, 그 뒤 스패로우 자체 체커."""
    from .interop import SPARROW_CHECKER_KISA
    valid = {r.id for r in rs.rules}
    out = []
    for name, ids in SPARROW_CHECKER_RULES.items():
        no = SPARROW_CHECKER_KISA.get(name, 0)
        cat = f"행안부 {no:02d}" if no else f"스패로우 자체({_SPARROW_OWN.get(name, '-')})"
        out.append((name, no, [i for i in ids if i in valid], cat))
    out.sort(key=lambda x: (x[1] == 0, x[1], x[0]))
    return out


def sparrow_rules_of(names: Sequence[str], rs) -> List[str]:
    valid = {r.id for r in rs.rules}
    ids: List[str] = []
    for n in names:
        k = sparrow_checker_name(n) or n
        for i in SPARROW_CHECKER_RULES.get(k, []):
            if i in valid and i not in ids:
                ids.append(i)
    return sorted(ids)


def detect_sparrow_checkers(path) -> Tuple[List[str], Dict[str, int]]:
    """스패로우 보고서(PDF · CSV · XLSX)에서 나온 체커명을 뽑는다 → (표의 이름 목록, {이름: 건수}). 표에 없는 체커는 원문 이름 그대로 넣는다."""
    from .interop import import_results
    fs, _tool, _info = import_results(path)
    counts: Dict[str, int] = {}
    for f in fs:
        raw = (f.name or f.rule or "").strip()
        if not raw:
            continue
        k = sparrow_checker_name(raw) or raw
        counts[k] = counts.get(k, 0) + 1
    return sorted(counts, key=lambda k: (-counts[k], k)), counts


# ------------------------------------------------------------------ 지침 항목
def guide_items(code: str, rs) -> List[Tuple[str, str, List[str], str]]:
    """[(항목키, 표시명, 대응 규칙 id, 비고)]"""
    rules = [r for r in rs.rules if code in r.guidelines]
    if code == "MOIS-KISA-SDS":
        from . import kb_weakness as KB
        from .interop import kisa_nos_of_rule
        by_no: Dict[int, List[str]] = {}
        for r in rules:
            for no in kisa_nos_of_rule(r.id, r.cwe):
                by_no.setdefault(no, []).append(r.id)
        out = []
        for w in sorted(KB.WEAKNESSES, key=lambda x: x.no):
            if w.no >= 100:
                continue
            ids = sorted(set(by_no.get(w.no, [])))
            note = f"{w.category} · {w.cwe}" + (" · 수동 점검" if not ids and w.manual else (" · 대응 규칙 없음" if not ids else ""))
            out.append((f"{w.no:02d}", f"{w.no:02d}. {w.name}", ids, note))
        return out
    if code == "OWASP-T10":
        from . import kb_weakness as KB
        by_a: Dict[str, List[str]] = {}
        for r in rules:
            a = (r.owasp or "")[:3]
            if a.startswith("A"):
                by_a.setdefault(a, []).append(r.id)
        return [(a, KB.A[a], sorted(set(by_a.get(a, []))), "" if by_a.get(a) else "대응 규칙 없음(설계·운영 항목)") for a in sorted(KB.A)]
    out = []
    for c, cname in rs.categories.items():
        ids = sorted(r.id for r in rules if r.category == c)
        if ids:
            out.append((c, f"{c} {cname}", ids, ""))
    return out


def guide_rules_of(code: str, keys: Sequence[str], rs) -> List[str]:
    sel = set(keys)
    ids: List[str] = []
    for k, _n, rids, _note in guide_items(code, rs):
        if k in sel:
            ids += [i for i in rids if i not in ids]
    return sorted(ids)


def apply_precision(ids: Sequence[str], rs, strict: bool, no_info: bool) -> List[str]:
    """정밀 옵션 — strict: 확정 규칙만 · no_info: '정보(참고)' 등급 제외."""
    by = {r.id: r for r in rs.rules}
    out = []
    for i in ids:
        r = by.get(i)
        if r is None:
            continue
        if strict and r.confidence != "확정":
            continue
        if no_info and r.severity == "정보":
            continue
        out.append(i)
    return sorted(out)


def integrity_report(rs) -> List[str]:
    """대응표 무결성(품질 게이트 G5 확장): 표의 규칙 id 가 지표에 있는지 · 49 항목 규칙이 모두 행안부 지침 태그를 갖는지 · 자동 점검 항목 수."""
    problems: List[str] = []
    valid = {r.id: r for r in rs.rules}
    for name, ids in SPARROW_CHECKER_RULES.items():
        for i in ids:
            if i not in valid:
                problems.append(f"스패로우 체커 '{name}' 의 규칙 {i} 가 지표에 없음")
    for key, label, ids, _n in guide_items("MOIS-KISA-SDS", rs):
        for i in ids:
            if "MOIS-KISA-SDS" not in valid[i].guidelines:
                problems.append(f"행안부 {label} 의 규칙 {i} 에 행안부 지침 태그 없음")
    return problems
