# -*- coding: utf-8 -*-
"""점검 지표(규칙) 로더.

인터넷 연결 없이 rules 폴더의 JSON 파일만으로 동작한다.
지침 갱신 시에는 새 JSON 파일을 rules 폴더에 넣으면 자동으로 병합된다.

규칙이 쓸 수 있는 항목
  pattern                 (필수) 탐지 정규식
  not_pattern             같은 대상에 이것이 걸리면 제외 (오탐 억제)
  scope                   code(기본) | comment | any  - 검사할 영역
  suppress_if_file_matches 파일 어딘가에 이것이 있으면 이 파일에서 규칙을 끈다
  requires_in_file        파일 어딘가에 이것이 있어야 규칙을 켠다 (예: child_process import)
  requires_nearby         {pattern, window, direction} 지정 창 안에 짝 패턴이 있어야 확정 (direction: both|after|before)
  not_nearby              {pattern, window, direction} 지정 창 안에 이 패턴이 있으면 제외 (예: 무한루프 안의 break)
  languages, file_patterns 적용 대상 한정
  confidence              확정 | 검토  - 위험도(영향)와 별개로 탐지기의 확신 수준
  supersedes              [id, ...]   - 같은 줄에서 이 규칙이 걸리면 억제할 하위 규칙
  requires_in_method      정규식 - 걸린 줄을 감싸는 메소드(함수) 본문 안에 이것이 있어야 확정 (v2.7 메소드 범위 분석)
  not_in_method           정규식 - 메소드 본문 안에 이것(안전장치)이 있으면 제외
  confirm_if_in_method    정규식 - 메소드 본문 안에 이것(외부 입력 등)이 있으면 신뢰도를 '확정'으로 올림
  origin                  문자열 - 이 규칙이 들어온 근거(지식베이스 템플릿 · 지침 업로드 · 타 도구 대조 보강 등)
  taint                   "confirm" - (v2.8) 경량 데이터 흐름 분석. 싱크 인자가 외부 입력에서 오면 '확정',
                          리터럴·상수뿐이면 억제(오탐), 출처를 알 수 없으면 '검토'. 메소드 경계가 없으면 규칙 기본값
  taint_sources           정규식 - 언어 기본 외부 입력 목록에 더할 이 규칙만의 입력원(선택)
  taint_arg               정수 - 흐름을 따질 인자 위치(0 = 첫 인자, 예: SQL 질의 문자열). 없으면 인자 전체
  taint_receiver          true - 싱크 호출의 수신 객체(file.transferTo 의 file)도 흐름 대상에 넣음
  bad / good              실행 가능한 예시. 자체검증에서 bad 는 반드시 걸리고 good 은 걸리면 안 된다
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import config, logger
from .prefilter import required_literals

_SCOPES = {"code", "comment", "any"}
_CONFIDENCE = {"확정", "검토"}


@dataclass
class Rule:
    id: str
    name: str
    category: str
    category_name: str
    severity: str
    cwe: str
    owasp: str
    guidelines: List[str]
    languages: List[str]
    file_patterns: List[str]
    description: str
    remediation: str
    bad: str
    good: str
    regex: re.Pattern
    not_regex: Optional[re.Pattern] = None
    regex_m: Optional[re.Pattern] = None            # 파일 전체 텍스트 후보 탐색용(MULTILINE). None 이면 줄 단위 검사
    scope: str = "code"
    suppress_regex: Optional[re.Pattern] = None
    require_regex: Optional[re.Pattern] = None      # 파일 어딘가에 이것이 있어야 규칙을 켠다
    nearby_regex: Optional[re.Pattern] = None
    nearby_window: int = config.NEARBY_WINDOW
    nearby_dir: str = "both"                         # both | after | before
    not_nearby_regex: Optional[re.Pattern] = None    # 창 안에 있으면 제외
    not_nearby_window: int = config.NEARBY_WINDOW
    not_nearby_dir: str = "after"
    source_file: str = ""
    literals: frozenset = frozenset()      # 프리필터용 필수 리터럴 (비면 항상 실행)
    confidence: str = "검토"                # 확정 | 검토  - 탐지기가 얼마나 확신하는가 (위험도와 별개)
    supersedes: List[str] = field(default_factory=list)   # 같은 줄에서 함께 걸리면 억제할 하위 규칙
    rules_dir: str = ""                    # 병렬 워커가 같은 지표를 다시 적재할 때 쓴다
    require_method_regex: Optional[re.Pattern] = None     # 메소드 본문 안에 있어야 확정
    not_method_regex: Optional[re.Pattern] = None         # 메소드 본문 안에 있으면 제외
    confirm_method_regex: Optional[re.Pattern] = None     # 메소드 본문 안에 있으면 신뢰도 확정
    origin: str = ""                       # 규칙 근거(출처)
    taint: str = ""                        # "confirm" 이면 데이터 흐름 분석 적용 (v2.8)
    taint_sources: str = ""                # 규칙별 추가 입력원 정규식
    taint_arg: int = -1                    # 흐름을 따질 인자 위치(-1 = 전체)
    taint_receiver: bool = False           # 수신 객체 포함

    def applies_to(self, language: str, filename: str) -> bool:
        if self.languages and language not in self.languages:
            return False
        if self.file_patterns:
            low = filename.lower()
            if not any(fnmatch.fnmatch(low, p.lower()) for p in self.file_patterns):
                return False
        return True


@dataclass
class RuleSet:
    meta: Dict[str, Any] = field(default_factory=dict)
    guidelines: List[Dict[str, Any]] = field(default_factory=list)
    categories: Dict[str, str] = field(default_factory=dict)
    rules: List[Rule] = field(default_factory=list)
    load_errors: List[str] = field(default_factory=list)
    rules_dir: str = ""
    _prefilters: Dict[tuple, Any] = field(default_factory=dict, repr=False)

    @property
    def rule_count(self) -> int:
        return len(self.rules)

    def by_language(self, language: str, filename: str) -> List[Rule]:
        return [r for r in self.rules if r.applies_to(language, filename)]

    @property
    def rule_ids(self) -> List[str]:
        return [r.id for r in self.rules]

    def subset(self, ids) -> "RuleSet":
        """지정한 id 의 규칙만 담은 유효 지표(프로필 적용). 메타·지침·분류는 그대로 공유한다."""
        ids = set(ids)
        return RuleSet(meta=dict(self.meta), guidelines=list(self.guidelines), categories=dict(self.categories),
                       rules=[r for r in self.rules if r.id in ids], load_errors=list(self.load_errors),
                       rules_dir=self.rules_dir)

    def prefilter_for(self, rules: Sequence[Rule]):
        """규칙 묶음에 대한 리터럴 프리필터 계획을 만든다.

        돌려주는 값은 (리터럴 정규식, 리터럴->규칙인덱스, 항상실행 인덱스) 이다.
        한 줄에서 리터럴 정규식을 한 번 훑어 나온 리터럴에 걸린 규칙과
        보장 불가로 분류된 규칙만 실제로 평가한다.

        리터럴끼리 포함 관계가 있으면(query ⊂ executequery) 겹치지 않는 탐색에서
        짧은 쪽을 놓칠 수 있으므로, 긴 리터럴의 후보 집합에 짧은 쪽 규칙을 미리 합쳐 둔다.
        덕분에 값싼 비중첩 탐색만으로도 놓치는 규칙이 없다.
        """
        key = tuple(r.id for r in rules)
        cached = self._prefilters.get(key)
        if cached is not None:
            return cached

        lit_map: Dict[str, set] = {}
        always: set = set()
        for idx, r in enumerate(rules):
            if r.literals:
                for lit in r.literals:
                    lit_map.setdefault(lit, set()).add(idx)
            else:
                always.add(idx)

        plan = None
        if lit_map and len(rules) >= 4:
            for a in lit_map:                       # 포함 관계 펼치기
                for b, idxs in lit_map.items():
                    if a != b and b in a:
                        lit_map[a] |= idxs
            try:
                pat = "|".join(re.escape(l) for l in
                               sorted(lit_map, key=len, reverse=True))
                plan = (re.compile(pat),
                        {l: frozenset(v) for l, v in lit_map.items()},
                        frozenset(always))
            except re.error as exc:
                logger.warn("rules.prefilter_for", f"프리필터 생성 실패(무시): {exc}")
                plan = None
        self._prefilters[key] = plan
        return plan


# 파일 전체 텍스트 탐색(v2.1)에 쓸 수 없는 구성: 부정 전방/후방탐색은 다음 줄을 볼 수 있어 줄 단위 판정과 달라질 수 있다.
_WHOLE_UNSAFE = ("(?!", "(?<!", "\\A", "\\Z", "(?s", "(?x", "(?m")


def _whole_regex(pattern: str) -> Optional[re.Pattern]:
    """줄 단위 패턴을 파일 전체 텍스트에서 후보 줄을 찾는 MULTILINE 정규식으로 컴파일한다.
    안전하지 않은 구성이 있으면 None (그 규칙은 줄 단위로 검사)."""
    if any(t in pattern for t in _WHOLE_UNSAFE):
        return None
    try:
        return re.compile(pattern, re.MULTILINE)
    except re.error:
        return None


def _compile_m(raw: Dict[str, Any], field_name: str) -> Optional[re.Pattern]:
    """메소드 본문(여러 줄) 대상 정규식: MULTILINE 으로 컴파일한다."""
    pat = raw.get(field_name)
    if not pat:
        return None
    return re.compile(pat, re.M)


def _compile(raw: Dict[str, Any], field_name: str) -> Optional[re.Pattern]:
    v = raw.get(field_name)
    return re.compile(v) if v else None


def _load_one(path: Path, rs: RuleSet, seen: set) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not rs.meta:
        rs.meta = {
            "ruleset_id": data.get("ruleset_id", path.stem),
            "ruleset_name": data.get("ruleset_name", path.stem),
            "ruleset_version": data.get("ruleset_version", "-"),
            "ruleset_updated": data.get("ruleset_updated", "-"),
        }
    for g in data.get("guidelines", []):
        if g.get("code") not in {x.get("code") for x in rs.guidelines}:
            rs.guidelines.append(g)
    for c in data.get("categories", []):
        rs.categories.setdefault(c["code"], c["name"])

    for raw in data.get("rules", []):
        rid = raw.get("id")
        if not rid or rid in seen:
            if rid:
                rs.load_errors.append(f"{path.name}: 중복 규칙 ID {rid} (무시)")
            continue
        try:
            scope = raw.get("scope", "code")
            if scope not in _SCOPES:
                rs.load_errors.append(f"{path.name}: {rid} 의 scope '{scope}' 는 알 수 없어 code 로 처리")
                scope = "code"
            near = raw.get("requires_nearby") or {}
            nnear = raw.get("not_nearby") or {}
            conf = raw.get("confidence", "검토")
            if conf not in _CONFIDENCE:
                rs.load_errors.append(f"{path.name}: {rid} 의 confidence '{conf}' 는 알 수 없어 검토 로 처리")
                conf = "검토"
            rs.rules.append(Rule(
                id=rid,
                name=raw.get("name", rid),
                category=raw.get("category", ""),
                category_name=rs.categories.get(raw.get("category", ""), ""),
                severity=raw.get("severity", "정보"),
                cwe=raw.get("cwe", ""),
                owasp=raw.get("owasp", ""),
                guidelines=list(raw.get("guidelines", [])),
                languages=list(raw.get("languages", [])),
                file_patterns=list(raw.get("file_patterns", [])),
                description=raw.get("description", ""),
                remediation=raw.get("remediation", ""),
                bad=raw.get("bad", ""),
                good=raw.get("good", ""),
                regex=re.compile(raw["pattern"]),
                regex_m=_whole_regex(raw["pattern"]),
                not_regex=_compile(raw, "not_pattern"),
                scope=scope,
                suppress_regex=_compile(raw, "suppress_if_file_matches"),
                require_regex=_compile(raw, "requires_in_file"),
                nearby_regex=re.compile(near["pattern"]) if near.get("pattern") else None,
                nearby_window=int(near.get("window", config.NEARBY_WINDOW)),
                nearby_dir=near.get("direction", "both") if near.get("direction") in ("both", "after", "before") else "both",
                not_nearby_regex=re.compile(nnear["pattern"]) if nnear.get("pattern") else None,
                not_nearby_window=int(nnear.get("window", config.NEARBY_WINDOW)),
                not_nearby_dir=nnear.get("direction", "after") if nnear.get("direction") in ("both", "after", "before") else "after",
                source_file=path.name,
                literals=frozenset(required_literals(raw["pattern"])),
                confidence=conf,
                supersedes=list(raw.get("supersedes", [])),
                rules_dir=str(path.parent),
                require_method_regex=_compile_m(raw, "requires_in_method"),
                not_method_regex=_compile_m(raw, "not_in_method"),
                confirm_method_regex=_compile_m(raw, "confirm_if_in_method"),
                origin=str(raw.get("origin") or ""),
                taint=str(raw.get("taint") or ""),
                taint_sources=str(raw.get("taint_sources") or ""),
                taint_arg=int(raw.get("taint_arg", -1)),
                taint_receiver=bool(raw.get("taint_receiver", False)),
            ))
            seen.add(rid)
        except re.error as exc:
            rs.load_errors.append(f"{path.name}: 규칙 {rid} 정규식 오류 - {exc}")
        except Exception as exc:                    # noqa: BLE001
            rs.load_errors.append(f"{path.name}: 규칙 {rid} 적재 실패 - {exc}")


def load_rules(rules_dir: Optional[Path] = None) -> RuleSet:
    """rules 폴더의 모든 *.json 을 병합 적재한다.

    한 파일이 깨져도 나머지는 정상 적재한다. 담당자가 지표를 갱신하다
    실수해도 도구 전체가 멈추지 않아야 갱신을 계속하기 때문이다.
    """
    rules_dir = rules_dir or config.RULES_DIR
    rs = RuleSet(rules_dir=str(rules_dir))
    seen: set = set()
    try:
        files = sorted(Path(rules_dir).glob("*.json"))
    except Exception as exc:                        # noqa: BLE001
        logger.error("rules.load_rules", f"규칙 폴더 접근 실패: {rules_dir}", exc)
        rs.load_errors.append(f"규칙 폴더 접근 실패: {exc}")
        return rs

    if not files:
        rs.load_errors.append(f"규칙 파일이 없습니다: {rules_dir}")
        logger.warn("rules.load_rules", f"규칙 파일 없음: {rules_dir}")

    for f in files:
        try:
            _load_one(f, rs, seen)
        except json.JSONDecodeError as exc:
            rs.load_errors.append(f"{f.name}: JSON 형식 오류 (line {exc.lineno})")
            logger.error("rules.load_rules", f"규칙 파일 JSON 오류: {f.name}", exc)
        except Exception as exc:                    # noqa: BLE001
            rs.load_errors.append(f"{f.name}: 적재 실패 - {exc}")
            logger.error("rules.load_rules", f"규칙 파일 적재 실패: {f.name}", exc)

    rs.rules.sort(key=lambda r: (config.SEVERITY_ORDER.get(r.severity, 9), r.id))
    for e in rs.load_errors:
        logger.warn("rules.load_rules", e)
    return rs


def guideline_summary(rs: RuleSet) -> str:
    """화면/리포트에 표기할 지침 버전·날짜 요약 문자열."""
    return " · ".join(
        f"{g.get('name')} ({g.get('issuer')}) {g.get('version')} / {g.get('published')}"
        for g in rs.guidelines)
