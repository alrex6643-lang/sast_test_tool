# -*- coding: utf-8 -*-
"""정규식에서 '반드시 등장하는 리터럴' 집합을 보수적으로 계산한다.

목적은 속도다. 대부분의 소스 줄은 어떤 규칙에도 걸리지 않는데, 그걸 알아내려고
줄마다 60여 개 정규식을 돌리는 것은 낭비다. 규칙이 매칭되려면 반드시 포함해야 하는
문자열을 미리 알면, 값싼 문자열 검색 한 번으로 후보 규칙만 골라낼 수 있다.

핵심은 **보수적**이라는 점이다. 계산 결과 S 는 "이 정규식이 매칭됐다면 S 의 원소 중
적어도 하나가 대상 문자열에 있다"를 보장한다. 확신할 수 없으면 빈 집합을 돌려주고,
그 규칙은 프리필터 없이 항상 실행된다. 미탐(놓침)은 보안 도구에서 가장 나쁜 결과이므로
속도보다 안전을 우선한다.

예)
  (executeQuery|executeUpdate)\\s*\\(   -> {"executequery", "executeupdate"}
  (password|passwd|pwd)\\s*=            -> set()   # pwd 가 3글자라 프리필터로 부적합
  \\w+\\s*=\\s*".*"                      -> set()   # 필수 리터럴 없음

파이썬 내부 모듈(sre_parse/re._parser)에 의존하지 않는 순수 문자열 파서라
3.9~3.14 어디서나 같은 결과를 낸다.
"""
from __future__ import annotations

from typing import List, Optional, Set, Tuple

MIN_LEN = 3          # 이보다 짧은 리터럴은 변별력이 없어 프리필터로 쓰지 않는다 (v2.1: 4→3, 한글은 2)


def _usable(run: str) -> bool:
    """프리필터 리터럴로 쓸 만한 길이인가. 영문은 3자 이상, 한글 등 비ASCII 는 2자 이상이면 충분히 변별된다."""
    if len(run) >= MIN_LEN:
        return True
    return len(run) >= 2 and any(ord(c) > 127 for c in run)

# 리터럴로 인정할 문자: 영숫자와 밑줄. 그 외(공백/기호)는 경계로 취급한다.
def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


class _Parser:
    """정규식 문자열을 훑으며 필수 리터럴 집합을 계산한다."""

    def __init__(self, pattern: str) -> None:
        self.p = pattern
        self.i = 0
        self.n = len(pattern)
        self.failed = False        # 해석할 수 없는 구성을 만나면 True

    # --- 최상위: 대안들의 합집합 ---
    def parse_alt(self) -> Set[str]:
        branches: List[Set[str]] = [self.parse_seq()]
        while self.i < self.n and self.p[self.i] == "|":
            self.i += 1
            branches.append(self.parse_seq())
        # 대안 중 하나라도 필수 리터럴이 없으면 그 경로로 매칭될 수 있으므로 전체가 무보장
        if any(not b for b in branches):
            return set()
        out: Set[str] = set()
        for b in branches:
            out |= b
        return out

    # --- 연속된 항목들: 하나라도 필수면 그것을 쓴다 ---
    def parse_seq(self) -> Set[str]:
        best: Optional[Set[str]] = None
        while self.i < self.n and self.p[self.i] not in "|)":
            item = self.parse_item()
            if item and (best is None or len(item) < len(best)):
                best = item          # 후보가 적은 쪽이 걸러내는 힘이 세다
        return best or set()

    # --- 항목 하나 + 뒤따르는 수량자 ---
    def parse_item(self) -> Set[str]:
        ch = self.p[self.i]

        if ch == "(":
            inner = self._parse_group()
        elif ch == "[":
            self._skip_class()
            inner = set()
        elif ch == "\\":
            inner = self._parse_escape()
        elif ch in ".^$":
            self.i += 1
            inner = set()
        else:
            inner = self._parse_literal_run()

        return self._apply_quantifier(inner)

    def _apply_quantifier(self, inner: Set[str]) -> Set[str]:
        """뒤에 붙은 수량자를 보고 '필수'인지 판단한다."""
        if self.i >= self.n:
            return inner
        ch = self.p[self.i]
        if ch in "?*":
            self.i += 1
            if self.i < self.n and self.p[self.i] in "?+":
                self.i += 1
            return set()                     # 0회 가능 -> 필수 아님
        if ch == "+":
            self.i += 1
            if self.i < self.n and self.p[self.i] in "?+":
                self.i += 1
            return inner                     # 1회 이상 -> 필수 유지
        if ch == "{":
            end = self.p.find("}", self.i)
            if end < 0:
                return inner                 # 리터럴 중괄호
            body = self.p[self.i + 1:end]
            self.i = end + 1
            if self.i < self.n and self.p[self.i] in "?+":
                self.i += 1
            low = body.split(",")[0].strip()
            return inner if (low.isdigit() and int(low) >= 1) else set()
        return inner

    def _parse_group(self) -> Set[str]:
        assert self.p[self.i] == "("
        self.i += 1
        optional = False
        if self.p.startswith("?", self.i):
            j = self.i + 1
            if j < self.n and self.p[j] == ":":
                self.i = j + 1
            elif j < self.n and self.p[j] == "P" and self.p.startswith("P<", j):
                self.i = self.p.index(">", j) + 1
            elif j < self.n and self.p[j] in "=!":
                optional = True              # 전방탐색: 소비하지 않으므로 필수로 안 봄
                self.i = j + 1
            elif j < self.n and self.p[j] == "<" and self.p[j + 1:j + 2] in ("=", "!"):
                optional = True              # 후방탐색
                self.i = j + 2
            elif j < self.n and self.p[j] in "aiLmsux":
                while self.i < self.n and self.p[self.i] != ")":
                    self.i += 1
                self.i += 1
                return set()                 # 인라인 플래그 그룹
            else:
                self.failed = True
                self.i = j
        inner = self.parse_alt()
        if self.i < self.n and self.p[self.i] == ")":
            self.i += 1
        else:
            self.failed = True
        return set() if optional else inner

    def _skip_class(self) -> None:
        self.i += 1                          # '['
        if self.i < self.n and self.p[self.i] == "^":
            self.i += 1
        if self.i < self.n and self.p[self.i] == "]":
            self.i += 1
        while self.i < self.n and self.p[self.i] != "]":
            if self.p[self.i] == "\\":
                self.i += 1
            self.i += 1
        self.i += 1                          # ']'

    def _parse_escape(self) -> Set[str]:
        self.i += 1
        if self.i >= self.n:
            return set()
        ch = self.p[self.i]
        self.i += 1
        if ch.isdigit():                     # 역참조 - 보장 불가
            self.failed = True
            return set()
        if ch in "wWsSdDbBAZG":              # 문자 부류·경계
            return set()
        if ch in "nrtfv":
            return set()
        if ch in ("x", "u", "U", "N"):       # 코드포인트 이스케이프
            self.failed = True
            return set()
        # \. \( \) 등 이스케이프된 리터럴 기호: 단어 문자가 아니므로 리터럴 런에 못 넣는다
        return set()

    def _parse_literal_run(self) -> Set[str]:
        """연속된 단어 문자를 하나의 리터럴로 모은다.

        마지막 글자는 뒤에 수량자가 붙을 수 있으므로(`abcd?`) 분리해서 넘긴다.
        """
        start = self.i
        while self.i < self.n and _is_word(self.p[self.i]):
            self.i += 1
        run = self.p[start:self.i]
        if not run:
            self.i += 1                      # 해석 대상이 아닌 기호는 건너뛴다
            return set()
        # 다음 글자가 수량자면 마지막 한 글자는 선택적일 수 있으므로 떼어낸다
        if self.i < self.n and self.p[self.i] in "?*{" and len(run) > 1:
            self.i -= 1
            run = run[:-1]
            # 떼어낸 글자에 수량자가 붙으므로 여기서 소비시킨다
            self._apply_quantifier({run.lower()} if _usable(run) else set())
        return {run.lower()} if _usable(run) else set()


def required_literals(pattern: str) -> Set[str]:
    """정규식이 매칭되려면 반드시 등장해야 하는 리터럴 후보 집합.

    빈 집합이면 '보장할 수 없음' 이라는 뜻이므로 호출자는 그 규칙을 항상 실행해야 한다.
    """
    try:
        p = _Parser(pattern)
        out = p.parse_alt()
        if p.failed or p.i < p.n:
            return set()
        return {s for s in out if _usable(s)}
    except Exception:                        # noqa: BLE001 - 어떤 이유로든 실패하면 안전 쪽으로
        return set()
