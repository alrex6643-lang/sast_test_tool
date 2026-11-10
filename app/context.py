# -*- coding: utf-8 -*-
"""소스 라인을 코드 영역과 주석 영역으로 분리한다 (SAST 전처리).

정규식 한 줄 매칭의 가장 큰 오탐 원인은 주석에 남아 있는 옛 코드다.
문자열 리터럴 안의 `//`(예: "http://...")를 주석 시작으로 오인하지 않도록
따옴표 상태를 함께 추적한다. 순수 표준 라이브러리만 사용한다.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

# 언어별 주석 문법. block 은 (시작, 끝) 쌍.
COMMENT_SPEC: Dict[str, Dict[str, list]] = {
    "java":       {"line": ["//"], "block": [("/*", "*/")], "quote": "\"'", "raw": []},
    "jsp":        {"line": ["//"], "block": [("<%--", "--%>"), ("/*", "*/"), ("<!--", "-->")],
                   "quote": "\"'", "raw": []},
    # <!-- --> 는 Vue 템플릿과 브라우저 JS(HTML-like comment) 모두에서 주석이다
    "javascript": {"line": ["//"], "block": [("/*", "*/"), ("<!--", "-->")], "quote": "\"'`", "raw": []},
    "typescript": {"line": ["//"], "block": [("/*", "*/"), ("<!--", "-->")], "quote": "\"'`", "raw": []},
    "python":     {"line": ["#"], "block": [], "quote": "\"'", "raw": ['"""', "'''"]},
    "sql":        {"line": ["--"], "block": [("/*", "*/")], "quote": "\"'", "raw": []},
    "xml":        {"line": [], "block": [("<!--", "-->")], "quote": "\"'", "raw": []},
    "html":       {"line": [], "block": [("<!--", "-->")], "quote": "\"'", "raw": []},
    # 설정파일의 #/; 는 줄 머리에서만 주석이다. 값 중간의 # (예: password=abc#123) 은 값의 일부다.
    "config":     {"line": ["#", ";"], "block": [], "quote": "", "raw": [], "line_start_only": True},
}

_DEFAULT = {"line": ["#", "//"], "block": [("/*", "*/")], "quote": "\"'", "raw": []}


def spec_for(language: str) -> Dict[str, list]:
    return COMMENT_SPEC.get(language, _DEFAULT)


_TOKEN_RX: Dict[str, "re.Pattern"] = {}


def _token_rx(language: str) -> "re.Pattern":
    """언어별 토큰(삼중따옴표·문자열·줄주석·블록주석 시작) 정규식. 문자 단위 루프 대신 C 속도로 찾는다.

    대안 순서(raw → str → line → blk)는 기존 문자 단위 판정의 우선순위와 같다.
    문자열은 한 줄 안에서만 유효하며(원본 판정과 동일) 닫히지 않으면 줄 끝까지를 문자열로 본다.
    """
    rx = _TOKEN_RX.get(language)
    if rx is not None:
        return rx
    spec = spec_for(language)
    alts = []
    if spec["raw"]:
        alts.append("(?P<raw>" + "|".join(re.escape(r) for r in spec["raw"]) + ")")
    if spec["quote"]:
        alts.append("(?P<str>" + "|".join(
            f"{q}(?:\\\\.|[^{q}\\\\]|\\\\$)*(?:{q}|$)" for q in spec["quote"]) + ")")
    if spec["line"]:
        alts.append("(?P<line>" + "|".join(re.escape(m) for m in spec["line"]) + ")")
    if spec["block"]:
        alts.append("(?P<blk>" + "|".join(re.escape(b[0]) for b in spec["block"]) + ")")
    rx = re.compile("|".join(alts) if alts else r"(?!x)x")
    _TOKEN_RX[language] = rx
    return rx


def split_lines(lines: List[str], language: str) -> List[Tuple[str, str]]:
    """각 라인을 (코드부분, 주석부분) 으로 나눈다.

    블록 주석은 라인을 넘어 이어지므로 파일 단위로 상태를 유지한다.
    (v2.1) 문자 단위 루프를 토큰 정규식으로 바꿔 5배 이상 빨라졌다. 결과는 이전 구현과 완전히 같다
    (자체검증의 주석분리 골든 + 벤치 코퍼스 전수 비교로 확인).
    """
    spec = spec_for(language)
    line_marks: List[str] = spec["line"]
    blocks: Dict[str, str] = {b[0]: b[1] for b in spec["block"]}
    quotes: str = spec["quote"]
    raws: List[str] = spec["raw"]
    start_only: bool = bool(spec.get("line_start_only"))
    starters = tuple(m[0] for m in line_marks) + tuple(b[0] for b in blocks)
    # v2.9: 주석 시작 토큰(과 삼중따옴표)이 아예 없는 줄은 따옴표가 있어도 전부 코드다 — 토큰 분석을 건너뛴다
    # (문자열은 주석 시작을 가리기 위해서만 추적하므로 결과는 같다). SQL 데이터 파일처럼 따옴표가 많은 줄에서 3~4배 빠르다.
    starters_all = starters + tuple(raws)
    rx = _token_rx(language)

    out: List[Tuple[str, str]] = []
    block_end: str | None = None       # 블록 주석 진행 중이면 종료 토큰
    raw_end: str | None = None         # 파이썬 삼중따옴표 진행 중
    raw_is_doc = False                 # 그 삼중따옴표가 docstring 인가(=주석 취급)

    for line in lines:
        code_parts: List[str] = []
        cmt_parts: List[str] = []
        i, n = 0, len(line)

        if block_end is not None:                    # 이전 줄에서 이어진 블록 주석
            pos = line.find(block_end)
            if pos < 0:
                out.append(("", line))
                continue
            cmt_parts.append(line[:pos + len(block_end)])
            i = pos + len(block_end)
            block_end = None

        if raw_end is not None:                      # 이전 줄에서 이어진 삼중따옴표
            bucket = cmt_parts if raw_is_doc else code_parts
            pos = line.find(raw_end, i)
            if pos < 0:
                out.append(("", line) if raw_is_doc else (line, ""))
                continue
            bucket.append(line[i:pos + len(raw_end)])
            i = pos + len(raw_end)
            raw_end = None
            raw_is_doc = False

        if start_only:                               # 설정파일: 줄 머리 마커만 주석
            stripped = line.lstrip()
            if any(stripped.startswith(m) for m in line_marks):
                out.append(("", line))
            else:
                out.append((line, ""))
            continue

        rest = line[i:]
        if not any(s in rest for s in starters_all):
            out.append(("".join(code_parts) + rest, "".join(cmt_parts)))
            continue

        pos = i
        while pos < n:
            m = rx.search(line, pos)
            if m is None:
                code_parts.append(line[pos:])
                break
            if m.start() > pos:
                code_parts.append(line[pos:m.start()])
            kind = m.lastgroup
            if kind == "str":
                code_parts.append(m.group(0))
                pos = m.end()
                continue
            if kind == "raw":
                tok = m.group(0)
                is_doc = not "".join(code_parts).strip()
                bucket = cmt_parts if is_doc else code_parts
                end = line.find(tok, m.end())
                if end < 0:
                    bucket.append(line[m.start():])
                    raw_end, raw_is_doc = tok, is_doc
                    pos = n
                    break
                bucket.append(line[m.start():end + len(tok)])
                pos = end + len(tok)
                continue
            if kind == "line":
                cmt_parts.append(line[m.start():])
                pos = n
                break
            # 블록 주석 시작
            end_tok = blocks[m.group(0)]
            end = line.find(end_tok, m.end())
            if end < 0:
                cmt_parts.append(line[m.start():])
                block_end = end_tok
                pos = n
                break
            cmt_parts.append(line[m.start():end + len(end_tok)])
            pos = end + len(end_tok)

        out.append(("".join(code_parts), "".join(cmt_parts)))

    return out


def is_binary(data: bytes) -> bool:
    """NUL 바이트가 있으면 바이너리로 간주해 점검에서 제외한다."""
    return b"\x00" in data[:8192]
