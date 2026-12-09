# -*- coding: utf-8 -*-
"""오프라인 소스 취약점 점검 엔진 (SAST).

정규식 한 줄 매칭에서 한 단계 나아가기 위해 네 가지를 더한다.

1. 주석/코드 분리   - 주석에 남은 옛 코드를 취약점으로 세지 않는다(최대 오탐 원인).
2. 파일 단위 억제   - 파일 어딘가에 안전장치가 있으면 그 규칙을 억제한다(예: XXE 방어 설정).
3. 근접 매칭       - 외부입력(source)과 위험함수(sink)가 몇 줄 안에 함께 있을 때만 확정한다.
4. 통합 프리필터   - 어떤 규칙에도 안 걸리는 줄을 한 번의 정규식으로 걸러낸다.

모두 표준 라이브러리만 사용하며 네트워크 호출이 없다.
"""
from __future__ import annotations

import re
import hashlib
import json
import os
import time
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import config, logger, taint
from .context import is_binary, split_lines
from .netguard import no_network
from .rules import Rule, RuleSet

ProgressFn = Callable[[int, int, str], None]


@dataclass
class ScanResult:
    findings: List[Dict] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    lines_scanned: int = 0
    suppressed: int = 0                 # 주석·파일억제·근접미달·규칙가족으로 걸러낸 건수
    flow_suppressed: int = 0            # v2.8 데이터 흐름 분석으로 걸러낸 건수(리터럴·상수 인자)
    vendor_skipped: List[str] = field(default_factory=list)   # v2.9 서드파티 라이브러리로 판단해 제외한 파일(경로 · 이유)
    test_findings: int = 0              # v2.9 테스트 코드 경로에서 나온 건수(신뢰도 '검토' · [테스트 코드] 표시)
    truncated: List[str] = field(default_factory=list)   # 파일당 상한에 걸린 (파일·규칙)
    fp_suppressed: int = 0              # v6.0 사람이 '오탐' 으로 확정한 목록(rules/fp/suppressions.json)에 걸려 뺀 건수
    workers: int = 1
    cache_hits: int = 0                 # v6.2 증분 캐시로 다시 점검하지 않고 재사용한 파일 수
    errors: List[str] = field(default_factory=list)
    duration_sec: float = 0.0
    cancelled: bool = False

    def counts(self) -> Dict[str, int]:
        out = {"높음": 0, "중간": 0, "낮음": 0, "정보": 0}
        for f in self.findings:
            out[f["severity"]] = out.get(f["severity"], 0) + 1
        return out


def detect_language(path: Path) -> Optional[str]:
    """확장자 또는 파일명으로 언어를 판별한다."""
    name = path.name.lower()
    if name in config.FILENAME_LANG:
        return config.FILENAME_LANG[name]
    return config.EXT_LANG.get(path.suffix.lower())


def collect_entries(target: Path, extra_excludes: Optional[set] = None) -> List[Tuple[Path, int]]:
    """점검 대상 파일과 크기를 모은다. os.scandir 의 DirEntry 는 디렉터리 목록에 실린 크기를 그대로 주므로
    (Windows 에서는 추가 시스템 호출 없이) 파일마다 stat 을 다시 부르지 않아도 된다 - 파일이 많을 때 큰 차이."""
    excludes = set(config.EXCLUDE_DIRS) | set(extra_excludes or ())
    out: List[Tuple[Path, int]] = []
    if target.is_file():
        if detect_language(target):
            try:
                out.append((target, target.stat().st_size))
            except OSError:
                out.append((target, 0))
        return out
    ext_lang, name_lang = config.EXT_LANG, config.FILENAME_LANG
    stack = [str(target)]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError as exc:
            logger.quiet("scanner.collect", exc)
            continue
        with it:
            subdirs = []
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False):
                        n = e.name
                        if n not in excludes and not (n.startswith(".") and n != ".github"):
                            subdirs.append(e.path)
                        continue
                    if not e.is_file(follow_symlinks=False):
                        continue
                    n = e.name.lower()
                    if n in name_lang or ext_lang.get(os.path.splitext(n)[1]):
                        out.append((Path(e.path), e.stat(follow_symlinks=False).st_size))
                except OSError as exc:
                    logger.quiet("scanner.collect", exc)
            stack.extend(sorted(subdirs, reverse=True))
    out.sort(key=lambda t: str(t[0]))                     # os.walk 와 같은 결정적 순서
    return out


def collect_files(target: Path, extra_excludes: Optional[set] = None) -> List[Path]:
    return [p for p, _ in collect_entries(target, extra_excludes)]


def _read_lines(path: Path) -> Optional[List[str]]:
    """텍스트로 읽는다. 바이너리면 None 을 돌려 점검에서 제외한다."""
    data = path.read_bytes()
    if is_binary(data):
        return None
    for enc in ("utf-8", "cp949", "euc-kr", "utf-16"):
        try:
            return data.decode(enc).splitlines()
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace").splitlines()


_IGNORE_FILE_RX = re.compile(r"sast-scan\s*:\s*ignore-file\s*(?:\((.*?)\))?", re.I)

# ---- v2.9 서드파티 라이브러리(벤더) 파일 판별 — 상용 도구처럼 점검 대상(우리 코드)에서 뺀다 -------------------------------
# 폴더 이름 · 파일 이름(버전 표기·.min.) · 머리 주석(/*! jQuery … , @license, Copyright 라이브러리 이름) · 압축 여부(평균 줄 길이)
_VENDOR_DIRS = {"vendor", "vendors", "third-party", "thirdparty", "third_party", "external", "externals", "ckeditor", "ckeditor4",
                "ckeditor5", "tinymce", "codemirror", "swagger-ui", "ace-builds", "fontawesome", "font-awesome", "jquery-ui",
                "jqueryui", "bootstrap", "highcharts", "chartjs", "chart.js", "d3", "lodash", "moment", "select2", "datatables",
                "smarteditor", "smarteditor2", "se2", "ueditor", "summernote", "fullcalendar", "jstree", "jqgrid",
                "kendo", "devextreme", "syncfusion", "prototype", "scriptaculous", "yui", "dojo", "extjs", "angularjs", "node_modules"}
_VENDOR_NAME_RX = re.compile(
    r"(?i)^(jquery|jquery-ui|jquery\.ui|bootstrap|angular|react|react-dom|vue|lodash|underscore|moment|d3|three|highcharts|"
    r"chart|codemirror|ckeditor|tinymce|ace|prototype|scriptaculous|mootools|dojo|ext-all|extjs|backbone|knockout|ember|"
    r"handlebars|mustache|swiper|select2|datatables|jquery\.dataTables|fullcalendar|jstree|jqgrid|jquery\.jqgrid|axios|"
    r"popper|tether|modernizr|html5shiv|respond|es5-shim|es6-shim|polyfill|core-js|zone|rxjs|socket\.io|sockjs|stomp|"
    r"crypto-js|sha256|md5|base64|json2|xlsx|pdf|pdfjs|pdf\.min|jspdf|html2canvas|echarts|plotly|leaflet|openlayers|"
    r"ol|cesium|mapbox|kakao|naver|daum|smarteditor|se2|wysihtml5|summernote|quill|froala|medium-editor|ueditor|"
    r"pace|nprogress|toastr|sweetalert|swal|bootbox|animate|font-?awesome|glyphicons|ionicons|jspreadsheet|handsontable)"
    r"([-._][\w.]*)?\.(js|css|ts)$|[-._]\d+\.\d+(\.\d+)?([-.]\w+)*\.(min\.)?(js|css)$|\.min\.(js|css)$|\.bundle\.js$|\.pack\.js$")
# 머리 주석: 알려진 라이브러리 이름이 있어야 한다(단순 Copyright·MIT 표기는 프로젝트 자체 파일에도 흔하므로 근거가 못 된다)
_VENDOR_HEAD_RX = re.compile(r"(?i)(jQuery JavaScript Library|jQuery UI|jQuery Foundation|Bootstrap v\d|Prototype JavaScript framework|"
                             r"CKEditor|CKSource|TinyMCE|Moxiecode|Ephox|CodeMirror|Underscore\.js|Lo-?dash|Backbone\.js|Moment\.js|"
                             r"AngularJS v|Vue\.js v|React v|Highcharts JS|Highcharts v|Sencha|Ext JS|The Dojo Foundation|YUI Library|"
                             r"Modernizr|html5shiv|Respond\.js|Handlebars v|Mustache\.js|Chart\.js v|D3\.js|d3 v\d|Three\.js|"
                             r"Swiper \d|Select2|DataTables|FullCalendar|jsTree|jqGrid|axios v|popper\.js|Tether|core-js|zone\.js|RxJS|"
                             r"Socket\.IO|SockJS|crypto-js|PDF\.js|jsPDF|html2canvas|ECharts|plotly\.js|Leaflet|OpenLayers|Cesium|"
                             r"SmartEditor|wysihtml5|Summernote|Quill|Froala|UEditor|NProgress|toastr|SweetAlert|bootbox|Animate\.css|"
                             r"Font Awesome|Glyphicons|Ionicons|Handsontable|Bootstrap Slider|nanoScroller|RequireJS|Polyglot\.js)")
_TEST_PATH_RX = re.compile(r"(?i)(^|[\\/])(test|tests|__tests__|spec|specs|testdata|test-data|test_data|fixtures|mock|mocks|e2e|cypress|"
                           r"src[\\/]test)([\\/]|$)|(_test\.py|test_[\w.]*\.py|Tests?\.java|IT\.java|\.spec\.[jt]sx?|\.test\.[jt]sx?|_spec\.rb)$")


_STR_LIT_RX = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")


def _unbalanced(text: str) -> bool:
    """문자열 리터럴을 뺀 텍스트에서 여는 괄호가 닫는 괄호보다 많은가."""
    if text.count("(") <= text.count(")") and ('"' not in text and "'" not in text):
        return False                                    # 따옴표가 없으면 그대로 셈 (빠른 길)
    t = _STR_LIT_RX.sub('""', text)
    return t.count("(") > t.count(")")


def vendor_reason(path: Path, lines: List[str]) -> str:
    """서드파티 라이브러리 파일이면 이유 문자열, 아니면 빈 문자열. 스크립트·스타일 계열(js/ts/css/html 안의 라이브러리)에만 적용."""
    ext = path.suffix.lower()
    if ext not in (".js", ".ts", ".css", ".jsx", ".tsx", ".mjs"):
        return ""
    parts = [x.lower() for x in path.parts[:-1]]
    for d in parts:
        if d in _VENDOR_DIRS or (d.startswith("jquery") or d.startswith("bootstrap") or d.startswith("ckeditor") or d.startswith("tinymce")):
            return f"라이브러리 폴더({d})"
    if _VENDOR_NAME_RX.search(path.name):
        return "라이브러리 파일 이름"
    head = "\n".join(lines[:8])
    if _VENDOR_HEAD_RX.search(head):
        return "라이브러리 머리말(라이브러리 이름·버전)"
    sample = [ln for ln in lines[:60] if ln.strip()]
    if len(sample) >= 3 and sum(len(ln) for ln in sample) / len(sample) > 300:
        return "압축(minified) 파일"
    return ""


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH_RX.search(rel))


_BRACE_LANGS = {"java", "jsp", "javascript", "typescript", "c", "cpp", "csharp", "kotlin", "go", "php", "scala"}
_CTRL_RX = re.compile(r"^\s*(if|for|while|switch|try|catch|finally|else|do|synchronized|return|new|throw|case|default)\b")
_HEADER_RX = re.compile(r"\)\s*(throws\s+[\w.,\s]+)?\s*(=>\s*)?\{?\s*$|^\s*(function\b|def\b|[A-Za-z_$][\w$]*\s*\([^)]*\)\s*=>)")
_PY_DEF_RX = re.compile(r"^(\s*)(async\s+)?def\s+\w+")


class MethodIndex:
    """걸린 줄을 감싸는 메소드(함수) 본문을 찾는다 (v2.7 메소드 범위 분석).
    중괄호 언어: 줄 단위 중괄호 깊이를 세어 '헤더( … ) {' 로 시작하는 블록의 시작~끝 줄을 기록한다(문자열 안의 중괄호는 무시하지 못하므로 근사).
    Python: 가까운 위쪽 def 와 그보다 깊은 들여쓰기 구간. 그 밖의 언어·찾지 못한 경우: 앞뒤 40줄 창."""

    def __init__(self, codes: List[str], language: str) -> None:
        self.codes = codes
        self.lang = language
        self.n = len(codes)
        self.blocks: List[Tuple[int, int]] = []          # (start0, end0) 메소드 후보 블록
        self._cache: Dict[int, Tuple[int, int]] = {}
        self._found: Dict[int, bool] = {}                # 메소드를 실제로 찾았는가(아니면 40줄 창)
        if language in _BRACE_LANGS:
            self._build_brace()

    def _build_brace(self) -> None:
        stack: List[Tuple[int, bool]] = []               # (시작 줄, 메소드 헤더인가)
        for i, ln in enumerate(self.codes):
            opens = ln.count("{")
            closes = ln.count("}")
            if opens:
                head, hstart = self._header_text(i)
                is_method = bool(_HEADER_RX.search(head)) and not _CTRL_RX.match(head) and "(" in head and "=" not in head.split("(")[0]
                for k in range(opens):
                    stack.append((hstart if (is_method and k == 0) else i, is_method and k == 0))
            for _ in range(closes):
                if stack:
                    st, is_m = stack.pop()
                    if is_m and i - st >= 1:
                        self.blocks.append((st, i))
        self.blocks.sort()

    def _header_text(self, i: int) -> Tuple[str, int]:
        """i 줄의 '{' 에 붙은 헤더 텍스트와 헤더 시작 줄. 매개변수가 여러 줄에 걸친 선언(v2.9)은 위로 최대 8줄까지
        괄호가 균형을 이룰 때까지 이어 붙인다. 헤더가 '{' 줄에 없으면(다음 줄 '{' 스타일) 바로 위 줄부터 본다."""
        ln = self.codes[i]
        stripped = _STR_LIT_RX.sub('""', ln)
        if "(" in stripped and stripped.count("(") >= stripped.count(")"):
            return ln, i
        j = i if ")" in stripped else i - 1
        while j >= 0 and not self.codes[j].strip():
            j -= 1
        if j < 0:
            return "", i
        acc = self.codes[j]
        start = j
        k = j - 1
        t = _STR_LIT_RX.sub('""', acc)
        while t.count(")") > t.count("(") and k >= 0 and j - k < 8:
            if self.codes[k].strip():
                acc = self.codes[k] + " " + acc
                t = _STR_LIT_RX.sub('""', acc)
                start = k
            k -= 1
        return acc.strip(), start

    def span(self, idx1: int) -> Tuple[int, int]:
        """idx1(1-based) 를 감싸는 메소드의 (start0, end0). 없으면 앞뒤 40줄."""
        if idx1 in self._cache:
            return self._cache[idx1]
        i = idx1 - 1
        best = None
        if self.lang in _BRACE_LANGS:
            for st, en in self.blocks:
                if st <= i <= en and (best is None or (en - st) < (best[1] - best[0])):
                    best = (st, en)
        elif self.lang == "python":
            j = i
            while j >= 0:
                m = _PY_DEF_RX.match(self.codes[j])
                if m:
                    ind = len(m.group(1))
                    k = i + 1
                    while k < self.n:
                        s = self.codes[k]
                        if s.strip() and (len(s) - len(s.lstrip())) <= ind:
                            break
                        k += 1
                    best = (j, k - 1)
                    break
                j -= 1
        self._found[idx1] = best is not None
        if best is None:
            best = (max(0, i - 40), min(self.n - 1, i + 40))
        self._cache[idx1] = best
        return best

    def found(self, idx1: int) -> bool:
        """idx1 을 감싸는 메소드(함수)를 실제로 찾았는지 (False 면 앞뒤 40줄 창)."""
        self.span(idx1)
        return self._found.get(idx1, False)

    def text(self, idx1: int) -> str:
        st, en = self.span(idx1)
        return "\n".join(self.codes[st:en + 1])


def line_literal_map(applicable: List[Rule], plan) -> Optional[Dict[int, Tuple[str, ...]]]:
    """v7.0: 규칙 인덱스 → 그 규칙의 프리필터 리터럴 목록(역표).
    후보 줄은 리터럴마다 한 번만 기록하고(규칙 수만큼 반복하지 않음) 규칙별 후보 줄은 필요할 때 합친다 — 핫패스 절감."""
    if plan is None:
        return None
    _litre, lit2idx, _always = plan
    out: Dict[int, List[str]] = {}
    for lit, idxs in lit2idx.items():
        for ri in idxs:
            out.setdefault(ri, []).append(lit)
    return {ri: tuple(lits) for ri, lits in out.items()}


def scan_file(path: Path, base: Path, applicable: List[Rule], language: str,
              result: ScanResult, plan, pos_of: Optional[Dict[int, int]] = None,
              always: Optional[set] = None, lit2line: Optional[Dict[str, set]] = None) -> List[Dict]:
    """한 파일을 점검한다. 주석 분리·파일억제·근접판정을 적용한다.
    pos_of(규칙 객체 id → applicable 내 위치)·always(리터럴 없는 규칙 위치)는 파일마다 같으므로
    호출자가 캐시해 넘길 수 있다(없으면 여기서 만든다)."""
    if pos_of is None:
        pos_of = {id(r): i for i, r in enumerate(applicable)}
    if always is None:
        always = set(plan[2]) if plan is not None else set(pos_of.values())
    if lit2line is None:
        lit2line = line_literal_map(applicable, plan)
    lines = _read_lines(path)
    if lines is None:
        result.files_skipped += 1
        return []

    try:
        rel = str(path.relative_to(base))
    except ValueError:
        rel = path.name

    # --- v2.9 서드파티 라이브러리(jQuery·CKEditor·압축 파일 …)는 우리 코드가 아니므로 제외하고 목록에 남긴다 ---
    vreason = vendor_reason(path, lines)
    if vreason:
        result.files_skipped += 1
        result.vendor_skipped.append(f"{rel} · {vreason}")
        return []
    is_test = is_test_path(rel)

    # --- 파일이 스스로 점검 제외를 선언한 경우(예: 취약 예시를 데이터로 담은 지식베이스) ---
    # 숨기지 않고 '정보' 1건으로 남겨 누가 봐도 알 수 있게 한다.
    for ln in lines[:5]:
        m = _IGNORE_FILE_RX.search(ln)
        if m:
            result.files_scanned += 1
            result.lines_scanned += len(lines)
            return [{
                "rule_id": "SYS-IGNORE", "rule_name": "점검 제외 선언 파일",
                "category": "C8", "category_name": "설정 및 배포보안",
                "severity": "정보", "confidence": "확정", "cwe": "", "owasp": "",
                "guidelines": "", "language": language,
                "file_path": str(path), "rel_path": rel, "line_no": lines.index(ln) + 1,
                "snippet": ln.strip()[:300],
                "description": "이 파일은 첫 줄에서 점검 제외를 선언했습니다(사유: " + (m.group(1) or "미기재").strip() + "). "
                               "취약 코드 예시를 데이터로 담은 파일 등에만 써야 하며, 실제 소스에 있으면 반드시 사유를 확인하십시오.",
                "remediation": "제외 사유가 타당한지 확인하고, 아니면 선언을 지우고 다시 점검하십시오.",
            }]

    active = list(applicable)
    split = split_lines(lines, language)
    result.lines_scanned += len(lines)
    n_lines = len(split)

    # 줄별 검사 대상 텍스트. 초장문 라인은 검사 대상에서 제외한다(빈 문자열로 두어 줄 번호는 유지).
    maxc = config.MAX_LINE_CHARS
    if max(map(len, lines), default=0) <= maxc:          # 보통의 경우: 내포로 한 번에 (v2.9 속도)
        codes = [c.strip() for c, _ in split]
        cmts = [m.strip() for _, m in split]
        raws = lines
        codes_full = [c.rstrip() for c, _ in split]      # 들여쓰기를 살린 코드 줄(메소드 경계·데이터 흐름 분석용)
    else:
        codes, cmts, raws, codes_full = [], [], [], []
        for idx, (code, comment) in enumerate(split):
            raw = lines[idx]
            if len(raw) > maxc:
                codes.append(""); cmts.append(""); raws.append(""); codes_full.append("")
                continue
            codes.append(code.strip()); cmts.append(comment.strip()); raws.append(raw); codes_full.append(code.rstrip())

    findings: List[Dict] = []
    per_rule: Dict[str, int] = {}
    seen: set = set()
    texts: Dict[str, Tuple[str, List[int]]] = {}       # scope → (파일 전체 텍스트, 줄 시작 오프셋)

    def scope_lines(scope: str) -> List[str]:
        return cmts if scope == "comment" else (raws if scope == "any" else codes)

    def whole(scope: str) -> Tuple[str, List[int]]:
        t = texts.get(scope)
        if t is None:
            arr = scope_lines(scope)
            starts: List[int] = []
            off = 0
            for ln in arr:
                starts.append(off)
                off += len(ln) + 1
            t = ("\n".join(arr), starts)
            texts[scope] = t
        return t

    _midx: List[Optional[MethodIndex]] = [None]

    def _method_index() -> MethodIndex:
        if _midx[0] is None:
            _midx[0] = MethodIndex(codes_full, language)
        return _midx[0]

    _logical_cache: Dict[int, str] = {}
    _fconst: List[Optional[set]] = [None]

    def _file_consts() -> set:
        """v7.0 파일 수준 상수(클래스 final 필드 · 모듈 상수 · const) — 데이터 흐름 분석에 리터럴로 넘긴다."""
        if _fconst[0] is None:
            _fconst[0] = taint.file_constants(codes_full, language)
        return _fconst[0]

    def _logical(i0: int) -> str:
        """i0(0-based) 줄의 괄호가 닫히지 않았으면 닫힐 때까지(최대 8줄) 이어 붙인 '논리 줄'.
        v2.8: 여러 줄에 걸친 호출(executeQuery(\n "…" + id)) 도 한 줄 규칙으로 잡기 위한 것(데이터 흐름 규칙 전용).
        v2.9: 문자열 안의 괄호는 세지 않는다."""
        t = _logical_cache.get(i0)
        if t is None:
            t = codes[i0]
            k = i0 + 1
            while _unbalanced(t) and k < min(n_lines, i0 + 8):
                t += " " + codes[k]
                k += 1
            _logical_cache[i0] = t
        return t

    def _window(idx: int, win: int, direction: str) -> str:
        """idx(1-based) 줄을 포함해 direction 쪽으로 win 줄까지의 코드 영역 텍스트."""
        if direction == "after":
            lo, hi = idx - 1, min(n_lines, idx + win)
        elif direction == "before":
            lo, hi = max(0, idx - 1 - win), idx
        else:
            lo, hi = max(0, idx - 1 - win), min(n_lines, idx + win)
        return "\n".join(c for c, _ in split[lo:hi])

    def emit(rule: Rule, idx: int, target: str) -> bool:
        """줄 idx(1-based) 에서 규칙이 걸렸을 때 부가 조건을 검사하고 결과를 기록한다."""
        flow_note = ""
        try:
            if rule.not_regex is not None and rule.not_regex.search(target):
                return False
            if rule.nearby_regex is not None:           # 근접 매칭: 창 안에 짝 패턴이 있어야 확정
                if not rule.nearby_regex.search(_window(idx, rule.nearby_window, rule.nearby_dir)):
                    result.suppressed += 1
                    return False
            if rule.not_nearby_regex is not None:       # 창 안에 해제 패턴(예: break)이 있으면 제외
                if rule.not_nearby_regex.search(_window(idx, rule.not_nearby_window, rule.not_nearby_dir)):
                    result.suppressed += 1
                    return False
            confidence = rule.confidence
            if rule.require_method_regex is not None or rule.not_method_regex is not None or rule.confirm_method_regex is not None:
                mtext = _method_index().text(idx)      # v2.7 메소드 범위 분석: 걸린 줄을 감싸는 메소드 본문
                if rule.require_method_regex is not None and not rule.require_method_regex.search(mtext):
                    result.suppressed += 1
                    return False
                if rule.not_method_regex is not None and rule.not_method_regex.search(mtext):
                    result.suppressed += 1
                    return False
                if rule.confirm_method_regex is not None and rule.confirm_method_regex.search(mtext):
                    confidence = "확정"
            if rule.taint:                                # v2.8 경량 데이터 흐름 분석 (taint-lite)
                mi = _method_index()
                full = codes_full[idx - 1]
                mm = rule.regex.search(full)
                fr = taint.analyze(codes_full, mi.span(idx), mi.found(idx), idx - 1, mm.start() if mm else 0,
                                   language, taint.sources_regex(language, rule.taint_sources or None), rule.taint_arg, rule.taint_receiver,
                                   _file_consts())
                if fr.state in (taint.LITERAL, taint.CLEAN) or (fr.state in (taint.UNKNOWN, taint.PARAM, taint.NOCONTEXT) and rule.taint == "require"):
                    result.suppressed += 1
                    result.flow_suppressed += 1
                    return False
                if fr.state == taint.TAINTED and fr.weak:      # v3.1 운영자 입력(명령행·환경변수·파일)은 검토
                    confidence = "검토"
                    flow_note = "[데이터 흐름] 운영자 입력이 이 줄까지 흘러옴(외부 사용자 입력 아님 → 검토): " + fr.reason
                elif fr.state == taint.TAINTED:
                    confidence = "확정"
                    flow_note = "[데이터 흐름] 외부 입력이 이 줄까지 흘러옴: " + fr.reason
                elif fr.state in (taint.UNKNOWN, taint.PARAM):
                    confidence = "검토"
                    flow_note = "[데이터 흐름] " + fr.reason + " → 호출 경로를 확인하십시오"
        except Exception as exc:                        # noqa: BLE001
            logger.error("scanner.scan_file", f"규칙 {rule.id} 적용 오류 ({rel}:{idx})", exc)
            return False
        key = (rule.id, rel, idx)
        if key in seen:
            return False
        seen.add(key)
        per_rule[rule.id] = per_rule.get(rule.id, 0) + 1
        if per_rule[rule.id] == config.MAX_PER_RULE_PER_FILE:
            result.truncated.append(f"{rel} · {rule.id}")
        snippet = raws[idx - 1].strip()
        if len(snippet) > 300:
            snippet = snippet[:300] + " …"
        severity = rule.severity
        if is_test:                                     # v2.9 테스트 코드: 위험도는 그대로(타 도구도 테스트 코드를 보고한다) · 신뢰도 '검토' + 표시
            confidence = "검토"
            flow_note = (flow_note + "\n" if flow_note else "") + "[테스트 코드] 테스트 경로의 파일입니다 — 배포 대상이 아니면 참고로만 보십시오"
            result.test_findings += 1
        findings.append({
            "rule_id": rule.id, "rule_name": rule.name,
            "category": rule.category, "category_name": rule.category_name,
            "severity": severity, "confidence": confidence,
            "cwe": rule.cwe, "owasp": rule.owasp,
            "guidelines": ", ".join(rule.guidelines), "language": language,
            "file_path": str(path), "rel_path": rel, "line_no": idx,
            "snippet": snippet, "description": rule.description + ("\n" + flow_note if flow_note else ""),
            "remediation": rule.remediation,
        })
        return True

    # ---- (A) 파일 전체 텍스트 탐색 (v2.1): 규칙마다 C 속도의 search 몇 번으로 후보 줄을 찾고,
    #      후보 줄에는 기존과 똑같은 줄 단위 정규식으로 확정한다 → 결과는 줄 단위 전수 검사와 동일.
    #      부정 전방/후방탐색(다음 줄을 볼 수 있음) 등이 있는 규칙은 (B) 줄 단위 검사로 처리한다.
    # 파일 단위 리터럴 프리필터: 필수 리터럴이 파일 어디에도 없는 규칙은 아예 보지 않는다 (C 속도 1~2회 탐색).
    # 주석을 걷어낸 코드는 주석 앞뒤가 붙어 새 리터럴이 생길 수 있으므로 원문·코드 두 텍스트를 모두 본다.
    lit_lines: Dict[str, set] = {}                     # 리터럴 → 나온 줄(0-based) 집합 (규칙별 후보 줄은 필요할 때 합친다)
    if plan is not None:
        litre, lit2idx, _always = plan
        cand = set(always)
        for scope in ("any", "code"):
            text_s, starts_s = whole(scope)
            if scope == "code" and len(text_s) == len(texts["any"][0]):
                break                                   # 주석이 없어 코드 텍스트가 원문과 같으면 생략
            low = text_s.lower()
            find = low.find
            for lit in lit2idx:                         # v7.0: 리터럴마다 C 속도 str.find — 대체 정규식(|)보다 2~3배 빠르고 겹침 문제가 없다
                p = find(lit)
                if p < 0:
                    continue
                ls = lit_lines.get(lit)
                if ls is None:
                    ls = lit_lines[lit] = set()
                while p >= 0:
                    ls.add(bisect_right(starts_s, p) - 1)
                    p = find(lit, p + 1)
        for lit in lit_lines:
            cand |= lit2idx[lit]
        active = [r for r in active if pos_of[id(r)] in cand]
        if not active:
            return findings

    # --- 파일 단위 억제/전제: 후보 규칙에 대해서만 파일 전체를 본다 (안전장치가 있으면 억제, 전제가 없으면 생략) ---
    if any(r.suppress_regex is not None or r.require_regex is not None for r in active):
        whole_raw = "\n".join(lines)
        kept: List[Rule] = []
        for r in active:
            if r.suppress_regex is not None and r.suppress_regex.search(whole_raw):
                result.suppressed += 1
                continue
            if r.require_regex is not None and not r.require_regex.search(whole_raw):
                continue
            kept.append(r)
        active = kept
        if not active:
            return findings

    # 리터럴이 있는 규칙은 리터럴이 나온 줄만 줄 단위로(가장 싸다), 리터럴이 없는 규칙만 전체 텍스트 탐색.
    line_rules: List[Rule] = []
    for rule in active:
        if rule.regex_m is None or (plan is not None and pos_of[id(rule)] not in always):
            line_rules.append(rule)
            continue
        text, starts = whole(rule.scope)
        arr = scope_lines(rule.scope)
        pos = 0
        rx_m = rule.regex_m
        rx = rule.regex
        cap = config.MAX_PER_RULE_PER_FILE
        while True:
            m = rx_m.search(text, pos)
            if m is None:
                break
            li = bisect_right(starts, m.start()) - 1          # 0-based 줄 번호
            target = arr[li]
            if target and rx.search(target):
                emit(rule, li + 1, target)
                if per_rule.get(rule.id, 0) >= cap:
                    break
            elif target and rule.taint and rule.scope == "code" and "(" in target and _unbalanced(target):
                lg = _logical(li)
                if lg != target and rx.search(lg):
                    emit(rule, li + 1, lg)
                    if per_rule.get(rule.id, 0) >= cap:
                        break
            pos = starts[li] + len(target) + 1               # 다음 줄 머리부터 계속
            if pos > len(text):
                break

    # ---- (B) 줄 단위 검사 (전체 텍스트 탐색이 정확하지 않은 규칙만) ----
    #      프리필터가 있으면 리터럴이 나온 줄만, 없으면(리터럴 없는 규칙) 모든 줄을 본다.
    for rule in line_rules:
        if plan is not None:
            ri = pos_of[id(rule)]
            if ri in always:
                lines_iter = range(n_lines)
            else:
                cl: set = set()
                for lit in (lit2line.get(ri, ()) if lit2line is not None else ()):
                    ls = lit_lines.get(lit)
                    if ls:
                        cl |= ls
                lines_iter = sorted(cl)
        else:
            lines_iter = range(n_lines)
        cap = config.MAX_PER_RULE_PER_FILE
        for i0 in lines_iter:
            if per_rule.get(rule.id, 0) >= cap:
                break
            target = cmts[i0] if rule.scope == "comment" else (raws[i0] if rule.scope == "any" else codes[i0])
            if not target:
                continue
            try:
                if not rule.regex.search(target):
                    if rule.taint and rule.scope == "code" and "(" in target and _unbalanced(target):
                        lg = _logical(i0)
                        if lg != target and rule.regex.search(lg):
                            target = lg
                        else:
                            continue
                    else:
                        continue
            except Exception as exc:                    # noqa: BLE001
                logger.error("scanner.scan_file", f"규칙 {rule.id} 적용 오류 ({rel}:{i0 + 1})", exc)
                continue
            emit(rule, i0 + 1, target)
    return findings


def _scan_one(path: Path, base: Path, ruleset: RuleSet, cache: Dict, result: ScanResult,
              on_error: Optional[Callable[[str], None]], size: Optional[int] = None) -> List[Dict]:
    """파일 하나를 점검한다. 직렬·병렬 경로가 공유하는 단위 작업. size 를 알면 stat 을 생략한다."""
    try:
        if (path.stat().st_size if size is None else size) > config.MAX_FILE_BYTES:
            result.files_skipped += 1
            return []
        language = detect_language(path) or "config"
        key = f"{language}|{path.name.lower()}"
        entry = cache.get(key)
        if entry is None:
            applicable = ruleset.by_language(language, path.name)
            plan = ruleset.prefilter_for(applicable)
            pos_of = {id(r): i for i, r in enumerate(applicable)}
            always = set(plan[2]) if plan is not None else set(pos_of.values())
            entry = (applicable, plan, pos_of, always, line_literal_map(applicable, plan))
            cache[key] = entry
        applicable, plan, pos_of, always, lit2line = entry
        if not applicable:
            result.files_skipped += 1
            return []
        found = scan_file(path, base, applicable, language, result, plan, pos_of, always, lit2line)
        result.files_scanned += 1
        return found
    except PermissionError as exc:
        result.files_skipped += 1
        msg = f"권한 부족으로 건너뜀: {path}"
        result.errors.append(msg)
        logger.error("scanner.scan", msg, exc)
        if on_error:
            on_error(msg)
    except Exception as exc:                        # noqa: BLE001
        result.files_skipped += 1
        msg = f"파일 점검 실패: {path} ({exc})"
        result.errors.append(msg)
        logger.error("scanner.scan", msg, exc)
        if on_error:
            on_error(msg)
    return []


# ----------------------------------------------------------------------- 병렬 워커
_W_RS: Optional[RuleSet] = None


def _worker_init(rules_dir: str, rule_ids=None) -> None:
    """워커 프로세스마다 지표를 한 번만 적재한다(정규식 컴파일 비용 분산).
    rule_ids 가 있으면 같은 부분 집합(프로필)을 적용해 직렬 경로와 정합성을 맞춘다."""
    global _W_RS
    from .rules import load_rules
    rs = load_rules(Path(rules_dir))
    _W_RS = rs.subset(rule_ids) if rule_ids is not None else rs


def _worker_chunk(args) -> Dict:
    base_str, paths = args
    rs = _W_RS
    res = ScanResult()
    cache: Dict = {}
    out: List[Dict] = []
    base = Path(base_str)
    per_file: Dict[str, List[int]] = {}
    with no_network():                       # 워커 프로세스 안에서도 외부 접근 차단
        for p, size in paths:
            l0, s0 = res.lines_scanned, res.files_skipped
            out.extend(_scan_one(Path(p), base, rs, cache, res, None, size))
            per_file[p] = [res.lines_scanned - l0, 1 if res.files_skipped > s0 else 0]
    return {"findings": out, "files_scanned": res.files_scanned, "per_file": per_file,
            "files_skipped": res.files_skipped, "lines_scanned": res.lines_scanned,
            "suppressed": res.suppressed, "flow_suppressed": res.flow_suppressed, "vendor_skipped": res.vendor_skipped,
            "test_findings": res.test_findings, "truncated": res.truncated, "errors": res.errors}


def _scan_parallel(files: List[Tuple[Path, int]], base: Path, ruleset: RuleSet, result: ScanResult,
                   workers: int, progress, should_cancel, on_error) -> None:
    from concurrent.futures import ProcessPoolExecutor, as_completed
    total = len(files)
    chunk = max(config.PARALLEL_CHUNK_MIN, total // (workers * 4) or 1)
    chunks = [[(str(p), sz) for p, sz in files[i:i + chunk]] for i in range(0, total, chunk)]
    done_files = 0
    with ProcessPoolExecutor(max_workers=workers, initializer=_worker_init,
                             initargs=(ruleset.rules_dir or str(config.RULES_DIR), tuple(ruleset.rule_ids))) as ex:
        futures = {ex.submit(_worker_chunk, (str(base), c)): c for c in chunks}
        for fut in as_completed(futures):
            if should_cancel and should_cancel():
                result.cancelled = True
                logger.warn("scanner.scan", "사용자가 점검을 중지했습니다(병렬).")
                ex.shutdown(wait=False, cancel_futures=True)
                break
            part = fut.result()
            result.findings.extend(part["findings"])
            _CACHE_PER_FILE.update(part.get("per_file", {}))
            result.files_scanned += part["files_scanned"]
            result.files_skipped += part["files_skipped"]
            result.lines_scanned += part["lines_scanned"]
            result.suppressed += part["suppressed"]
            result.flow_suppressed += part.get("flow_suppressed", 0)
            result.vendor_skipped += part.get("vendor_skipped", [])
            result.test_findings += part.get("test_findings", 0)
            result.truncated.extend(part["truncated"])
            result.errors.extend(part["errors"])
            if on_error:
                for m in part["errors"]:
                    on_error(m)
            done_files += len(futures[fut])
            if progress:
                try:
                    progress(done_files, total, futures[fut][-1][0])
                except Exception as _ignored:                   # noqa: BLE001
                    logger.quiet("scanner", _ignored)
    # 병렬로 처리하면 순서가 섞이므로 보고서 순서를 고정한다
    result.findings.sort(key=lambda f: (f["rel_path"], f["line_no"], f["rule_id"]))


# ----------------------------------------------------------------------- 증분 캐시 (v6.2 · 점검 속도)
_CACHE_PER_FILE: Dict[str, List[int]] = {}      # 병렬 워커가 돌려준 파일별 [줄 수, 건너뜀]
CACHE_SUBDIR = "scan_cache"


def cache_enabled() -> bool:
    return os.environ.get("SCANNER_NO_CACHE", "") != "1"


def _cache_sig(ruleset: RuleSet) -> str:
    """캐시 유효성 서명 — 지표 버전 · 적용 규칙 id 집합 · 엔진 버전. 하나라도 바뀌면 전부 다시 점검."""
    ids = ",".join(sorted(ruleset.rule_ids))
    return hashlib.sha256(f"{config.APP_VERSION}|{ruleset.meta.get('ruleset_version', '')}|{ruleset.meta.get('ruleset_updated', '')}|{ids}".encode("utf-8")).hexdigest()[:24]


def _file_digest(path: Path) -> str:
    """파일 내용 해시(blake2b) — 수정 시각이 아니라 내용으로 '바뀌지 않음' 을 판단한다(같은 밀리초 안에 다시 쓴 파일도 정확)."""
    try:
        hsh = hashlib.blake2b(digest_size=16)
        with open(path, "rb") as fp:
            for chunk in iter(lambda: fp.read(1024 * 256), b""):
                hsh.update(chunk)
        return hsh.hexdigest()
    except OSError:
        return ""


def _cache_path(target: Path) -> Path:
    d = Path(config.DATA_DIR) / CACHE_SUBDIR
    d.mkdir(parents=True, exist_ok=True)
    return d / (hashlib.sha256(str(target.resolve()).lower().encode("utf-8")).hexdigest()[:24] + ".json")


def _cache_load(target: Path, sig: str) -> Dict[str, Dict]:
    try:
        p = _cache_path(target)
        if not p.is_file():
            return {}
        raw = json.loads(p.read_text(encoding="utf-8"))
        if raw.get("sig") != sig:
            return {}
        return raw.get("files", {})
    except Exception as exc:                        # noqa: BLE001
        logger.quiet("scanner.cache.load", exc)
        return {}


def _cache_save(target: Path, sig: str, files: Dict[str, Dict]) -> None:
    try:
        p = _cache_path(target)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"sig": sig, "target": str(target), "saved": time.strftime("%Y-%m-%d %H:%M:%S"), "files": files}, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)
    except Exception as exc:                        # noqa: BLE001
        logger.quiet("scanner.cache.save", exc)


def clear_cache() -> int:
    d = Path(config.DATA_DIR) / CACHE_SUBDIR
    n = 0
    for p in d.glob("*.json") if d.is_dir() else []:
        try:
            p.unlink()
            n += 1
        except Exception as exc:                    # noqa: BLE001
            logger.quiet("scanner.cache.clear", exc)
    return n


def scan(target: Path, ruleset: RuleSet,
         progress: Optional[ProgressFn] = None,
         should_cancel: Optional[Callable[[], bool]] = None,
         on_error: Optional[Callable[[str], None]] = None,
         workers: Optional[int] = None) -> ScanResult:
    """대상 폴더(또는 파일)를 점검한다. 로컬 SAST 전용 - 점검 중 네트워크 접근은 차단된다.

    파일이 충분히 많으면 프로세스 병렬로 처리하고, 병렬화에 실패하면 조용히 직렬로 돌린다.
    결과는 어느 경로든 동일하다(같은 단위 작업 _scan_one 을 공유).
    """
    with no_network():
        result = _scan_impl(target, ruleset, progress, should_cancel, on_error, workers)
        try:                                                # v6.0: 오탐 확정 목록 적용(사람이 확인한 것만)
            from . import suppress
            result.findings, result.fp_suppressed = suppress.apply(result.findings, Path(ruleset.rules_dir) if ruleset.rules_dir else None)
        except Exception as exc:                            # noqa: BLE001
            logger.error("scanner.suppress", "오탐 확정 목록 적용 실패(무시)", exc)
        return result


def _scan_impl(target: Path, ruleset: RuleSet, progress, should_cancel, on_error, workers) -> ScanResult:
    started = time.time()
    result = ScanResult()
    target = Path(target)

    if not target.exists():
        msg = f"점검 대상 경로가 존재하지 않습니다: {target}"
        result.errors.append(msg)
        logger.error("scanner.scan", msg)
        if on_error:
            on_error(msg)
        result.duration_sec = time.time() - started
        return result

    try:
        files = collect_entries(target)
    except Exception as exc:                        # noqa: BLE001
        msg = f"파일 목록 수집 실패: {exc}"
        result.errors.append(msg)
        logger.error("scanner.scan", msg, exc)
        if on_error:
            on_error(msg)
        result.duration_sec = time.time() - started
        return result

    base = target if target.is_dir() else target.parent
    workers = config.DEFAULT_WORKERS if workers is None else max(1, int(workers))

    # 증분 캐시 : 같은 대상 · 같은 지표 · 바뀌지 않은 파일(mtime · 크기 동일)은 지난 결과를 그대로 쓴다 — 결과는 완전히 같고 속도만 빨라진다
    use_cache = cache_enabled()
    sig = _cache_sig(ruleset) if use_cache else ""
    old_cache = _cache_load(target, sig) if use_cache else {}
    new_cache: Dict[str, Dict] = {}
    todo: List[Tuple[Path, int]] = []
    reused = 0
    digests: Dict[str, str] = {}
    for path, size in files:
        key = str(path)
        ent = old_cache.get(key)
        h = _file_digest(path) if (use_cache and ent is not None) else ""
        digests[key] = h
        if ent and h and ent.get("h") == h and ent.get("s") == size:
            for f in ent.get("f", []):
                result.findings.append(dict(f))
            result.lines_scanned += int(ent.get("l", 0))
            if ent.get("k"):
                result.files_skipped += 1
            else:
                result.files_scanned += 1
            new_cache[key] = ent
            reused += 1
        else:
            todo.append((path, size))
    result.cache_hits = reused
    total = len(todo)
    _CACHE_PER_FILE.clear()
    per_file_serial: Dict[str, List[int]] = {}

    ran_parallel = False
    if workers > 1 and total >= config.PARALLEL_MIN_FILES and ruleset.rules_dir:
        try:
            _scan_parallel(todo, base, ruleset, result, workers, progress, should_cancel, on_error)
            result.workers = workers
            ran_parallel = True
        except Exception as exc:                    # noqa: BLE001
            logger.warn("scanner.scan", f"병렬 점검 실패, 직렬로 전환: {exc}")
            result = ScanResult()
            result.cache_hits = 0
            new_cache = {}
            todo = list(files)
            total = len(todo)

    if not ran_parallel:
        cache: Dict = {}
        for i, (path, size) in enumerate(todo, start=1):
            if should_cancel and should_cancel():
                result.cancelled = True
                logger.warn("scanner.scan", "사용자가 점검을 중지했습니다.")
                break
            if progress:
                try:
                    progress(i, total, str(path))
                except Exception as _ignored:                   # noqa: BLE001
                    logger.quiet("scanner", _ignored)
            l0, s0 = result.lines_scanned, result.files_skipped
            result.findings.extend(_scan_one(path, base, ruleset, cache, result, on_error, size))
            per_file_serial[str(path)] = [result.lines_scanned - l0, 1 if result.files_skipped > s0 else 0]
        result.workers = 1

    if use_cache and not result.cancelled:
        stats = _CACHE_PER_FILE if ran_parallel else per_file_serial
        by_file: Dict[str, List[Dict]] = {}
        for f in result.findings:
            by_file.setdefault(f["file_path"], []).append(f)
        for path, size in todo:
            key = str(path)
            h = digests.get(key) or _file_digest(path)
            if not h:
                continue
            st = stats.get(key, [0, 0])
            new_cache[key] = {"h": h, "s": size, "l": int(st[0]), "k": int(st[1]), "f": by_file.get(key, [])}
        _cache_save(target, sig, new_cache)
        if reused:
            logger.info("scanner.cache", f"증분 캐시 적용: 파일 {reused}개 재사용 · {total}개 새로 점검")
    if ran_parallel or reused:
        result.findings.sort(key=lambda f: (f["rel_path"], f["line_no"], f["rule_id"]))
    result.duration_sec = time.time() - started
    return result
