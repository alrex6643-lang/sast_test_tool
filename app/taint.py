# -*- coding: utf-8 -*-
"""경량 데이터 흐름 분석 (v2.8, taint-lite).

상용 SAST 가 오탐을 줄이는 핵심은 '싱크(위험한 호출)에 들어가는 값이 정말 외부 입력에서 왔는가' 를
따지는 데이터 흐름 분석이다. 이 모듈은 인터넷·외부 도구 없이 순수 파이썬으로, 걸린 줄을 감싸는
메소드 안에서만(절차 내, intra-procedural) 다음을 판정한다.

  TAINTED   싱크 인자에 외부 입력(요청 파라미터·헤더·본문·환경변수·표준입력·파일 읽기 …)이 직접 들어가거나,
            그 값을 받은 변수가 대입·결합·append 를 거쳐 들어간다. → 신뢰도 '확정'
  PARAM     값이 이 메소드의 매개변수에서 왔는데, 메소드가 요청 진입점(@GetMapping·@app.route·HttpServletRequest 등)이
            아니어서 호출자를 봐야 안다. → '검토' (require 규칙은 억제 — 유틸리티 함수 오탐 방지)
  CLEAN     싱크 인자의 변수가 모두 메소드 안에서 리터럴·상수로만 만들어졌다(외부 입력 없음). → 억제(오탐)
  LITERAL   싱크 인자에 변수가 아예 없다(상수 문자열만). → 억제(오탐)
  UNKNOWN   변수가 있으나 이 메소드 안에서 출처를 알 수 없다(필드·다른 메소드 결과). → 신뢰도 '검토'
  NOCONTEXT 메소드 경계를 찾지 못했고(예시 조각·스크립트 최상위) 앞뒤 창의 대입으로도 출처를 알 수 없다. → 규칙 기본 신뢰도 유지

규칙의 taint 값이 "confirm" 이면 UNKNOWN 을 '검토'로 낮추고, "require" 면 UNKNOWN 도 억제한다
(넓은 싱크 패턴을 외부 입력이 닿을 때만 보고 — 상용 도구의 데이터 흐름 체커 방식).

요청 진입점(컨트롤러·라우트·서블릿) 메소드의 매개변수는 외부 입력으로 본다(TAINTED). 그 밖의 메소드 매개변수는 PARAM.
정화 함수(인코딩·검증·형 변환)를 거쳐 대입된 변수는 오염되지 않은 것으로 본다.
분석은 줄 단위 정규식으로만 하며 실행·네트워크가 전혀 없다.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Pattern, Set, Tuple

TAINTED, PARAM, CLEAN, LITERAL, UNKNOWN, NOCONTEXT = "TAINTED", "PARAM", "CLEAN", "LITERAL", "UNKNOWN", "NOCONTEXT"

# 언어별 외부 입력(소스) — 값이 프로그램 밖에서 들어오는 API
_SOURCES: Dict[str, str] = {
    "java": r"(getParameter(Map|Values|Names)?|getHeader(s|Names)?|getQueryString|getRequestURI|getRequestURL|getPathInfo|"
            r"getCookies|getInputStream|getReader|getPart(s)?|getRemote\w+|getServletPath|getPathTranslated|"
            r"@RequestParam|@PathVariable|@RequestBody|@RequestHeader|@CookieValue|@ModelAttribute|@MatrixVariable|"
            r"readLine|nextLine|System\.in|System\.getenv|System\.getProperty|args\s*\[|\.getenv|Scanner|BufferedReader|"
            r"exchange\.getRequest\w*|multipart|getOriginalFilename|getSubmittedFileName|"
            r"readValue|fromJson|parseObject|JsonParser|unmarshal|"
            r"receive|consume|onMessage|payload|@Payload|Socket)\b",
    "python": r"(request\.(args|form|values|json|data|files|headers|cookies|get_json|query_params|POST|GET|body|META|path)|"
              r"\binput\s*\(|sys\.argv|argv\b|os\.environ|environ\.get|getenv|\.read\(|\.readline|\.readlines|"
              r"json\.load|yaml\.load|pickle\.load|urlopen|recv\(|socket\.|self\.request|params\.get|kwargs\b|"
              r"flask\.request|bottle\.request|cgi\.FieldStorage|form\[|getlist|Query\(|Body\(|Header\(|Form\(|"
              r"event\[|event\.get|parse_args|click\.|typer\.)",
    "javascript": r"(req\.(body|query|params|headers|cookies|url|path|files|param)|request\.|ctx\.(request|query|params|body)|"
                  r"process\.(argv|env)|location\.(search|hash|href|pathname)|document\.(URL|cookie|referrer|location)|"
                  r"window\.name|postMessage|\.on\(\s*['\"](message|data)|readFileSync|readFile|fs\.read|"
                  r"prompt\(|URLSearchParams|searchParams|formData|event\.(data|target)|e\.target\.value|"
                  r"\.value\b|innerText|textContent|JSON\.parse|socket\.on|ws\.on|body-parser|formidable|multer)",
}
# 약한 입력원(운영자·환경 입력): 명령행 인자 · 환경변수 · 표준입력 · 파일 내용 · 설정값 — 외부 사용자 입력이 아니므로
# 여기서만 온 값은 '확정'이 아니라 '검토'(운영자 입력) 로 보고한다 (v3.1)
_WEAK_SOURCES = re.compile(r"(args\s*\[|System\.getenv|System\.getProperty|readLine|nextLine|System\.in\b|Scanner|BufferedReader|"
                           r"sys\.argv|\bargv\b|os\.environ|environ\.get|getenv|\.read\(|\.readline|\.readlines|\binput\s*\(|"
                           r"json\.load|yaml\.load|parse_args|click\.|typer\.|process\.(argv|env)|readFileSync|readFile|fs\.read|JSON\.parse)")
_SOURCES["jsp"] = _SOURCES["java"]
_SOURCES["kotlin"] = _SOURCES["java"]
_SOURCES["typescript"] = _SOURCES["javascript"]

# 정화(sanitizer) — 이 함수를 거쳐 대입된 값은 오염되지 않은 것으로 본다
_SANITIZERS = (r"(?i)(encode|escape|sanitiz|whitelist|allowlist|validate|isValid|matches\(|Pattern\.|xss\w*\s*\(|clearxss|cleanxss|removexss|antisamy|blacklist|black_list|filePathBlack|pathfilter|safe_?path|safepath|"
               r"parseInt|parseLong|parseDouble|parseFloat|Integer\.valueOf|Long\.valueOf|\bint\(|\bfloat\(|\bbool\(|"
               r"isNumeric|isAlpha|isDigit|isdigit|isalnum|normalize|getCanonicalPath|toRealPath|"
               r"ESAPI|HtmlUtils|Encode\.|StringEscapeUtils|Jsoup\.clean|DOMPurify|xss\(|"
               r"quote_plus|quote\(|shlex\.quote|shlex\.split|html\.escape|markupsafe|bleach|secure_filename|"
               r"replaceAll\(\s*\"\[|replace\(\s*/\[|\.strip\(\)\s*\.isdigit|Objects\.requireNonNull|"
               r"Enum\.valueOf|\.valueOf\(|UUID\.fromString|Path\.of\([^)]*\)\.normalize|checkNotNull)")

_KEYWORDS = {
    # 언어 키워드·리터럴
    "new", "return", "throw", "throws", "if", "else", "elif", "for", "while", "do", "switch", "case", "try", "catch",
    "finally", "except", "true", "false", "null", "None", "True", "False", "this", "super", "self", "cls", "not", "and",
    "or", "in", "is", "lambda", "await", "async", "yield", "def", "class", "import", "from", "as", "with", "pass",
    "var", "let", "const", "function", "typeof", "instanceof", "void", "static", "final", "public", "private",
    "protected", "abstract", "native", "synchronized", "transient", "volatile", "extends", "implements", "package",
    "f", "b", "r", "u", "rb", "fr", "rf", "byte", "char", "short", "int", "long", "float", "double", "boolean",
    "str", "bool", "bytes", "list", "dict", "tuple", "set",
    # 흔한 형(type) 이름 · 정적 API 소유자(값을 담는 변수가 아님)
    "String", "Integer", "Long", "Object", "List", "Map", "Set", "Boolean", "Double", "Float", "Character",
    "StringBuilder", "StringBuffer", "Arrays", "Collections", "Math", "System", "Runtime", "ProcessBuilder",
    "File", "Files", "Paths", "Path", "URL", "URI", "Class", "Objects", "Optional", "Stream", "Pattern", "Matcher",
    "os", "sys", "re", "json", "subprocess", "shlex", "pickle", "yaml", "console", "document", "window", "Math",
    "JSON", "Object", "Array", "Number", "Promise", "Buffer", "fs", "child_process",
}
_CONST_RX = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")                 # MAX_SIZE 같은 상수 이름
_IDENT_RX = re.compile(r"(?<![\w.$@])([A-Za-z_$][\w$]*)(?![\w$])(?!\s*\()(?!\s*=[^=])")   # 앞에 . 없고 뒤에 ( 나 =(키워드 인자) 없는 식별자
_IDENT_ANY_RX = re.compile(r"(?<![\w$@])([A-Za-z_$][\w$]*)")
_STR_RX = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")
_FSTR_EXPR_RX = re.compile(r"\{([^{}]+)\}")
_ASSIGN_RX = re.compile(
    r"^\s*(?:(?:final|var|let|const|val|static|private|public|protected|volatile|transient)\s+)*"
    r"(?:[A-Za-z_][\w<>\[\],.?]*(?:\s*<[^>]*>)?\s+)?"           # 타입(선택)
    r"([A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*)"          # 이름(들)
    r"\s*(?:\[[^\]]*\])?\s*(?::\s*[\w\[\].]+\s*)?"              # 배열 첨자 · 파이썬/TS 형 주석
    r"(?:[+\-*/%|&^]?=|:=)(?!=)\s*(.*)$")
_APPEND_RX = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*\.\s*(append|add|put|insert|write|format|extend|push|set|concat|addAll|putAll)\s*\((.*)$")
_FOREACH_RX = re.compile(r"\bfor\s*\(\s*(?:final\s+)?[\w<>\[\],.?]+\s+([A-Za-z_$][\w$]*)\s*:\s*(.+?)\)|\bfor\s+([A-Za-z_][\w, ]*)\s+in\s+(.+?):|\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+(?:of|in)\s+(.+?)\)")
_PARAM_SPLIT_RX = re.compile(r",(?![^<(\[]*[>)\]])")
_MAIN_ENTRY_RX = re.compile(r"main\s*\(\s*String|def\s+main\b|process\.argv|sys\.argv")
_ENTRY_RX = re.compile(r"@\w+\.(route|get|post|put|delete|patch|api_route|websocket|message_handler)\b|"
                       r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|MessageMapping|"
                       r"KafkaListener|RabbitListener|JmsListener|SqsListener|EventListener|WebSocketMapping|"
                       r"api_view|csrf_exempt|login_required|require_http_methods|app\.|router\.|bp\.)|"
                       r"\b(HttpServletRequest|ServletRequest|HttpRequest|WebRequest|ServerHttpRequest|HttpExchange|"
                       r"\breq\b|\brequest\b|\bctx\b|\bevent\b|\bmessage\b|\bmsg\b|\bpayload\b|def\s+(do_GET|do_POST|handle|on_message|lambda_handler|main)\b|"
                       r"process\.argv|sys\.argv|main\s*\(\s*String)")


@dataclass
class FlowResult:
    state: str
    reason: str = ""
    via: str = ""                                      # 오염 변수 이름
    source_line: int = 0                               # 1-based, 오염이 시작된 줄(0 = 싱크 줄 자체)
    found: bool = True                                 # 메소드 경계를 찾았는가
    weak: bool = False                                 # (v3.1) 운영자 입력(명령행·환경변수·파일)에서만 온 값 — 확정 대신 검토

    @property
    def tainted(self) -> bool:
        return self.state == TAINTED


@lru_cache(maxsize=256)
def sources_regex(language: str, extra: Optional[str] = None) -> Optional[Pattern]:
    base = _SOURCES.get(language)
    if not base and not extra:
        return None
    pat = "|".join(p for p in (base, extra) if p)
    try:
        return re.compile(pat)
    except re.error:
        return re.compile(base) if base else None


_SANITIZER_RX = re.compile(_SANITIZERS)


def _strip_strings(s: str) -> Tuple[str, str]:
    """문자열 리터럴을 걷어낸 텍스트와, f-string·템플릿 리터럴 안의 식(변수)을 돌려준다."""
    inner: List[str] = []
    for m in _STR_RX.finditer(s):
        lit = m.group(0)
        pre = s[max(0, m.start() - 1):m.start()]
        if lit.startswith("`") or pre.lower() in ("f",) or (m.start() >= 2 and s[m.start() - 2:m.start()].lower() in ("rf", "fr")):
            inner.extend(x.strip() for x in _FSTR_EXPR_RX.findall(lit))
        elif "${" in lit:                                    # 템플릿·EL 표기 ${x}
            inner.extend(x.strip() for x in re.findall(r"\$\{([^{}]+)\}", lit))
    return _STR_RX.sub('""', s), " ".join(inner)


_CALL_RX = re.compile(r"(?<![\w.$@])([A-Za-z_$][\w$]*)\s*\(")

# v7.0 컴파일 타임 상수식 — 값이 코드에 고정되어 외부 입력이 들어갈 수 없는 식. 식별자 추출 전에 걷어낸다.
#   Java : Foo.class.getName()/getSimpleName() · Status.ACTIVE.name()/toString() (대문자 열거 상수) · String.valueOf(3) ·
#          Integer.toString(10) · System.lineSeparator() · File.separator(Char) · Locale.KOREA
#   Python : str(3) · len("…") · __name__ · os.sep · os.linesep · os.path.sep
#   JS/TS : path.sep · os.EOL · Number(3) · String(3)
_CONST_EXPR_RX = re.compile(
    r"\b[A-Za-z_$][\w$]*\.class\.get(Simple|Canonical)?Name\(\)|"
    r"\b[A-Z][\w$]*\.[A-Z][A-Z0-9_]+\.(name|toString|ordinal)\(\)|"
    r"\b(String|Integer|Long|Double|Boolean)\.(valueOf|toString|parseInt|parseLong)\(\s*(\d+|\"[^\"]*\"|true|false)\s*\)|"
    r"\bSystem\.lineSeparator\(\)|\bFile\.(separator|separatorChar|pathSeparator)\b|\bLocale\.[A-Z_]+\b|"
    r"\b(str|int|float|len|Number|String)\(\s*(\d+|\"[^\"]*\"|'[^']*')\s*\)|\b__name__\b|\bos\.(sep|linesep|EOL|pathsep)\b|\bos\.path\.sep\b|\bpath\.sep\b")

# v7.0 파일 수준 상수 선언 — 메소드 밖(클래스 필드·모듈 최상위)에서 리터럴로만 초기화된 이름.
#   Java/Kotlin: (static) final String tableName = "users";  val prefix = "…"   Python: table_name = "users" (들여쓰기 없음)
#   JS/TS: const tableName = "users";  (대입 우변이 문자열·숫자·불리언·null 또는 그 결합일 때만)
_FILE_CONST_RX = re.compile(
    r"^(?:\s*(?:private|public|protected|internal)?\s*(?:static\s+)?final\s+[\w<>\[\],.?]+\s+([A-Za-z_$][\w$]*)\s*=|"
    r"\s*(?:private|public|protected)?\s*(?:static\s+)?(?:const\s+)?val\s+([A-Za-z_$][\w$]*)\s*(?::\s*\w+)?\s*=|"
    r"([A-Za-z_][\w]*)\s*(?::\s*\w+)?\s*=(?!=)|"
    r"\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\]|]+)?\s*=)\s*(.+?)\s*;?\s*$")
_LITERAL_ONLY_RX = re.compile(r"^(?:\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[^`$]*`|-?\d+(?:\.\d+)?[LlFfDd]?|true|false|null|None|True|False)\s*(?:\+|\.)?)+$")


def file_constants(codes: List[str], language: str) -> Set[str]:
    """파일 수준(클래스 필드·모듈 최상위)에서 리터럴로만 초기화된 상수 이름 집합(v7.0).
    메소드 본문 안의 지역 변수는 제외한다(Java 는 final 필드만, Python 은 들여쓰기 없는 줄만, JS 는 const 만).
    한 파일 안에서 같은 이름이 다시 대입되면(상수가 아님) 제외한다."""
    consts: Dict[str, bool] = {}
    reassigned: Set[str] = set()
    for ln in codes:
        if not ln or len(ln) > 400 or "=" not in ln:
            continue
        m = _FILE_CONST_RX.match(ln)
        if not m:
            continue
        name = m.group(1) or m.group(2) or m.group(3) or m.group(4)
        rhs = m.group(5)
        if not name:
            continue
        if m.group(3) is not None:                       # 들여쓰기 없는 일반 대입: 파이썬 모듈 상수만 인정
            if language != "python" or ln[:1].isspace() or name.startswith("__"):
                continue
        elif m.group(1) is not None and language not in ("java", "jsp", "kotlin"):
            continue
        elif m.group(2) is not None and language != "kotlin":
            continue
        elif m.group(4) is not None and language not in ("javascript", "typescript"):
            continue
        if name in consts:
            reassigned.add(name)
            continue
        consts[name] = bool(_LITERAL_ONLY_RX.match(rhs.rstrip(";").strip()))
    return {n for n, ok in consts.items() if ok and n not in reassigned}


def _idents(s: str) -> List[str]:
    """식 안의 변수 이름(멤버 접근은 뿌리 변수, this./self. 필드는 필드 이름) 과 출처를 알 수 없는 호출 이름."""
    code, inner = _strip_strings(s)
    text = _CONST_EXPR_RX.sub('""', code + " " + inner)             # v7.0 컴파일 타임 상수식은 리터럴로 본다
    text = re.sub(r"\b(this|self)\s*\.\s*", "", text)
    out: List[str] = []
    for m in _IDENT_RX.finditer(text):
        w = m.group(1)
        if w in _KEYWORDS or w.isdigit():
            continue
        out.append(w)
    for m in _CALL_RX.finditer(text):
        w = m.group(1)
        if w in _KEYWORDS:
            continue
        pre = text[:m.start()].rstrip()
        if pre.endswith("new"):
            continue                                       # new Foo(...) 는 형 이름
        out.append(w + "()")                               # 호출 결과 = 출처 불명
    return out


def _sink_args(line: str, sink_start: int) -> str:
    """싱크 호출의 인자 텍스트: 싱크 위치 뒤의 최상위 괄호 묶음을 모두 모은다
    (Runtime.getRuntime().exec(cmd) → '' + 'cmd'). 대입형 싱크(innerHTML = …)는 오른쪽 식. 괄호가 없으면 줄 끝까지."""
    j = line.find("(", sink_start)
    eq = re.search(r"(?<![=!<>])=(?!=)", line[sink_start:])
    if eq is not None and (j < 0 or sink_start + eq.start() < j):
        return line[sink_start + eq.end():]
    if j < 0:
        return line[sink_start:]
    groups: List[str] = []
    depth, k, gstart = 0, j, j
    while k < len(line):
        c = line[k]
        if c == "(":
            if depth == 0:
                gstart = k
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                groups.append(line[gstart + 1:k])
        k += 1
    if depth > 0:                                            # 닫히지 않은 괄호(여러 줄 호출)
        groups.append(line[gstart + 1:])
    return ", ".join(groups)


def _params(header: str, language: str) -> List[str]:
    j = header.find("(")
    if j < 0:
        return []
    depth, k = 0, j
    end = len(header)
    for k in range(j, len(header)):
        if header[k] == "(":
            depth += 1
        elif header[k] == ")":
            depth -= 1
            if depth == 0:
                end = k
                break
    inside = header[j + 1:end]
    names: List[str] = []
    for piece in _PARAM_SPLIT_RX.split(inside):
        piece = piece.strip()
        if not piece:
            continue
        piece = re.sub(r"@\w+(\([^)]*\))?", " ", piece)        # 애노테이션 제거
        piece = piece.split("=")[0]
        if language == "python":
            nm = piece.split(":")[0].strip().lstrip("*")
            if nm in ("self", "cls") or not re.match(r"^[A-Za-z_]\w*$", nm):
                continue
            names.append(nm)
        elif language in ("javascript", "typescript"):
            for m in _IDENT_ANY_RX.finditer(piece.split(":")[0]):
                if m.group(1) not in _KEYWORDS:
                    names.append(m.group(1))
        else:
            toks = re.findall(r"[A-Za-z_$][\w$]*", piece.replace("...", " "))
            if toks:
                names.append(toks[-1])
    return names


def _nth_arg(args: str, n: int) -> str:
    depth, cur, out = 0, [], []
    for c in args:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur)); cur = []
        else:
            cur.append(c)
    out.append("".join(cur))
    return out[n] if n < len(out) else ""


def _header_end(codes: List[str], st: int) -> int:
    """메소드 헤더가 끝나는 줄(포함). 매개변수 괄호가 닫히고 본문 시작('{' 또는 파이썬의 ':')이 나온 줄까지, 최대 8줄."""
    k = st
    acc = ""
    while k < min(len(codes), st + 8):
        acc += " " + codes[k]
        t = _STR_RX.sub('""', acc)
        if "{" in t or t.rstrip().endswith(":") or (t.count("(") <= t.count(")") and k > st):
            return k
        k += 1
    return st


def _header(codes: List[str], st: int) -> str:
    """메소드 시작 줄부터 헤더가 끝나는 줄까지 이어 붙인 헤더(여러 줄 매개변수 선언 지원)."""
    return " ".join(codes[st:_header_end(codes, st) + 1])


_RECV_RX = re.compile(r"([A-Za-z_$][\w$]*)\s*$")


def _weak_only(text: str, sources_rx: Pattern) -> bool:
    """text 안의 입력원이 전부 약한 입력원(명령행·환경변수·파일)인가."""
    # 강한 입력원이 하나라도 있으면(약한 것을 지운 뒤에도 소스가 남으면) 약한 것만이 아니다
    return bool(_WEAK_SOURCES.search(text)) and not sources_rx.search(_WEAK_SOURCES.sub(" ", text))


def analyze(codes: List[str], span: Tuple[int, int], found_method: bool, sink_idx0: int,
            sink_start: int, language: str, sources_rx: Optional[Pattern], arg_no: int = -1,
            receiver: bool = False, file_consts: Optional[Set[str]] = None) -> FlowResult:
    """codes: 코드(주석 제거) 줄 목록, span: 메소드 (start0, end0), sink_idx0: 싱크 줄(0-based),
    sink_start: 싱크 줄 안에서 규칙이 걸린 위치(인자 추출용). file_consts: 파일 수준 상수 이름(v7.0 · file_constants())."""
    if sources_rx is None:
        return FlowResult(NOCONTEXT, "이 언어는 데이터 흐름 분석 대상이 아님")
    line = codes[sink_idx0]
    k = sink_idx0 + 1
    while line.count("(", sink_start) > line.count(")", sink_start) and k < min(len(codes), sink_idx0 + 8):
        line += " " + codes[k].strip()                        # 여러 줄에 걸친 호출은 닫힐 때까지 이어 붙인다
        k += 1
    args = _sink_args(line, sink_start)
    if arg_no >= 0:
        args = _nth_arg(args, arg_no)                        # 예: SQL 은 첫 인자(질의문)만 — 바인딩 값은 안전
    if receiver:                                             # 싱크 호출의 수신 객체(file.transferTo → file)도 흐름 대상
        rm = _RECV_RX.search(line[:sink_start])
        if rm and rm.group(1) not in _KEYWORDS:
            args = rm.group(1) + ", " + args
    sink_sanitized = bool(_SANITIZER_RX.search(args))        # 싱크 자리에서 정화 함수로 감싼 값
    if sources_rx.search(args):
        if sink_sanitized:
            return FlowResult(CLEAN, "싱크 인자의 외부 입력이 정화 함수(인코딩·검증)로 감싸여 있음", "", sink_idx0 + 1, found_method)
        if _weak_only(args, sources_rx):
            return FlowResult(TAINTED, "싱크 인자에 운영자 입력(명령행 인자·환경변수·파일 내용)이 직접 쓰임", "", sink_idx0 + 1, found_method, weak=True)
        return FlowResult(TAINTED, "싱크 인자에 외부 입력 함수가 직접 쓰임", "", sink_idx0 + 1, found_method)
    ids = [w for w in _idents(args) if not _CONST_RX.match(w)]
    if not ids:
        return FlowResult(LITERAL, "인자에 변수 없음(리터럴·상수만)", found=found_method)

    st, en = span
    tainted: Dict[str, Tuple[int, str]] = {}                   # 이름 → (줄, 사유)
    weak: Set[str] = set()                                     # 운영자 입력(약한 입력원)에서만 온 변수
    clean: Set[str] = set()                                    # 정화 함수를 거친 값
    literal: Set[str] = set(file_consts or ())                 # 리터럴·상수로만 만든 값 (v7.0: 파일 수준 상수로 시작)
    params: Set[str] = set()
    if found_method:
        header = _header(codes, st)
        # 애노테이션·데코레이터 줄만 본다 (v6.0: 바로 위 함수의 마지막 줄(예: return ctx)이 진입점 판정에 섞이던 오탐 제거)
        above = "\n".join(l for l in codes[max(0, st - 3):st] if l.strip().startswith("@"))
        entry = bool(_ENTRY_RX.search(header) or _ENTRY_RX.search(above) or sources_rx.search(header))
        # v5.0: main(String[] args)·def main 처럼 명령행에서만 들어오는 진입점의 매개변수는 '운영자 입력'(약한 입력원)
        main_only = entry and bool(_MAIN_ENTRY_RX.search(header + " " + above)) and \
            not _ENTRY_RX.search(_MAIN_ENTRY_RX.sub(" ", header + " " + above)) and not sources_rx.search(_MAIN_ENTRY_RX.sub(" ", header))
        for p in _params(header, language):
            if entry:
                tainted[p] = (st + 1, "요청 진입점 메소드의 매개변수(외부 입력)" if not main_only else "명령행 진입점(main)의 매개변수(운영자 입력)")
                if main_only:
                    weak.add(p)
            else:
                params.add(p)
        body = list(range(_header_end(codes, st) + 1, min(en, len(codes) - 1) + 1))   # 헤더 줄은 본문이 아니다
    else:                                                      # 메소드 경계 없음: 앞뒤 창 안의 대입만 본다
        body = list(range(st, min(en, len(codes) - 1) + 1))
    # 싱크 줄 앞까지만 보되, 반복문 안에서 뒤에서 대입된 값이 앞 줄에 쓰일 수 있어 두 번 돈다
    for _pass in range(2):
        changed = False
        for i in body:
            if i == sink_idx0:
                continue
            ln = codes[i]
            if not ln:
                continue
            m = _ASSIGN_RX.match(ln)
            lhs_names: List[str] = []
            rhs = ""
            if m and "==" not in ln.split("=")[0]:
                lhs_names = [x.strip() for x in m.group(1).split(",")]
                rhs = m.group(2)
            else:
                fm = _FOREACH_RX.search(ln)
                if fm:
                    if fm.group(1):
                        lhs_names, rhs = [fm.group(1)], fm.group(2)
                    elif fm.group(3):
                        lhs_names, rhs = [x.strip() for x in fm.group(3).split(",")], fm.group(4)
                    else:
                        lhs_names, rhs = [fm.group(5)], fm.group(6)
                else:
                    am = _APPEND_RX.match(ln)
                    if am:
                        lhs_names, rhs = [am.group(1)], am.group(3)
                        if am.group(1) in literal:
                            literal.discard(am.group(1))
            if not lhs_names:
                continue
            rhs_ids = _idents(rhs)
            src_hit = bool(sources_rx.search(rhs))
            taint_from = [w for w in rhs_ids if w in tainted]
            param_from = [w for w in rhs_ids if w in params]
            sanitized = bool(_SANITIZER_RX.search(rhs))
            for nm in lhs_names:
                if not re.match(r"^[A-Za-z_$][\w$]*$", nm):
                    continue
                if (src_hit or taint_from) and not sanitized:
                    is_weak = (not src_hit or _weak_only(rhs, sources_rx)) and all(w in weak for w in taint_from) and (src_hit or bool(taint_from))
                    if nm not in tainted:
                        why = ("운영자 입력(명령행·환경변수·파일)" if is_weak and src_hit else "외부 입력 함수") if src_hit else f"오염 변수 {taint_from[0]}"
                        tainted[nm] = (i + 1, why)
                        changed = True
                    if is_weak:
                        weak.add(nm)
                    else:
                        weak.discard(nm)
                    clean.discard(nm); literal.discard(nm); params.discard(nm)
                elif sanitized and (src_hit or taint_from or param_from):
                    clean.add(nm)
                elif param_from and nm not in tainted:
                    if nm not in params:
                        params.add(nm)
                        changed = True
                    literal.discard(nm)
                elif not rhs_ids or all(_CONST_RX.match(w) or w in literal or w in clean for w in rhs_ids):
                    if nm not in tainted and nm not in params:
                        literal.add(nm)
        if not changed:
            break

    hit = [w for w in ids if w in tainted]
    if hit:
        ln_no, why = tainted[hit[0]]
        if sink_sanitized:
            return FlowResult(CLEAN, f"변수 {hit[0]}({ln_no}줄 {why}) 가 싱크 자리에서 정화 함수로 감싸여 있음", hit[0], ln_no, found_method)
        strong = [w for w in hit if w not in weak]
        if strong:
            ln_no, why = tainted[strong[0]]
            return FlowResult(TAINTED, f"변수 {strong[0]} ← {ln_no}줄 {why}", strong[0], ln_no, found_method)
        return FlowResult(TAINTED, f"변수 {hit[0]} ← {ln_no}줄 {why} (운영자 입력 — 외부 사용자 입력 아님)", hit[0], ln_no, found_method, weak=True)
    p_hit = [w for w in ids if w in params]
    if p_hit:
        return FlowResult(PARAM, f"변수 {p_hit[0]} 는 메소드 매개변수에서 옴 — 요청 진입점이 아니라 호출자를 확인해야 함", p_hit[0], st + 1, True)
    if all(w in literal or w in clean for w in ids):
        how = "정화 함수를 거친 값" if any(w in clean for w in ids) else "리터럴·상수로만 만든 값"
        return FlowResult(CLEAN, f"인자 변수({', '.join(ids[:3])}) 는 {how}", found=found_method)
    unknown = [w for w in ids if w not in literal and w not in clean]
    if not found_method:
        return FlowResult(NOCONTEXT, f"메소드 경계가 없고 변수 {unknown[0]} 의 출처를 알 수 없음", unknown[0], 0, False)
    return FlowResult(UNKNOWN, f"변수 {unknown[0]} 의 출처가 이 메소드 안에 없음(필드·다른 메소드 결과)", unknown[0], 0, True)
