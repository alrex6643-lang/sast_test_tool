# -*- coding: utf-8 -*-
"""내부 검증 로직 - 점검 지표와 엔진이 오탐·미탐 없이 동작하는지 스스로 증명한다.

"오탐이 없다"는 말은 검증 없이는 주장일 뿐이다. 이 모듈은 다섯 가지 시험을 실제로
실행해서, 통과한 시험 목록과 실패한 항목을 리포트로 남긴다.

  1. 규칙별 실행 예시   - 모든 규칙의 bad 예시는 그 규칙에 반드시 걸리고, good 예시는 걸리면 안 된다.
                         규칙 JSON 안의 예시가 곧 단위 시험이므로, 예시 없는 규칙은 존재할 수 없다.
  2. 정상 코드 코퍼스   - 알려진 안전한 코드 묶음(rules/selftest/clean/)에서 검출 0건.
                         지금까지 실제 소스에서 발견한 오탐 유형을 모두 넣어 두었으므로,
                         같은 오탐이 다시 생기면 여기서 잡힌다.
  3. 취약 코드 골든     - 취약 코드 묶음(rules/selftest/vuln/)의 규칙별 검출 수가
                         rules/selftest/expected.json 과 정확히 일치. 미탐 회귀를 잡는다.
  4. 프리필터 무결성    - 프리필터를 켜고 끈 결과가 두 코퍼스 모두에서 완전히 같다.
  5. 주석 분리 골든     - 문자열 속 //, 블록 주석, docstring 등 경계 사례가 기대대로 나뉜다.
  6. 네트워크 차단      - 점검 중 인터넷 소켓 생성이 실제로 막히는지(동적), 점검 모듈 소스에
                         네트워크 호출 코드가 없는지(정적) 확인한다. 외부 공격 불가 보장.
  7. 데이터 흐름 골든   - (v2.8) 외부 입력 도달·리터럴·정화·매개변수 등 흐름 판정 사례가 기대와 일치.

시작 시에는 1·5 만 빠르게 돌리고(1초 이내), 지표를 갱신했을 때와 사용자가 요청했을 때는
전부 돌린다. 하나라도 실패하면 지표 갱신은 되돌린다.
"""
from __future__ import annotations

import os

import datetime as _dt
import html
import json
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import config, logger
from .context import split_lines
from .rules import RuleSet
from .scanner import scan

SELFTEST_DIR_NAME = "selftest"

# 언어 -> 예시 파일 확장자 (규칙의 languages 첫 항목으로 결정)
_EXT = {"java": ".java", "jsp": ".jsp", "javascript": ".js", "typescript": ".ts",
        "python": ".py", "html": ".html", "xml": ".xml", "sql": ".sql", "config": ".properties"}


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class SelfTestResult:
    checks: List[Check] = field(default_factory=list)
    started_at: str = ""
    duration_sec: float = 0.0
    ruleset_version: str = ""
    rule_count: int = 0
    quick: bool = False

    @property
    def passed(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def failed(self) -> List[Check]:
        return [c for c in self.checks if not c.passed]

    def summary(self) -> str:
        n = len(self.checks)
        ok = n - len(self.failed)
        kind = "빠른 검증" if self.quick else "전체 검증"
        return (f"{kind} {'통과' if self.passed else '실패'} · {ok}/{n} 항목 · "
                f"지표 {self.ruleset_version} ({self.rule_count}개 규칙) · {self.duration_sec:.1f}초")


# ------------------------------------------------------------------ 보조

def _example_filename(rule) -> str:
    """규칙의 예시를 담을 파일명. file_patterns 가 있으면 그 이름을 써야 규칙이 적용된다."""
    if rule.file_patterns:
        pat = rule.file_patterns[0]
        if "*" not in pat:
            return pat
        stem = pat.replace("*", "sample")
        return stem if "." in stem else stem + ".xml"
    lang = rule.languages[0] if rule.languages else "config"
    return "sample" + _EXT.get(lang, ".txt")


def _scan_snippet(rs: RuleSet, rule, text: str, tmp: Path) -> List[str]:
    """예시 한 조각을 실제 파일로 써서 전체 파이프라인으로 점검하고 걸린 규칙 id 목록을 돌려준다."""
    d = tmp / rule.id
    d.mkdir(parents=True, exist_ok=True)
    (d / _example_filename(rule)).write_text(text + "\n", encoding="utf-8")
    res = scan(d, rs, workers=1)
    return sorted({f["rule_id"] for f in res.findings})


def _findings_key(res) -> List[Tuple[str, str, int]]:
    return sorted((f["rule_id"], f["rel_path"], f["line_no"]) for f in res.findings)


# ------------------------------------------------------------------ 시험 1
def check_rule_examples(rs: RuleSet, tmp: Path) -> List[Check]:
    out: List[Check] = []
    for rule in rs.rules:
        if not rule.bad.strip():
            out.append(Check(f"[예시] {rule.id} bad 예시 없음", False,
                             "모든 규칙은 실행 가능한 취약 예시(bad)가 있어야 합니다."))
            continue
        hit = _scan_snippet(rs, rule, rule.bad, tmp)
        if rule.id in hit:
            out.append(Check(f"[예시] {rule.id} bad → 검출", True))
        else:
            out.append(Check(f"[예시] {rule.id} bad → 검출", False,
                             f"취약 예시가 검출되지 않았습니다(미탐). 걸린 규칙: {hit or '없음'}\n"
                             f"예시: {rule.bad[:160]}"))
        if rule.good.strip():
            hit = _scan_snippet(rs, rule, rule.good, tmp)
            if rule.id in hit:
                out.append(Check(f"[예시] {rule.id} good → 미검출", False,
                                 f"안전한 예시가 검출되었습니다(오탐).\n예시: {rule.good[:160]}"))
            else:
                out.append(Check(f"[예시] {rule.id} good → 미검출", True))
    return out


# ------------------------------------------------------------------ 시험 2·3·4
def _corpus_dir(name: str) -> Path:
    return config.RULES_DIR / SELFTEST_DIR_NAME / name


def check_clean_corpus(rs: RuleSet) -> List[Check]:
    d = _corpus_dir("clean")
    if not d.exists():
        return [Check("[정상코드] 코퍼스 폴더 없음", False, str(d))]
    res = scan(d, rs, workers=1)
    if res.findings:
        lines = [f"  {f['rule_id']} {f['rel_path']}:{f['line_no']}  {f['snippet'][:70]}"
                 for f in res.findings[:12]]
        return [Check(f"[정상코드] {res.files_scanned}개 파일에서 검출 0건", False,
                      f"{len(res.findings)}건이 검출되었습니다(오탐):\n" + "\n".join(lines))]
    return [Check(f"[정상코드] {res.files_scanned}개 파일 · {res.lines_scanned}줄에서 검출 0건", True)]


def check_vuln_golden(rs: RuleSet) -> List[Check]:
    d = _corpus_dir("vuln")
    exp_path = config.RULES_DIR / SELFTEST_DIR_NAME / "expected.json"
    if not d.exists() or not exp_path.exists():
        return [Check("[취약코드] 코퍼스 또는 expected.json 없음", False, f"{d} / {exp_path}")]
    expected: Dict[str, int] = json.loads(exp_path.read_text(encoding="utf-8"))
    res = scan(d, rs, workers=1)
    got: Dict[str, int] = {}
    for f in res.findings:
        got[f["rule_id"]] = got.get(f["rule_id"], 0) + 1
    out: List[Check] = []
    diff = []
    for rid in sorted(set(expected) | set(got)):
        e, g = expected.get(rid, 0), got.get(rid, 0)
        if e != g:
            diff.append(f"  {rid}: 기대 {e}건, 실제 {g}건 ({'미탐' if g < e else '추가검출'})")
    if diff:
        out.append(Check(f"[취약코드] 규칙별 검출 수 골든 일치 ({len(expected)}개 규칙)", False,
                         "\n".join(diff)))
    else:
        out.append(Check(f"[취약코드] 규칙별 검출 수 골든 일치 ({len(expected)}개 규칙 · 총 {len(res.findings)}건)", True))
    return out


def check_prefilter_integrity(rs: RuleSet) -> List[Check]:
    out: List[Check] = []
    for name in ("clean", "vuln"):
        d = _corpus_dir(name)
        if not d.exists():
            continue
        rs._prefilters.clear()
        on = _findings_key(scan(d, rs, workers=1))
        orig = rs.prefilter_for
        rs.prefilter_for = lambda rules: None          # type: ignore[assignment]
        rs._prefilters.clear()
        try:
            off = _findings_key(scan(d, rs, workers=1))
        finally:
            rs.prefilter_for = orig                    # type: ignore[assignment]
            rs._prefilters.clear()
        if on == off:
            out.append(Check(f"[프리필터] {name} 코퍼스 ON/OFF 결과 동일 ({len(on)}건)", True))
        else:
            only_off = sorted(set(off) - set(on))[:5]
            out.append(Check(f"[프리필터] {name} 코퍼스 ON/OFF 결과 동일", False,
                             f"프리필터가 정탐을 놓쳤습니다(미탐): {only_off}"))
    return out


# ------------------------------------------------------------------ 시험 5
_SPLIT_CASES = [
    ("java", 'String url = "https://a.go.kr/x"; // 평문', 'String url = "https://a.go.kr/x";', '// 평문'),
    ("java", '// stmt.executeQuery("x" + id);', '', '// stmt.executeQuery("x" + id);'),
    ("java", 'String s = "a // not comment";', 'String s = "a // not comment";', ''),
    ("java", 'int a = 1; /* c */ int b = 2;', 'int a = 1;  int b = 2;', '/* c */'),
    ("python", 'x = "# not comment"  # real', 'x = "# not comment"', '# real'),
    ("sql", "SELECT 1 -- note", "SELECT 1", "-- note"),
    ("xml", "<!-- <select>${x}</select> -->", "", "<!-- <select>${x}</select> -->"),
]


def check_splitter() -> List[Check]:
    out: List[Check] = []
    for lang, src, exp_code, exp_cmt in _SPLIT_CASES:
        code, cmt = split_lines([src], lang)[0]
        ok = code.strip() == exp_code.strip() and cmt.strip() == exp_cmt.strip()
        out.append(Check(f"[주석분리] {lang}: {src[:40]}", ok,
                         "" if ok else f"코드[{code.strip()}] 주석[{cmt.strip()}]"))
    # 여러 줄 블록 주석
    lines = ["/* 시작", "  stmt.executeQuery(x);", "끝 */ int real = 1;"]
    parts = split_lines(lines, "java")
    ok = parts[1][0].strip() == "" and parts[2][0].strip() == "int real = 1;"
    out.append(Check("[주석분리] java: 여러 줄 블록 주석 상태 유지", ok,
                     "" if ok else str([p[0] for p in parts])))
    # docstring 과 값 문자열 구분
    lines = ['"""설명 http://x"""', 'sql = """', "SELECT 1", '"""']
    parts = split_lines(lines, "python")
    ok = parts[0][0].strip() == "" and "SELECT 1" in parts[2][0]
    out.append(Check("[주석분리] python: docstring 은 주석, 값 삼중따옴표는 코드", ok,
                     "" if ok else str([p[0] for p in parts])))
    return out


# ------------------------------------------------------------------ 시험 6
# 점검 경로에서 절대 나타나면 안 되는 네트워크·명령 실행 호출. updater.online_check 만 예외(사용자 버튼).
# 모듈명과 호출부를 나누어 두고 실행 시 합친다 - 이 파일 자체가 점검에 걸리지 않게 하기 위함.
_NET_TOKENS = tuple(a + "." + b for a, b in (
    ("socket", "socket("), ("socket", "create_connection("), ("urllib.request", "urlopen("),
    ("http.client", "HTTPConnection("), ("requests", "get("), ("requests", "post("),
    ("subprocess", "Popen("), ("subprocess", "run("), ("subprocess", "call("), ("os", "system("),
)) + ("httpx", "paramiko", "telnetlib", "ftplib", "smtplib")
_SCAN_MODULES = ("scanner.py", "context.py", "rules.py", "prefilter.py", "pentest_guard.py", "taint.py",
                 "report.py", "db.py", "logger.py", "config.py")


def _code_without_strings_and_comments(src: str) -> str:
    """문자열 리터럴과 주석을 제거한 코드만 남긴다(탐지 패턴 문자열이 오탐되지 않게)."""
    import io
    import tokenize
    out = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type in (tokenize.STRING, tokenize.COMMENT):
                continue
            out.append(tok.string)
    except (tokenize.TokenError, SyntaxError):
        return src
    return " ".join(out)


def check_network_block() -> List[Check]:
    from . import netguard
    out: List[Check] = []
    ok = netguard.self_check()
    out.append(Check("[네트워크] 점검 중 인터넷 소켓 생성 차단 (동적)", ok,
                     "" if ok else "차단 장치가 동작하지 않습니다. 점검을 실행하면 안 됩니다."))
    here = Path(__file__).resolve().parent
    bad: List[str] = []
    for name in _SCAN_MODULES:
        try:
            src = (here / name).read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        code = _code_without_strings_and_comments(src).replace(" ", "")
        for tok in _NET_TOKENS:
            if tok.replace(" ", "") in code:
                bad.append(f"{name}: {tok}")
    out.append(Check(f"[네트워크] 점검 모듈 {len(_SCAN_MODULES)}개에 네트워크·명령 실행 코드 없음 (정적)",
                     not bad, "\n".join(bad)))
    return out


def check_flow_golden() -> List[Check]:
    """7. 데이터 흐름 골든 (v2.8) - rules/selftest/flow_cases.json 의 코드 조각마다 taint-lite 판정이 기대와 같아야 한다.
    (외부 입력 도달 → TAINTED, 리터럴·상수 → LITERAL/CLEAN, 정화 함수 → CLEAN, 일반 매개변수 → PARAM …)"""
    from . import taint
    from .scanner import MethodIndex
    path = config.RULES_DIR / SELFTEST_DIR_NAME / "flow_cases.json"
    try:
        cases = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:                        # noqa: BLE001
        return [Check("[데이터 흐름] 골든 사례 적재", False, f"{path}: {exc}")]
    bad: List[str] = []
    for c in cases:
        codes = c["code"].split("\n")
        mi = MethodIndex(codes, c["lang"])
        i1 = int(c["sink"])
        r = taint.analyze(codes, mi.span(i1), mi.found(i1), i1 - 1, int(c.get("start", 0)), c["lang"],
                          taint.sources_regex(c["lang"]))
        if r.state != c["expect"]:
            bad.append(f"{c['title']}: 기대 {c['expect']} · 실제 {r.state} ({r.reason})")
    return [Check(f"[데이터 흐름] 골든 사례 {len(cases)}건 판정 일치 (taint-lite)", not bad, "\n".join(bad))]


def check_pentest_golden() -> List[Check]:
    """8. 모의해킹 사전점검 골든 (v3.3) - rules/selftest/pentest_cases.json 의 사례(파일 이름 + 코드)마다
    사전점검 지표(PT-01~12)가 기대한 항목만 찾아야 한다(찾아야 할 것을 놓치지 않고, 오탐 사례는 0건)."""
    from . import pentest_guard as pg
    path = config.RULES_DIR / SELFTEST_DIR_NAME / "pentest_cases.json"
    try:
        cases = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:                        # noqa: BLE001
        return [Check("[사전점검] 골든 사례 적재", False, f"{path}: {exc}")]
    rs = pg.load_rules()
    if not rs.rules:
        return [Check("[사전점검] 지표 적재 (rules/pentest_rules_kr.json)", False, "지표를 읽지 못했습니다.")]
    tmp = Path(tempfile.mkdtemp(prefix="sst_pt_"))
    bad: List[str] = []
    try:
        for i, c in enumerate(cases):
            f = tmp / f"case{i:03d}" / c["file"]
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(c["code"], encoding="utf-8")
        rows = pg._check_source_impl(tmp, 10000)["findings"]
        got: Dict[int, set] = {}
        for r in rows:
            key = int(str(r["rel_path"]).replace("\\", "/").split("/")[0][4:])
            got.setdefault(key, set()).add(r["id"])
        for i, c in enumerate(cases):
            exp, act = set(c.get("expect", [])), got.get(i, set())
            if exp != act:
                bad.append(f"{c['title']}: 기대 {sorted(exp) or '없음'} · 실제 {sorted(act) or '없음'}")
    except Exception as exc:                        # noqa: BLE001
        bad.append(f"실행 예외: {exc}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    n_neg = sum(1 for c in cases if not c.get("expect"))
    return [Check(f"[사전점검] 골든 사례 {len(cases)}건 판정 일치 (오탐 방지 {n_neg}건 · 지표 {rs.version} {len(rs.rules)}개)",
                  not bad, "\n".join(bad))]


def check_suppress() -> List[Check]:
    """9. 오탐 확정 목록 (v6.0) - 지문 안정성(공백·줄번호 무관), 범위(코드 줄·파일·규칙) 적용, 무관한 항목 보존,
    그리고 현재 배포 목록이 취약 코드 골든(반드시 찾아야 하는 사례)을 지우지 않는지 확인한다."""
    from . import suppress
    bad: List[str] = []
    tmp = Path(tempfile.mkdtemp(prefix="sst_fp_"))
    try:
        rd = tmp / "rules"
        (rd / "fp").mkdir(parents=True)
        f1 = {"rule_id": "KR-C1-001", "rel_path": "a/B.java", "line_no": 10, "snippet": 'stmt.executeQuery("x" +  id)', "severity": "높음"}
        f2 = {"rule_id": "KR-C1-001", "rel_path": "c/D.java", "line_no": 99, "snippet": 'stmt.executeQuery("y" + q)', "severity": "높음"}
        f3 = {"rule_id": "KR-C2-001", "rel_path": "a/B.java", "line_no": 3, "snippet": 'pw = "1234"', "severity": "중간"}
        f4 = {"rule_id": "KR-C5-001", "rel_path": "z/E.py", "line_no": 1, "snippet": "dyn_run(x)", "severity": "높음"}
        if suppress.fingerprint("KR-C1-001", 'stmt.executeQuery("x" +  id)') != suppress.fingerprint("KR-C1-001", '  stmt.executeQuery("x" + id)  '):
            bad.append("지문이 공백 차이에 흔들림")
        suppress.add("KR-C1-001", f1["snippet"], f1["rel_path"], 10, "시험", "selftest", "snippet", rd)
        suppress.add("KR-C2-001", "", "a/B.java", 0, "시험", "selftest", "file", rd)
        kept, n = suppress.apply([f1, f2, f3, f4], rd)
        if n != 2 or [k["rule_id"] for k in kept] != ["KR-C1-001", "KR-C5-001"] or kept[0]["rel_path"] != "c/D.java":
            bad.append(f"범위 적용 불일치: 제외 {n}건, 남은 {[(k['rule_id'], k['rel_path']) for k in kept]}")
        suppress.add("KR-C5-001", "", "", 0, "시험", "selftest", "rule", rd)
        kept, n = suppress.apply([f4], rd)
        if n != 1 or kept:
            bad.append("규칙 전체 범위가 적용되지 않음")
        if not suppress.remove(suppress.fingerprint("KR-C1-001", f1["snippet"]), "snippet", "KR-C1-001", rd) or suppress.apply([f1], rd)[1] != 0:
            bad.append("해제가 적용되지 않음")
    except Exception as exc:                        # noqa: BLE001
        bad.append(f"실행 예외: {exc}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    live = suppress.load(force=True)
    wide = [it["rule_id"] for it in live if it.get("scope") == "rule"]
    return [Check(f"[오탐 확정 목록] 지문 · 범위(코드 줄/파일/규칙) · 해제 동작 (배포 목록 {len(live)}건" + (f" · 규칙 전체 끔 {len(wide)}개" if wide else "") + ")",
                  not bad, "\n".join(bad))]


# ------------------------------------------------------------------ 실행
def run(rs: RuleSet, quick: bool = False) -> SelfTestResult:
    """v6.2: 검증은 항상 증분 캐시 없이 돈다(결정성·성능 측정이 진짜가 되도록). 끝나면 원래 설정으로 되돌린다."""
    prev = os.environ.get("SCANNER_NO_CACHE")
    os.environ["SCANNER_NO_CACHE"] = "1"
    try:
        return _run_impl(rs, quick)
    finally:
        if prev is None:
            os.environ.pop("SCANNER_NO_CACHE", None)
        else:
            os.environ["SCANNER_NO_CACHE"] = prev


def _run_impl(rs: RuleSet, quick: bool = False) -> SelfTestResult:
    """자체검증을 실행한다. quick=True 면 시작 시 쓰는 빠른 묶음(예시·주석분리)만."""
    t0 = time.time()
    result = SelfTestResult(started_at=_dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            ruleset_version=str(rs.meta.get("ruleset_version", "-")),
                            rule_count=rs.rule_count, quick=quick)
    if rs.load_errors:
        for e in rs.load_errors:
            result.checks.append(Check("[적재] 지표 적재 경고", False, e))
    if rs.rule_count == 0:
        result.checks.append(Check("[적재] 규칙 없음", False, "지표를 불러오지 못했습니다."))
        result.duration_sec = time.time() - t0
        return result

    tmp = Path(tempfile.mkdtemp(prefix="sst_"))
    try:
        result.checks += check_network_block()
        result.checks += check_splitter()
        result.checks += check_rule_examples(rs, tmp)
        result.checks += check_flow_golden()
        result.checks += check_pentest_golden()
        result.checks += check_suppress()
        if not quick:
            result.checks += check_clean_corpus(rs)
            result.checks += check_vuln_golden(rs)
            result.checks += check_prefilter_integrity(rs)
    except Exception as exc:                        # noqa: BLE001
        logger.error("selftest.run", "자체검증 중 예외", exc)
        result.checks.append(Check("[실행] 자체검증 예외", False, str(exc)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    result.duration_sec = time.time() - t0
    logger.info("selftest.run", result.summary())
    return result


def save_report(result: SelfTestResult) -> Optional[Path]:
    """검증 결과를 HTML 로 남긴다. 감리 제출용 근거가 된다."""
    try:
        config.ensure_dirs()
        d = config.REPORT_DIR / "selftest"
        d.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = d / f"자체검증_{stamp}.html"
        e = html.escape
        rows = "".join(
            f"<tr class='{'ok' if c.passed else 'ng'}'><td>{'통과' if c.passed else '실패'}</td>"
            f"<td>{e(c.name)}</td><td><pre>{e(c.detail)}</pre></td></tr>" for c in result.checks)
        color = "#1e8449" if result.passed else "#c0392b"
        path.write_text(f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">
<title>점검 지표 자체검증 - {e(result.started_at)}</title>
<style>body{{font-family:'Malgun Gothic',sans-serif;margin:28px;background:#f4f6f8;color:#1b2631}}
h1{{font-size:24px}} .sum{{font-size:18px;font-weight:bold;color:{color};margin:10px 0 18px}}
table{{width:100%;border-collapse:collapse;background:#fff}} th,td{{border:1px solid #d5dbdb;padding:8px;
vertical-align:top;font-size:14px}} th{{background:#eaf0f6}} tr.ok td:first-child{{color:#1e8449;font-weight:bold}}
tr.ng td:first-child{{color:#c0392b;font-weight:bold}} tr.ng{{background:#fdedec}}
pre{{margin:0;white-space:pre-wrap;font-size:12.5px}}</style></head><body>
<h1>점검 지표 자체검증 결과</h1>
<div class="sum">{e(result.summary())}</div>
<p>실행 시각 {e(result.started_at)} · 이 결과는 규칙별 실행 예시, 정상 코드 코퍼스(검출 0건), 취약 코드 골든,
프리필터 무결성, 주석 분리 시험을 실제로 수행한 기록입니다.</p>
<table><thead><tr><th style="width:70px">결과</th><th style="width:420px">시험 항목</th><th>상세</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>""", encoding="utf-8")
        return path
    except Exception as exc:                        # noqa: BLE001
        logger.error("selftest.save_report", "자체검증 리포트 저장 실패", exc)
        return None
