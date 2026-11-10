# -*- coding: utf-8 -*-
"""지침 업로드 → 취약점 지표 추출 → 표준지표 최신화 → 검증 → 적용  (폐쇄망용, 인터넷 불필요)

받아들이는 파일
  지침 문서  : PDF · DOCX(워드) · HWPX(한글) · TXT · MD · HTML
               → 본문에서 출처(KISA/국정원/국정자원/OWASP)·버전·발행일과 보안약점 목록을 인식하고,
                 지식베이스(kb_weakness)의 검증된 규칙 템플릿으로 표준지표를 최신화한다.
  규칙 표    : XLSX · CSV  (열: id, name, category, severity, languages, pattern, bad, good, …)
               → 담당자가 엑셀로 관리하는 지표를 그대로 병합한다.
  규칙 패키지: JSON (rules 배열) · ZIP (rules/ruleset_kr.json + selftest/expected.json)
               → 다른 PC 에서 내보낸 표준지표를 그대로 들여온다.

갱신 알고리즘 (build_proposal)
  1. 문서 식별  : 제목·본문 단서로 지침 code, 버전 문자열, 발행일(가장 최근 날짜) 추출
  2. 약점 인식  : 지식베이스 49+α 항목의 이름·별칭·CWE 번호를 본문에서 찾는다(공백·괄호 정규화)
  3. 병합안 작성: 지침 메타(버전·발행일) 갱신 → 인식된 약점마다
       - 기존 규칙 있음 → 규칙의 guidelines 참조에 이 지침 추가
       - 규칙 없음      → 지식베이스 템플릿 규칙 추가 (bad/good 예시 포함)
       - 정적 분석 불가 → manual_checks(수동 점검 목록)에 기록
     ruleset_version 은 오늘 날짜 기반으로 올리고 history 에 이력을 남긴다.
  4. 검증(validate_proposal) : 스키마·정규식 → 적재 오류 0 → 규칙별 bad 검출/good 미검출 → 정상 코퍼스 0건
       → 취약 코퍼스 골든(기존 규칙 건수 불변, 새 규칙은 기대값 기록) → 정규식 성능(병목 패턴 차단)
       → 예제 소스 회귀(기존 규칙 결과 동일)   … 하나라도 실패하면 적용하지 않는다
  5. 적용(apply_proposal) : 백업(rules + expected.json) → 저장 → expected.json 확장 → 보고서(HTML/TXT)
     호출한 쪽은 이어서 전체 자체검증을 돌리고 실패하면 자동으로 되돌린다.
"""
from __future__ import annotations

import csv
import datetime as _dt
import io
import json
import re
import shutil
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from . import config, logger
from . import kb_weakness as KB

DOC_EXTS = {".pdf", ".docx", ".hwpx", ".txt", ".md", ".html", ".htm"}
TABLE_EXTS = {".xlsx", ".csv"}
PKG_EXTS = {".json", ".zip"}
SUPPORTED_EXTS = DOC_EXTS | TABLE_EXTS | PKG_EXTS
STANDARD_FILE = "ruleset_kr.json"
REPORT_SUBDIR = "지표갱신"


# ====================================================================== 1. 텍스트 추출
MAX_UPLOAD_BYTES = 200 * 1024 * 1024        # 업로드 파일 상한 (지침 PDF 도 수십 MB 수준)
MAX_ENTRY_BYTES = 64 * 1024 * 1024          # ZIP(DOCX·HWPX·XLSX·패키지) 안 항목 하나의 압축 해제 상한 (zip bomb 방어)
MAX_ENTRIES = 5000


def _check_upload(path: Path) -> None:
    """업로드 파일 크기 상한. (v2.3 보안 점검)"""
    if path.stat().st_size > MAX_UPLOAD_BYTES:
        raise ValueError(f"파일이 너무 큽니다 ({path.stat().st_size // (1024 * 1024)} MB > {MAX_UPLOAD_BYTES // (1024 * 1024)} MB)")


def _zread(z: "zipfile.ZipFile", name: str) -> bytes:
    """ZIP 항목을 크기 상한 안에서만 읽는다(압축 폭탄·경로 조작 방어). 절대 디스크에 풀지 않는다."""
    info = z.getinfo(name)
    if info.file_size > MAX_ENTRY_BYTES:
        raise ValueError(f"압축 항목이 너무 큽니다: {name} ({info.file_size // (1024 * 1024)} MB)")
    if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/"):
        raise ValueError(f"허용되지 않는 압축 경로: {name}")
    return z.read(name)


def _safe_xml(data: bytes) -> "ET.Element":
    """DTD·외부 엔티티가 있는 XML 은 거부한다(XXE·엔티티 확장 방어). Office/HWPX 문서는 DTD 를 쓰지 않는다."""
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in head:
        raise ValueError("DTD/엔티티 선언이 있는 XML 은 읽지 않습니다.")
    return ET.fromstring(data)


def _strip_tags(xml_text: str) -> str:
    return re.sub(r"<[^>]+>", " ", xml_text)


def _docx_text(path: Path) -> str:
    with zipfile.ZipFile(path) as z:
        names = [n for n in z.namelist() if n.startswith("word/") and n.endswith(".xml")
                 and ("document" in n or "header" in n or "footer" in n)]
        out = []
        for n in sorted(names):
            xml = _zread(z, n).decode("utf-8", errors="replace")
            xml = re.sub(r"</w:p>", "\n", xml)
            xml = re.sub(r"<w:tab/>", "\t", xml)
            out.append(_strip_tags(xml))
        return "\n".join(out)


def _hwpx_text(path: Path) -> str:
    with zipfile.ZipFile(path) as z:
        names = sorted(n for n in z.namelist() if n.startswith("Contents/section") and n.endswith(".xml"))
        out = []
        for n in names:
            xml = _zread(z, n).decode("utf-8", errors="replace")
            xml = re.sub(r"</hp:p>", "\n", xml)
            out.append(_strip_tags(xml))
        return "\n".join(out)


def _pdf_text(path: Path) -> str:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise RuntimeError("PDF 읽기 모듈(pypdf)이 없습니다. install.bat 을 다시 실행하거나 문서를 TXT/DOCX 로 저장해 올리세요.") from exc
    reader = PdfReader(str(path))
    out = []
    for i, page in enumerate(reader.pages):
        try:
            out.append(page.extract_text() or "")
        except Exception as exc:                    # noqa: BLE001
            out.append(f"[{i + 1}쪽 추출 실패: {exc}]")
    text = "\n".join(out)
    if len(text.strip()) < 50:
        raise RuntimeError("PDF 에서 글자를 거의 추출하지 못했습니다(스캔 이미지 PDF). 텍스트 PDF·HWPX·DOCX 로 다시 저장해 올리세요.")
    return text


def _xlsx_rows(path: Path) -> List[List[str]]:
    """openpyxl 없이 첫 시트를 표로 읽는다."""
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(path) as z:
        shared: List[str] = []
        if "xl/sharedStrings.xml" in z.namelist():
            root = _safe_xml(_zread(z, "xl/sharedStrings.xml"))
            for si in root.findall("m:si", ns):
                shared.append("".join(t.text or "" for t in si.iter("{%s}t" % ns["m"])))
        sheets = sorted(n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml", n))
        if not sheets:
            return []
        root = _safe_xml(_zread(z, sheets[0]))
        rows: List[List[str]] = []
        for row in root.iter("{%s}row" % ns["m"]):
            cells: Dict[int, str] = {}
            for c in row.findall("m:c", ns):
                ref = c.get("r", "A")
                col = 0
                for ch in re.match(r"[A-Z]+", ref).group(0):
                    col = col * 26 + (ord(ch) - 64)
                t = c.get("t")
                v = c.find("m:v", ns)
                if t == "s" and v is not None:
                    val = shared[int(v.text)] if v.text and v.text.isdigit() and int(v.text) < len(shared) else ""
                elif t == "inlineStr":
                    val = "".join(x.text or "" for x in c.iter("{%s}t" % ns["m"]))
                else:
                    val = v.text if v is not None and v.text is not None else ""
                cells[col - 1] = val
            if cells:
                width = max(cells) + 1
                rows.append([cells.get(i, "") for i in range(width)])
        return rows


def _csv_rows(path: Path) -> List[List[str]]:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp949", "euc-kr"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("utf-8", errors="replace")
    return [row for row in csv.reader(io.StringIO(text))]


def _read_text_file(path: Path) -> str:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp949", "euc-kr", "utf-16"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def extract_text(path: Path) -> str:
    _check_upload(path)
    ext = path.suffix.lower()
    if ext == ".pdf":
        return _pdf_text(path)
    if ext == ".docx":
        return _docx_text(path)
    if ext == ".hwpx":
        return _hwpx_text(path)
    if ext in (".html", ".htm"):
        return _strip_tags(_read_text_file(path))
    if ext in (".txt", ".md"):
        return _read_text_file(path)
    if ext == ".hwp":
        raise RuntimeError("구형 HWP(바이너리) 형식은 직접 읽을 수 없습니다. 한글에서 [다른 이름으로 저장] → HWPX 또는 PDF 로 저장해 올리세요.")
    raise RuntimeError(f"지원하지 않는 파일 형식입니다: {ext}")


# ====================================================================== 2. 문서 식별
@dataclass
class DocInfo:
    code: str = ""
    name: str = ""
    issuer: str = ""
    version: str = ""
    published: str = ""
    title_line: str = ""
    evidence: List[str] = field(default_factory=list)


_DATE_PATTERNS = [
    re.compile(r"(20\d\d)\s*[.\-/년]\s*(\d{1,2})\s*[.\-/월]\s*(\d{1,2})\s*일?"),
]
_MONTH_PATTERN = re.compile(r"(20\d\d)\s*[.\-/년]\s*(\d{1,2})\s*월?(?![.\-/\d])")
_VERSION_PATTERNS = [
    re.compile(r"(20\d\d)\s*년?\s*(개정판|개정|판)"),
    re.compile(r"Top\s*10\s*[:\-–]?\s*(20\d\d)", re.I),
    re.compile(r"\b[vV](?:er\.?|ersion)?\s*(\d+\.\d+(?:\.\d+)?)"),
    re.compile(r"제\s*(\d+)\s*판"),
    re.compile(r"(\d{4})\s*년\s*(\d{1,2})\s*월\s*(개정|판)"),
]


def _norm(s: str) -> str:
    s = s.replace("　", " ")
    s = re.sub(r"[ \t]+", " ", s)
    return s


def detect_guideline(text: str, filename: str = "") -> DocInfo:
    info = DocInfo()
    head = text[:6000]
    hay = (filename + "\n" + head)
    compact = re.sub(r"\s+", "", hay)
    best = None
    for code, hints in KB.GUIDELINE_HINTS:
        for h in hints:
            hc = re.sub(r"\s+", "", h)
            pos = compact.find(hc)
            if pos >= 0 and (best is None or pos < best[0]):
                best = (pos, code, h)
    if best:
        info.code = best[1]
        info.name = KB.NAME_OF.get(best[1], best[2])
        info.issuer = KB.ISSUER_OF.get(best[1], "")
        info.evidence.append(f"출처 단서: '{best[2]}'")
    for line in head.splitlines():
        ln = line.strip()
        if 6 <= len(ln) <= 80 and ("가이드" in ln or "지침" in ln or "기준" in ln or "Top 10" in ln or "OWASP" in ln):
            info.title_line = ln
            break
    # 버전
    for pat in _VERSION_PATTERNS:
        m = pat.search(hay)
        if m:
            info.version = re.sub(r"\s+", " ", m.group(0)).strip()
            info.evidence.append(f"버전 단서: '{info.version}'")
            break
    # 발행일: 표지 근처에서 가장 최근 날짜(오늘 이후는 제외)
    today = _dt.date.today()
    dates: List[_dt.date] = []
    for m in _DATE_PATTERNS[0].finditer(hay):
        try:
            d = _dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            if _dt.date(2000, 1, 1) <= d <= today:
                dates.append(d)
        except ValueError:
            continue
    if not dates:
        for m in _MONTH_PATTERN.finditer(hay):
            try:
                d = _dt.date(int(m.group(1)), int(m.group(2)), 1)
                if _dt.date(2000, 1, 1) <= d <= today:
                    dates.append(d)
            except ValueError:
                continue
    if dates:
        info.published = max(dates).isoformat()
        info.evidence.append(f"발행일 단서: {info.published}")
    if not info.version and info.published:
        info.version = info.published[:4] + " 개정"
    return info


# ====================================================================== 3. 약점 인식
@dataclass
class Match:
    weakness: KB.Weakness
    hits: int
    evidence: str
    matched_by: str


def match_weaknesses(text: str) -> List[Match]:
    t = _norm(text)
    compact = re.sub(r"[\s\-_·・]", "", t).lower()
    out: List[Match] = []
    for w in KB.WEAKNESSES:
        names = [w.name] + list(w.aliases)
        best_hits, best_ev, by = 0, "", ""
        for n in names:
            key = re.sub(r"[\s\-_·・]", "", n).lower()
            if len(key) < 3:
                continue
            cnt = compact.count(key)
            if cnt > best_hits:
                best_hits, by = cnt, n
                idx = compact.find(key)
                best_ev = compact[max(0, idx - 20): idx + len(key) + 30]
        if best_hits == 0 and w.cwe:
            cwe_num = w.cwe.upper().replace("CWE-", "")
            m = re.search(r"CWE\s*[-–]?\s*0*" + re.escape(cwe_num) + r"(?!\d)", t, re.I)
            if m:
                best_hits, by = 1, w.cwe
                best_ev = t[max(0, m.start() - 20): m.end() + 30].replace("\n", " ")
        if best_hits:
            out.append(Match(w, best_hits, best_ev, by))
    return out


# ====================================================================== 4. 병합안
def _next_version(current: str) -> str:
    base = _dt.date.today().strftime("%Y.%m.%d")
    if not current.startswith(base):
        return base
    suffix = current[len(base):]
    if not suffix:
        return base + "b"
    ch = suffix[-1]
    return base + (chr(ord(ch) + 1) if "a" <= ch < "z" else ch + "b")


def _rule_from_template(t: Dict, w: KB.Weakness, code: str) -> Dict:
    r = dict(t)
    r.setdefault("category", w.category)
    r.setdefault("cwe", w.cwe)
    r.setdefault("owasp", w.owasp)
    r["guidelines"] = sorted({code} | set(r.get("guidelines", [])))
    r["origin"] = f"지식베이스 템플릿 · KISA {w.no}번 '{w.name}'"
    return r


@dataclass
class Change:
    kind: str          # 지침 | 규칙추가 | 참조갱신 | 수동점검 | 규칙교체 | 정보
    target: str
    detail: str


@dataclass
class Proposal:
    kind: str                                   # 문서 | 표 | 패키지
    source_file: str
    doc: DocInfo
    matches: List[Match]
    candidate: Dict
    changes: List[Change]
    new_rule_ids: List[str]
    replaced_rule_ids: List[str]
    notes: List[str] = field(default_factory=list)

    @property
    def summary(self) -> str:
        n_add = sum(1 for c in self.changes if c.kind == "규칙추가")
        n_ref = sum(1 for c in self.changes if c.kind == "참조갱신")
        n_man = sum(1 for c in self.changes if c.kind == "수동점검")
        n_rep = sum(1 for c in self.changes if c.kind == "규칙교체")
        n_g = sum(1 for c in self.changes if c.kind == "지침")
        parts = []
        if n_g:
            parts.append(f"지침 정보 갱신 {n_g}")
        if n_add:
            parts.append(f"새 규칙 {n_add}")
        if n_rep:
            parts.append(f"규칙 교체 {n_rep}")
        if n_ref:
            parts.append(f"지침 참조 갱신 {n_ref}")
        if n_man:
            parts.append(f"수동 점검 항목 {n_man}")
        return " · ".join(parts) if parts else "변경 없음 (이미 최신)"


def load_current() -> Dict:
    path = config.RULES_DIR / STANDARD_FILE
    return json.loads(path.read_text(encoding="utf-8"))


def _bump(candidate: Dict, source: str, what: str) -> None:
    today = _dt.date.today().isoformat()
    candidate["ruleset_version"] = _next_version(str(candidate.get("ruleset_version", "")))
    candidate["ruleset_updated"] = today
    candidate.setdefault("history", []).append({
        "date": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": source, "change": what, "version": candidate["ruleset_version"]})


def build_proposal_from_doc(path: Path, text: str, current: Optional[Dict] = None) -> Proposal:
    current = current or load_current()
    cand = json.loads(json.dumps(current, ensure_ascii=False))
    doc = detect_guideline(text, path.name)
    matches = match_weaknesses(text)
    changes: List[Change] = []
    notes: List[str] = []
    new_ids: List[str] = []
    existing = {r["id"]: r for r in cand["rules"]}
    code = doc.code
    if not code:
        notes.append("출처(KISA/국정원/국정자원/OWASP)를 문서에서 알아내지 못했습니다. 지침 메타는 갱신하지 않고 약점 목록만 반영합니다.")
        code = "UPLOAD-" + re.sub(r"[^A-Za-z0-9]+", "", path.stem)[:12].upper()
        doc.code = code
        doc.name = doc.title_line or path.stem
        doc.issuer = "업로드 문서"
    # 지침 메타
    glist = cand.setdefault("guidelines", [])
    g = next((x for x in glist if x.get("code") == code), None)
    if g is None:
        glist.append({"code": code, "name": doc.name or path.stem, "issuer": doc.issuer,
                      "version": doc.version or "-", "published": doc.published or "-", "url": "",
                      "source_file": path.name})
        changes.append(Change("지침", code, f"새 지침 등록: {doc.name} {doc.version} ({doc.published or '발행일 미상'})"))
    else:
        cur_pub = str(g.get("published", ""))
        newer = bool(doc.published) and (not re.match(r"\d{4}-\d{2}-\d{2}", cur_pub) or doc.published > cur_pub)
        same_day_new_ver = bool(doc.published) and doc.published == cur_pub and doc.version and doc.version != g.get("version")
        if newer or same_day_new_ver:
            changes.append(Change("지침", code, f"{g.get('name')}: {g.get('version')} ({cur_pub}) → {doc.version or g.get('version')} ({doc.published})"))
            g["version"] = doc.version or g.get("version")
            g["published"] = doc.published
            g["source_file"] = path.name
        elif doc.published and doc.published < cur_pub:
            notes.append(f"업로드한 문서의 발행일({doc.published})이 현재 적용본({cur_pub})보다 오래되었습니다. 지침 정보는 그대로 두고 약점 목록만 확인합니다.")
        else:
            notes.append(f"지침 정보는 이미 최신입니다 ({g.get('version')} · {cur_pub}).")
    # 약점 → 규칙
    for m in matches:
        w = m.weakness
        covered = [rid for rid in w.covered_by if rid in existing]
        for rid in covered:
            r = existing[rid]
            gl = list(r.get("guidelines", []))
            if code not in gl:
                gl.append(code)
                r["guidelines"] = gl
                changes.append(Change("참조갱신", rid, f"{r['name']} ← {code} ({w.no}. {w.name})"))
        for t in w.templates:
            if t["id"] in existing:
                gl = list(existing[t["id"]].get("guidelines", []))
                if code not in gl:
                    gl.append(code)
                    existing[t["id"]]["guidelines"] = gl
                    changes.append(Change("참조갱신", t["id"], f"{t['name']} ← {code}"))
                continue
            r = _rule_from_template(t, w, code)
            cand["rules"].append(r)
            existing[r["id"]] = r
            new_ids.append(r["id"])
            changes.append(Change("규칙추가", r["id"], f"{r['name']} [{r['severity']}·{r['confidence']}] ← {w.no}. {w.name}"))
        if w.manual and not covered and not w.templates:
            mc = cand.setdefault("manual_checks", [])
            if not any(x.get("no") == w.no for x in mc):
                mc.append({"no": w.no, "name": w.name, "cwe": w.cwe, "category": w.category,
                           "reason": w.manual, "guideline": code})
                changes.append(Change("수동점검", f"{w.no}. {w.name}", w.manual))
    if not matches:
        notes.append("문서에서 보안약점 항목을 하나도 인식하지 못했습니다. 텍스트가 정상적으로 추출되었는지(스캔 PDF 여부) 확인하세요.")
    if changes:
        _bump(cand, path.name, f"지침 문서 반영: {doc.name} {doc.version} · " + ", ".join(sorted({c.kind for c in changes})))
    return Proposal("문서", path.name, doc, matches, cand, changes, new_ids, [], notes)


# ------------------------------------------------------------------ 표(XLSX/CSV)
_COL_ALIASES = {
    "id": ["id", "규칙id", "규칙 id", "규칙번호", "코드", "rule_id"],
    "name": ["name", "항목명", "규칙명", "점검항목", "이름"],
    "category": ["category", "영역", "유형", "분류"],
    "severity": ["severity", "위험도", "심각도", "등급"],
    "languages": ["languages", "언어", "대상언어", "language"],
    "pattern": ["pattern", "정규식", "패턴", "탐지패턴", "regex"],
    "not_pattern": ["not_pattern", "제외정규식", "제외패턴"],
    "bad": ["bad", "취약예시", "취약 예시", "취약코드"],
    "good": ["good", "안전예시", "안전 예시", "안전코드"],
    "description": ["description", "설명", "위험설명"],
    "remediation": ["remediation", "조치", "조치방안", "대응방안"],
    "confidence": ["confidence", "신뢰도"],
    "cwe": ["cwe"], "owasp": ["owasp"], "guidelines": ["guidelines", "지침", "출처"],
    "requires_in_file": ["requires_in_file", "파일내필수"],
}
_SEV_ALIASES = {"상": "높음", "high": "높음", "높음": "높음", "중": "중간", "medium": "중간", "중간": "중간",
                "하": "낮음", "low": "낮음", "낮음": "낮음", "정보": "정보", "info": "정보"}
_LANG_ALIASES = {"자바": "java", "java": "java", "jsp": "jsp", "파이썬": "python", "python": "python",
                 "js": "javascript", "javascript": "javascript", "자바스크립트": "javascript",
                 "ts": "typescript", "typescript": "typescript", "설정": "config", "config": "config",
                 "xml": "xml", "sql": "sql", "html": "html"}


def rows_to_rules(rows: List[List[str]]) -> Tuple[List[Dict], List[str]]:
    errs: List[str] = []
    if not rows:
        return [], ["표가 비어 있습니다."]
    header = [str(h).strip().lower() for h in rows[0]]
    colmap: Dict[str, int] = {}
    for key, aliases in _COL_ALIASES.items():
        for i, h in enumerate(header):
            if h in [a.lower() for a in aliases]:
                colmap[key] = i
                break
    missing = [k for k in ("id", "name", "pattern") if k not in colmap]
    if missing:
        return [], [f"필수 열이 없습니다: {', '.join(missing)}  (첫 행이 열 이름이어야 합니다: id, name, pattern, severity, languages, bad, good …)"]
    rules: List[Dict] = []
    for n, row in enumerate(rows[1:], start=2):
        def cell(k):
            i = colmap.get(k)
            return str(row[i]).strip() if i is not None and i < len(row) and row[i] is not None else ""
        rid = cell("id")
        if not rid:
            continue
        r: Dict = {"id": rid, "name": cell("name") or rid, "pattern": cell("pattern")}
        if not r["pattern"]:
            errs.append(f"{n}행 {rid}: pattern 이 비어 있습니다.")
            continue
        sev = _SEV_ALIASES.get(cell("severity").lower(), cell("severity") or "중간")
        r["severity"] = sev if sev in ("높음", "중간", "낮음", "정보") else "중간"
        langs = [_LANG_ALIASES.get(x.strip().lower(), x.strip().lower()) for x in re.split(r"[,;/ ]+", cell("languages")) if x.strip()]
        r["languages"] = langs or ["java", "jsp", "python", "javascript", "typescript"]
        cat = cell("category").upper()
        if not re.match(r"^C\d$", cat):
            m = re.match(r"^KR-(C\d)-", rid)
            cat = m.group(1) if m else "C1"
        r["category"] = cat
        for k in ("not_pattern", "bad", "good", "description", "remediation", "cwe", "owasp", "requires_in_file"):
            v = cell(k)
            if v:
                r[k] = v
        conf = cell("confidence")
        r["confidence"] = conf if conf in ("확정", "검토") else "검토"
        gl = [x.strip() for x in re.split(r"[,;/ ]+", cell("guidelines")) if x.strip()]
        r["guidelines"] = gl or ["UPLOAD-TABLE"]
        r["origin"] = "업로드 규칙표"
        rules.append(r)
    if not rules and not errs:
        errs.append("규칙 행이 없습니다.")
    return rules, errs


def build_proposal_from_rules(path: Path, rules: List[Dict], current: Optional[Dict] = None,
                              replace_all: bool = False, meta: Optional[Dict] = None) -> Proposal:
    current = current or load_current()
    cand = json.loads(json.dumps(current, ensure_ascii=False))
    changes: List[Change] = []
    new_ids: List[str] = []
    replaced: List[str] = []
    if replace_all:
        old_ids = {r["id"] for r in cand["rules"]}
        cand["rules"] = rules
        for k in ("ruleset_id", "ruleset_name", "guidelines", "categories", "severities", "manual_checks", "history"):
            if meta and k in meta:
                cand[k] = meta[k]
        new_ids = [r["id"] for r in rules if r["id"] not in old_ids]
        replaced = [r["id"] for r in rules if r["id"] in old_ids]
        changes.append(Change("규칙교체", "전체", f"표준지표 전체 교체: 규칙 {len(rules)}개 (새 규칙 {len(new_ids)}, 기존 유지·교체 {len(replaced)}, 제거 {len(old_ids - {r['id'] for r in rules})})"))
        if meta:
            cand["ruleset_version"] = meta.get("ruleset_version", cand.get("ruleset_version"))
            cand["ruleset_updated"] = meta.get("ruleset_updated", cand.get("ruleset_updated"))
            cand.setdefault("history", []).append({
                "date": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "source": path.name,
                "change": "패키지 전체 교체", "version": cand["ruleset_version"]})
        else:
            _bump(cand, path.name, "패키지 전체 교체")
        return Proposal("패키지", path.name, DocInfo(), [], cand, changes, new_ids, replaced)
    existing = {r["id"]: r for r in cand["rules"]}
    for r in rules:
        if r["id"] in existing:
            old = existing[r["id"]]
            if json.dumps(old, sort_keys=True, ensure_ascii=False) == json.dumps(r, sort_keys=True, ensure_ascii=False):
                continue
            idx = cand["rules"].index(old)
            cand["rules"][idx] = r
            existing[r["id"]] = r
            replaced.append(r["id"])
            changes.append(Change("규칙교체", r["id"], f"{old.get('name')} → {r.get('name')}"))
        else:
            cand["rules"].append(r)
            existing[r["id"]] = r
            new_ids.append(r["id"])
            changes.append(Change("규칙추가", r["id"], f"{r.get('name')} [{r.get('severity')}·{r.get('confidence', '검토')}]"))
    if meta:
        for g in meta.get("guidelines", []):
            glist = cand.setdefault("guidelines", [])
            cur = next((x for x in glist if x.get("code") == g.get("code")), None)
            if cur is None:
                glist.append(g)
                changes.append(Change("지침", g.get("code", ""), f"새 지침 등록: {g.get('name')} {g.get('version')}"))
            elif str(g.get("published", "")) > str(cur.get("published", "")):
                changes.append(Change("지침", g.get("code", ""), f"{cur.get('version')} ({cur.get('published')}) → {g.get('version')} ({g.get('published')})"))
                cur.update({k: g[k] for k in ("version", "published", "name", "url") if k in g})
    if changes:
        _bump(cand, path.name, f"규칙 {'표' if path.suffix.lower() in TABLE_EXTS else '패키지'} 병합: 추가 {len(new_ids)} · 교체 {len(replaced)}")
    return Proposal("표" if path.suffix.lower() in TABLE_EXTS else "패키지", path.name, DocInfo(), [],
                    cand, changes, new_ids, replaced)


def build_proposal(path: Path) -> Proposal:
    """업로드된 파일 종류에 맞춰 병합안을 만든다."""
    path = Path(path)
    _check_upload(path)
    ext = path.suffix.lower()
    if ext in DOC_EXTS:
        text = extract_text(path)
        return build_proposal_from_doc(path, text)
    if ext == ".xlsx":
        rules, errs = rows_to_rules(_xlsx_rows(path))
        if errs and not rules:
            raise RuntimeError("\n".join(errs))
        p = build_proposal_from_rules(path, rules)
        p.notes += errs
        return p
    if ext == ".csv":
        rules, errs = rows_to_rules(_csv_rows(path))
        if errs and not rules:
            raise RuntimeError("\n".join(errs))
        p = build_proposal_from_rules(path, rules)
        p.notes += errs
        return p
    if ext == ".json":
        data = json.loads(_read_text_file(path))
        if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
            raise RuntimeError("JSON 은 {\"rules\": [...]} 구조여야 합니다.")
        cur = load_current()
        whole = data.get("ruleset_id") == cur.get("ruleset_id") and "guidelines" in data
        return build_proposal_from_rules(path, data["rules"], cur, replace_all=whole, meta=data if whole else None)
    if ext == ".zip":
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            rs_name = next((n for n in names if n.endswith(STANDARD_FILE)), None)
            if not rs_name:
                raise RuntimeError(f"ZIP 안에 {STANDARD_FILE} 이 없습니다. [지표 패키지 내보내기]로 만든 ZIP 을 올리세요.")
            data = json.loads(_zread(z, rs_name).decode("utf-8"))
            exp_name = next((n for n in names if n.endswith("expected.json")), None)
            expected = json.loads(_zread(z, exp_name).decode("utf-8")) if exp_name else None
        p = build_proposal_from_rules(path, data["rules"], replace_all=True, meta=data)
        if expected is not None:
            p.candidate["_package_expected"] = expected
        return p
    raise RuntimeError(f"지원하지 않는 파일 형식입니다: {ext}\n지원: PDF, DOCX, HWPX, TXT, MD, HTML, XLSX, CSV, JSON, ZIP")


# ====================================================================== 5. 검증
@dataclass
class VCheck:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class Validation:
    checks: List[VCheck] = field(default_factory=list)
    new_expected: Dict[str, int] = field(default_factory=dict)
    duration_sec: float = 0.0

    @property
    def passed(self) -> bool:
        return all(c.passed for c in self.checks)

    def text(self) -> str:
        lines = [f"[{'✓' if c.passed else '✗'}] {c.name}" + (f"\n      {c.detail}" if c.detail and not c.passed else "")
                 for c in self.checks]
        ok = sum(1 for c in self.checks if c.passed)
        lines.append(f"→ {'검증 통과' if self.passed else '검증 실패'} · {ok}/{len(self.checks)} · {self.duration_sec:.1f}초")
        return "\n".join(lines)


def _regex_perf(pattern: str) -> Tuple[bool, float]:
    """병목(재앙적 역추적) 정규식을 걸러낸다: 긴 반복 문자열 5종에 대해 0.3초를 넘기면 실패."""
    try:
        rx = re.compile(pattern)
    except re.error:
        return False, 0.0
    samples = ["a" * 22 + "!", "a" * 4000, "(" * 2000 + ")" * 2000, "\"x\" + " * 800, "a b " * 1500 + "!", "<t>" * 1500,
               "x=" * 1000 + "\n", "http://" + "a." * 800]
    worst = 0.0
    for s in samples:
        t0 = time.perf_counter()
        rx.search(s)
        worst = max(worst, time.perf_counter() - t0)
        if worst > 0.3:
            return False, worst
    return True, worst


def validate_proposal(p: Proposal) -> Validation:
    from . import selftest as ST
    from .rules import load_rules
    from .scanner import scan
    from . import updater

    v = Validation()
    t0 = time.time()
    cand = p.candidate
    tmp = Path(tempfile.mkdtemp(prefix="gl_"))
    try:
        # 1. 스키마·정규식
        rules_dir = tmp / "rules"
        rules_dir.mkdir()
        cand_clean = {k: val for k, val in cand.items() if not k.startswith("_")}
        (rules_dir / STANDARD_FILE).write_text(json.dumps(cand_clean, ensure_ascii=False, indent=2), encoding="utf-8")
        ok, msgs, _ = updater.validate_package(rules_dir / STANDARD_FILE)
        v.checks.append(VCheck("1. 구조·정규식 문법·id 중복", ok, "" if ok else "\n      ".join(msgs[:8])))
        if not ok:
            return v
        # 필수 필드
        bad_fields = []
        for r in cand_clean["rules"]:
            for k in ("name", "severity", "languages", "bad"):
                if not r.get(k):
                    bad_fields.append(f"{r['id']}: {k} 없음")
            if r.get("severity") not in ("높음", "중간", "낮음", "정보"):
                bad_fields.append(f"{r['id']}: severity '{r.get('severity')}'")
            if r.get("category") not in {c["code"] for c in cand_clean.get("categories", [])}:
                bad_fields.append(f"{r['id']}: category '{r.get('category')}' 는 목록에 없음")
        v.checks.append(VCheck("2. 규칙 필수 항목(이름·위험도·언어·취약 예시·영역)", not bad_fields, "\n      ".join(bad_fields[:8])))
        # 3. 정규식 성능 (새·교체 규칙만)
        slow = []
        for r in cand_clean["rules"]:
            if r["id"] in p.new_rule_ids or r["id"] in p.replaced_rule_ids:
                for k in ("pattern", "not_pattern", "requires_in_file"):
                    if r.get(k):
                        okp, t = _regex_perf(r[k])
                        if not okp:
                            slow.append(f"{r['id']} {k}: {t:.2f}초")
        v.checks.append(VCheck("3. 정규식 성능(병목 패턴 없음)", not slow, "\n      ".join(slow)))
        # 4. 적재
        rs = load_rules(rules_dir)
        v.checks.append(VCheck(f"4. 지표 적재 ({rs.rule_count}개 규칙, 오류 0)", not rs.load_errors and rs.rule_count > 0,
                               "\n      ".join(rs.load_errors[:8])))
        if rs.load_errors or rs.rule_count == 0:
            return v
        # 5. 예시
        ex = ST.check_rule_examples(rs, tmp / "ex")
        fails = [c for c in ex if not c.passed]
        v.checks.append(VCheck(f"5. 규칙별 취약 예시 검출 · 안전 예시 미검출 ({len(ex)}건)", not fails,
                               "\n      ".join(f"{c.name}: {c.detail.splitlines()[0]}" for c in fails[:8])))
        # 6. 정상 코퍼스
        cc = ST.check_clean_corpus(rs)
        v.checks.append(VCheck("6. 정상 코드 코퍼스 오탐 0건", all(c.passed for c in cc),
                               "\n      ".join(c.detail for c in cc if not c.passed)))
        # 7. 골든 (기존 규칙 불변 · 새 규칙 기대값 기록)
        exp_path = config.RULES_DIR / ST.SELFTEST_DIR_NAME / "expected.json"
        expected: Dict[str, int] = json.loads(exp_path.read_text(encoding="utf-8")) if exp_path.exists() else {}
        if "_package_expected" in cand:
            expected = dict(cand["_package_expected"])
        vuln_dir = config.RULES_DIR / ST.SELFTEST_DIR_NAME / "vuln"
        res = scan(vuln_dir, rs, workers=1)
        got: Dict[str, int] = {}
        for f in res.findings:
            got[f["rule_id"]] = got.get(f["rule_id"], 0) + 1
        diffs = []
        for rid in sorted(set(expected) | set(got)):
            e, g_ = expected.get(rid, 0), got.get(rid, 0)
            if rid in p.new_rule_ids and rid not in expected:
                if g_:
                    v.new_expected[rid] = g_
                continue
            if rid in p.replaced_rule_ids:
                v.new_expected[rid] = g_
                continue
            if e != g_:
                diffs.append(f"{rid}: 기대 {e} / 실제 {g_}")
        v.checks.append(VCheck("7. 취약 코드 코퍼스 골든 일치 (기존 규칙 결과 불변)", not diffs, "\n      ".join(diffs[:8])))
        # 8. 프리필터 무결성
        pf = ST.check_prefilter_integrity(rs)
        v.checks.append(VCheck("8. 프리필터 켜고/끄고 결과 동일", all(c.passed for c in pf),
                               "\n      ".join(c.detail for c in pf if not c.passed)))
        # 9. 예제 소스 회귀 (기존 규칙 결과 동일)
        sample = config.ROOT_DIR / "샘플점검대상" / "src"
        if sample.exists():
            cur_rs = load_rules(config.RULES_DIR)
            a = scan(sample, cur_rs, workers=1)
            b = scan(sample, rs, workers=1)
            def key(res, ids):
                return sorted((f["rule_id"], f["rel_path"], f["line_no"]) for f in res.findings if f["rule_id"] in ids)
            common = {r.id for r in cur_rs.rules} & {r.id for r in rs.rules} - set(p.replaced_rule_ids)
            same = key(a, common) == key(b, common)
            n_new = sum(1 for f in b.findings if f["rule_id"] in p.new_rule_ids)
            v.checks.append(VCheck(f"9. 예제 소스 회귀: 기존 규칙 결과 동일 (새 규칙 추가 검출 {n_new}건)", same,
                                   "" if same else "기존 규칙의 검출 결과가 달라졌습니다."))
        else:
            v.checks.append(VCheck("9. 예제 소스 회귀 (예제 폴더 없음 - 건너뜀)", True))
    except Exception as exc:                        # noqa: BLE001
        logger.error("guideline_import.validate", "검증 중 예외", exc)
        v.checks.append(VCheck("검증 실행", False, str(exc)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    v.duration_sec = time.time() - t0
    return v


# ====================================================================== 6. 적용·보고서·내보내기
def backup_all() -> Optional[Path]:
    """rules/*.json 과 selftest/expected.json 을 함께 백업한다."""
    from . import updater
    dest = updater.backup_rules()
    if dest:
        try:
            (dest / "selftest").mkdir(exist_ok=True)
            shutil.copy2(config.RULES_DIR / "selftest" / "expected.json", dest / "selftest" / "expected.json")
        except FileNotFoundError:
            pass
        except Exception as exc:                    # noqa: BLE001
            logger.error("guideline_import.backup", "expected.json 백업 실패", exc)
    return dest


def apply_proposal(p: Proposal, v: Validation) -> Tuple[bool, str, Optional[Path]]:
    if not v.passed:
        return False, "검증을 통과하지 못해 적용하지 않았습니다.", None
    backup = backup_all()
    try:
        cand = {k: val for k, val in p.candidate.items() if not k.startswith("_")}
        (config.RULES_DIR / STANDARD_FILE).write_text(json.dumps(cand, ensure_ascii=False, indent=2), encoding="utf-8")
        exp_path = config.RULES_DIR / "selftest" / "expected.json"
        expected: Dict[str, int] = {}
        if "_package_expected" in p.candidate:
            expected = dict(p.candidate["_package_expected"])
        elif exp_path.exists():
            expected = json.loads(exp_path.read_text(encoding="utf-8"))
        expected.update(v.new_expected)
        # 제거된 규칙의 기대값은 지운다
        ids = {r["id"] for r in cand["rules"]}
        expected = {k: n for k, n in expected.items() if k in ids}
        exp_path.parent.mkdir(parents=True, exist_ok=True)
        exp_path.write_text(json.dumps(dict(sorted(expected.items())), ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as exc:                        # noqa: BLE001
        logger.error("guideline_import.apply", "지표 저장 실패", exc)
        return False, f"저장에 실패했습니다: {exc}", backup
    report = save_report(p, v, backup)
    logger.info("guideline_import.apply", f"지표 갱신 적용 v{cand.get('ruleset_version')} ← {p.source_file} · {p.summary}")
    return True, (f"표준지표를 v{cand.get('ruleset_version')} 으로 갱신했습니다.\n · {p.summary}\n"
                  f" · 이전 지표 백업: {backup}\n · 보고서: {report}"), backup


def save_report(p: Proposal, v: Validation, backup: Optional[Path]) -> Optional[Path]:
    try:
        d = config.REPORT_DIR / REPORT_SUBDIR
        d.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        txt = report_text(p, v, backup)
        (d / f"지표갱신_{stamp}.txt").write_text(txt, encoding="utf-8")
        import html as _h
        body = _h.escape(txt)
        (d / f"지표갱신_{stamp}.html").write_text(
            f"<!DOCTYPE html><html lang='ko'><head><meta charset='utf-8'><title>[{config.APP_ORG}] 지표 갱신 보고서 {stamp}</title>"
            f"<style>body{{font-family:'Malgun Gothic',sans-serif;padding:24px;background:#f4f6f8;color:#1b2631}}"
            f"pre{{background:#fff;border:1px solid #cfd8dc;border-radius:8px;padding:18px;white-space:pre-wrap;font-size:14px}}"
            f"footer{{color:#52616b;font-size:12px;margin-top:16px}}</style></head><body>"
            f"<h1>[{config.APP_ORG}] 지표 갱신 보고서</h1><pre>{body}</pre><footer>{config.copyright_text()}</footer></body></html>",
            encoding="utf-8")
        return d / f"지표갱신_{stamp}.html"
    except Exception as exc:                        # noqa: BLE001
        logger.error("guideline_import.report", "보고서 저장 실패", exc)
        return None


def report_text(p: Proposal, v: Optional[Validation], backup: Optional[Path] = None) -> str:
    L = [f"{config.APP_NAME} v{config.APP_VERSION} - 지표 갱신 보고서",
         f"일시 : {_dt.datetime.now():%Y-%m-%d %H:%M:%S}   업로드 파일 : {p.source_file} ({p.kind})",
         "=" * 90]
    if p.kind == "문서":
        d = p.doc
        L += ["[문서 식별]",
              f"  출처 : {d.code or '-'}  {d.name}  ({d.issuer})",
              f"  버전 : {d.version or '-'}   발행일 : {d.published or '-'}   제목 줄 : {d.title_line or '-'}"]
        for e in d.evidence:
            L.append(f"  · {e}")
        L.append(f"[인식된 보안약점] {len(p.matches)}개")
        for m in p.matches:
            w = m.weakness
            status = "기존 규칙 " + ",".join(w.covered_by) if w.covered_by else ("템플릿 규칙 추가" if w.templates else "수동 점검")
            L.append(f"  {w.no:>3}. {w.name:<28} {w.cwe:<8} 근거 '{m.matched_by}' ×{m.hits}  → {status}")
    L.append(f"[변경 내용] {p.summary}")
    for c in p.changes:
        L.append(f"  [{c.kind}] {c.target}: {c.detail}")
    for n in p.notes:
        L.append(f"  (안내) {n}")
    L.append(f"[결과 버전] {p.candidate.get('ruleset_version')} ({p.candidate.get('ruleset_updated')}) · 규칙 {len(p.candidate.get('rules', []))}개")
    if v is not None:
        L.append("[검증]")
        L += ["  " + ln for ln in v.text().splitlines()]
    if backup:
        L.append(f"[백업] {backup}")
    L.append("=" * 90)
    L.append(config.copyright_text())
    return "\n".join(L)


def export_package(dest_dir: Path) -> Path:
    """현재 표준지표를 다른 폐쇄망 PC 로 옮길 ZIP 으로 내보낸다."""
    cur = load_current()
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = f"지표패키지_v{cur.get('ruleset_version', '')}.zip"
    out = dest_dir / name
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(config.RULES_DIR / STANDARD_FILE, f"rules/{STANDARD_FILE}")
        try:
            z.write(config.RULES_DIR / "selftest" / "expected.json", "rules/selftest/expected.json")
        except FileNotFoundError:
            pass
        z.writestr("안내.txt", (f"{config.APP_NAME} 지표 패키지 v{cur.get('ruleset_version')} ({cur.get('ruleset_updated')})\n"
                              f"다른 PC 의 프로그램에서 [지표 관리] → [지침 업로드·갱신] 에 이 ZIP 을 올리면 검증 후 그대로 적용됩니다.\n"
                              f"{config.copyright_text()}\n"))
    return out


def manual_checks() -> List[Dict]:
    try:
        return list(load_current().get("manual_checks", []))
    except Exception:                               # noqa: BLE001
        return []
