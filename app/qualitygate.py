# -*- coding: utf-8 -*-
"""품질 게이트 (v2.1) - 상용 제품 출하 기준으로 프로그램 전체를 검사한다.

자체검증(지표가 건전한가)보다 넓게, "제품으로 내보내도 되는가"를 묻는다. 하나라도 실패하면 배포판을 만들지 않는다.

  G1  지표 자체검증 전체            규칙 예시·정상/취약 코퍼스·프리필터·주석분리·네트워크 차단 (selftest)
  G2  규칙 위생                     이름·설명·조치·CWE·근거지침·취약/안전 예시·id 형식·이름 중복·정규식 성능(병목 패턴)
  G3  결정성                        같은 대상을 두 번 점검해도 결과가 같다
  G4  병렬 = 직렬                   워커 2개 결과가 직렬 결과와 같다
  G5  지표 선택 정합성              부분 프로필 점검 = 전체 점검을 그 규칙으로 거른 것 (내장 프로필 전부 · v6.8 가이드 항목/스패로우 체커 대응표 무결성)
  G6  성능                          처리량(줄/초)이 기준(실행 PC 속도 계수로 보정) 이상, 파일 하나가 비정상적으로 오래 걸리지 않는다
  G7  도구 자체 점검                이 프로그램의 소스에서 높음·중간·낮음 0건
  G8  결과 정합성                   엔진 결과 = DB 저장 건수 = CSV 리포트 행 수 = HTML 리포트 합계
  G9  오탐 회귀 코퍼스              실제 오탐이었던 구문 모음(clean/fp_regress_*)에서 0건
  G10 타 도구 연동 왕복 정합성    내보내기 4형식 → 가져오기 → 비교가 전부 정확 일치
  G11 지표 중복 없음              (v2.9) 동일 패턴 규칙 없음 · 같은 줄 같은 기준 지표 중복 보고는 supersedes 필수 · 기준/근거 누락 없음
  G12 개인정보·비밀 하드코딩 0건   (v6.3) 도구 소스·배치·설치 스크립트에 주민번호·전화·이메일·카드번호·비밀번호/토큰 상수·개인 경로 없음

결과는 data/reports/품질게이트/ 에 TXT·HTML 로 남는다.
"""
from __future__ import annotations

import os

import csv
import datetime as _dt
import json
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import config, logger
from .rules import RuleSet, load_rules

REPORT_SUBDIR = "품질게이트"
MIN_LINES_PER_SEC = 8000          # 기준 PC(이 게이트를 설계한 PC)에서의 직렬 1워커 하한. 실행 PC 속도 계수로 보정된다.
MAX_FILE_SEC = 2.0                # 파일 하나가 이 시간을 넘으면 정규식 병목(catastrophic backtracking) 의심
REF_BASE_SEC = 0.08               # 기준 PC 에서 _cpu_reference() 가 걸린 시간(초, 실측 0.06 에 여유). 실행 PC 가 느리면 하한을 그만큼 낮춘다.
CPU_FACTOR_MIN = 0.2              # 아무리 느린 PC 라도 기준의 20% (1,600줄/초) 는 넘어야 한다


def _cpu_reference() -> float:
    """실행 PC 의 순수 계산 속도를 재는 고정 작업(정규식·문자열 처리 - 엔진이 하는 일과 같은 종류).
    파일 입출력·백신 검사 등 PC 환경 요인은 들어가지 않는다. 3회 중 가장 빠른 값을 쓴다."""
    import re as _re
    line = "    String q = \"SELECT * FROM t WHERE id=\" + request.getParameter(\"id\"); // TODO 주석 한글 처리 ㅁㄴㅇㄹ\n"
    text = line * 12000                                     # 약 1.2MB · 12,000줄
    pats = [_re.compile(r"\bgetParameter\s*\("), _re.compile(r"(?i)select\s+.*\bfrom\b"),
            _re.compile(r"//.*$", _re.M), _re.compile(r"\"(?:\\.|[^\"\\])*\""), _re.compile(r"\b(?:TODO|FIXME)\b")]
    best = 1e9
    for _ in range(3):
        t = time.perf_counter()
        n = 0
        for rx in pats:
            n += sum(1 for _m in rx.finditer(text))
        low = text.lower()
        n += len(low.splitlines())
        best = min(best, time.perf_counter() - t)
    return best


def cpu_factor() -> Tuple[float, float]:
    """(속도 계수, 측정 시간). 계수 1.0 = 기준 PC 와 같거나 빠름, 0.5 = 절반 속도."""
    sec = _cpu_reference()
    return max(CPU_FACTOR_MIN, min(1.0, REF_BASE_SEC / max(sec, 1e-6))), sec


@dataclass
class Gate:
    code: str
    name: str
    passed: bool
    detail: str = ""
    metric: str = ""


@dataclass
class GateResult:
    gates: List[Gate] = field(default_factory=list)
    started_at: str = ""
    duration_sec: float = 0.0
    ruleset_version: str = ""
    rule_count: int = 0

    @property
    def passed(self) -> bool:
        return all(g.passed for g in self.gates)

    def summary(self) -> str:
        ok = sum(1 for g in self.gates if g.passed)
        return (f"품질 게이트 {'통과' if self.passed else '실패'} · {ok}/{len(self.gates)} · "
                f"지표 {self.ruleset_version} ({self.rule_count}개 규칙) · {self.duration_sec:.1f}초")

    def text(self) -> str:
        L = [f"{config.APP_NAME} v{config.APP_VERSION} - 품질 게이트", f"실행 시각 : {self.started_at}", "=" * 96]
        for g in self.gates:
            L.append(f"[{'✓' if g.passed else '✗'}] {g.code}  {g.name}" + (f"   ({g.metric})" if g.metric else ""))
            if g.detail and not g.passed:
                for ln in g.detail.splitlines()[:12]:
                    L.append("        " + ln)
        L.append("=" * 96)
        L.append(self.summary())
        return "\n".join(L)


def _key(findings) -> List[Tuple[str, str, int]]:
    return sorted((f["rule_id"], f["rel_path"], f["line_no"]) for f in findings)


def _bench_corpus(tmp: Path, min_lines: int = 60000) -> Path:
    """자체검증 코퍼스로 성능·결정성·정합성 검사용 코퍼스를 만든다(실제 업무 소스는 쓰지 않는다).

    v2.1.1 : 예전에는 작은 파일(평균 15줄)을 수천 개 복제해 파일 열기 비용(특히 Windows 의 백신 실시간 검사)이
    엔진 속도를 가려 성능 게이트가 PC 환경에 따라 실패했다. 이제는 실제 소스 파일 크기(수백 줄)에 맞춰
      small/  원본 그대로(작은 파일 · 파일 단위 규칙 경로)
      mid/    같은 내용을 반복해 백여 줄로 만든 파일
      big/    같은 내용을 반복해 수백 줄로 만든 파일(엔진 처리량 측정)
    세 벌만 만든다(병렬 경로가 실제로 돌도록 PARALLEL_MIN_FILES 이상). 파일 수가 크게 줄어 게이트 전체도 빨리 끝난다."""
    src = config.RULES_DIR / "selftest"
    out = tmp / "bench"
    out.mkdir()
    files = [p for p in sorted(src.rglob("*")) if p.is_file() and p.suffix != ".json"]
    data = [(p.relative_to(src), p.read_bytes()) for p in files]
    counts = [d.count(b"\n") + (0 if d.endswith(b"\n") or not d else 1) for _, d in data]
    small_total = sum(counts)
    per_file = max(60, (min_lines - small_total) // max(1, len(data)))       # big 파일 하나의 목표 줄 수
    for (rel, d), n in zip(data, counts):
        body = d if d.endswith(b"\n") or not d else d + b"\n"
        for tier, target in (("small", 0), ("mid", per_file // 4), ("big", per_file)):
            k = max(1, -(-target // max(1, n)))                              # 올림 나눗셈
            dst = out / tier / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(d if tier == "small" else body * k)
    return out


def run(rs: Optional[RuleSet] = None, quick: bool = False) -> GateResult:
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


def _run_impl(rs: Optional[RuleSet] = None, quick: bool = False) -> GateResult:
    from . import selftest as ST
    from . import profiles
    from .scanner import scan, collect_files
    from .guideline_import import _regex_perf

    rs = rs or load_rules()
    res = GateResult(started_at=_dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                     ruleset_version=str(rs.meta.get("ruleset_version", "-")), rule_count=rs.rule_count)
    t0 = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="qg_"))
    try:
        # G1 자체검증
        st = ST.run(rs, quick=False)
        res.gates.append(Gate("G1", "지표 자체검증 전체", st.passed, "\n".join(c.name + ": " + c.detail.splitlines()[0]
                                                                       for c in st.failed[:8]), st.summary()))
        # G2 규칙 위생
        probs = []
        names_seen: Dict[str, str] = {}
        for r in rs.rules:
            if not re.match(r"^[A-Z][A-Z0-9]*-C\d-\d{3}$", r.id):
                probs.append(f"{r.id}: id 형식 (예: KR-C1-001)")
            for k in ("name", "description", "remediation", "bad"):
                if not getattr(r, k, "").strip():
                    probs.append(f"{r.id}: {k} 없음")
            if not r.cwe:
                probs.append(f"{r.id}: CWE 없음")
            if not r.guidelines:
                probs.append(f"{r.id}: 근거 지침 없음")
            if r.severity in ("높음", "중간") and not r.good.strip():
                probs.append(f"{r.id}: 높음·중간 규칙은 안전 예시(good)가 있어야 함")
            if r.name in names_seen:
                probs.append(f"{r.id}: 이름 중복 ({names_seen[r.name]})")
            names_seen[r.name] = r.id
            for label, rx in (("pattern", r.regex), ("not_pattern", r.not_regex), ("requires_in_file", r.require_regex),
                              ("suppress_if_file_matches", r.suppress_regex), ("requires_nearby", r.nearby_regex),
                              ("not_nearby", r.not_nearby_regex)):
                if rx is not None:
                    ok, t = _regex_perf(rx.pattern)
                    if not ok:
                        probs.append(f"{r.id}: {label} 병목 패턴 ({t:.2f}초)")
        res.gates.append(Gate("G2", "규칙 위생 (필수 항목·id·이름 중복·정규식 성능)", not probs, "\n".join(probs[:12]),
                              f"규칙 {rs.rule_count}개 검사"))
        # 벤치 코퍼스
        bench = _bench_corpus(tmp, 20000 if quick else 60000)
        # G3 결정성
        a = scan(bench, rs, workers=1)
        b = scan(bench, rs, workers=1)
        res.gates.append(Gate("G3", "결정성 (동일 대상 2회 점검 결과 동일)", _key(a.findings) == _key(b.findings),
                              "" if _key(a.findings) == _key(b.findings) else "두 번의 결과가 다릅니다.",
                              f"{a.files_scanned}개 파일 · {len(a.findings)}건"))
        # G4 병렬 = 직렬
        c = scan(bench, rs, workers=2)
        same = _key(a.findings) == _key(c.findings) and c.workers == 2
        res.gates.append(Gate("G4", "병렬(워커 2) = 직렬 결과", same,
                              "" if same else (f"직렬 {len(a.findings)} / 병렬 {len(c.findings)}" if c.workers == 2
                                               else "병렬 경로가 실행되지 않았습니다(직렬로 전환됨) - 오류 로그를 확인하세요."),
                              f"워커 {c.workers}"))
        # G5 지표 선택 정합성
        bad = []
        superseded = {x for r in rs.rules for x in r.supersedes}
        full_key = {k for k in _key(a.findings) if k[0] not in superseded}
        for name in profiles.BUILTIN:
            ids = profiles.resolve_ids(name, rs)
            sub = scan(bench, rs.subset(ids), workers=1)
            expect = {k for k in full_key if k[0] in ids}
            got = {k for k in _key(sub.findings) if k[0] not in superseded}
            if expect != got:
                bad.append(f"{name}: 기대 {len(expect)} / 실제 {len(got)}")
        # v6.8 가이드 항목 · 스패로우 체커 대응표 무결성 (표의 규칙이 지표에 있고, 49 항목 규칙은 행안부 지침 태그를 가짐)
        from . import rulemap
        bad += rulemap.integrity_report(rs)
        n49 = sum(1 for _k, _n, ids, _t in rulemap.guide_items("MOIS-KISA-SDS", rs) if ids)
        res.gates.append(Gate("G5", "지표 선택 정합성 (프로필 부분집합 = 전체 결과 필터 · 가이드 항목/체커 대응표 무결성)", not bad, "\n".join(bad),
                              f"내장 프로필 {len(profiles.BUILTIN)}개 · 행안부 49 항목 중 자동 점검 {n49} · 스패로우 체커 {len(rulemap.SPARROW_CHECKER_RULES)}"))
        # G6 성능 - 실행 PC 속도 계수로 하한을 보정하고(느린 PC 에서 억울하게 실패하지 않도록),
        #          처리량은 파일 캐시가 데워진 2회차(b) 기준. 파일 단위 검사는 정규식 병목을 잡는다.
        factor, ref_sec = cpu_factor()
        min_lps = int(MIN_LINES_PER_SEC * factor) // 100 * 100
        lps = max(a.lines_scanned / max(a.duration_sec, 1e-6), b.lines_scanned / max(b.duration_sec, 1e-6))
        slow_files = []
        worst = 0.0
        t_each = time.perf_counter()
        big = [p for p in collect_files(bench) if p.parts[-len(p.relative_to(bench).parts)] == "big"][:120]
        for p in big:
            t1 = time.perf_counter()
            scan(p, rs, workers=1)
            dt = time.perf_counter() - t1
            worst = max(worst, dt)
            if dt > MAX_FILE_SEC:
                slow_files.append(f"{p.name}: {dt:.1f}초")
        perf_ok = lps >= min_lps and not slow_files
        why = "\n".join(slow_files[:6]) if slow_files else (
            f"처리량 {lps:,.0f}줄/초 < 하한 {min_lps:,}줄/초 (기준 {MIN_LINES_PER_SEC:,} × 속도 계수 {factor:.2f})" if not perf_ok else "")
        res.gates.append(Gate("G6", f"성능 (직렬 ≥ {MIN_LINES_PER_SEC:,}줄/초 × PC 속도 계수 · 파일당 ≤ {MAX_FILE_SEC}초)", perf_ok, why,
                              f"{lps:,.0f}줄/초 (하한 {min_lps:,} · 속도 계수 {factor:.2f}) · {b.lines_scanned:,}줄 {b.duration_sec:.1f}초 · "
                              f"파일 {len(big)}개 개별 검사 최대 {worst:.2f}초"))
        # G7 도구 자체 점검
        # v6.0: 공통 엔진(app) + 서버(server) + 클라이언트(client) 를 모두 이 도구로 점검한다
        root_dir = Path(__file__).resolve().parent.parent
        counts = {"높음": 0, "중간": 0, "낮음": 0, "정보": 0}
        bad_self = []
        for pkg in ("app", "server", "client"):
            d = root_dir / pkg
            if not d.is_dir():
                continue
            self_res = scan(d, rs, workers=1)
            for k, v in self_res.counts().items():
                counts[k] = counts.get(k, 0) + v
            bad_self += [f"{pkg}/{f['rel_path']}:{f['line_no']} {f['rule_id']} {f['snippet'][:60]}" for f in self_res.findings
                         if f["severity"] in ("높음", "중간", "낮음")]
        res.gates.append(Gate("G7", "도구 자체 점검 — app · server · client (높음·중간·낮음 0건)", not bad_self, "\n".join(bad_self[:10]),
                              f"높음 {counts['높음']} / 중간 {counts['중간']} / 낮음 {counts['낮음']} / 정보 {counts['정보']}"))
        # G8 결과 정합성: 임시 DB·리포트
        try:
            from . import db, report
            saved = (config.DATA_DIR, config.REPORT_DIR, config.LOG_DIR, config.DB_PATH)
            config.DATA_DIR = tmp / "data"; config.REPORT_DIR = tmp / "data" / "reports"
            config.LOG_DIR = tmp / "data" / "logs"; config.DB_PATH = tmp / "data" / "gate.db"
            try:
                config.ensure_dirs(); db.init_db()
                vuln = config.RULES_DIR / "selftest" / "vuln"
                r8 = scan(vuln, rs, workers=1)
                sid = db.start_scan(str(vuln), rs.meta, rs.rule_count)
                db.save_findings(sid, r8.findings)
                cnt = r8.counts()
                stats = dict(cnt); stats.update({"status": "완료", "files_scanned": r8.files_scanned, "files_skipped": 0,
                                                 "total_findings": len(r8.findings), "error_count": 0, "duration_sec": 0,
                                                 "report_path": "", "확정": 0, "검토": 0})
                db.finish_scan(sid, stats)
                paths = report.save_reports({"scan_id": sid, "scan_date": _dt.date.today().isoformat(), "target_path": str(vuln),
                                             "files_scanned": r8.files_scanned, "files_skipped": 0, "lines_scanned": r8.lines_scanned,
                                             "suppressed": 0, "truncated": 0, "duration_sec": 0}, r8.findings, rs)
                n_db = len(db.get_findings(sid))
                n_csv = sum(1 for _ in csv.reader(open(paths["csv"], encoding="utf-8-sig"))) - 1
                html = Path(paths["html"]).read_text(encoding="utf-8")
                m = re.search(r"합계\s*<b>(\d+)</b>", html)
                n_html = int(m.group(1)) if m else -1
                rec = db.get_scan(sid)
                n_rec = int(rec["total_findings"]) if rec else -1
                ok8 = len(r8.findings) == n_db == n_csv == n_rec == n_html
                res.gates.append(Gate("G8", "결과 정합성 (엔진 = DB = CSV = 점검 기록 = HTML)", ok8,
                                      "" if ok8 else f"엔진 {len(r8.findings)} / DB {n_db} / CSV {n_csv} / 기록 {n_rec} / HTML {n_html}",
                                      f"{len(r8.findings)}건"))
            finally:
                config.DATA_DIR, config.REPORT_DIR, config.LOG_DIR, config.DB_PATH = saved
        except Exception as exc:                    # noqa: BLE001
            res.gates.append(Gate("G8", "결과 정합성", False, f"검사 오류: {exc}"))
        # G9 오탐 회귀 코퍼스
        fp_dir = config.RULES_DIR / "selftest" / "clean"
        fps = [p for p in fp_dir.rglob("fp_regress_*") if p.is_file()] + [p for p in fp_dir.rglob("FpRegress*") if p.is_file()]
        hits = []
        for p in fps:
            r9 = scan(p, rs, workers=1)
            hits += [f"{f['rule_id']} {p.name}:{f['line_no']} {f['snippet'][:60]}" for f in r9.findings]
        res.gates.append(Gate("G9", "오탐 회귀 코퍼스 0건", not hits and bool(fps), "\n".join(hits[:10]) if hits else ("회귀 코퍼스 없음" if not fps else ""),
                              f"파일 {len(fps)}개"))
        # G10 타 도구 연동 왕복 정합성 (v2.4): 4가지 형식으로 내보낸 파일을 다시 읽어 비교하면 전부 '정확 일치'여야 한다.
        #     최근 점검 이력이 있으면 그 결과로, 없으면(새 설치·배포판 빌드) 위 벤치 코퍼스 점검 결과(a)로 DB 없이 검증한다.
        try:
            from . import interop, db as _db
            _db.init_db()
            latest = _db.list_scans(1)
            bad10 = []
            if latest:
                sid = int(latest[0]["id"])
                data10 = None
                n10 = int(latest[0]["total_findings"] or 0)
                src10 = f"최근 점검 {n10}건"
            else:
                sid = 0
                meta10 = {"id": 0, "scan_date": _dt.date.today().isoformat(), "target_path": str(bench),
                          "ruleset_version": str(rs.meta.get("ruleset_version", "-")), "profile": "전체"}
                data10 = (meta10, [dict(f) for f in a.findings])
                src10 = f"벤치 코퍼스 {len(a.findings)}건"
            for fmt in interop.FORMATS:
                outp = interop.export(sid, fmt, tmp / f"rt_{fmt}{interop.FORMATS[fmt]}", data=data10)
                r = interop.compare(sid, outp, tolerance=0, data=data10)
                c = r.counts()
                n_info = sum(1 for pp in r.pairs if pp.ours is not None and pp.kind == "info")
                if c["exact"] != r.n_ours - n_info or c["ours_only"] or c["theirs_only"] or c["location"] or c["family"] or c["file"] or c["scope"]:
                    bad10.append(f"{fmt}: {r.summary()}")
            # v6.1: 큰 줄 번호(1만 줄 넘는 압축 JS) · 쉼표 있는 경로 · 같은 줄 중복 발견의 왕복도 확인 (실제 PC 회귀: 4자리 잘림)
            big = [dict(f) for f in a.findings[:3]]
            for k, f in enumerate(big):
                f["line_no"] = 10582 + k * 12345
                f["rel_path"] = "lib/min,ified dir/yex.release.js"
            meta_b = {"id": 0, "scan_date": _dt.date.today().isoformat(), "target_path": str(bench),
                      "ruleset_version": str(rs.meta.get("ruleset_version", "-")), "profile": "전체"}
            for fmt in interop.FORMATS:
                outp = interop.export(0, fmt, tmp / f"rt_big_{fmt}{interop.FORMATS[fmt]}", data=(meta_b, big))
                r = interop.compare(0, outp, tolerance=0, data=(meta_b, big))
                c = r.counts()
                n_info = sum(1 for pp in r.pairs if pp.ours is not None and pp.kind == "info")
                if c["exact"] != r.n_ours - n_info or c["file"] or c["ours_only"] or c["theirs_only"]:
                    bad10.append(f"{fmt}(큰 줄 번호·특수 경로): {r.summary()}")
            res.gates.append(Gate("G10", "타 도구 연동 왕복 정합성 (내보내기 → 가져오기 → 비교 = 정확 일치)", not bad10, "\n".join(bad10),
                                  f"형식 4종 · {src10} · 큰 줄 번호 왕복"))
        except Exception as exc:                        # noqa: BLE001
            res.gates.append(Gate("G10", "타 도구 연동 왕복 정합성", False, f"{exc.__class__.__name__}: {exc}", ""))
        # G11 지표 중복 없음 (v2.9): 국제·국내 표준을 모두 담되 같은 항목이 두 규칙으로 겹쳐 보고되지 않아야 한다.
        #     (a) 같은 패턴을 가진 규칙 없음 (b) 같은 줄에 같은 기준 지표(KISA 번호)의 규칙 2개가 걸리면 supersedes 관계가 있어야 함
        #     (c) 모든 규칙은 기준 지표(KISA 49) 또는 추가 지표 근거(origin) 중 하나에 대응
        try:
            from . import interop as _io
            from collections import defaultdict as _dd
            probs11: List[str] = []
            pat_seen: Dict[str, str] = {}
            for r in rs.rules:
                key = (r.regex.pattern, ",".join(sorted(r.languages)))
                if key in pat_seen:
                    probs11.append(f"{r.id}: {pat_seen[key]} 와 패턴·언어 동일")
                pat_seen[key] = r.id
                if not _io.kisa_nos_of_rule(r.id, r.cwe) and not (r.origin or "").strip():
                    probs11.append(f"{r.id}: 기준 지표(KISA 49) 대응도 추가 지표 근거(origin)도 없음")
            byid11 = {r.id: r for r in rs.rules}
            seen_pairs: set = set()
            for res11 in (a, scan(config.RULES_DIR / "selftest" / "vuln", rs, workers=1)):
                by_line: Dict[Tuple[str, int], List[str]] = _dd(list)
                for f in res11.findings:
                    by_line[(f["rel_path"], int(f["line_no"] or 0))].append(f["rule_id"])
                for (relp, ln), ids in by_line.items():
                    ids = sorted(set(ids))
                    for x in range(len(ids)):
                        for y in range(x + 1, len(ids)):
                            ra, rb = byid11[ids[x]], byid11[ids[y]]
                            ka = set(_io.kisa_nos_of_rule(ra.id, ra.cwe)); kb = set(_io.kisa_nos_of_rule(rb.id, rb.cwe))
                            same_item = (ka & kb) or (not ka and not kb and ra.cwe == rb.cwe)
                            sup = rb.id in (ra.supersedes or []) or ra.id in (rb.supersedes or [])
                            if same_item and not sup and (ra.id, rb.id) not in seen_pairs:
                                seen_pairs.add((ra.id, rb.id))
                                probs11.append(f"{ra.id} + {rb.id}: 같은 기준 지표를 같은 줄에서 중복 보고 ({relp}:{ln}) — supersedes 필요")
            res.gates.append(Gate("G11", "지표 중복 없음 (동일 패턴 · 같은 줄 같은 지표 중복 보고 · 기준/근거 누락)", not probs11,
                                  "\n".join(probs11[:10]), f"규칙 {rs.rule_count}개 · 코퍼스 2종"))
        except Exception as exc:                        # noqa: BLE001
            res.gates.append(Gate("G11", "지표 중복 없음", False, f"{exc.__class__.__name__}: {exc}", ""))
        # G12 개인정보·비밀 하드코딩 (v6.3)
        try:
            pii, n_files = self_audit_pii(root_dir)
            res.gates.append(Gate("G12", "개인정보·비밀 하드코딩 0건 (도구 소스 · 배치 · 설치 스크립트 · 문서)", not pii, "\n".join(pii[:10]),
                                  f"파일 {n_files}개 · 주민번호 · 전화 · 이메일 · 카드 · 비밀번호/토큰 상수 · 개인 PC 경로"))
        except Exception as exc:                        # noqa: BLE001
            res.gates.append(Gate("G12", "개인정보·비밀 하드코딩 0건", False, f"{exc.__class__.__name__}: {exc}", ""))
    except Exception as exc:                        # noqa: BLE001
        logger.error("qualitygate.run", "품질 게이트 실행 중 예외", exc)
        res.gates.append(Gate("G0", "품질 게이트 실행", False, str(exc)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res.duration_sec = time.time() - t0
    logger.info("qualitygate.run", res.summary())
    return res


# ---------------------------------------------------------------- G12 개인정보·비밀 하드코딩 (v6.3)
_PII_PATTERNS = [
    ("주민등록번호", re.compile(r"(?<![0-9])[0-9]{2}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])-[1-4][0-9]{6}(?![0-9])")),
    ("휴대전화번호", re.compile(r"(?<![0-9])01[016789]-[0-9]{3,4}-[0-9]{4}(?![0-9])")),
    ("이메일 주소", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")),
    ("카드번호", re.compile(r"(?<![0-9])([0-9]{4}-){3}[0-9]{4}(?![0-9])")),
    ("비밀번호·토큰 상수", re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*[\"'][^\"'\n]{6,}[\"']")),
    ("개인 PC 경로", re.compile(r"(?i)[A-Z]:\\Users\\(?!<|사용자|%|\{)[A-Za-z0-9_.-]+\\")),
]
_PII_ALLOW = ("example.com", "example.org", "localhost", "noreply@", "@example", "<이메일>", "user@")
_PII_SKIP_DIRS = {"__pycache__", "backup", "build", "dist", "data", "data_server", ".venv", "venv", "offline_packages", "rules", "샘플점검대상"}
_PII_EXTS = {".py", ".bat", ".txt", ".md", ".json", ".js", ".css", ".html", ".cfg", ".ini"}
# 실행하면서 생기는 기록 파일(설치·빌드 로그, 환경점검 결과 등)은 '배포되는 소스'가 아니므로 검사하지 않는다 — 실제 PC 경로가 적히는 것이 정상
_PII_SKIP_NAME = re.compile(r"(?i)(로그|log|설치정보|검증결과|환경점검|콘솔출력|\.spec$|~\$)")
_PII_MAX_BYTES = 2 * 1024 * 1024


def self_audit_pii(root_dir: Optional[Path] = None) -> Tuple[List[str], int]:
    """도구 자체 소스(app·server·client·installer·루트 스크립트·배치)에서 개인정보·비밀 상수를 찾는다.
    지표 코퍼스(rules)·예제(샘플점검대상)는 '일부러 넣은 시험 데이터'라 제외. 반환: (문제 목록, 검사한 파일 수)."""
    root_dir = root_dir or Path(__file__).resolve().parent.parent
    probs: List[str] = []
    n = 0
    targets: List[Path] = []
    for pkg in ("app", "server", "client", "installer", "docs"):
        d = root_dir / pkg
        if d.is_dir():
            targets += [p for p in d.rglob("*") if p.is_file() and not (set(p.relative_to(root_dir).parts) & _PII_SKIP_DIRS)]
    targets += [p for p in root_dir.iterdir() if p.is_file()]
    for p in sorted(set(targets)):
        if p.suffix.lower() not in _PII_EXTS or _PII_SKIP_NAME.search(p.name):
            continue
        try:
            if p.stat().st_size > _PII_MAX_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        n += 1
        rel = p.relative_to(root_dir).as_posix()
        for ln, line in enumerate(text.splitlines(), 1):
            if "noqa: pii" in line:
                continue
            for name, rx in _PII_PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                hit = m.group(0)
                if any(a in hit.lower() for a in _PII_ALLOW):
                    continue
                if name == "비밀번호·토큰 상수" and re.search(r"(?i)(placeholder|예\)|예:|<|\{|\*{3}|xxxx|형식|설명)", line):
                    continue
                probs.append(f"{rel}:{ln} {name}: {hit[:40]}")
                break
    return probs, n


def self_audit(rs: Optional[RuleSet] = None) -> Tuple[bool, str]:
    """v6.3: 빌드 때마다 도는 '도구 자체 보안·개인정보 점검' = G7(자체 SAST, 루트 스크립트 포함) + G12(개인정보·비밀).
    반환 (통과 여부, 사람이 읽는 결과)."""
    from .scanner import scan
    rs = rs or load_rules()
    root_dir = Path(__file__).resolve().parent.parent
    bad: List[str] = []
    counts = {"높음": 0, "중간": 0, "낮음": 0, "정보": 0}
    for pkg in ("app", "server", "client", "installer"):
        d = root_dir / pkg
        if d.is_dir():
            r = scan(d, rs, workers=1)
            for k, v in r.counts().items():
                counts[k] = counts.get(k, 0) + v
            bad += [f"{pkg}/{f['rel_path']}:{f['line_no']} {f['rule_id']} {f['snippet'][:60]}" for f in r.findings if f["severity"] in ("높음", "중간", "낮음")]
    scripts = [p for p in root_dir.iterdir() if p.is_file() and p.suffix == ".py"]
    if scripts:
        tmpd = Path(tempfile.mkdtemp(prefix="selfaudit_"))
        try:
            for p in scripts:
                shutil.copy2(p, tmpd / p.name)
            r = scan(tmpd, rs, workers=1)
            for k, v in r.counts().items():
                counts[k] = counts.get(k, 0) + v
            bad += [f"{f['rel_path']}:{f['line_no']} {f['rule_id']} {f['snippet'][:60]}" for f in r.findings if f["severity"] in ("높음", "중간", "낮음")]
        finally:
            shutil.rmtree(tmpd, ignore_errors=True)
    pii, n_files = self_audit_pii(root_dir)
    lines = [f"[{'통과' if not bad else '실패'}] 소스 자체 SAST (app · server · client · installer · 루트 스크립트) — "
             f"높음 {counts['높음']} / 중간 {counts['중간']} / 낮음 {counts['낮음']} / 정보 {counts['정보']}"] + ["      " + b for b in bad[:20]]
    lines += [f"[{'통과' if not pii else '실패'}] 개인정보·비밀 하드코딩 (파일 {n_files}개 · 주민번호 · 전화 · 이메일 · 카드 · 비밀번호/토큰 상수 · 개인 PC 경로) — {len(pii)}건"]
    lines += ["      " + x for x in pii[:20]]
    return (not bad and not pii), "\n".join(lines)


def _standards_html() -> str:
    """v2.8: 품질 게이트 보고서 끝에 표준 대응표를 붙인다(감리 근거)."""
    try:
        from . import standards
        from .rules import load_rules
        return standards.html_table(load_rules())
    except Exception as exc:                        # noqa: BLE001
        logger.error("qualitygate.standards", "표준 대응표 생성 실패", exc)
        return ""


def save_report(res: GateResult) -> Optional[Path]:
    try:
        d = config.REPORT_DIR / REPORT_SUBDIR
        d.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        txt = res.text()
        (d / f"품질게이트_{stamp}.txt").write_text(txt, encoding="utf-8")
        import html as _h
        rows = "".join(f"<tr><td class='{'ok' if g.passed else 'ng'}'>{'통과' if g.passed else '실패'}</td><td>{g.code}</td>"
                       f"<td>{_h.escape(g.name)}</td><td>{_h.escape(g.metric)}</td><td><pre>{_h.escape(g.detail)}</pre></td></tr>" for g in res.gates)
        (d / f"품질게이트_{stamp}.html").write_text(
            f"<!DOCTYPE html><html lang='ko'><head><meta charset='utf-8'><title>[{config.APP_ORG}] 품질 게이트 {stamp}</title>"
            "<style>body{font-family:'Malgun Gothic',sans-serif;padding:24px;background:#f4f6f8;color:#1b2631}"
            "table{border-collapse:collapse;background:#fff}td,th{border:1px solid #cfd8dc;padding:8px 12px;vertical-align:top}"
            "td.ok{color:#1e8449;font-weight:bold}td.ng{color:#c0392b;font-weight:bold}pre{margin:0;white-space:pre-wrap;font-size:12px}"
            "footer{color:#52616b;font-size:12px;margin-top:16px}</style></head><body>"
            f"<h1>[{config.APP_ORG}] 품질 게이트</h1><p><b>{_h.escape(res.summary())}</b> · {res.started_at}</p>"
            f"<table><tr><th>결과</th><th>코드</th><th>게이트</th><th>측정</th><th>상세</th></tr>{rows}</table>"
            f"<div style='margin-top:20px'>{_standards_html()}</div>"
            f"<footer>{config.copyright_text()}</footer></body></html>", encoding="utf-8")
        return d / f"품질게이트_{stamp}.html"
    except Exception as exc:                        # noqa: BLE001
        logger.error("qualitygate.save_report", "보고서 저장 실패", exc)
        return None
