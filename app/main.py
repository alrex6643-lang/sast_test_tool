# -*- coding: utf-8 -*-
"""공통 엔진 진입점 (v6.0: 서버 · 클라이언트가 같이 쓰는 콘솔).

클라이언트 화면 : python -m app.main            (= python -m client.main)
서버(웹 서비스) : python -m app.main --server   (= python -m server.main --host 0.0.0.0 --port 8443)
콘솔 점검       : python -m app.main --cli "C:\\project\\myapp"   (화면 없이 점검 + 리포트 생성)
"""
from __future__ import annotations

import json

import argparse
import sys
from pathlib import Path
from typing import Optional

from . import config, db, logger, report
from .rules import load_rules
from .scanner import scan


def run_selftest() -> int:
    """지표·엔진 자체검증을 실행하고 결과 리포트를 남긴다. 실패 시 종료코드 5."""
    from . import selftest
    config.ensure_dirs()
    rs = load_rules()
    res = selftest.run(rs, quick=False)
    print(res.summary())
    for c in res.failed:
        print(" [실패]", c.name)
        for line in c.detail.splitlines():
            print("        ", line)
    path = selftest.save_report(res)
    if path:
        print("리포트 :", path)
    return 0 if res.passed else 5


def run_cli(target: str, workers: int | None = None, profile: str | None = None, no_pdf: bool = False) -> int:
    from . import profiles
    config.ensure_dirs()
    db.init_db()
    rs_full = load_rules()
    if rs_full.rule_count == 0:
        print("[오류] 점검 지표를 불러오지 못했습니다:", config.RULES_DIR)
        return 2
    if profile and profile not in profiles.names():
        print(f"[오류] 프로필 '{profile}' 이(가) 없습니다. 사용 가능: {', '.join(profiles.names())}")
        return 2
    rs = profiles.apply(rs_full, profile)
    if rs.rule_count == 0:
        print(f"[오류] 프로필 '{rs.meta.get('profile')}' 에 적용할 규칙이 없습니다.")
        return 2

    print(f"점검 지표 : {rs.meta.get('ruleset_name')} v{rs.meta.get('ruleset_version')} "
          f"({rs.meta.get('ruleset_updated')}) · 적용 프로필 {profiles.summary(rs)}")
    print(f"점검 대상 : {target}")

    if not Path(target).exists():
        msg = f"점검 대상 경로를 찾을 수 없습니다: {target}"
        logger.error("main.run_cli", msg)
        db.log_error(None, "오류", "cli", msg)
        print("[오류]", msg)
        return 4

    scan_id = db.start_scan(target, rs.meta, rs.rule_count)
    result = scan(Path(target), rs, workers=workers,
                  on_error=lambda m: db.log_error(scan_id, "오류", "cli", m))
    counts = result.counts()
    counts["확정"] = sum(1 for f in result.findings if f.get("confidence") == "확정")
    counts["검토"] = len(result.findings) - counts["확정"]
    row = db.get_scan(scan_id)
    info = {
        "scan_id": scan_id,
        "scan_date": row["scan_date"] if row else "",
        "target_path": target,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "lines_scanned": result.lines_scanned,
        "suppressed": result.suppressed,
        "flow_suppressed": result.flow_suppressed,
        "vendor_skipped": list(result.vendor_skipped),
        "test_findings": result.test_findings,
        "fp_suppressed": result.fp_suppressed,
        "truncated": len(result.truncated),
        "duration_sec": result.duration_sec,
    }
    db.save_findings(scan_id, result.findings)
    paths = report.save_reports(info, result.findings, rs)
    stats = dict(counts)
    stats.update({
        "status": "완료", "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped, "total_findings": len(result.findings),
        "error_count": len(result.errors), "duration_sec": round(result.duration_sec, 2),
        "report_path": paths.get("html", ""),
        "note": json.dumps({"suppressed": result.suppressed, "flow_suppressed": result.flow_suppressed,
                            "vendor_skipped": list(result.vendor_skipped)[:200], "test_findings": result.test_findings, "fp_suppressed": result.fp_suppressed}, ensure_ascii=False),
    })
    db.finish_scan(scan_id, stats)

    print(f"파일 {result.files_scanned}개 · {result.lines_scanned:,}줄 점검 (제외 {result.files_skipped}개) · "
          f"{result.duration_sec:.1f}초 · 워커 {result.workers} · 오탐억제 {result.suppressed}건 (데이터 흐름 {result.flow_suppressed}건)"
          + (f" · 서드파티 라이브러리 제외 {len(result.vendor_skipped)}개" if result.vendor_skipped else "")
          + (f" · 테스트 코드 {result.test_findings}건(검토)" if result.test_findings else "")
          + (f" · 오탐 확정 목록으로 제외 {result.fp_suppressed}건" if result.fp_suppressed else "")
          + (f" · 증분 캐시 재사용 {result.cache_hits}개 파일" if getattr(result, "cache_hits", 0) else ""))
    if result.truncated:
        print(f"[안내] 파일당 상한(규칙당 {config.MAX_PER_RULE_PER_FILE}건)에 걸린 곳 {len(result.truncated)}개 "
              f"- 자동생성 코드일 가능성이 큽니다.")
    if not no_pdf:                                                  # v3.0: PDF 상세 조치 보고서 자동 생성 (--no-pdf 로 끔)
        try:
            from . import pdf_report
            from .doc_export import ensure_gui_app
            ensure_gui_app()
            out_pdf = pdf_report.render(scan_id, None, rs)
            print(f"리포트(pdf)  : {out_pdf}")
        except Exception as exc:                                    # noqa: BLE001
            logger.error("main.auto_pdf", "PDF 자동 생성 실패", exc)
            print(f"[안내] PDF 자동 생성 실패: {exc} (--pdf {scan_id} 로 다시 시도)")
    print(f"점검번호 : {scan_id}")
    print(f"발견 : 총 {len(result.findings)}건 "
          f"(높음 {counts['높음']} / 중간 {counts['중간']} / "
          f"낮음 {counts['낮음']} / 정보 {counts['정보']})")
    for k, v in paths.items():
        print(f"리포트({k}) : {v}")
    print(f"DB : {config.DB_PATH}")
    return 0


def run_gate(quick: bool = False) -> int:
    """품질 게이트(상용 출하 기준 12개). 실패 시 종료코드 10."""
    from . import qualitygate
    config.ensure_dirs()
    rs = load_rules()
    print(f"{config.APP_NAME} v{config.APP_VERSION} - 품질 게이트 실행 중… (1~3분)")
    res = qualitygate.run(rs, quick=quick)
    print(res.text())
    path = qualitygate.save_report(res)
    if path:
        print("보고서 :", path)
    return 0 if res.passed else 10


def run_selfaudit() -> int:
    """v6.3: 도구 자체 보안·개인정보 점검(빌드 4단계). 실패 시 종료코드 11."""
    from . import qualitygate
    config.ensure_dirs()
    print(f"{config.APP_NAME} v{config.APP_VERSION} - 도구 자체 보안·개인정보 점검")
    ok, text = qualitygate.self_audit(load_rules())
    print(text)
    print("자체 보안·개인정보 점검 " + ("통과" if ok else "실패 - 위 항목을 고친 뒤 다시 빌드하세요"))
    return 0 if ok else 11


def run_check(include_sample: bool = True) -> int:
    """환경 체크리스트(설치 → 구동 확인). 실패 항목이 있으면 종료코드 8."""
    from . import envcheck

    def show(it):
        print(f"[{it.status}] {it.no:>2}. {envcheck.pad(it.name, 40)} {it.detail}", flush=True)
        if it.status != envcheck.OK and it.fix:
            for k, ln in enumerate(it.fix.splitlines()):
                print(("        → " if k == 0 else "          ") + ln, flush=True)

    print(f"{config.APP_NAME} v{config.APP_VERSION} - 환경 체크리스트")
    print(f"프로그램 폴더 : {config.ROOT_DIR}")
    print("-" * 96)
    res = envcheck.run(progress=show, include_sample=include_sample)
    print("-" * 96)
    print(res.text().splitlines()[-1])
    path = envcheck.save_report(res)
    if path:
        print("결과 저장 :", path)
    return 0 if res.passed else 8


def run_import_guideline(path: str, preview: bool = False) -> int:
    """지침 파일을 화면 없이 검증·적용한다(배치 자동화·빌드 검증용). preview=True 면 갱신안·검증 결과만 보여 주고 적용하지 않는다(v6.1 서버 검토 단계). 실패 시 6."""
    from . import guideline_import as G, docs_gen, selftest
    p = G.build_proposal(Path(path))
    v = G.validate_proposal(p)
    print(G.report_text(p, v))
    if not p.changes:
        print("변경할 내용이 없습니다 (이미 최신).")
        return 0
    if not v.passed:
        print("[실패] 검증을 통과하지 못해 적용하지 않았습니다.")
        return 6
    if preview:
        print(f"[검토] 변경 {len(p.changes)}건 · 새 규칙 {len(p.new_rule_ids)}개 · 교체 {len(p.replaced_rule_ids)}개 — 검증 통과. 아직 적용하지 않았습니다(적용 버튼을 누르면 반영).")
        return 0
    ok, msg, backup = G.apply_proposal(p, v)
    print(msg)
    if not ok:
        return 6
    rs = load_rules()
    res = selftest.run(rs, quick=False)
    print(res.summary())
    if not res.passed:
        from . import updater
        if backup:
            updater.restore_backup(backup)
        print("[실패] 적용 후 자체검증에 실패해 이전 지표로 되돌렸습니다.")
        return 6
    docs_gen.write()
    return 0


def run_smoke() -> int:
    """창을 띄우지 않고 클라이언트 화면을 구성해 본다(배포판 검증용). v6.0: 화면은 client 패키지."""
    from client.main import smoke
    return smoke()


def _fatal_box(title: str, text: str) -> None:
    """창 없는 exe 에서도 치명적 오류를 사용자에게 보여 준다(Windows 메시지 상자)."""
    try:
        if sys.platform.startswith("win"):
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, text, title, 0x10)   # MB_ICONERROR
    except Exception as _ignored:                              # noqa: BLE001
        logger.quiet("main", _ignored)


def _ensure_streams() -> None:
    """창 없는(windowed) exe 는 stdout 이 없다. 이때 출력을 로그 파일로 돌려 놓는다.
    출력이 파이프·파일로 가면 Windows 는 cp949 를 쓰므로 ✓ 같은 기호에서 죽지 않도록 UTF-8 로 맞춘다."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception as _ignored:                      # noqa: BLE001
                logger.quiet("main", _ignored)
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        config.ensure_dirs()
        f = open(config.LOG_DIR / "콘솔출력.txt", "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = f
        if sys.stderr is None:
            sys.stderr = f
    except Exception as _ignored:                              # noqa: BLE001
        logger.quiet("main", _ignored)


def run_gui() -> int:
    """v6.0: 화면 프로그램 = 클라이언트(client 패키지). 서버는 `python -m server.main`."""
    from client.main import run
    return run()


def run_pdf(scan_id: int, out: str | None = None) -> int:
    """화면 없이 PDF 상세 조치 보고서를 만든다(콘솔 exe · 자동화용)."""
    config.qt_offscreen()
    from PySide6.QtGui import QGuiApplication
    from pathlib import Path
    from . import pdf_report
    config.ensure_dirs()
    db.init_db()
    if QGuiApplication.instance() is None:
        QGuiApplication(sys.argv)                                        # 글꼴·PDF 렌더링에 필요(인스턴스는 Qt 가 보관)
    path = pdf_report.render(scan_id, Path(out) if out else None, progress=lambda m: print("  " + m))
    print(f"PDF 보고서 : {path}")
    return 0


def run_pentest(target: str, out: Optional[str] = None) -> int:
    """v3.3: 모의해킹 사전점검을 콘솔에서 실행한다. 공격을 하지 않으며 네트워크를 차단한 채 소스만 읽는다."""
    from pathlib import Path
    from . import pentest_guard as pg, pentest_report
    config.ensure_dirs()
    ap = pg.load_approval()
    if not ap.is_valid():
        print(f"[잠김] 승인 정보가 유효하지 않습니다: {ap.status_text()}")
        print("  화면의 [7 모의해킹 사전점검] 1단계에서 승인 정보를 저장한 뒤 다시 실행하세요.")
        return 2
    t = Path(target)
    if not t.exists():
        print(f"[오류] 대상이 없습니다: {target}")
        return 2
    rs = pg.load_rules()
    print(f"{config.APP_NAME} v{config.APP_VERSION} - 모의해킹 사전점검 (지표 {rs.version} · {len(rs.rules)}개 · 네트워크 차단 · 정적 점검)")
    pg.audit("사전점검 시작(CLI)", f"승인번호={ap.approval_no} 대상={t}")
    res = pg.check_source_full(t)
    rows, st = res["findings"], res["stats"]
    n_d = sum(1 for r in rows if r["kind"] == pg.DESTRUCTIVE)
    print(f"  파일 {st['files']}개 · {st['lines']}줄 · {st['duration']}초 → 위험 지점 {len(rows)}건 (파괴 {n_d} / 비파괴 {len(rows) - n_d} · 확정 {st.get('n_confirmed', 0)})")
    for rid in sorted({r["id"] for r in rows}):
        fs = [r for r in rows if r["id"] == rid]
        print(f"    {rid} {fs[0]['name']} · {fs[0]['kind']} · {fs[0]['severity']} : {len(fs)}건")
    try:
        from .doc_export import ensure_gui_app
        ensure_gui_app()
    except Exception as exc:                        # noqa: BLE001
        logger.quiet("main.pentest.gui", exc)
    saved = pentest_report.save(rows, st, ap.__dict__, Path(out) if out else None)
    for k, v in saved.items():
        print(f"  {k.upper()} : {v}")
    return 0


def _is_server_exe() -> bool:
    """v6.3: 서버 배포판의 SecurityServer.exe 로 실행되면 인자 없이도 서버로 동작한다(구동 파일을 서버·클라이언트로 나눔)."""
    try:
        return bool(getattr(sys, "frozen", False)) and Path(sys.executable).stem.lower().startswith("securityserver")
    except Exception as _ignored:                              # noqa: BLE001
        logger.quiet("main.server_exe", _ignored)
        return False


def main() -> int:
    _ensure_streams()                                       # v6.3: 서버 경로보다 먼저 — 파이프(cp949)로 출력될 때 '—' 같은 글자에서 죽지 않도록
    if "--server" in sys.argv[1:] or _is_server_exe():      # v6.0: 서버(웹 서비스) — 나머지 인자는 server.main 이 해석
        from server.main import main as server_main
        return server_main([a for a in sys.argv[1:] if a != "--server"])
    ap = argparse.ArgumentParser(description=config.APP_NAME, add_help=True)
    ap.add_argument("--cli", metavar="경로", help="화면 없이 지정한 폴더를 점검합니다")
    ap.add_argument("--selftest", action="store_true", help="점검 지표·엔진 자체검증을 실행합니다")
    ap.add_argument("--workers", type=int, default=None, help="병렬 워커 수 (기본: CPU 수, 최대 4)")
    ap.add_argument("--profile", metavar="이름", help="적용할 지표 프로필 (기본: 화면에서 선택한 프로필). 예: 전체, 확정만, 높음·중간")
    ap.add_argument("--check", action="store_true", help="환경 체크리스트(설치→구동 확인)를 실행합니다")
    ap.add_argument("--check-quick", action="store_true", help="환경 체크리스트(예제 점검 제외)")
    ap.add_argument("--smoke", action="store_true", help="창을 띄우지 않고 화면 구성을 확인합니다(배포판 검증용)")
    ap.add_argument("--gate", action="store_true", help="품질 게이트 12개 항목(자체검증·결정성·병렬·선택 정합성·성능·자체점검·결과 정합성·오탐 회귀·타 도구 연동 왕복·지표 중복 없음·개인정보/비밀 0건)을 실행합니다")
    ap.add_argument("--docs", action="store_true", help="docs/점검항목_목록.md 를 표준지표에서 다시 만듭니다")
    ap.add_argument("--import-guideline", metavar="파일", help="지침 문서·규칙 표·지표 패키지를 화면 없이 검증·적용합니다")
    ap.add_argument("--preview-guideline", metavar="파일", help="지침 문서의 갱신안과 9단계 검증 결과만 보여 줍니다(적용하지 않음 · 서버 검토 단계)")
    ap.add_argument("--no-align-scope", action="store_true", help="--compare 때 '비교 범위 맞추기'(타 도구가 안 보는 파일 형식 제외)를 끕니다")
    ap.add_argument("--keep-info", action="store_true", help="--compare 때 '정보' 등급도 비교에 포함합니다 (기본: 제외)")
    ap.add_argument("--pdf", metavar="점검번호", type=int, help="점검 이력의 상세 조치 보고서를 PDF 로 만듭니다 (--out 으로 저장 위치 지정)")
    ap.add_argument("--no-pdf", action="store_true", help="--cli 점검 뒤 PDF 상세 조치 보고서 자동 생성을 끕니다 (기본: 자동 생성)")
    ap.add_argument("--pentest", metavar="폴더", help="모의해킹 사전점검(오프라인 정적 점검)을 화면 없이 실행하고 PDF·HTML·JSON 보고서를 저장합니다 (저장된 승인 정보가 유효해야 함)")
    ap.add_argument("--out", metavar="파일", help="--pdf 저장 위치 (기본: data\\reports\\PDF보고서\\)")
    ap.add_argument("--export", metavar="점검번호", type=int, help="점검 결과를 타 도구 형식으로 내보냅니다 (--format 지정, --out 저장 위치)")
    ap.add_argument("--format", metavar="형식", default="sonar", help="--export 형식: sonar | sarif | sparrow-csv | sparrow-xlsx (기본 sonar)")
    ap.add_argument("--compare", metavar=("점검번호", "결과파일"), nargs=2, help="점검 결과를 타 도구 결과 파일(스패로우 분석 보고서 PDF·CSV/XLSX · SonarQube JSON·SARIF)과 비교합니다")
    ap.add_argument("--tolerance", type=int, default=2, help="--compare 줄 허용 오차 (기본 2)")
    ap.add_argument("--server", action="store_true", help="서버(웹 서비스)를 실행합니다 (= python -m server.main, 옵션은 --server 뒤에 그대로)")
    ap.add_argument("--setup", action="store_true", help="처음 실행 준비(환경 체크리스트 + 바탕화면 바로가기)를 다시 합니다")
    ap.add_argument("--no-shortcut", action="store_true", help="--setup 때 바탕화면 바로가기를 만들지 않습니다")
    ap.add_argument("--pitch", action="store_true", help="v6.4: 발표자료(발표자료\\제품소개_v버전.pptx)를 현재 수치로 다시 만듭니다 (--out 으로 위치 지정)")
    ap.add_argument("--selfaudit", action="store_true", help="v6.3: 도구 자체 보안·개인정보 점검(소스 자체 SAST + 개인정보·비밀 하드코딩 검사)만 실행합니다")
    args = ap.parse_args()
    _ensure_streams()
    try:
        if args.selftest:
            return run_selftest()
        if args.check or args.check_quick:
            return run_check(include_sample=not args.check_quick)
        if args.smoke:
            return run_smoke()
        if args.cli:
            return run_cli(args.cli, args.workers, args.profile, args.no_pdf)
        if args.gate:
            return run_gate()
        if args.selfaudit:
            return run_selfaudit()
        if args.pitch:
            from pathlib import Path as _P
            from . import pitch
            config.ensure_dirs()
            out = pitch.build(_P(args.out) if args.out else None)
            if out is None:
                print("[경고] python-pptx 가 없어 발표자료를 만들지 못했습니다. pip install python-pptx")
                return 12
            print(f"발표자료 : {out}")
            return 0
        if args.pdf:
            return run_pdf(args.pdf, args.out)
        if args.pentest:
            return run_pentest(args.pentest, args.out)
        if args.export:
            from pathlib import Path
            from . import interop
            config.ensure_dirs()
            db.init_db()
            out = interop.export(args.export, args.format, Path(args.out) if args.out else None)
            print(f"{interop.FORMAT_LABEL[args.format]} : {out}")
            return 0
        if args.compare:
            from pathlib import Path
            from . import interop
            config.ensure_dirs()
            db.init_db()
            try:
                from .doc_export import ensure_gui_app
                ensure_gui_app()                                    # v3.0: PDF 산출물까지 만들기 위해 (안 되면 HTML·CSV·DOCX 만)
            except Exception as exc:                                # noqa: BLE001
                logger.error("main.compare", "PDF 준비 실패(화면 라이브러리 없음) — HTML·CSV·DOCX 만 저장", exc)
            print(f"[진행] 타 도구 결과 읽는 중 — {Path(args.compare[1]).name}", flush=True)
            res = interop.compare(int(args.compare[0]), Path(args.compare[1]), tolerance=args.tolerance,
                                  align_scope=not args.no_align_scope, skip_info=not args.keep_info)
            print(f"[진행] 비교 완료 ({res.duration:.1f}초) — 보고서 만드는 중 (HTML · CSV → DOCX → PDF)", flush=True)
            paths = interop.save_compare_report(res, Path(args.out) if args.out else None)
            print(res.summary())
            for k in ("html", "csv", "pdf", "docx"):
                if paths.get(k):
                    print(f"보고서({k}) : {paths[k]}")
            c = res.counts()
            return 0 if (c["ours_only"] + c["theirs_only"] + c["location"] + c["file"]) == 0 else 11
        if args.docs:
            from . import docs_gen
            print("문서 생성 :", docs_gen.write())
            return 0
        if args.import_guideline:
            return run_import_guideline(args.import_guideline)
        if args.preview_guideline:
            return run_import_guideline(args.preview_guideline, preview=True)
        if args.setup:                        # 화면 없이 준비 (콘솔 exe 용 · 빌드 검증용)
            from . import firstrun
            return firstrun.run_console(make_shortcut=not args.no_shortcut)
        return run_gui()
    except Exception as exc:                       # noqa: BLE001
        logger.error("main", "프로그램 실행 실패", exc)
        print(f"[오류] {exc}")
        _fatal_box(config.APP_NAME,
                   f"프로그램을 시작하지 못했습니다.\n\n{exc.__class__.__name__}: {exc}\n\n"
                   f"오류 내용은 다음 위치에 기록되었습니다.\n{config.LOG_DIR}\n\n"
                   "배포판이라면 설치.bat(클라이언트) 또는 SecurityScanner_cli.exe --check 로 원인을 확인하세요.")
        return 1


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()     # PyInstaller exe 에서 병렬 워커가 재귀 실행되지 않도록
    sys.exit(main())
