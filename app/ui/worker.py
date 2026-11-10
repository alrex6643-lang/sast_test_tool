# -*- coding: utf-8 -*-
"""점검 작업을 별도 스레드에서 수행한다(화면 멈춤 방지)."""
from __future__ import annotations

import json

from pathlib import Path

from PySide6.QtCore import QThread, Signal

from .. import db, logger, report
from ..rules import RuleSet
from ..scanner import scan


class ScanWorker(QThread):
    progressed = Signal(int, int, str)      # 현재, 전체, 파일경로
    logged = Signal(str)                    # 화면 표시용 메시지
    failed = Signal(str)                    # 치명적 오류
    finished_ok = Signal(int, dict)         # scan_id, 요약정보

    def __init__(self, target: str, ruleset: RuleSet, parent=None) -> None:
        super().__init__(parent)
        self.target = target
        self.ruleset = ruleset
        self._cancel = False
        self.scan_id: int | None = None

    def cancel(self) -> None:
        self._cancel = True

    def _should_cancel(self) -> bool:
        return self._cancel

    def run(self) -> None:                  # noqa: C901
        scan_id = None
        try:
            db.init_db()
            scan_id = db.start_scan(self.target, self.ruleset.meta, self.ruleset.rule_count)
            self.scan_id = scan_id
            self.logged.emit(f"점검을 시작합니다. (점검번호 {scan_id})")
            self.logged.emit(f"점검 지표: {self.ruleset.meta.get('ruleset_name','')} "
                             f"v{self.ruleset.meta.get('ruleset_version','')} "
                             f"({self.ruleset.meta.get('ruleset_updated','')}) · "
                             f"적용 프로필 {self.ruleset.meta.get('profile', '전체')} "
                             f"({self.ruleset.rule_count}/{self.ruleset.meta.get('rule_total', self.ruleset.rule_count)}개)")

            def on_err(msg: str) -> None:
                db.log_error(scan_id, "오류", "scanner", msg)
                self.logged.emit("[오류] " + msg)

            result = scan(Path(self.target), self.ruleset,
                          progress=lambda c, t, f: self.progressed.emit(c, t, f),
                          should_cancel=self._should_cancel,
                          on_error=on_err)

            counts = result.counts()
            counts["확정"] = sum(1 for f in result.findings if f.get("confidence") == "확정")
            counts["검토"] = len(result.findings) - counts["확정"]
            scan_row = db.get_scan(scan_id)
            info = {
                "scan_id": scan_id,
                "scan_date": scan_row["scan_date"] if scan_row else "",
                "target_path": self.target,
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
            paths = report.save_reports(info, result.findings, self.ruleset)

            stats = dict(counts)
            stats.update({
                "status": "중지됨" if result.cancelled else "완료",
                "files_scanned": result.files_scanned,
                "files_skipped": result.files_skipped,
                "total_findings": len(result.findings),
                "error_count": len(result.errors),
                "duration_sec": round(result.duration_sec, 2),
                "report_path": paths.get("html", ""),
                "note": json.dumps({"suppressed": result.suppressed, "flow_suppressed": result.flow_suppressed,
                                    "vendor_skipped": list(result.vendor_skipped)[:200], "test_findings": result.test_findings, "fp_suppressed": result.fp_suppressed, "cache_hits": getattr(result, "cache_hits", 0)}, ensure_ascii=False),
            })
            db.finish_scan(scan_id, stats)

            info.update(stats)
            info["report_html"] = paths.get("html", "")
            info["report_csv"] = paths.get("csv", "")
            info["report_docx"] = paths.get("docx", "")
            self.logged.emit(
                f"점검 범위 {result.files_scanned}개 파일 / {result.lines_scanned:,}줄 · "
                f"병렬 워커 {result.workers} · 오탐 억제 {result.suppressed}건 (데이터 흐름 {result.flow_suppressed}건)")
            if result.vendor_skipped:
                self.logged.emit(f"[안내] 서드파티 라이브러리 파일 {len(result.vendor_skipped)}개는 우리 코드가 아니므로 제외했습니다 (목록은 HTML 리포트 머리말)")
            if result.test_findings:
                self.logged.emit(f"[안내] 테스트 코드 경로에서 나온 {result.test_findings}건은 신뢰도 '검토' 로 표시했습니다")
            if result.fp_suppressed:
                self.logged.emit(f"[안내] 오탐 확정 목록(서버에서 배포)에 걸린 {result.fp_suppressed}건은 제외했습니다")
            if getattr(result, "cache_hits", 0):
                self.logged.emit(f"[속도] 지난 점검 뒤 바뀌지 않은 파일 {result.cache_hits}개는 증분 캐시로 재사용했습니다(결과 동일)")
            if result.truncated:
                self.logged.emit(f"[안내] 파일당 상한에 걸린 곳 {len(result.truncated)}개 "
                                 "(자동생성 코드일 가능성 - 리포트 머리말 참조)")
            self.logged.emit(
                f"점검 완료 · 총 {len(result.findings)}건 "
                f"(높음 {counts.get('높음',0)} / 중간 {counts.get('중간',0)} / "
                f"낮음 {counts.get('낮음',0)} / 정보 {counts.get('정보',0)})")
            if paths.get("html"):
                self.logged.emit("리포트 저장: " + paths["html"])
            self.finished_ok.emit(scan_id, info)

        except Exception as exc:                  # noqa: BLE001
            logger.error("ScanWorker.run", "점검 중 예외 발생", exc)
            if scan_id is not None:
                db.log_error(scan_id, "치명적", "ScanWorker", str(exc))
                try:
                    db.finish_scan(scan_id, {"status": "실패", "note": str(exc)})
                except Exception as _ignored:                 # noqa: BLE001
                    logger.quiet("ui.worker", _ignored)
            self.failed.emit(str(exc))
