# -*- coding: utf-8 -*-
"""서버 작업 실행기 — 점검 · PDF · 정합성 비교 · 사전점검 · 자체검증 · 품질 게이트 · 지표 갱신.

무거운 작업은 웹 스레드가 아니라 **별도 프로세스**(공통 엔진의 콘솔 명령 `app.main`)로 돌린다.
  · 웹 서버는 멈추지 않고, Qt(PDF) 는 자기 프로세스 안에서만 살고, 작업 실패가 서버를 죽이지 않는다
  · 점검 프로세스는 엔진 안에서 네트워크가 차단(netguard)된 채 돈다 — 서버가 켜져 있어도 점검이 바깥과 통신할 수 없다
한 번에 하나씩 순서대로 실행하고, 로그·결과는 jobs 테이블에 남는다.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from app import config, logger
from . import store

KINDS = {
    "scan": "서버 점검", "pdf": "PDF 보고서", "compare": "정합성 비교", "pentest": "모의해킹 사전점검",
    "selftest": "지표 자체검증", "gate": "품질 게이트", "import": "지침 업로드 갱신", "export": "타 도구 형식 내보내기",
    "preview": "지침 갱신안 검토", "check": "환경 점검",
}


def _cli_command() -> List[str]:
    """공통 엔진 콘솔 명령. 소스 실행이면 python -m app.main, EXE 배포판이면 옆의 콘솔 exe."""
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).resolve().parent / ("SecurityScanner_cli.exe" if sys.platform.startswith("win") else "SecurityScanner_cli")
        return [str(exe)]
    return [sys.executable, "-m", "app.main"]


def _args_for(kind: str, args: Dict) -> List[str]:
    if kind == "scan":
        a = ["--cli", args["target"]]
        if args.get("profile"):
            a += ["--profile", args["profile"]]
        if args.get("no_pdf"):
            a.append("--no-pdf")
        return a
    if kind == "pdf":
        a = ["--pdf", str(int(args["scan_id"]))]
        if args.get("out"):
            a += ["--out", args["out"]]
        return a
    if kind == "compare":
        a = ["--compare", str(int(args["scan_id"])), args["file"], "--tolerance", str(int(args.get("tolerance", 2)))]
        if args.get("no_align_scope"):
            a.append("--no-align-scope")
        if args.get("keep_info"):
            a.append("--keep-info")
        return a
    if kind == "pentest":
        a = ["--pentest", args["target"]]
        if args.get("out"):
            a += ["--out", args["out"]]
        return a
    if kind == "selftest":
        return ["--selftest"]
    if kind == "gate":
        return ["--gate"]
    if kind == "import":
        return ["--import-guideline", args["file"]]
    if kind == "preview":
        return ["--preview-guideline", args["file"]]
    if kind == "check":
        return ["--check"]
    if kind == "export":
        return ["--export", str(int(args["scan_id"])), "--format", args.get("format", "sonar"), "--out", args["out"]]
    raise ValueError("알 수 없는 작업")


def _kill_tree(proc: subprocess.Popen) -> None:
    """작업 프로세스와 그 자식(병렬 점검 워커)까지 끝낸다 — 자식이 살아 있으면 출력 파이프가 안 닫혀 실행기가 멈춘다."""
    try:
        if sys.platform.startswith("win"):
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=30)
        else:
            import signal
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception as exc:                                # noqa: BLE001
        logger.quiet("server.jobs.kill_tree", exc)
        try:
            proc.kill()
        except Exception as exc2:                           # noqa: BLE001
            logger.quiet("server.jobs.kill", exc2)


class JobRunner(threading.Thread):
    def __init__(self) -> None:
        super().__init__(name="jobs", daemon=True)
        self._stop = threading.Event()
        self.current: Optional[int] = None
        self.proc: Optional[subprocess.Popen] = None
        self._cancel: set = set()

    def stop(self) -> None:
        self._stop.set()

    def cancel(self, jid: int) -> str:
        """작업 중지(v6.1): 실행 중이면 프로세스를 끝내고, 대기 중이면 '중지됨' 으로 표시한다. 결과 문구를 돌려준다."""
        if self.current == jid and self.proc is not None:
            self._cancel.add(jid)
            _kill_tree(self.proc)
            return "실행 중인 작업을 중지했습니다."
        job = store.get_job(jid)
        if job is not None and job["status"] == "대기":
            store.update_job(jid, status="중지됨", finished_at=store.now(), log="시작 전에 중지되었습니다.")
            return "대기 중인 작업을 취소했습니다."
        return "이미 끝난 작업입니다."

    def run(self) -> None:
        store.reset_stale_jobs()
        while not self._stop.is_set():
            job = None
            try:
                job = store.next_job()
            except Exception as exc:                        # noqa: BLE001
                logger.error("server.jobs", "작업 조회 실패", exc)
            if job is None:
                time.sleep(1.0)
                continue
            self._run(job)

    def _run(self, job) -> None:
        jid = int(job["id"])
        self.current = jid
        args = json.loads(job["args"] or "{}")
        store.update_job(jid, status="실행중", started_at=store.now())
        store.audit("system", "jobs", f"작업 시작: {KINDS.get(job['kind'], job['kind'])}", target=str(jid), detail=job["title"])
        from . import events
        events.push("job.start", f"작업 #{jid} 시작 — {job['title']}", f"/jobs/{jid}", "info", key=f"job:{jid}", sticky=True)
        log_lines: List[str] = []
        try:
            cmd = _cli_command() + _args_for(job["kind"], args)
            env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", SCANNER_DATA_DIR=str(config.DATA_DIR), SCANNER_RULES_DIR=str(config.RULES_DIR))
            env.setdefault("QT_QPA_PLATFORM", "offscreen")
            t0 = time.time()
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd=str(config.ROOT_DIR),
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), start_new_session=not sys.platform.startswith("win"))
            self.proc = proc
            assert proc.stdout is not None
            last_flush = 0.0
            for raw in proc.stdout:
                line = raw.decode("utf-8", "replace").rstrip()
                if line:
                    log_lines.append(line)
                    if line.startswith("[진행]"):                      # 엔진이 알리는 단계 → 화면 알림 갱신
                        events.push("job.progress", f"작업 #{jid} — {line[4:].strip()}", f"/jobs/{jid}", "info", key=f"job:{jid}", sticky=True)
                if time.time() - last_flush > 1.5:
                    store.update_job(jid, log="\n".join(log_lines[-400:]))
                    last_flush = time.time()
            rc = proc.wait(timeout=6 * 3600)
            dur = round(time.time() - t0, 1)
            result = self._collect_result(job["kind"], args, log_lines, rc, dur)
            ok = rc == 0 or (job["kind"] == "compare" and rc == 11)
            status_ = "완료" if ok else "실패"
            if jid in self._cancel:
                status_, ok = "중지됨", False
                log_lines.append("[중지] 관리자가 작업을 중지했습니다.")
                self._cancel.discard(jid)
            store.update_job(jid, status=status_, finished_at=store.now(), log="\n".join(log_lines[-400:]),
                             result=json.dumps(result, ensure_ascii=False))
            events.push("job.done" if ok else "job.fail", f"작업 #{jid} {status_} — {job['title']} ({dur}초)" + (f" · {result.get('summary')}" if result.get("summary") else ""),
                        f"/jobs/{jid}", "ok" if ok else "err", key=f"job:{jid}")
            store.audit("system", "jobs", f"작업 {'완료' if ok else '실패'}: {KINDS.get(job['kind'], job['kind'])}", target=str(jid),
                        detail=f"{dur}초 · 종료코드 {rc}", ok=ok)
        except Exception as exc:                            # noqa: BLE001
            logger.error("server.jobs", f"작업 {jid} 실행 실패", exc)
            log_lines.append(f"[오류] {exc}")
            store.update_job(jid, status="실패", finished_at=store.now(), log="\n".join(log_lines[-400:]))
            events.push("job.fail", f"작업 #{jid} 실패 — {job['title']}", f"/jobs/{jid}", "err", key=f"job:{jid}")
            store.audit("system", "jobs", "작업 실패", target=str(jid), detail=str(exc)[:300], ok=False)
        finally:
            self.current = None
            self.proc = None

    @staticmethod
    def _collect_result(kind: str, args: Dict, lines: List[str], rc: int, dur: float) -> Dict:
        res: Dict = {"rc": rc, "duration": dur}
        text = "\n".join(lines)
        if kind == "scan":
            m = re.search(r"^점검번호\s*:\s*(\d+)", text, re.M)
            if m:
                res["scan_id"] = int(m.group(1))
            m = re.search(r"리포트\(pdf\)\s*:\s*(.+)", text)
            if m:
                res["pdf"] = m.group(1).strip()
            m = re.search(r"리포트\(html\)\s*:\s*(.+)", text)
            if m:
                res["html"] = m.group(1).strip()
            m = re.search(r"발견\s*:\s*총\s*(\d+)건", text)
            if m:
                res["total"] = int(m.group(1))
        elif kind == "pdf":
            m = re.search(r"PDF 보고서\s*:\s*(.+)", text)
            if m:
                res["pdf"] = m.group(1).strip()
        elif kind == "compare":
            for k in ("html", "csv", "pdf", "docx"):
                m = re.search(rf"보고서\({k}\)\s*:\s*(.+)", text)
                if m:
                    res[k] = m.group(1).strip()
            m = re.search(r"^(정확 \d+.*)$", text, re.M)
            if m:
                res["summary"] = m.group(1).strip()
            m = re.search(r"일치율 ([\d.]+)%", text)
            if m:
                res["rate"] = float(m.group(1))
        elif kind == "preview":
            res["ready"] = bool(re.search(r"^\[검토\]", text, re.M)) and rc == 0
            res["nochange"] = "변경할 내용이 없습니다" in text
            res["file"] = args.get("file")
        elif kind == "check":
            m = re.search(r"(\d+)\s*/\s*(\d+)\s*항목", text)
            if m:
                res["ok_items"], res["all_items"] = int(m.group(1)), int(m.group(2))
        elif kind == "pentest":
            for k in ("PDF", "HTML", "JSON"):
                m = re.search(rf"^\s*{k}\s*:\s*(.+)$", text, re.M)
                if m:
                    res[k.lower()] = m.group(1).strip()
        elif kind == "export":
            res["out"] = args.get("out")
        return res


_runner: Optional[JobRunner] = None


def start() -> JobRunner:
    global _runner
    if _runner is None:
        _runner = JobRunner()
        _runner.start()
    return _runner


def cancel(jid: int) -> str:
    return _runner.cancel(jid) if _runner is not None else "작업 실행기가 없습니다."


def submit(kind: str, title: str, args: Dict, created_by: str) -> int:
    if kind not in KINDS:
        raise ValueError("알 수 없는 작업 종류")
    return store.add_job(kind, title, args, created_by)
