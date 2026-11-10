# -*- coding: utf-8 -*-
"""docs/점검항목_목록.md 자동 생성 - 표준지표가 갱신될 때마다 문서도 함께 최신화한다."""
from __future__ import annotations

import datetime as _dt
from pathlib import Path
from typing import Dict, List, Optional

from . import config
from . import kb_weakness as KB


def _refine(r: Dict) -> str:
    tags = []
    if r.get("not_pattern"):
        tags.append("오탐억제")
    if r.get("suppress_if_file_matches"):
        tags.append("파일억제")
    if r.get("requires_in_file"):
        tags.append("파일전제")
    if r.get("requires_nearby"):
        tags.append("근접판정")
    if r.get("supersedes"):
        tags.append("규칙가족")
    if r.get("not_nearby"):
        tags.append("해제근접")
    if r.get("requires_in_method") or r.get("not_in_method") or r.get("confirm_if_in_method"):
        tags.append("메소드범위")
    if r.get("taint"):
        tags.append("데이터흐름(" + str(r.get("taint")) + ")")
    return ", ".join(tags) or "-"


def generate(ruleset: Optional[Dict] = None) -> str:
    from .guideline_import import load_current
    d = ruleset or load_current()
    rules: List[Dict] = d.get("rules", [])
    cats = {c["code"]: c["name"] for c in d.get("categories", [])}
    n_conf = sum(1 for r in rules if r.get("confidence") == "확정")
    L = ["# 점검 항목 목록 (점검 지표)", "",
         f"- 지표 버전 : **{d.get('ruleset_version')}**  ·  갱신일 : **{d.get('ruleset_updated')}**  ·  문서 생성 : {_dt.date.today()}",
         f"- 총 점검 항목 : **{len(rules)}개** (확정 {n_conf} · 검토 {len(rules) - n_conf})",
         "- **신뢰도** : 확정 = 패턴 자체가 결정적 / 검토 = 문맥 판단이 필요한 코딩 관행 항목. 조치 우선순위는 위험도 → 신뢰도 순.",
         "- 모든 규칙은 실행 가능한 취약 예시(bad)·안전 예시(good)를 가지며 자체검증에서 실제로 실행됩니다.",
         "- 이 문서는 프로그램이 표준지표(rules/ruleset_kr.json)에서 자동 생성합니다. 지침을 올려 지표가 갱신되면 함께 갱신됩니다.",
         "", "## 적용 지침 (버전 · 발행일)", "", "| 지침명 | 발행기관 | 버전 | 발행일 |", "|---|---|---|---|"]
    for g in d.get("guidelines", []):
        L.append(f"| {g.get('name')} | {g.get('issuer')} | {g.get('version')} | {g.get('published')} |")
    L += ["", "> 개발보안 가이드 보안약점 개수는 2021.11 개정으로 47개 → **49개** (근거: 국가법령정보센터 「소프트웨어 보안약점 기준(제52조 관련)」 별표).",
          "> 국정원 지침은 「국가 사이버보안 기본지침」으로 개정되어 2026-05-01 시행.", ""]
    # KISA 49개 대응 현황
    ids = {r["id"] for r in rules}
    L += ["## KISA 49개 보안약점 대응 현황", "", "| 번호 | 보안약점 | 유형 | CWE | 대응 규칙 | 상태 |", "|---|---|---|---|---|---|"]
    n_cov = n_man = 0
    for w in sorted(KB.WEAKNESSES, key=lambda x: x.no):
        if w.no >= 100:
            continue
        cov = [x for x in w.covered_by if x in ids] + [t["id"] for t in w.templates if t["id"] in ids]
        if cov:
            status, n_cov = "자동 점검", n_cov + 1
        elif w.manual:
            status, n_man = "수동 점검", n_man + 1
        else:
            status = "미대응"
        L.append(f"| {w.no} | {w.name} | {cats.get(w.category, w.category)} | {w.cwe} | {', '.join(cov) or '-'} | {status} |")
    L += ["", f"> 자동 점검 {n_cov}개 · 수동 점검 {n_man}개 (정적 분석으로 확정할 수 없는 항목 - 아래 '수동 점검 항목' 참조)", ""]
    mc = d.get("manual_checks", [])
    if mc:
        L += ["## 수동 점검 항목 (정적 분석으로 확정할 수 없는 보안약점)", "", "| 번호 | 보안약점 | CWE | 이유 · 확인 방법 |", "|---|---|---|---|"]
        for x in mc:
            L.append(f"| {x.get('no')} | {x.get('name')} | {x.get('cwe')} | {x.get('reason')} |")
        L.append("")
    for code in sorted(cats):
        rs = [r for r in rules if r.get("category") == code]
        if not rs:
            continue
        L += [f"## {code}. {cats[code]} ({len(rs)}개)", "",
              "| 항목ID | 위험도 | 신뢰도 | 점검 항목 | CWE | OWASP | 정밀화 | 근거 지침 |", "|---|---|---|---|---|---|---|---|"]
        for r in sorted(rs, key=lambda x: x["id"]):
            L.append(f"| {r['id']} | {r.get('severity')} | {r.get('confidence', '검토')} | {r.get('name')} | {r.get('cwe', '')} | "
                     f"{r.get('owasp', '')} | {_refine(r)} | {', '.join(r.get('guidelines', []))} |")
        L.append("")
    hist = d.get("history", [])
    if hist:
        L += ["## 지표 갱신 이력", "", "| 일시 | 버전 | 출처 | 내용 |", "|---|---|---|---|"]
        for h in hist[-30:]:
            L.append(f"| {h.get('date')} | {h.get('version')} | {h.get('source')} | {h.get('change')} |")
        L.append("")
    L.append(config.copyright_text())
    return "\n".join(L)


def write(path: Optional[Path] = None) -> Path:
    path = path or (config.ROOT_DIR / "docs" / "점검항목_목록.md")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(generate(), encoding="utf-8")
    return path
