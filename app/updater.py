# -*- coding: utf-8 -*-
"""점검 지표(지침) 갱신 (지침 18).

폐쇄망 운영이 원칙이므로 기본 동작은 **로컬 갱신 패키지 가져오기**다.
담당자가 인터넷 되는 PC 에서 받아 온 JSON 파일을 지정하면, 검증한 뒤 rules 폴더에
병합한다. 온라인 확인은 사용자가 명시적으로 누를 때만 시도하며, 실패해도
프로그램 동작에는 영향이 없다.

갱신은 되돌릴 수 있어야 한다. 병합 전에 항상 백업을 남긴다.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import config, logger

BACKUP_DIRNAME = "rules_backup"

# 지침 원문을 확인할 공식 출처. 온라인 확인이 허용된 환경에서만 사용한다.
OFFICIAL_SOURCES = [
    ("MOIS-KISA-SDS", "소프트웨어 개발보안 가이드", "https://www.kisa.or.kr/2060204"),
    ("KISA-CII", "주요정보통신기반시설 취약점 분석·평가 상세가이드", "https://www.kisa.or.kr/2060204"),
    ("KISA-SCS", "SW 공급망 보안 가이드라인", "https://www.kisa.or.kr/2060204"),
    ("NIS-ISBG", "국가 사이버보안 기본지침", "https://www.ncsc.go.kr"),
    ("NIRS-SEC", "국가정보자원관리원 보안 운영기준", "https://www.nirs.go.kr"),
    ("OWASP-T10", "OWASP Top 10", "https://owasp.org/Top10/"),
]


def validate_package(path: Path) -> Tuple[bool, List[str], Optional[dict]]:
    """갱신 패키지가 안전하게 병합 가능한지 검사한다.

    깨진 지표를 넣으면 도구 전체가 못 뜨므로, 병합 전에 반드시 통과해야 한다.
    """
    msgs: List[str] = []
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return False, [f"JSON 형식 오류 ({exc.lineno}번째 줄): {exc.msg}"], None
    except Exception as exc:                        # noqa: BLE001
        return False, [f"파일을 읽을 수 없습니다: {exc}"], None

    if not isinstance(data, dict):
        return False, ["최상위 구조가 객체가 아닙니다."], None
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        return False, ["rules 배열이 없거나 비어 있습니다."], None

    seen = set()
    for i, r in enumerate(rules, start=1):
        rid = r.get("id")
        if not rid:
            msgs.append(f"{i}번째 규칙에 id 가 없습니다."); continue
        if rid in seen:
            msgs.append(f"{rid}: 패키지 안에서 id 가 중복됩니다.")
        seen.add(rid)
        if not r.get("pattern"):
            msgs.append(f"{rid}: pattern 이 없습니다."); continue
        for key in ("pattern", "not_pattern", "suppress_if_file_matches"):
            if r.get(key):
                try:
                    re.compile(r[key])
                except re.error as exc:
                    msgs.append(f"{rid}: {key} 정규식 오류 - {exc}")
        for key in ("requires_nearby", "not_nearby"):
            near = r.get(key) or {}
            if near.get("pattern"):
                try:
                    re.compile(near["pattern"])
                except re.error as exc:
                    msgs.append(f"{rid}: {key} 정규식 오류 - {exc}")
            if near.get("direction") not in (None, "both", "after", "before"):
                msgs.append(f"{rid}: {key}.direction '{near.get('direction')}' 는 both|after|before 만 가능")
        if r.get("severity") not in (None, "높음", "중간", "낮음", "정보"):
            msgs.append(f"{rid}: severity '{r.get('severity')}' 는 허용되지 않습니다.")

    ok = not msgs
    if ok:
        msgs.append(f"검증 통과 · 규칙 {len(rules)}개 · "
                    f"버전 {data.get('ruleset_version', '-')} "
                    f"({data.get('ruleset_updated', '-')})")
    return ok, msgs, data


def backup_rules() -> Optional[Path]:
    """현재 rules 폴더를 백업한다. 갱신이 잘못됐을 때 되돌리기 위한 것."""
    try:
        config.ensure_dirs()
        dest = config.DATA_DIR / BACKUP_DIRNAME / _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        dest.mkdir(parents=True, exist_ok=True)
        for f in config.RULES_DIR.glob("*.json"):
            shutil.copy2(f, dest / f.name)
        return dest
    except Exception as exc:                        # noqa: BLE001
        logger.error("updater.backup_rules", "지표 백업 실패", exc)
        return None


def import_package(path: Path, as_name: Optional[str] = None) -> Tuple[bool, str]:
    """검증한 갱신 패키지를 rules 폴더에 들여온다."""
    ok, msgs, data = validate_package(path)
    if not ok:
        return False, "갱신 패키지 검증 실패:\n - " + "\n - ".join(msgs)

    backup = backup_rules()
    try:
        name = as_name or Path(path).name
        if not name.lower().endswith(".json"):
            name += ".json"
        target = config.RULES_DIR / name
        target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as exc:                        # noqa: BLE001
        logger.error("updater.import_package", "갱신 패키지 저장 실패", exc)
        return False, f"저장에 실패했습니다: {exc}"

    logger.info("updater.import_package", f"지표 갱신 적용: {target.name}")
    return True, (f"갱신을 적용했습니다.\n\n · 파일: {target.name}\n"
                  f" · {msgs[-1]}\n"
                  f" · 이전 지표 백업: {backup if backup else '실패'}\n\n"
                  "[지표 다시 불러오기] 를 눌러 반영하세요.")


def list_backups() -> List[Path]:
    d = config.DATA_DIR / BACKUP_DIRNAME
    try:
        return sorted((x for x in d.iterdir() if x.is_dir()), reverse=True)
    except (FileNotFoundError, NotADirectoryError):
        return []


def restore_backup(folder: Path) -> Tuple[bool, str]:
    """백업 시점의 지표로 되돌린다."""
    try:
        files = list(Path(folder).glob("*.json"))
        if not files:
            return False, "백업 폴더에 지표 파일이 없습니다."
        for f in config.RULES_DIR.glob("*.json"):
            f.unlink()
        for f in files:
            shutil.copy2(f, config.RULES_DIR / f.name)
        try:                                        # 골든 기대값도 함께 되돌린다 (v2.0) - 없으면 그냥 지나간다
            (config.RULES_DIR / "selftest").mkdir(parents=True, exist_ok=True)
            shutil.copy2(Path(folder) / "selftest" / "expected.json", config.RULES_DIR / "selftest" / "expected.json")
        except FileNotFoundError:
            pass
        logger.info("updater.restore_backup", f"지표 복원: {folder}")
        return True, f"{len(files)}개 지표 파일을 복원했습니다.\n[지표 다시 불러오기] 를 눌러 반영하세요."
    except Exception as exc:                        # noqa: BLE001
        logger.error("updater.restore_backup", "지표 복원 실패", exc)
        return False, f"복원에 실패했습니다: {exc}"


def current_versions(ruleset) -> List[Dict[str, str]]:
    """화면에 보여줄 '현재 적용 중인 지침 버전' 목록."""
    return [{
        "code": g.get("code", ""), "name": g.get("name", ""),
        "issuer": g.get("issuer", ""), "version": g.get("version", ""),
        "published": g.get("published", ""),
        "url": g.get("url", next((u for c, _n, u in OFFICIAL_SOURCES
                                  if c == g.get("code")), "")),
    } for g in ruleset.guidelines]


def online_check(timeout: int = 5) -> Tuple[bool, str]:
    """공식 출처 접속 가능 여부만 확인한다(내용은 내려받지 않는다).

    폐쇄망에서는 실패가 정상이며, 실패해도 프로그램 동작에 영향이 없다.
    사용자가 버튼을 눌렀을 때만 호출된다.
    """
    import urllib.request                            # 이 함수 안에서만 사용
    reachable, blocked = [], []
    for code, name, url in OFFICIAL_SOURCES:
        try:
            req = urllib.request.Request(url, method="HEAD",
                                         headers={"User-Agent": "SecurityScanner/1.1"})
            with urllib.request.urlopen(req, timeout=timeout):
                reachable.append(f"{name}")
        except Exception:                            # noqa: BLE001
            blocked.append(f"{name}")
    if not reachable:
        return False, ("인터넷에 연결할 수 없습니다(폐쇄망에서는 정상입니다).\n\n"
                       "인터넷이 되는 PC 에서 각 기관 사이트의 최신 지침을 확인한 뒤,\n"
                       "갱신 패키지(JSON)를 만들어 [갱신 패키지 가져오기] 로 적용하세요.\n\n"
                       "확인처:\n" + "\n".join(f" · {n}: {u}" for _c, n, u in OFFICIAL_SOURCES))
    return True, ("접속 가능한 출처:\n" + "\n".join(f" · {n}" for n in reachable) +
                  (("\n\n접속 불가:\n" + "\n".join(f" · {n}" for n in blocked)) if blocked else "") +
                  "\n\n지침 원문을 확인하고 변경이 있으면 갱신 패키지를 만들어 적용하세요.\n"
                  "이 도구는 지침을 자동으로 내려받지 않습니다(폐쇄망 무결성 유지).")
