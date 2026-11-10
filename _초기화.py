# -*- coding: utf-8 -*-
"""설치 직후 폴더/DB 초기화 (install.bat 에서 호출)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from app import config, db  # noqa: E402

config.ensure_dirs()
db.init_db()
print("    저장 위치   :", config.ROOT_DIR)
print("    결과 DB     :", config.DB_PATH)
print("    리포트 폴더 :", config.REPORT_DIR)
print("    오류로그    :", config.LOG_DIR)
try:
    from app.rules import load_rules
    rs = load_rules()
    print(f"    점검 지표   : {rs.meta.get('ruleset_name','')} "
          f"v{rs.meta.get('ruleset_version','')} ({rs.meta.get('ruleset_updated','')}) "
          f"· {rs.rule_count}개 항목")
except Exception as exc:  # noqa: BLE001
    print("    [경고] 점검 지표 적재 실패:", exc)
