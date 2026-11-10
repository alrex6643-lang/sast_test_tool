# -*- coding: utf-8 -*-
"""경로 및 전역 설정.

모든 산출물(DB, 리포트, 로그)은 프로그램이 설치된 로컬 PC 폴더 하위에 저장된다.
PyInstaller 로 빌드된 exe 에서도 exe 가 위치한 폴더를 기준으로 동작한다.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_ORG = "솔리데오"
APP_NAME = f"[{APP_ORG}] 보안 취약점 자동점검 도구"
APP_VERSION = "6.9.0"
# v6.0: 서버(웹 서비스) · 클라이언트(데스크톱) 2개 시스템. 공통 엔진은 이 app 패키지.
SERVER_NAME = f"[{APP_ORG}] 보안 취약점 자동점검 서버"
CLIENT_NAME = f"[{APP_ORG}] 보안 취약점 점검 클라이언트"
APP_AUTHOR = "Cho Sung Yong"
APP_YEAR = "2026"


def copyright_text() -> str:
    return f"© {APP_YEAR} {APP_AUTHOR}. All rights reserved.(Ver. {APP_VERSION})"


def qt_offscreen() -> None:
    """콘솔·서버에서 PDF 를 만들 때 창 없는(offscreen) Qt 를 쓴다. v6.3: Windows 는 글꼴 폴더를 함께 지정해
    'QFontDatabase: Cannot find font directory' 경고(빌드 로그 잡음)를 없앤다."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    if sys.platform.startswith("win") and not os.environ.get("QT_QPA_FONTDIR"):
        fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
        if fonts.is_dir():
            os.environ["QT_QPA_FONTDIR"] = str(fonts)


def app_root() -> Path:
    """프로그램 루트 폴더(로컬 PC 저장 위치)."""
    if getattr(sys, "frozen", False):          # PyInstaller 실행 파일
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


ROOT_DIR = app_root()
RULES_DIR = Path(os.environ["SCANNER_RULES_DIR"]) if os.environ.get("SCANNER_RULES_DIR") else ROOT_DIR / "rules"
MANUAL_DIR = ROOT_DIR / "매뉴얼"          # 쉬운 사용 설명서 (DOCX·PPTX·PDF) - 기능이 바뀔 때마다 갱신, 배포판에 포함
# v6.0: 서버는 SCANNER_DATA_DIR 로 자기 데이터 폴더(data_server)를 쓴다 — 같은 폴더에 서버·클라이언트가 있어도 DB 가 섞이지 않는다
DATA_DIR = Path(os.environ["SCANNER_DATA_DIR"]) if os.environ.get("SCANNER_DATA_DIR") else ROOT_DIR / "data"
REPORT_DIR = DATA_DIR / "reports"
LOG_DIR = DATA_DIR / "logs"
DB_PATH = DATA_DIR / "scan_history.db"

# 점검 대상 확장자 -> 내부 언어 코드
EXT_LANG = {
    ".java": "java", ".jsp": "jsp", ".jspf": "jsp", ".tag": "jsp",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".vue": "javascript",
    ".py": "python", ".pyw": "python",
    ".html": "html", ".htm": "html",
    ".xml": "xml",
    ".sql": "sql",
    ".properties": "config", ".yml": "config", ".yaml": "config", ".ini": "config",
    ".conf": "config", ".cfg": "config", ".json": "config", ".env": "config",
    ".gradle": "config", ".tf": "config", ".toml": "config",
}

# 점검에서 제외할 디렉터리
EXCLUDE_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "venv", ".venv", "env",
    "__pycache__", "target", "build", "dist", "out", ".idea", ".vscode",
    ".gradle", ".mvn", "bower_components", "coverage", "site-packages",
    "logs", "log", ".pytest_cache", ".mypy_cache",
}

# 확장자가 없거나 매핑에 없지만 반드시 점검해야 하는 파일명 (소문자 비교)
FILENAME_LANG = {
    "requirements.txt": "config", "constraints.txt": "config",
    "pipfile": "config", "package.json": "config", "package-lock.json": "config",
    "pom.xml": "config", "build.gradle": "config", "build.gradle.kts": "config",
    "dockerfile": "config", "docker-compose.yml": "config", "makefile": "config",
    ".npmrc": "config", ".env": "config", ".env.local": "config",
    "web.xml": "xml", "context.xml": "xml", "server.xml": "xml",
}

MAX_FILE_BYTES = 3 * 1024 * 1024   # 3MB 초과 파일은 건너뜀
MAX_LINE_CHARS = 4000              # 초장문 라인(압축/난독화) 건너뜀
MAX_PER_RULE_PER_FILE = 50         # 한 파일에서 같은 규칙이 폭주하는 것을 막는다
NEARBY_WINDOW = 6                  # source -> sink 근접 판정 기본 창(줄)

# 병렬 점검: 파일이 이만큼 이상일 때만 워커를 띄운다(적으면 프로세스 생성 비용이 더 크다)
DEFAULT_WORKERS = max(1, min(4, (os.cpu_count() or 1)))
PARALLEL_MIN_FILES = 60
PARALLEL_CHUNK_MIN = 20

SEVERITY_ORDER = {"높음": 0, "중간": 1, "낮음": 2, "정보": 3}
SEVERITY_COLOR = {"높음": "#DC2626", "중간": "#F59E0B", "낮음": "#2563EB", "정보": "#6B7280"}


def ensure_dirs() -> None:
    for d in (DATA_DIR, REPORT_DIR, LOG_DIR, RULES_DIR):
        d.mkdir(parents=True, exist_ok=True)
