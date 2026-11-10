# -*- coding: utf-8 -*-
"""클라이언트 설정 — data/client_settings.json (서버 주소 · 등록 정보 · 사용자 이름 · 자동 업로드).

클라이언트 토큰은 이 PC 의 data 폴더에만 있고 서버에는 해시만 있다. 다른 PC 로 복사해도 서버가 '차단' 하면 쓸 수 없다.
"""
from __future__ import annotations

import json
import os
import platform
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path

from app import config, logger

FILE = "client_settings.json"


@dataclass
class Settings:
    server_url: str = ""
    client_uid: str = ""
    token: str = ""
    server_name: str = ""
    user_name: str = ""
    dept: str = ""
    auto_upload: bool = True
    auto_pdf: bool = True
    open_report: bool = False
    goto_results: bool = True
    auto_sync: bool = True
    server_rules_stamp: str = ""
    heartbeat_minutes: int = 5
    last_sync: str = ""
    server_rules_version: str = ""
    ca_file: str = ""
    recent_targets: list = field(default_factory=list)

    @property
    def registered(self) -> bool:
        return bool(self.server_url and self.client_uid and self.token)

    def host_info(self) -> dict:
        try:
            host = socket.gethostname()
        except Exception as exc:                               # noqa: BLE001
            logger.quiet("client.settings.L44", exc)
            host = ""
        return {"host": host, "os": f"{platform.system()} {platform.release()}", "user_name": self.user_name or os.environ.get("USERNAME") or os.environ.get("USER") or "",
                "dept": self.dept, "app_version": config.APP_VERSION, "name": f"{self.user_name or host} PC" if self.user_name else host}


def path() -> Path:
    config.ensure_dirs()
    return config.DATA_DIR / FILE


def load() -> Settings:
    try:
        raw = json.loads(path().read_text(encoding="utf-8"))
        known = {k: v for k, v in raw.items() if k in Settings.__dataclass_fields__}
        return Settings(**known)
    except FileNotFoundError:
        return Settings()
    except Exception as exc:                            # noqa: BLE001
        logger.error("client.settings", "설정 읽기 실패", exc)
        return Settings()


def save(s: Settings) -> None:
    try:
        path().write_text(json.dumps(asdict(s), ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as exc:                            # noqa: BLE001
        logger.error("client.settings", "설정 저장 실패", exc)
