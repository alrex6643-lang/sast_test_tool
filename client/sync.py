# -*- coding: utf-8 -*-
"""서버 연결 — 등록 · 상태 보고 · 지표 동기화 · 점검 결과 업로드 (표준 라이브러리 urllib · JSON).

원칙
  · 점검 자체는 언제나 네트워크 차단(netguard) 안에서 돈다. 서버 통신은 점검이 **끝난 뒤** 이 모듈이 따로 한다.
  · 서버가 없어도 클라이언트는 혼자 다 된다(점검 · 결과 · PDF). 서버는 '결과를 모으고 지표를 나눠 주는' 역할.
  · 서버가 준 지표는 자체검증(198항목)을 통과해야만 적용하고, 이전 지표는 자동 백업한다.
"""
from __future__ import annotations

import datetime as _dt
import io
import json
import shutil
import socket
import ssl
import urllib.error
import urllib.request
import zipfile
from typing import Dict, Optional, Tuple

from app import config, db, logger, netguard
from . import settings as cs


class SyncError(Exception):
    pass


def _ctx(ca_file: str) -> Optional[ssl.SSLContext]:
    """HTTPS 인증서 검증은 항상 켠다. 기관 자체 CA 로 서명한 서버 인증서면 그 CA 파일(PEM)을 지정한다(검증 끄기 옵션 없음)."""
    if not ca_file:
        return None
    return ssl.create_default_context(cafile=ca_file)


_PRIVATE_SUFFIXES = (".local", ".lan", ".internal", ".intranet", ".corp", ".intra", ".home", ".localdomain")


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    return (urlsplit(url).hostname or "").strip("[]").lower()


def _is_private_ip(ip_text: str) -> bool:
    import ipaddress
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local)


def check_server_url(url: str) -> str:
    """v6.4: 클라이언트는 폐쇄망(LAN) 서버에만 연결한다 — 인터넷으로 자료가 나가지 않도록 주소 자체를 검사한다.
    허용: 사설 IP(10.x · 172.16~31.x · 192.168.x) · 루프백 · 링크로컬 · 점 없는 호스트명 · 사내 접미사(.local .lan .internal .corp …).
    호스트명이 그 밖이면 DNS 로 풀어 본 주소가 모두 사설 IP 일 때만 허용. 문제가 있으면 이유를 돌려주고(str) 없으면 ""."""
    if not url.startswith(("http://", "https://")):
        return "서버 주소는 http:// 또는 https:// 로 시작해야 합니다"
    host = _host_of(url)
    if not host:
        return "서버 주소에 호스트(IP 또는 이름)가 없습니다"
    if host == "localhost" or _is_private_ip(host):
        return ""
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return f"서버 주소 {host} 는 사설망(LAN) 주소가 아닙니다. 이 도구는 폐쇄망 서버에만 연결하며 인터넷으로 자료를 보내지 않습니다."
    except ValueError:
        pass
    if "." not in host or host.endswith(_PRIVATE_SUFFIXES):
        return ""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return f"서버 이름 {host} 을(를) 찾을 수 없습니다 (사내 DNS · hosts 파일 확인)"
    ips = sorted({i[4][0] for i in infos})
    if ips and all(_is_private_ip(ip) for ip in ips):
        return ""
    return f"서버 이름 {host} 이(가) 인터넷 주소({', '.join(ips[:3])})로 풀립니다. 이 도구는 폐쇄망(LAN) 서버에만 연결합니다."


def _call(s: cs.Settings, path: str, data: Optional[dict] = None, auth: bool = True, timeout: int = 20, raw: bool = False):
    url = s.server_url.rstrip("/") + path
    if netguard.is_active():                                   # 점검 중에는 어떤 서버 통신도 하지 않는다 (하트비트·동기화·업로드 모두 보류)
        raise SyncError("점검이 진행 중이라 서버 통신을 보류했습니다 (점검이 끝나면 자동으로 다시 시도)")
    prob = check_server_url(s.server_url)
    if prob:
        raise SyncError(prob)
    headers = {"Content-Type": "application/json", "User-Agent": f"SolideoScanClient/{config.APP_VERSION}"}
    if auth:
        headers["X-Client-Id"] = s.client_uid
        headers["X-Client-Token"] = s.token
    body = json.dumps(data, ensure_ascii=False).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ctx(s.ca_file) if url.startswith("https") else None) as r:
            b = r.read()
            return b if raw else json.loads(b.decode("utf-8"))
    except urllib.error.HTTPError as ex:
        try:
            msg = json.loads(ex.read().decode("utf-8")).get("error") or f"HTTP {ex.code}"
        except Exception as exc:                               # noqa: BLE001
            logger.quiet("client.sync.L54", exc)
            msg = f"HTTP {ex.code}"
        if ex.code == 401:
            msg = "서버가 이 클라이언트를 인식하지 못합니다 (다시 등록하세요)"
        elif ex.code == 403:
            msg = "서버 관리자가 이 클라이언트를 차단했거나 등록 키가 올바르지 않습니다"
        raise SyncError(msg)
    except urllib.error.URLError as ex:
        raise SyncError(f"서버에 연결할 수 없습니다: {ex.reason}")
    except netguard.NetworkBlockedError:
        raise SyncError("점검이 진행 중이라 서버 통신을 보류했습니다 (점검이 끝나면 자동으로 다시 시도)")
    except (TimeoutError, OSError) as ex:
        raise SyncError(f"서버 응답이 없습니다: {ex}")


def ping(url: str, ca_file: str = "") -> dict:
    s = cs.Settings(server_url=url, ca_file=ca_file)
    return _call(s, "/api/v1/ping", auth=False, timeout=8)


def register(s: cs.Settings, reg_key: str) -> dict:
    info = s.host_info()
    info["reg_key"] = reg_key.strip()
    info["rules_version"] = _local_rules_version()
    res = _call(s, "/api/v1/register", info, auth=False)
    s.client_uid = res["client_uid"]
    s.token = res["token"]
    s.server_name = res.get("server", "")
    s.heartbeat_minutes = int(res.get("heartbeat_minutes") or 5)
    s.server_rules_version = (res.get("rules") or {}).get("ruleset_version") or ""
    s.last_sync = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cs.save(s)
    logger.info("client.sync", f"서버 등록 {s.server_url} uid={s.client_uid}")
    return res


def notify(s: cs.Settings, kind: str, target: str = "", total: int = 0, wait: bool = False) -> None:
    """v6.6: 점검 시작·완료를 서버에 알린다(관리자 화면 알림용). 별도 스레드에서 짧은 시간 제한으로 — 실패해도 조용히, 점검을 막지 않는다.
    점검 중(네트워크 차단)에는 호출하지 않는다: 시작 알림은 차단 전에, 완료 알림은 차단이 풀린 뒤에."""
    if not s.registered:
        return
    import threading

    def _go() -> None:
        try:
            _call(s, "/api/v1/event", {"kind": kind, "target": target, "total": int(total or 0)}, timeout=4)
        except SyncError as exc:
            logger.quiet("client.notify", exc)
    th = threading.Thread(target=_go, name="notify", daemon=True)
    th.start()
    if wait:                                                   # 점검 시작 알림은 차단이 걸리기 전에 나가야 하므로 잠깐(최대 2초) 기다린다
        th.join(2.5)


def ai_status(s: cs.Settings) -> dict:
    """v7.0 서버가 AI 도우미를 허용하는지. 등록 전이면 불허."""
    if not s.registered:
        return {"ok": True, "allowed": False, "providers": []}
    return _call(s, "/api/v1/ai/status", timeout=6)


def ai_chat(s: cs.Settings, question: str, history: list, provider: str = "") -> dict:
    """v7.0 AI 도우미 질의 — 서버를 거친다(키 없음). 점검 중(네트워크 차단)에는 호출하지 않는다.
    v7.0.4: 서버가 로컬 sLLM(LM Studio)에 물을 때는 답이 늦을 수 있어(서버 한도 180초) 넉넉히 기다린다."""
    if not s.registered:
        raise SyncError("서버에 등록되어 있지 않습니다 — AI 도우미는 서버 연결 뒤에 쓸 수 있습니다.")
    return _call(s, "/api/v1/ai/chat", {"q": question[:4000], "history": history[-6:], "provider": provider,
                                         "user": (s.user_name or "")[:40]}, timeout=200)


def heartbeat(s: cs.Settings) -> dict:
    if not s.registered:
        raise SyncError("서버에 등록되어 있지 않습니다")
    info = s.host_info()
    info["rules_version"] = _local_rules_version()
    res = _call(s, "/api/v1/heartbeat", info, timeout=10)
    s.server_rules_version = (res.get("rules") or {}).get("ruleset_version") or s.server_rules_version
    s.server_rules_stamp = (res.get("rules") or {}).get("stamp") or s.server_rules_stamp
    s.heartbeat_minutes = int(res.get("heartbeat_minutes") or s.heartbeat_minutes)
    s.last_sync = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cs.save(s)
    return res


def local_rules_stamp() -> str:
    """서버 api.rules_stamp 와 같은 규칙으로 계산한 이 PC 의 도장 — 지표 버전 | 오탐 목록 파일 시각 | 오탐 항목 수."""
    try:
        from app import suppress
        from app.rules import load_rules
        rs = load_rules()
        p = suppress.path()
        fp = str(int(p.stat().st_mtime)) if p.exists() else "0"
        return f"{rs.meta.get('ruleset_version', '')}|{fp}|{len(suppress.load())}"
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("client.sync.stamp", exc)
        return ""


def needs_sync(s: cs.Settings) -> bool:
    """서버 도장과 다르면 동기화 필요. 파일 시각은 PC 마다 다르므로 버전·오탐 항목 수가 같으면 같은 것으로 본다."""
    srv = (s.server_rules_stamp or "").split("|")
    loc = local_rules_stamp().split("|")
    if len(srv) < 3 or len(loc) < 3:
        return False
    return srv[0] != loc[0] or srv[2] != loc[2]


def _local_rules_version() -> str:
    try:
        from app.rules import load_rules
        return str(load_rules().meta.get("ruleset_version") or "")
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("client.sync.L105", exc)
        return ""


def sync_rules(s: cs.Settings, progress=None) -> Tuple[bool, str]:
    """서버 지표 ZIP 을 받아 임시 폴더에 풀고 자체검증 → 통과하면 rules 폴더 교체(이전 것은 data/rules_backup 에)."""
    if not s.registered:
        raise SyncError("서버에 등록되어 있지 않습니다")
    say = progress or (lambda m: None)
    say("서버에서 지표 패키지를 받는 중…")
    data = _call(s, "/api/v1/rules", raw=True, timeout=60)
    tmp = config.DATA_DIR / "rules_incoming"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/") or info.is_dir():
                continue
            dest = (tmp / name).resolve()
            if tmp.resolve() not in dest.parents:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(z.read(info))
    meta = {}
    try:
        meta = json.loads((tmp / "_package.json").read_text(encoding="utf-8"))
        (tmp / "_package.json").unlink()
    except Exception as exc:                            # noqa: BLE001
        logger.quiet("client.sync.package_meta", exc)
    say("받은 지표를 자체검증하는 중…")
    from app import selftest
    from app.rules import load_rules
    rs = load_rules(tmp)
    if rs.rule_count == 0 or rs.load_errors:
        shutil.rmtree(tmp, ignore_errors=True)
        return False, "받은 지표를 읽을 수 없습니다: " + "; ".join(rs.load_errors[:3])
    orig_rules_dir = config.RULES_DIR
    try:
        config.RULES_DIR = tmp                          # 자체검증 코퍼스·사전점검 지표도 '받은 것' 기준으로
        from app import pentest_guard
        pentest_guard.load_rules(force=True)
        res = selftest.run(rs, quick=False)
    finally:
        config.RULES_DIR = orig_rules_dir
        try:
            from app import pentest_guard
            pentest_guard.load_rules(force=True)
        except Exception as exc:                        # noqa: BLE001
            logger.quiet("client.sync.pentest_reload", exc)
    if not res.passed:
        shutil.rmtree(tmp, ignore_errors=True)
        return False, "받은 지표가 자체검증에 실패해 적용하지 않았습니다.\n" + res.summary()
    say("이전 지표를 백업하고 교체하는 중…")
    from app import updater
    updater.backup_rules()
    for p in list(config.RULES_DIR.iterdir()):
        if p.is_dir() and p.name != "backup":
            shutil.rmtree(p, ignore_errors=True)
        elif p.is_file():
            p.unlink(missing_ok=True)
    for p in tmp.rglob("*"):
        if p.is_file():
            dst = config.RULES_DIR / p.relative_to(tmp)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        from app import pentest_guard
        pentest_guard.load_rules(force=True)
    except Exception as exc:                            # noqa: BLE001
        logger.quiet("client.sync.pentest_reload", exc)
    ver = rs.meta.get("ruleset_version", "")
    s.server_rules_version = ver
    s.last_sync = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cs.save(s)
    logger.info("client.sync", f"지표 동기화 {ver} (서버 {meta.get('server', '')})")
    return True, f"서버 지표 {ver} ({rs.rule_count}개 규칙) 를 적용했습니다. 자체검증 {res.summary()}"


def build_payload(scan_id: int, user_name: str) -> Dict:
    s = db.get_scan(scan_id)
    if s is None:
        raise SyncError("점검 결과가 없습니다")
    keys = s.keys()
    scan = {k: s[k] for k in ("id", "scan_date", "started_at", "finished_at", "target_path", "status", "ruleset_id", "ruleset_version", "ruleset_updated",
                              "rule_count", "files_scanned", "files_skipped", "total_findings", "error_count", "duration_sec", "note") if k in keys}
    scan["scan_id"] = scan.pop("id")
    if "profile" in keys:
        scan["profile"] = s["profile"]
    if "rule_total" in keys:
        scan["rule_total"] = s["rule_total"]
    findings = [dict(r) for r in db.get_findings(scan_id)]
    for f in findings:
        f.pop("id", None)
        f.pop("scan_id", None)
    return {"scan": scan, "findings": findings, "user_name": user_name, "client_version": config.APP_VERSION}


def upload_scan(s: cs.Settings, scan_id: int) -> dict:
    if not s.registered:
        raise SyncError("서버에 등록되어 있지 않습니다")
    payload = build_payload(scan_id, s.user_name)
    res = _call(s, "/api/v1/scans", payload, timeout=120)
    _mark_uploaded(scan_id, int(res.get("server_scan_id") or 0))
    logger.info("client.sync", f"점검 {scan_id} 업로드 → 서버 점검번호 {res.get('server_scan_id')}")
    return res


def _mark_uploaded(scan_id: int, server_id: int) -> None:
    try:
        with db.connect() as conn:
            row = conn.execute("SELECT note FROM scans WHERE id=?", (scan_id,)).fetchone()
            note = {}
            try:
                note = json.loads(row["note"]) if row and row["note"] else {}
                if not isinstance(note, dict):
                    note = {"raw": note}
            except Exception as exc:                           # noqa: BLE001
                logger.quiet("client.sync.L223", exc)
                note = {}
            note["uploaded"] = {"server_scan_id": server_id, "at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
            conn.execute("UPDATE scans SET note=? WHERE id=?", (json.dumps(note, ensure_ascii=False), scan_id))
    except Exception as exc:                            # noqa: BLE001
        logger.error("client.sync", "업로드 표시 저장 실패", exc)


def uploaded_info(scan_row) -> Optional[dict]:
    try:
        note = json.loads(scan_row["note"]) if scan_row["note"] else {}
        return note.get("uploaded") if isinstance(note, dict) else None
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("client.sync.L235", exc)
        return None
