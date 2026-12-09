# -*- coding: utf-8 -*-
"""계정 · 비밀번호 · 세션 · 권한 (표준 라이브러리만).

역할(role)
  admin    시스템 관리자 — 계정·권한, 서버 설정, 지표 적용·되돌리기, 삭제
  manager  운영 관리자 — 클라이언트 승인·차단·등록 키, 점검 결과·PDF, 서버 점검, 정합성 검증, 사전점검, 지표 조회·검증, 이용 이력
  viewer   조회 — 대시보드·점검 결과 조회
비밀번호 : PBKDF2-HMAC-SHA256 310,000회 + 16바이트 salt ("pbkdf2$반복$salt$hash")
세션     : 32바이트 무작위 토큰(쿠키) · 서버에는 SHA-256 해시만 저장 · 만료 · CSRF 토큰 동봉
잠금     : 연속 실패 N회 → M분 잠금 (설정값) — 모의해킹 사전점검 PT-07 과 같은 기준
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import secrets
import sqlite3
from typing import Dict, Optional, Tuple

from app import config, logger
from . import store

ROLES = ("admin", "manager", "viewer")
ROLE_LABEL = {"admin": "시스템 관리자(admin)", "manager": "운영 관리자", "viewer": "조회"}

# 권한 매트릭스 — 화면·기능 단위
PERMS: Dict[str, Tuple[str, ...]] = {
    "dashboard":     ("admin", "manager", "viewer"),
    "scans.view":    ("admin", "manager", "viewer"),
    "scans.pdf":     ("admin", "manager", "viewer"),
    "scans.delete":  ("admin",),
    "clients.view":  ("admin", "manager"),
    "clients.manage": ("admin", "manager"),
    "clients.delete": ("admin",),
    "scan.run":      ("admin", "manager"),
    "verify.run":    ("admin", "manager"),
    "pentest.run":   ("admin", "manager"),
    "rules.view":    ("admin", "manager"),
    "rules.check":   ("admin", "manager"),
    "rules.apply":   ("admin",),
    "users.manage":  ("admin",),
    "audit.view":    ("admin", "manager"),
    "errors.view":   ("admin", "manager"),
    "settings":      ("admin",),
}


def can(role: str, perm: str) -> bool:
    return role in PERMS.get(perm, ())


# ------------------------------------------------------------------ password
_ITER = 310_000


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, _ITER)
    return f"pbkdf2${_ITER}${base64.b64encode(salt).decode()}${base64.b64encode(h).decode()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, it, salt_b, hash_b = stored.split("$")
        h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), base64.b64decode(salt_b), int(it))
        return hmac.compare_digest(h, base64.b64decode(hash_b))
    except Exception as exc:                           # noqa: BLE001
        logger.quiet("server.auth.L68", exc)
        return False


def password_problem(pw: str) -> str:
    """비밀번호 규칙(국정원 기본지침·KISA 진단 기준 수준): 9자 이상, 영문·숫자·특수문자 중 2종 이상."""
    if len(pw) < 9:
        return "비밀번호는 9자 이상이어야 합니다."
    kinds = sum(1 for f in (str.isalpha, str.isdigit) if any(f(c) for c in pw)) + (1 if any(not c.isalnum() for c in pw) else 0)
    if kinds < 2:
        return "영문 · 숫자 · 특수문자 중 2종류 이상을 섞어 주세요."
    return ""


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ users
def create_user(username: str, pw: str, role: str, name: str = "", dept: str = "", must_change: bool = False) -> int:
    if role not in ROLES:
        raise ValueError("역할이 올바르지 않습니다")
    with store.connect() as conn:
        cur = conn.execute("INSERT INTO users(username, pw_hash, role, name, dept, must_change, created_at) VALUES(?,?,?,?,?,?,?)",
                           (username.strip()[:40], hash_password(pw), role, name[:40], dept[:40], 1 if must_change else 0, store.now()))
        return int(cur.lastrowid)


def list_users():
    with store.connect() as conn:
        return list(conn.execute("SELECT id, username, role, name, dept, active, must_change, failed, locked_until, created_at, last_login FROM users ORDER BY id"))


def get_user(user_id: int) -> Optional[sqlite3.Row]:
    with store.connect() as conn:
        return conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def get_user_by_name(username: str) -> Optional[sqlite3.Row]:
    with store.connect() as conn:
        return conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def update_user(user_id: int, role: Optional[str] = None, name: Optional[str] = None, dept: Optional[str] = None,
                active: Optional[bool] = None, unlock: bool = False) -> None:
    """바꿀 값만 넘긴다(None 은 그대로). SQL 은 고정 문장 + 바인딩만 쓴다."""
    if role is not None and role not in ROLES:
        role = None
    with store.connect() as conn:
        conn.execute("UPDATE users SET role=COALESCE(?, role), name=COALESCE(?, name), dept=COALESCE(?, dept), active=COALESCE(?, active) WHERE id=?",
                     (role, None if name is None else name[:40], None if dept is None else dept[:40], None if active is None else (1 if active else 0), user_id))
        if unlock:
            conn.execute("UPDATE users SET failed=0, locked_until=NULL WHERE id=?", (user_id,))


def set_password(user_id: int, pw: str, must_change: bool = False) -> None:
    with store.connect() as conn:
        conn.execute("UPDATE users SET pw_hash=?, must_change=?, failed=0, locked_until=NULL WHERE id=?", (hash_password(pw), 1 if must_change else 0, user_id))
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))     # 비밀번호가 바뀌면 다른 세션은 모두 끊는다


def delete_user(user_id: int) -> None:
    with store.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))


def count_admins() -> int:
    with store.connect() as conn:
        return conn.execute("SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1").fetchone()["c"]


# ------------------------------------------------------------------ login / session
def login(username: str, pw: str, ip: str, agent: str) -> Tuple[Optional[str], Optional[str], str]:
    """(세션 토큰, csrf, 오류 메시지). 실패 사유는 사용자에게 뭉뚱그려 알린다(계정 존재 여부 노출 방지)."""
    u = get_user_by_name(username.strip())
    generic = "아이디 또는 비밀번호가 올바르지 않습니다."
    lock_after = int(store.get_setting("lock_after") or 5)
    lock_min = int(store.get_setting("lock_minutes") or 10)
    if u is None:
        hash_password(pw)                       # 타이밍 차이 줄이기
        store.audit("user", username[:40], "로그인 실패", detail="없는 계정", ip=ip, ok=False)
        return None, None, generic
    if not u["active"]:
        store.audit("user", u["username"], "로그인 실패", detail="비활성 계정", ip=ip, ok=False)
        return None, None, generic
    if u["locked_until"] and u["locked_until"] > store.now():
        store.audit("user", u["username"], "로그인 실패", detail="잠금 중", ip=ip, ok=False)
        return None, None, f"연속 실패로 잠긴 계정입니다. {u['locked_until']} 이후 다시 시도하세요."
    if not verify_password(pw, u["pw_hash"]):
        failed = int(u["failed"] or 0) + 1
        locked = None
        if failed >= lock_after:
            locked = (_dt.datetime.now() + _dt.timedelta(minutes=lock_min)).strftime("%Y-%m-%d %H:%M:%S")
            failed = 0
        with store.connect() as conn:
            conn.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?", (failed, locked, u["id"]))
        store.audit("user", u["username"], "로그인 실패", detail=("잠금 " + locked) if locked else f"실패 {failed}회", ip=ip, ok=False)
        return None, None, (f"연속 {lock_after}회 실패로 {lock_min}분 동안 잠겼습니다." if locked else generic)
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    hours = int(store.get_setting("session_hours") or 8)
    exp = (_dt.datetime.now() + _dt.timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    with store.connect() as conn:
        conn.execute("INSERT INTO sessions(token_hash, user_id, csrf, created_at, expires_at, ip, agent) VALUES(?,?,?,?,?,?,?)",
                     (_sha(token), u["id"], csrf, store.now(), exp, ip[:64], agent[:200]))
        conn.execute("UPDATE users SET failed=0, locked_until=NULL, last_login=? WHERE id=?", (store.now(), u["id"]))
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (store.now(),))
    store.audit("user", u["username"], "로그인", ip=ip)
    return token, csrf, ""


def session_user(token: str) -> Optional[Dict]:
    if not token:
        return None
    with store.connect() as conn:
        row = conn.execute("SELECT s.csrf, s.expires_at, u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                           (_sha(token),)).fetchone()
    if row is None or row["expires_at"] < store.now() or not row["active"]:
        return None
    d = dict(row)
    d.pop("pw_hash", None)
    return d


def logout(token: str) -> None:
    with store.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (_sha(token),))


def active_sessions():
    with store.connect() as conn:
        return list(conn.execute("SELECT s.created_at, s.expires_at, s.ip, s.agent, u.username, u.role FROM sessions s JOIN users u ON u.id=s.user_id"
                                 " WHERE s.expires_at>=? ORDER BY s.created_at DESC", (store.now(),)))


# ------------------------------------------------------------------ registration keys / client tokens
def create_reg_key(label: str, created_by: str, days: int = 30, max_uses: int = 50) -> str:
    key = "SK-" + secrets.token_hex(4).upper() + "-" + secrets.token_hex(4).upper()
    exp = (_dt.datetime.now() + _dt.timedelta(days=max(1, days))).strftime("%Y-%m-%d %H:%M:%S")
    with store.connect() as conn:
        conn.execute("INSERT INTO reg_keys(key_hash, key_hint, label, created_by, created_at, expires_at, max_uses) VALUES(?,?,?,?,?,?,?)",
                     (_sha(key), key[:7] + "…" + key[-4:], label[:80], created_by, store.now(), exp, max(1, max_uses)))
    return key


def list_reg_keys():
    with store.connect() as conn:
        return list(conn.execute("SELECT * FROM reg_keys ORDER BY id DESC"))


def set_reg_key_active(key_id: int, active: bool) -> None:
    with store.connect() as conn:
        conn.execute("UPDATE reg_keys SET active=? WHERE id=?", (1 if active else 0, key_id))


def use_reg_key(key: str) -> Optional[sqlite3.Row]:
    with store.connect() as conn:
        row = conn.execute("SELECT * FROM reg_keys WHERE key_hash=?", (_sha(key.strip()),)).fetchone()
        if row is None or not row["active"] or row["used"] >= row["max_uses"] or (row["expires_at"] and row["expires_at"] < store.now()):
            return None
        conn.execute("UPDATE reg_keys SET used=used+1 WHERE id=?", (row["id"],))
        return row


def register_client(reg_key_row: sqlite3.Row, info: Dict[str, str], ip: str) -> Tuple[str, str]:
    """새 클라이언트를 등록하고 (client_uid, 클라이언트 토큰)을 돌려준다. 토큰은 해시로만 저장."""
    uid = secrets.token_hex(8)
    token = secrets.token_urlsafe(32)
    with store.connect() as conn:
        conn.execute("INSERT INTO clients(client_uid, token_hash, name, host, os, user_name, dept, app_version, rules_version, status,"
                     " registered_at, last_seen, last_ip, reg_key_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (uid, _sha(token), str(info.get("name") or info.get("host") or "")[:80], str(info.get("host") or "")[:80],
                      str(info.get("os") or "")[:80], str(info.get("user_name") or "")[:80], str(info.get("dept") or "")[:80],
                      str(info.get("app_version") or "")[:20], str(info.get("rules_version") or "")[:40],
                      "승인" if store.get_setting("auto_approve", "1") == "1" else "대기",
                      store.now(), store.now(), ip[:64], reg_key_row["id"]))
    return uid, token


def client_by_token(uid: str, token: str) -> Optional[sqlite3.Row]:
    if not uid or not token:
        return None
    with store.connect() as conn:
        row = conn.execute("SELECT * FROM clients WHERE client_uid=?", (uid,)).fetchone()
    if row is None or not hmac.compare_digest(row["token_hash"], _sha(token)):
        return None
    return row


def touch_client(client_id: int, ip: str, info: Optional[Dict[str, str]] = None) -> None:
    info = info or {}
    with store.connect() as conn:
        conn.execute("UPDATE clients SET last_seen=?, last_ip=?, app_version=COALESCE(?, app_version), rules_version=COALESCE(?, rules_version),"
                     " user_name=COALESCE(?, user_name), host=COALESCE(?, host), os=COALESCE(?, os), dept=COALESCE(?, dept) WHERE id=?",
                     (store.now(), ip[:64], (info.get("app_version") or None), (info.get("rules_version") or None),
                      (info.get("user_name") or None), (info.get("host") or None), (info.get("os") or None), (info.get("dept") or None), client_id))


# ------------------------------------------------------------------ 관리자 계정 복구 (v7.0.2)
# 비밀번호는 해시(PBKDF2)로만 저장하므로 '찾기' 는 불가능하다 → 서버 PC 를 직접 다룰 수 있는 사람만 '재설정' 할 수 있게 한다.
#   ① 서버 PC 의 브라우저(localhost)에서 [복구 코드 만들기] → 서버가 1회용 코드를 data_server\관리자복구코드.txt 에만 적는다(화면·로그에 안 보임)
#   ② 그 파일을 열어 코드와 관리자 아이디를 확인 → 화면에 코드 · 아이디 · 새 비밀번호 입력
#   ③ 코드는 10분 · 5회까지 · 한 번 쓰면 폐기. 성공하면 잠금 해제 · 그 계정의 모든 세션 종료 · 이용 이력 기록.
RECOVER_FILE = "관리자복구코드.txt"
RECOVER_MINUTES = 10
RECOVER_TRIES = 5
_RECOVER_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"        # 헷갈리는 글자(I·O·0·1) 제외 · 32자 → 10자리 = 2^50


def admin_accounts() -> list:
    """역할이 admin 인 계정(비활성 포함) — 복구 대상."""
    with store.connect() as conn:
        return list(conn.execute("SELECT id, username, name, active FROM users WHERE role='admin' ORDER BY id"))


def _norm_code(code: str) -> str:
    return "".join(ch for ch in str(code or "").upper() if ch.isalnum())


def clear_recovery() -> None:
    for k in ("recover_hash", "recover_expires", "recover_tries"):
        store.set_setting(k, "")
    try:
        (config.DATA_DIR / RECOVER_FILE).unlink(missing_ok=True)
    except OSError as exc:
        logger.quiet("server.auth.recover.unlink", exc)


def issue_recovery_code(ip: str = "") -> str:
    """1회용 복구 코드를 만들어 서버 데이터 폴더의 파일에만 적는다. 돌려주는 값은 파일 경로(코드는 돌려주지 않는다)."""
    raw = "".join(secrets.choice(_RECOVER_ALPHABET) for _ in range(10))
    code = raw[:5] + "-" + raw[5:]
    expires = (_dt.datetime.now() + _dt.timedelta(minutes=RECOVER_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
    store.set_setting("recover_hash", _sha(raw))
    store.set_setting("recover_expires", expires)
    store.set_setting("recover_tries", "0")
    ids = ", ".join(f"{u['username']}{'' if u['active'] else '(비활성)'}" for u in admin_accounts()) or "(관리자 계정 없음)"
    path = config.DATA_DIR / RECOVER_FILE
    path.write_text(f"[솔리데오] 보안 취약점 자동점검 서버 — 관리자 계정 복구\n\n"
                    f"  복구 코드     : {code}\n"
                    f"  관리자 아이디 : {ids}\n"
                    f"  유효 시간     : {expires} 까지 ({RECOVER_MINUTES}분 · {RECOVER_TRIES}회까지 입력 가능 · 한 번 쓰면 폐기)\n\n"
                    "서버 PC 의 브라우저 복구 화면에 위 코드와 아이디, 새 비밀번호를 입력하세요.\n"
                    "직접 요청하지 않았는데 이 파일이 생겼다면 누군가 서버 PC 에서 복구를 시도한 것입니다 — 이용 이력을 확인하세요.\n"
                    "이 파일은 복구가 끝나면 자동으로 지워집니다.\n", encoding="utf-8")
    store.audit("system", "server", "관리자 복구 코드 발급", detail=f"{RECOVER_MINUTES}분 유효", ip=ip)
    return str(path)


def recovery_pending() -> bool:
    exp = store.get_setting("recover_expires", "")
    return bool(store.get_setting("recover_hash", "")) and bool(exp) and exp > store.now()


def recover_admin(code: str, username: str, new_pw: str, ip: str = "") -> Tuple[bool, str]:
    """복구 코드가 맞으면 그 관리자 계정의 비밀번호를 새로 정한다. (성공 여부, 안내 문구)."""
    want = store.get_setting("recover_hash", "")
    exp = store.get_setting("recover_expires", "")
    if not want or not exp:
        return False, "복구 코드를 먼저 만들어 주세요."
    if exp <= store.now():
        clear_recovery()
        return False, "복구 코드의 유효 시간이 지났습니다. 코드를 다시 만들어 주세요."
    tries = int(store.get_setting("recover_tries", "0") or 0)
    if tries >= RECOVER_TRIES:
        clear_recovery()
        return False, "복구 코드를 너무 많이 틀렸습니다. 코드를 다시 만들어 주세요."
    if not hmac.compare_digest(_sha(_norm_code(code)), want):
        tries += 1
        store.set_setting("recover_tries", str(tries))
        store.audit("system", "server", "관리자 복구 실패", detail=f"코드 불일치 {tries}/{RECOVER_TRIES}", ip=ip, ok=False)
        if tries >= RECOVER_TRIES:
            clear_recovery()
            return False, "복구 코드를 너무 많이 틀려 코드를 폐기했습니다. 다시 만들어 주세요."
        return False, f"복구 코드가 맞지 않습니다. ({tries}/{RECOVER_TRIES}회) 파일의 코드를 다시 확인해 주세요."
    u = get_user_by_name(username.strip())
    if u is None or u["role"] != "admin":
        return False, "그 아이디의 관리자(admin) 계정이 없습니다. 복구 코드 파일에 적힌 관리자 아이디를 입력해 주세요."
    prob = password_problem(new_pw)
    if prob:
        return False, prob
    set_password(int(u["id"]), new_pw, must_change=False)          # 실패 횟수·잠금 해제 + 그 계정의 세션 모두 종료
    update_user(int(u["id"]), active=True, unlock=True)
    clear_recovery()
    store.audit("system", "server", "관리자 비밀번호 복구(재설정)", target=u["username"], detail="복구 코드 확인 · 세션 전부 종료", ip=ip)
    return True, u["username"]


def ensure_initial_admin() -> Optional[str]:
    """계정이 하나도 없으면 admin 을 만들고 임시 비밀번호를 돌려준다(첫 로그인 때 변경 강제)."""
    with store.connect() as conn:
        n = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    if n:
        return None
    pw = "Admin!" + secrets.token_hex(4)
    create_user("admin", pw, "admin", name="시스템 관리자", must_change=True)
    store.audit("system", "server", "초기 admin 생성")
    return pw
