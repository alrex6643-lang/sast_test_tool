# -*- coding: utf-8 -*-
"""AI 연동 (v7.0) — 클로드 · GPT · 제미나이 · 그록 에 질문을 보내고 답을 받는다 (서버 관리자 화면 오른쪽 봇창 · 클라이언트 AI 도우미).

원칙 (폐쇄망 도구에 외부 연결을 덧붙이는 것이므로 가장 보수적으로)
  · 기본 꺼짐. 시스템 관리자(admin)가 [12 AI 연동] 에서 켜고 제공사 키를 넣어야만 동작한다.
  · 보내는 것은 사용자가 봇창에 직접 적은 질문(과 그 대화의 앞 몇 턴)뿐이다. 점검 결과 · 소스 코드 · 파일 경로 · 계정 정보는
    프로그램이 자동으로 붙이지 않는다('현재 화면 요약 포함' 옵션을 켠 경우에만 화면 제목·메뉴 이름 같은 짧은 문맥만).
  · 모든 호출은 이용 이력에 남긴다(제공사 · 모델 · 보낸 글자 수 · 받은 글자 수 · 소요 · 성공 여부). 질문·답 본문은 저장하지 않는다.
  · 제공사 주소는 고정 목록(https 만). 키는 서버 PC 의 설정 DB 에만 두고 화면에는 끝 4자리만 보인다. 클라이언트에는 키가 가지 않는다
    (클라이언트는 서버를 거쳐 질문한다 · 서버 설정 '클라이언트 허용' 이 켜진 경우만).
  · 사용자당 분당 20회 · 질문 4,000자 · 답 8,000자 · 30초 제한. 점검 엔진(netguard)과는 무관 — 점검 프로세스는 여전히 네트워크가 차단된다.

로컬 sLLM (v7.0.4) — LM Studio 의 로컬 서버(OpenAI 호환 · 기본 http://127.0.0.1:1234)에 붙는다
  · 주소는 이 PC(루프백) 또는 사설망(사내 LAN) 주소만 받는다. 공인 주소 · 이름이 공인 주소로 풀리는 경우는 거부(저장할 때와 부를 때 모두 확인).
  · 시스템 프록시를 거치지 않고 직접 붙으며, 다른 주소로 넘기는 응답(리다이렉트)은 따르지 않는다 — 질문이 사내망 밖으로 나가지 않는다.
  · API 토큰은 선택(LM Studio 0.4.0+ 의 'Require Authentication' 을 켠 경우만). 모델은 LM Studio 가 알려 주는 목록에서 고른다.
  · 외부 제공사와 같은 정책(직접 적은 질문만 · 이용 이력 기록 · 분당 한도)을 따르고, 응답 제한 시간만 따로 둔다(로컬 모델은 느릴 수 있음).
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from app import config, logger
from . import store

PROVIDERS: Dict[str, Dict[str, Any]] = {
    "claude": {"name": "클로드 (Anthropic Claude)", "short": "클로드", "url": "https://api.anthropic.com/v1/messages",
               "models": ["claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"], "key_hint": "sk-ant-…", "color": "#D97706"},
    "gpt":    {"name": "GPT (OpenAI)", "short": "GPT", "url": "https://api.openai.com/v1/chat/completions",
               "models": ["gpt-4.1", "gpt-4.1-mini", "gpt-4o"], "key_hint": "sk-…", "color": "#059669"},
    "gemini": {"name": "제미나이 (Google Gemini)", "short": "제미나이", "url": "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
               "models": ["gemini-2.5-pro", "gemini-2.5-flash"], "key_hint": "AIza…", "color": "#2563EB"},
    "grok":   {"name": "그록 (xAI Grok)", "short": "그록", "url": "https://api.x.ai/v1/chat/completions",
               "models": ["grok-4", "grok-3-mini"], "key_hint": "xai-…", "color": "#111827"},
    "local":  {"name": "로컬 sLLM (LM Studio)", "short": "로컬 sLLM", "url": "", "models": [], "key_hint": "(선택) API 토큰", "color": "#7C3AED"},
}
ORDER = ["claude", "gpt", "gemini", "grok", "local"]
LOCAL = "local"
LOCAL_URL_DEFAULT = "http://127.0.0.1:1234"
LOCAL_TIMEOUT_DEFAULT, LOCAL_TIMEOUT_MIN, LOCAL_TIMEOUT_MAX = 120, 10, 180
LOCAL_TOKENS_DEFAULT, LOCAL_TOKENS_MIN, LOCAL_TOKENS_MAX = 1500, 64, 8000
LOCAL_TEMP_DEFAULT = 0.3
MAX_Q = 4000
MAX_A = 8000
TIMEOUT = 30
RATE_PER_MIN = 20
SYSTEM_PROMPT = ("당신은 '[솔리데오] 보안 취약점 자동점검 도구'(국내 공공기관용 SAST · 행안부/KISA 49개 보안약점 · OWASP Top 10 기준) 사용자를 돕는 보안 도우미입니다. "
                 "시큐어 코딩 · 보안약점의 의미와 조치 방법 · 도구 사용법을 한국어로 간결하고 정확하게 설명하세요. "
                 "실제 공격 수행 방법이나 익스플로잇 코드는 제공하지 말고, 방어·수정 방법을 안내하세요. 모르면 모른다고 답하세요.")

_lock = threading.Lock()
_calls: Dict[str, List[float]] = {}


# ------------------------------------------------------------------ settings
def enabled() -> bool:
    return store.get_setting("ai_enabled", "0") == "1"


def client_allowed() -> bool:
    return enabled() and store.get_setting("ai_client_allowed", "0") == "1"


def context_allowed() -> bool:
    return store.get_setting("ai_context", "0") == "1"


def default_provider() -> str:
    p = store.get_setting("ai_provider", "claude")
    p = p if p in PROVIDERS else "claude"
    ready = configured()
    return p if (p in ready or not ready) else ready[0]             # 기본으로 정한 곳을 못 쓰게 되면 쓸 수 있는 첫 제공사


def model_of(provider: str) -> str:
    m = store.get_setting(f"ai_model_{provider}", "").strip()
    if provider == LOCAL:
        return m or "(자동 · 로드된 모델)"
    return m or PROVIDERS[provider]["models"][0]


def _salt() -> bytes:
    s = store.get_setting("ai_key_salt", "")
    if not s:
        s = base64.b64encode(os.urandom(24)).decode("ascii")
        store.set_setting("ai_key_salt", s)
    return base64.b64decode(s)


def _obf(text: str) -> str:
    """키를 설정 DB 에 그대로 적지 않기 위한 가림(서버 PC 안에서만 풀림 · 암호학적 보호가 아니라 우연한 노출 방지)."""
    salt = _salt()
    raw = text.encode("utf-8")
    return "v1:" + base64.b64encode(bytes(b ^ salt[i % len(salt)] for i, b in enumerate(raw))).decode("ascii")


def _deobf(text: str) -> str:
    if not text:
        return ""
    if not text.startswith("v1:"):
        return text
    salt = _salt()
    raw = base64.b64decode(text[3:])
    return bytes(b ^ salt[i % len(salt)] for i, b in enumerate(raw)).decode("utf-8", "replace")


def set_key(provider: str, key: str) -> None:
    if provider not in PROVIDERS:
        raise ValueError("알 수 없는 제공사")
    key = key.strip()
    store.set_setting(f"ai_key_{provider}", _obf(key) if key else "")


def get_key(provider: str) -> str:
    return _deobf(store.get_setting(f"ai_key_{provider}", ""))


def key_hint(provider: str) -> str:
    k = get_key(provider)
    if not k:
        return ""
    return ("•" * 6) + k[-4:] if len(k) >= 8 else "•" * len(k)


def configured() -> List[str]:
    return [p for p in ORDER if (local_on() if p == LOCAL else bool(get_key(p)))]


def status() -> Dict[str, Any]:
    return {"enabled": enabled(), "provider": default_provider(), "model": model_of(default_provider()),
            "configured": configured(), "client_allowed": client_allowed(), "context": context_allowed(), "local": local_on()}


# ------------------------------------------------------------------ 로컬 sLLM (LM Studio) — v7.0.4
def local_on() -> bool:
    return store.get_setting("ai_local_on", "0") == "1" and bool(local_url())


def local_url() -> str:
    return store.get_setting("ai_local_url", "").strip().rstrip("/")


def _int_setting(key: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(store.get_setting(key, str(default)) or default)))
    except ValueError:
        return default


def local_timeout() -> int:
    return _int_setting("ai_local_timeout", LOCAL_TIMEOUT_DEFAULT, LOCAL_TIMEOUT_MIN, LOCAL_TIMEOUT_MAX)


def local_max_tokens() -> int:
    return _int_setting("ai_local_max_tokens", LOCAL_TOKENS_DEFAULT, LOCAL_TOKENS_MIN, LOCAL_TOKENS_MAX)


def local_temperature() -> float:
    try:
        return max(0.0, min(2.0, float(store.get_setting("ai_local_temp", str(LOCAL_TEMP_DEFAULT)) or LOCAL_TEMP_DEFAULT)))
    except ValueError:
        return LOCAL_TEMP_DEFAULT


def _private_ip(ip: str) -> bool:
    """이 PC(루프백) 또는 사설망 주소인가 — 공인 · 멀티캐스트 · 미지정 주소는 아니다."""
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    if a.is_loopback:
        return True
    return a.is_private and not (a.is_multicast or a.is_unspecified or a.is_reserved or a.is_link_local)


def check_local_url(url: str) -> Tuple[str, str]:
    """로컬 sLLM 주소를 다듬고 확인한다. (다듬은 주소, 문제 설명) — 문제가 없으면 두 번째가 빈 문자열.
    http(s) · 사용자정보/질의/조각 없음 · 호스트가 루프백/사설망(이름이면 풀리는 주소 전부가 루프백/사설망)일 때만 허용."""
    raw = (url or "").strip().rstrip("/")
    if not raw:
        return "", "주소를 입력하세요 (예: http://127.0.0.1:1234)"
    if "://" not in raw:
        raw = "http://" + raw
    try:
        u = urllib.parse.urlsplit(raw)
        port = u.port
    except ValueError:
        return "", "주소 형식이 올바르지 않습니다"
    if u.scheme not in ("http", "https") or not u.hostname:
        return "", "http:// 또는 https:// 로 시작하는 주소만 쓸 수 있습니다"
    if u.username or u.password or u.query or u.fragment:
        return "", "주소에 계정 · 질의(?…) · 조각(#…)은 넣을 수 없습니다"
    path = re.sub(r"/v1$", "", u.path.rstrip("/"))                 # http://host:1234/v1 로 적어도 받는다
    if path:
        return "", "서버 주소만 적어 주세요 (예: http://127.0.0.1:1234) — 뒤의 경로는 프로그램이 붙입니다"
    host = u.hostname
    try:
        _resolve_private(host, port or (443 if u.scheme == "https" else 80))
    except LookupError as exc:
        return "", str(exc)
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    return f"{u.scheme}://{netloc}", ""


def _resolve_private(host: str, port: int) -> List[str]:
    """호스트가 가리키는 주소 전부가 루프백/사설망일 때만 그 목록을 돌려준다(아니면 LookupError)."""
    try:
        ips = [host] if _is_ip(host) else sorted({i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except OSError:
        raise LookupError(f"'{host}' 의 주소를 찾을 수 없습니다 — IP 주소로 적어 보세요") from None
    if not ips or not all(_private_ip(i) for i in ips):
        raise LookupError("이 PC(127.0.0.1 · localhost) 또는 사내망(10.x · 172.16~31.x · 192.168.x) 주소만 쓸 수 있습니다 — 외부(공인) 주소는 거부합니다")
    return ips


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """로컬 서버가 다른 주소로 넘기려 해도 따르지 않는다(질문이 사내망 밖으로 나가는 길을 막는다)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):      # noqa: D401, ANN001
        raise urllib.error.HTTPError(req.full_url, code, "로컬 sLLM 서버가 다른 주소로 넘기려 했습니다(허용하지 않음)", headers, fp)


def _local_call(path: str, body: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None) -> Dict[str, Any]:
    """LM Studio 로컬 서버 호출 — 주소 재확인(이름이 바뀌어 공인 주소로 풀리는 경우 방지) · 프록시 없음 · 리다이렉트 없음."""
    base, prob = check_local_url(local_url())
    if prob:
        raise RuntimeError("로컬 sLLM 주소 문제: " + prob)
    headers = {"Accept": "application/json", "User-Agent": "SolideoScanner/" + config.APP_VERSION}
    tok = get_key(LOCAL)
    if tok:
        headers["Authorization"] = "Bearer " + tok
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    u = urllib.parse.urlsplit(base)
    target = base
    if u.scheme == "http" and u.hostname and not _is_ip(u.hostname):   # 이름이면 지금 확인한 사설 주소로 직접 붙는다(확인과 접속 사이에 주소가 바뀌는 것 방지)
        try:
            ip = _resolve_private(u.hostname, u.port or 80)[0]
        except LookupError as exc:
            raise RuntimeError("로컬 sLLM 주소 문제: " + str(exc)) from None
        target = f"http://{'[' + ip + ']' if ':' in ip else ip}:{u.port or 80}"
        headers["Host"] = u.netloc
    req = urllib.request.Request(target + path, data=data, method="POST" if body is not None else "GET", headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    t = timeout or local_timeout()
    try:
        with opener.open(req, timeout=t) as r:
            return json.loads(r.read(4 * 1024 * 1024).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(2000).decode("utf-8", "replace")
            j = json.loads(detail)
            err = j.get("error") if isinstance(j, dict) else None
            detail = str((err.get("message") if isinstance(err, dict) else err) or (j.get("message") if isinstance(j, dict) else "") or detail)
        except (ValueError, TypeError, AttributeError, OSError) as exc2:
            logger.quiet("server.ai.local_error_body", exc2)
        hint = " — LM Studio 에서 'Require Authentication' 을 켰다면 API 토큰을 넣어 주세요" if exc.code in (401, 403) else ""
        raise RuntimeError(f"로컬 sLLM 응답 오류 HTTP {exc.code}: {detail[:200]}{hint}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"로컬 sLLM 서버에 연결할 수 없습니다 — LM Studio 의 Developer 탭에서 서버를 켰는지(Start server) · 주소와 포트를 확인하세요: {getattr(exc, 'reason', exc)}") from None
    except TimeoutError:
        raise RuntimeError(f"로컬 sLLM 이 {t}초 안에 답하지 않았습니다 — 모델이 크거나 처음 불러오는 중일 수 있습니다(제한 시간을 늘리거나 작은 모델을 쓰세요)") from None
    except ValueError:
        raise RuntimeError("로컬 sLLM 서버의 응답을 읽을 수 없습니다(JSON 이 아님) — 주소가 LM Studio 서버가 맞는지 확인하세요") from None


def local_models() -> List[Dict[str, Any]]:
    """LM Studio 가 가진 모델 목록. 먼저 LM Studio 자체 API(/api/v1/models · 로드 여부 · 종류 포함)를 보고, 없으면 OpenAI 호환(/v1/models)."""
    out: List[Dict[str, Any]] = []
    try:
        j = _local_call("/api/v1/models", timeout=10)
        for m in j.get("models") or []:
            if not isinstance(m, dict) or not m.get("key"):
                continue
            inst = m.get("loaded_instances") or []
            out.append({"id": str(m["key"])[:120], "name": str(m.get("display_name") or m["key"])[:120], "type": str(m.get("type") or "llm")[:20],
                        "loaded": bool(inst), "ctx": int(m.get("max_context_length") or 0), "quant": str((m.get("quantization") or {}).get("name") or "")[:20]
                        if isinstance(m.get("quantization"), dict) else str(m.get("quantization") or "")[:20]})
    except RuntimeError as exc:
        logger.quiet("server.ai.local_models_native", exc)
    if not out:
        j = _local_call("/v1/models", timeout=10)
        for m in j.get("data") or []:
            if isinstance(m, dict) and m.get("id"):
                mid = str(m["id"])[:120]
                out.append({"id": mid, "name": mid, "type": "embedding" if "embed" in mid.lower() else "llm", "loaded": None, "ctx": 0, "quant": ""})
    return out[:200]


def refresh_local_models() -> Tuple[bool, str, List[Dict[str, Any]]]:
    """[모델 목록 불러오기] — 목록을 가져와 설정에 간직한다(화면의 선택 상자 · 표에 쓴다)."""
    try:
        models = local_models()
    except RuntimeError as exc:
        store.set_setting("ai_local_last", f"실패 · {store.now()} · {str(exc)[:160]}")
        return False, str(exc), []
    store.set_setting("ai_local_models", json.dumps(models, ensure_ascii=False))
    llm = [m for m in models if m["type"] == "llm"]
    loaded = [m for m in llm if m["loaded"]]
    msg = f"모델 {len(models)}개(대화용 {len(llm)}개 · 로드됨 {len(loaded)}개)"
    store.set_setting("ai_local_last", f"정상 · {store.now()} · {msg}")
    return True, msg, models


def cached_local_models() -> List[Dict[str, Any]]:
    try:
        v = json.loads(store.get_setting("ai_local_models", "") or "[]")
        return [m for m in v if isinstance(m, dict) and m.get("id")] if isinstance(v, list) else []
    except ValueError:
        return []


def _local_pick_model() -> str:
    """모델을 고르지 않았으면: 로드된 대화용 모델 → 목록의 첫 대화용 모델."""
    m = store.get_setting(f"ai_model_{LOCAL}", "").strip()
    if m:
        return m
    models = [x for x in local_models() if x["type"] == "llm"]
    if not models:
        raise RuntimeError("LM Studio 에 대화용 모델이 없습니다 — LM Studio 에서 모델을 내려받아 로드한 뒤 [모델 목록 불러오기] 를 누르세요")
    return next((x["id"] for x in models if x["loaded"]), models[0]["id"])


_THINK_RX = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def _call_local(model: str, msgs: List[Dict[str, str]]) -> str:
    body = {"model": model, "messages": [{"role": "system", "content": SYSTEM_PROMPT}] + msgs,
            "max_tokens": local_max_tokens(), "temperature": local_temperature(), "stream": False}
    j = _local_call("/v1/chat/completions", body)
    ch = (j.get("choices") or [{}])[0]
    text = str((ch.get("message") or {}).get("content") or "")
    text = _THINK_RX.sub("", text)                                 # 추론 모델의 생각 과정(<think>…</think>)은 답에서 뺀다
    if "<think>" in text.lower() and "</think>" not in text.lower():
        text = ""                                                  # 생각만 하다 길이 제한에 걸린 경우
    return text.strip()


# ------------------------------------------------------------------ rate limit
def _rate_ok(who: str) -> bool:
    now = time.time()
    with _lock:
        lst = [t for t in _calls.get(who, []) if now - t < 60]
        if len(lst) >= RATE_PER_MIN:
            _calls[who] = lst
            return False
        lst.append(now)
        _calls[who] = lst
        return True


# ------------------------------------------------------------------ provider adapters (stdlib urllib · https 고정 · 30초)
def _post_json(url: str, headers: Dict[str, str], body: Dict[str, Any]) -> Dict[str, Any]:
    if not url.startswith("https://"):
        raise ValueError("AI 제공사 주소는 https 만 허용")
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "SolideoScanner/" + config.APP_VERSION, **headers})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read(4 * 1024 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(2000).decode("utf-8", "replace")
            j = json.loads(detail)
            detail = str((j.get("error") or {}).get("message") or j.get("message") or detail) if isinstance(j, dict) else detail
        except (ValueError, TypeError, AttributeError, OSError) as exc2:
            logger.quiet("server.ai.http_error_body", exc2)
        raise RuntimeError(f"제공사 응답 오류 HTTP {exc.code}: {detail[:200]}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"제공사에 연결할 수 없습니다 (인터넷 · 방화벽 · 프록시 확인): {getattr(exc, 'reason', exc)}") from None
    except TimeoutError:
        raise RuntimeError(f"제공사 응답이 {TIMEOUT}초 안에 오지 않았습니다") from None


def _call_claude(key: str, model: str, msgs: List[Dict[str, str]]) -> str:
    body = {"model": model, "max_tokens": 1500, "system": SYSTEM_PROMPT,
            "messages": [{"role": m["role"], "content": m["content"]} for m in msgs]}
    j = _post_json(PROVIDERS["claude"]["url"], {"x-api-key": key, "anthropic-version": "2023-06-01"}, body)
    return "".join(c.get("text", "") for c in j.get("content", []) if isinstance(c, dict))


def _call_openai_like(provider: str, key: str, model: str, msgs: List[Dict[str, str]]) -> str:
    body = {"model": model, "messages": [{"role": "system", "content": SYSTEM_PROMPT}] + msgs, "max_tokens": 1500}
    j = _post_json(PROVIDERS[provider]["url"], {"Authorization": "Bearer " + key}, body)
    ch = (j.get("choices") or [{}])[0]
    return str((ch.get("message") or {}).get("content") or "")


def _call_gemini(key: str, model: str, msgs: List[Dict[str, str]]) -> str:
    url = PROVIDERS["gemini"]["url"].format(model=urllib.parse.quote(model))
    body = {"systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [{"role": "user" if m["role"] == "user" else "model", "parts": [{"text": m["content"]}]} for m in msgs],
            "generationConfig": {"maxOutputTokens": 1500}}
    j = _post_json(url, {"x-goog-api-key": key}, body)
    cands = j.get("candidates") or []
    if not cands:
        return ""
    return "".join(p.get("text", "") for p in (cands[0].get("content") or {}).get("parts", []))


def _dispatch(provider: str, key: str, model: str, msgs: List[Dict[str, str]]) -> str:
    if os.environ.get("SCANNER_AI_STUB") == "1" and not getattr(__import__("sys"), "frozen", False):
        return f"[개발용 모의 응답 · {PROVIDERS[provider]['short']} · {model}] " + msgs[-1]["content"][:200]   # 빌드(exe)에서는 동작하지 않음
    if provider == LOCAL:
        return _call_local(model, msgs)
    if provider == "claude":
        return _call_claude(key, model, msgs)
    if provider == "gemini":
        return _call_gemini(key, model, msgs)
    return _call_openai_like(provider, key, model, msgs)


# ------------------------------------------------------------------ public
def chat(who: str, question: str, history: Optional[List[Dict[str, str]]] = None, provider: str = "",
         context: str = "", source: str = "server", ip: str = "") -> Dict[str, Any]:
    """질문 1건. 돌려주는 값: {ok, answer | error, provider, model, ms}. 이용 이력에 본문 없이 기록."""
    t0 = time.time()
    provider = provider if provider in PROVIDERS else default_provider()
    model = model_of(provider)
    q = (question or "").strip()
    out: Dict[str, Any] = {"ok": False, "provider": provider, "provider_name": PROVIDERS[provider]["short"], "model": model}
    try:
        if not enabled():
            raise RuntimeError("AI 연동이 꺼져 있습니다 — [12 AI 연동] 에서 시스템 관리자가 켤 수 있습니다.")
        if source == "client" and not client_allowed():
            raise RuntimeError("클라이언트의 AI 도우미 사용이 서버 설정에서 허용되지 않았습니다.")
        if not q:
            raise RuntimeError("질문을 입력하세요.")
        if len(q) > MAX_Q:
            raise RuntimeError(f"질문은 {MAX_Q:,}자까지입니다.")
        key = get_key(provider)
        if provider == LOCAL:
            if not local_on():
                raise RuntimeError("로컬 sLLM 이 꺼져 있습니다 — [12 AI 연동] 의 '로컬 sLLM (LM Studio)' 에서 켤 수 있습니다.")
        elif not key:
            raise RuntimeError(f"{PROVIDERS[provider]['short']} 의 API 키가 등록되지 않았습니다.")
        if not _rate_ok(who):
            raise RuntimeError(f"분당 {RATE_PER_MIN}회를 넘었습니다. 잠시 후 다시 시도하세요.")
        if provider == LOCAL:
            model = out["model"] = _local_pick_model()
        msgs: List[Dict[str, str]] = []
        for h in (history or [])[-6:]:                           # 앞 3턴(질문·답)만
            r, c = str(h.get("role", "")), str(h.get("content", ""))[:MAX_Q]
            if r in ("user", "assistant") and c.strip():
                msgs.append({"role": r, "content": c})
        if msgs and msgs[0]["role"] != "user":
            msgs = msgs[1:]
        qtext = q
        if context and context_allowed():
            qtext = f"[현재 화면: {context[:200]}]\n{q}"
        msgs.append({"role": "user", "content": qtext})
        answer = _dispatch(provider, key, model, msgs).strip()
        if not answer:
            raise RuntimeError("로컬 sLLM 이 빈 답을 보냈습니다 — 최대 답 길이를 늘리거나 다른 모델을 써 보세요." if provider == LOCAL else "제공사가 빈 답을 보냈습니다.")
        out.update({"ok": True, "answer": answer[:MAX_A]})
    except Exception as exc:                                      # noqa: BLE001
        out["error"] = str(exc)
        logger.quiet("server.ai.chat", exc)
    out["ms"] = int((time.time() - t0) * 1000)
    store.audit("user" if source == "server" else "client", who, "AI 질의", target=f"{provider}/{model}",
                detail=f"질문 {len(q)}자 · 답 {len(out.get('answer', ''))}자 · {out['ms']}ms" + ("" if out["ok"] else " · 실패: " + out.get("error", "")[:120]),
                ip=ip, ok=out["ok"])
    return out


def test_connection(provider: str, who: str, ip: str = "") -> Tuple[bool, str]:
    """[연결 확인] — 아주 짧은 질문 하나로 키·모델·네트워크를 확인한다."""
    if provider not in PROVIDERS:
        return False, "알 수 없는 제공사"
    if provider == LOCAL:
        if not local_url():
            return False, "로컬 sLLM 주소가 없습니다"
    elif not get_key(provider):
        return False, "API 키가 없습니다"
    key, model = get_key(provider), model_of(provider)
    t0 = time.time()
    try:
        if provider == LOCAL:
            ok_m, msg_m, _models = refresh_local_models()          # ① 서버가 살아 있는지 · 모델 목록
            if not ok_m:
                raise RuntimeError(msg_m)
            model = _local_pick_model()                            # ② 그 모델로 짧은 질문 하나
        a = _dispatch(provider, key, model, [{"role": "user", "content": "연결 확인입니다. '정상' 이라고만 답하세요."}])
        ok, msg = True, f"정상 — {PROVIDERS[provider]['short']} · {model} · {int((time.time() - t0) * 1000)}ms · 답: {a.strip()[:40]}"
    except Exception as exc:                                      # noqa: BLE001
        ok, msg = False, str(exc)
    if provider == LOCAL:
        store.set_setting("ai_local_last", f"{'정상' if ok else '실패'} · {store.now()} · {msg.removeprefix('정상 — ')[:160]}")
    store.audit("user", who, "AI 연결 확인", target=f"{provider}/{model}", detail=msg[:200], ip=ip, ok=ok)
    return ok, msg


def save_local(url: str, on: bool, model: str, token: Optional[str], timeout: str, max_tokens: str, temp: str) -> Tuple[bool, str]:
    """로컬 sLLM 설정 저장. token 이 None 이면 그대로 두고, 빈 문자열이면 지운다. 주소가 바뀌면 간직한 모델 목록을 비운다."""
    base, prob = check_local_url(url)
    if prob:
        return False, prob
    if base != local_url():
        store.set_setting("ai_local_models", "")
        store.set_setting("ai_local_last", "")
    store.set_setting("ai_local_url", base)
    store.set_setting("ai_local_on", "1" if on else "0")
    store.set_setting(f"ai_model_{LOCAL}", (model or "").strip()[:120])
    if token is not None:
        set_key(LOCAL, token)
    for key, val, default, lo, hi in (("ai_local_timeout", timeout, LOCAL_TIMEOUT_DEFAULT, LOCAL_TIMEOUT_MIN, LOCAL_TIMEOUT_MAX),
                                      ("ai_local_max_tokens", max_tokens, LOCAL_TOKENS_DEFAULT, LOCAL_TOKENS_MIN, LOCAL_TOKENS_MAX)):
        try:
            n = int(str(val).strip() or default)
        except ValueError:
            n = default
        store.set_setting(key, str(max(lo, min(hi, n))))
    try:
        t = max(0.0, min(2.0, float(str(temp).strip() or LOCAL_TEMP_DEFAULT)))
    except ValueError:
        t = LOCAL_TEMP_DEFAULT
    store.set_setting("ai_local_temp", f"{t:.2f}")
    return True, base
