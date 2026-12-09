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
"""
from __future__ import annotations

import base64
import json
import os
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
}
ORDER = ["claude", "gpt", "gemini", "grok"]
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
    return p if p in PROVIDERS else "claude"


def model_of(provider: str) -> str:
    m = store.get_setting(f"ai_model_{provider}", "").strip()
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
    return [p for p in ORDER if get_key(p)]


def status() -> Dict[str, Any]:
    return {"enabled": enabled(), "provider": default_provider(), "model": model_of(default_provider()),
            "configured": configured(), "client_allowed": client_allowed(), "context": context_allowed()}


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
        if not key:
            raise RuntimeError(f"{PROVIDERS[provider]['short']} 의 API 키가 등록되지 않았습니다.")
        if not _rate_ok(who):
            raise RuntimeError(f"분당 {RATE_PER_MIN}회를 넘었습니다. 잠시 후 다시 시도하세요.")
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
            raise RuntimeError("제공사가 빈 답을 보냈습니다.")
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
    if not get_key(provider):
        return False, "API 키가 없습니다"
    key, model = get_key(provider), model_of(provider)
    t0 = time.time()
    try:
        a = _dispatch(provider, key, model, [{"role": "user", "content": "연결 확인입니다. '정상' 이라고만 답하세요."}])
        ok, msg = True, f"정상 — {PROVIDERS[provider]['short']} · {model} · {int((time.time() - t0) * 1000)}ms · 답: {a.strip()[:40]}"
    except Exception as exc:                                      # noqa: BLE001
        ok, msg = False, str(exc)
    store.audit("user", who, "AI 연결 확인", target=f"{provider}/{model}", detail=msg[:200], ip=ip, ok=ok)
    return ok, msg
