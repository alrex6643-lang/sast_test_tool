# -*- coding: utf-8 -*-
"""화면 공통 — 레이아웃(남색 머리글 · 시안 알약 메뉴 · 본문) · 표 · 카드 · KPI · SVG 그래프 (v6.1.1 디자인 기준 v3 · 사이버틱 + 식별 최적화)."""
from __future__ import annotations

import html as _h
from typing import Any, Dict, Iterable, Optional, Sequence

from app import logger, config

e = _h.escape

SEV_COLOR = config.SEVERITY_COLOR
CONF_COLOR = {"확정": "#059669", "검토": "#9CA3AF"}
STATUS_COLOR = {"승인": "#059669", "차단": "#DC2626", "대기": "#F59E0B", "완료": "#059669", "실패": "#DC2626", "실행중": "#2563EB", "진행중": "#2563EB", "중지됨": "#F59E0B"}

# (경로, 메뉴 이름, 필요한 권한, 설명)
NAV = [
    ("/", "대시보드", "dashboard", "전체 클라이언트의 점검 현황"),
    ("/clients", "클라이언트", "clients.view", "PC 등록 · 승인 · 접속 상태"),
    ("/scans", "점검 결과", "scans.view", "수집·서버 점검 결과 · PDF"),
    ("/scan", "서버 점검", "scan.run", "서버에서 직접 점검"),
    ("/verify", "정합성 검증", "verify.run", "타 도구 결과와 비교"),
    ("/pentest", "사전점검", "pentest.run", "모의해킹 사전점검"),
    ("/rules", "지표 관리", "rules.view", "지표 · 지침 갱신 · 표준 · 라이선스"),
    ("/fp", "오탐 관리", "rules.check", "오탐 확정 · 정밀도 · 배포"),
    ("/users", "계정·권한", "users.manage", "admin · 관리자 계정"),
    ("/audit", "이용 이력", "audit.view", "로그인 · 접속 · 작업 기록"),
    ("/errors", "오류·환경", "errors.view", "오류 로그 · 서버 설정"),
    ("/ai", "AI 연동", "dashboard", "로컬 sLLM(LM Studio) · 클로드 · GPT · 제미나이 · 그록 — 오른쪽 봇창으로 질의"),
]


def _nav_html(role: str, current: str) -> str:
    from .auth import can
    items = []
    for i, (path, name, perm, desc) in enumerate(NAV, 1):
        if not can(role, perm):
            continue
        active = (current == path) if path == "/" else (current == path or current.startswith(path + "/"))
        items.append(f'<a class="nav{" active" if active else ""}" href="{path}" title="{e(desc)}"><span class="n">{i}</span>{e(name)}</a>')
    return "".join(items)


def _back_html(path: str) -> str:
    """하위 화면(예: /rules/standards · /scans/12 · /jobs/5)에는 [← 이전 화면] 버튼 — 상위 메뉴 화면으로 (v6.2)."""
    tops = [p for p, *_ in NAV] + ["/jobs", "/account"]
    if path in tops or path == "/":
        return ""
    parent = "/"
    for p in sorted(tops, key=len, reverse=True):
        if p != "/" and path.startswith(p + "/"):
            parent = p
            break
    if path.startswith("/clients/keys"):
        parent = "/clients"
    elif path.startswith("/verify/"):
        parent = "/verify"
    return f'<a class="btn ghost small back" href="{e(parent)}" title="이전 화면으로">← 이전 화면</a>'


def _evseq() -> int:
    try:
        from . import events
        return events.latest_seq()
    except Exception:                                           # noqa: BLE001
        return 0


def layout(req, title: str, body: str, subtitle: str = "", flash: Optional[str] = None, flash_kind: str = "ok", wide: bool = False) -> str:
    user = req.user or {}
    role = user.get("role", "")
    from .auth import ROLE_LABEL
    flash_html = f'<div class="flash {e(flash_kind)}">{e(flash)}</div>' if flash else ""
    q = req.q("msg")
    if q and not flash:
        flash_html = f'<div class="flash {e(req.q("kind") or "ok")}">{e(q)}</div>'
    return f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} · {e(config.SERVER_NAME)}</title><link rel="stylesheet" href="/static/style.css"><link rel="icon" href="/static/logo_s.png"></head>
<body class="{'wide' if wide else ''}" data-evseq="{_evseq()}"><div id="toasts" role="status" aria-live="polite" aria-atomic="false"></div>
<header class="top"><a class="brand" href="/"><img src="/static/logo_white.png" alt="솔리데오" height="30"></a>
<div class="ttl"><b>{e(config.SERVER_NAME)}</b><span>클라이언트 점검 결과 수집 · 취합 · 모니터링 · 지표 배포 (폐쇄망 · 인터넷 불필요)</span></div>
<div class="who"><span class="role">{e(ROLE_LABEL.get(role, role))}</span> <b>{e(user.get('name') or user.get('username', ''))}</b>
<a class="btn ghost small" href="/account">내 계정</a><form method="post" action="/logout" class="inl"><input type="hidden" name="_csrf" value="{e(user.get('csrf', ''))}"><button class="btn ghost small">로그아웃</button></form></div></header>
<nav class="mainnav">{_nav_html(role, req.path)}<span class="foot">v{e(config.APP_VERSION)} · 지표 {e(rules_version())}</span></nav>
<div class="shell"><main class="content"><div class="page-head">{_back_html(req.path)}<h1>{e(title)}</h1>{f'<p class="sub">{e(subtitle)}</p>' if subtitle else ''}</div>{flash_html}{body}</main></div>
{_aibot_html(req, title)}
<footer class="foot">{e(config.copyright_text())}</footer><script src="/static/app.js"></script></body></html>"""


def _aibot_html(req, title: str) -> str:
    """v7.0 오른쪽 확장 봇창 — 모든 화면 공통. 서버 설정(켜짐 · 제공사)만 속성으로 내려 주고 대화는 브라우저 안에만 둔다."""
    try:
        from . import ai
        st = ai.status()
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.html.aibot", exc)
        st = {"enabled": False, "provider": "claude", "configured": []}
    provs = [p for p in st.get("configured", [])]
    from .ai import PROVIDERS
    opts = "".join(f'<option value="{e(p)}"{" selected" if p == st.get("provider") else ""}>{e(PROVIDERS[p]["short"])} · {e(ai.model_of(p))}</option>' for p in provs) if provs else '<option value="">제공사 없음</option>'
    note = ("" if st.get("enabled") and provs else
            '<div class="aibot-off">AI 연동이 꺼져 있거나 쓸 수 있는 제공사(로컬 sLLM · API 키)가 없습니다. <a href="/ai">[AI 연동]</a> 에서 시스템 관리자가 켤 수 있습니다. 켜기 전에는 아무것도 밖으로 보내지 않습니다.</div>')
    return (f'<button type="button" id="aibot-fab" class="aibot-fab" aria-controls="aibot" aria-expanded="false" title="AI 도우미 열기">🤖 AI 도우미</button>'
            f'<aside id="aibot" class="aibot closed" data-enabled="{1 if st.get("enabled") and provs else 0}" data-csrf="{e((req.user or {}).get("csrf", ""))}" data-context="{e(title)}" aria-label="AI 도우미 봇창">'
            f'<div class="aibot-h"><b>AI 도우미</b><select id="aibot-prov" aria-label="제공사">{opts}</select>'
            f'<button type="button" class="btn ghost small" id="aibot-clear">지우기</button><button type="button" class="btn ghost small" id="aibot-close" aria-label="닫기">✕</button></div>'
            f'{note}<div class="aibot-log" id="aibot-log" role="log" aria-live="polite"></div>'
            f'<div class="aibot-in"><textarea id="aibot-q" rows="2" placeholder="보안약점 · 조치 방법 · 도구 사용법을 물어보세요 (Enter 전송 · Shift+Enter 줄바꿈)" maxlength="4000"></textarea>'
            f'<button type="button" class="btn primary" id="aibot-send">보내기</button></div>'
            f'<div class="aibot-foot muted small">보내는 것은 직접 적은 질문뿐입니다 · 점검 결과·소스는 포함되지 않음 · 모든 질의는 이용 이력에 기록</div></aside>')


def plain_layout(title: str, body: str) -> str:
    return f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} · {e(config.SERVER_NAME)}</title><link rel="stylesheet" href="/static/style.css"><link rel="icon" href="/static/logo_s.png"></head>
<body class="plain"><div class="login-wrap"><div class="login-card"><img src="/static/logo.png" alt="솔리데오" height="34">
<h1>{e(config.SERVER_NAME)}</h1>{body}<p class="muted small">{e(config.copyright_text())}</p></div></div></body></html>"""


_rv_cache: Dict[str, str] = {}


def rules_version() -> str:
    """지표 버전 — 파일 수정 시각으로 캐시(요청마다 지표 전체를 다시 읽지 않도록)."""
    try:
        p = config.RULES_DIR / "ruleset_kr.json"
        key = str(p.stat().st_mtime) if p.exists() else "-"
        if _rv_cache.get("key") != key:
            from app.rules import load_rules
            _rv_cache["key"] = key
            _rv_cache["ver"] = str(load_rules().meta.get("ruleset_version") or "")
        return _rv_cache.get("ver", "")
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.html.L76", exc)
        return "?"


# ------------------------------------------------------------------ components
def kpi(label: str, value: Any, color: str = "#0B6FD1", sub: str = "", href: str = "") -> str:
    if color in ("#222222", "#0F2A4A"):
        color = "#0B6FD1"
    inner = f'<div class="kpi" style="--kpi:{color}"><div class="l">{e(label)}</div><div class="v" style="color:{color}">{e(str(value))}</div>{f"<div class=s>{e(sub)}</div>" if sub else ""}</div>'
    return f'<a class="kpi-link" href="{e(href)}">{inner}</a>' if href else inner


def kpi_row(items: Iterable[str]) -> str:
    return '<div class="kpis">' + "".join(items) + "</div>"


def card(title: str, body: str, actions: str = "", help_text: str = "") -> str:
    h = f'<span class="help" tabindex="0" data-help="{e(help_text)}">!</span>' if help_text else ""
    return f'<section class="card"><div class="card-h"><h2>{e(title)}{h}</h2><div class="acts">{actions}</div></div><div class="card-b">{body}</div></section>'


def badge(text: str, color: str = "#6B7280") -> str:
    return f'<span class="badge" style="background:{color}">{e(str(text))}</span>'


def sev(s: str) -> str:
    return badge(s, SEV_COLOR.get(s, "#6B7280"))


def conf(c: str) -> str:
    return badge(c, CONF_COLOR.get(c, "#9CA3AF"))


def status(s: str) -> str:
    return badge(s, STATUS_COLOR.get(s, "#6B7280"))


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]], empty: str = "표시할 내용이 없습니다.", cls: str = "", raw: bool = True) -> str:
    rows = list(rows)
    if not rows:
        return f'<p class="empty">{e(empty)}</p>'
    th = "".join(f"<th>{e(h)}</th>" for h in headers)
    trs = []
    for r in rows:
        tds = "".join(f"<td>{(c if raw else e(str(c)))}</td>" for c in r)
        trs.append(f"<tr>{tds}</tr>")
    return f'<div class="tbl-wrap"><table class="tbl {e(cls)}"><thead><tr>{th}</tr></thead><tbody>{"".join(trs)}</tbody></table></div>'


def form_row(label: str, control: str, help_text: str = "") -> str:
    h = f'<span class="help" tabindex="0" data-help="{e(help_text)}">!</span>' if help_text else ""
    return f'<div class="frow"><label>{e(label)}{h}</label><div class="fctl">{control}</div></div>'


def inp(name: str, value: str = "", placeholder: str = "", typ: str = "text", required: bool = False, extra: str = "") -> str:
    return (f'<input type="{typ}" name="{e(name)}" value="{e(value)}" placeholder="{e(placeholder)}" '
            f'{"required" if required else ""} {extra} autocomplete="off">')


def select(name: str, options: Sequence[Any], value: str = "") -> str:
    opts = []
    for o in options:
        v, lab = (o if isinstance(o, (tuple, list)) else (o, o))
        opts.append(f'<option value="{e(str(v))}"{" selected" if str(v) == str(value) else ""}>{e(str(lab))}</option>')
    return f'<select name="{e(name)}">{"".join(opts)}</select>'


def csrf(req) -> str:
    return f'<input type="hidden" name="_csrf" value="{e((req.user or {}).get("csrf", ""))}">'


def btn(label: str, href: str = "", kind: str = "primary", small: bool = False, confirm: str = "") -> str:
    c = f'class="btn {e(kind)}{" small" if small else ""}"'
    if href:
        return f'<a {c} href="{e(href)}">{e(label)}</a>'
    return f'<button {c} {f"data-confirm={chr(34)}{e(confirm)}{chr(34)}" if confirm else ""}>{e(label)}</button>'


def post_btn(req, action: str, label: str, kind: str = "ghost", fields: Optional[Dict[str, str]] = None, confirm: str = "", small: bool = True) -> str:
    hidden = "".join(f'<input type="hidden" name="{e(k)}" value="{e(str(v))}">' for k, v in (fields or {}).items())
    return f'<form method="post" action="{e(action)}" class="inl">{csrf(req)}{hidden}{btn(label, kind=kind, small=small, confirm=confirm)}</form>'


def num(n: Any) -> str:
    try:
        return f"{int(n):,}"
    except Exception as exc:                                   # noqa: BLE001
        logger.quiet("server.html.L160", exc)
        return str(n)


# ------------------------------------------------------------------ SVG charts (외부 라이브러리 없음)
def _nice_max(mx: float) -> float:
    """눈금이 깔끔한 최대값 (1·2·5·10 배수)."""
    import math
    if mx <= 0:
        return 1.0
    p = 10 ** math.floor(math.log10(mx))
    for m in (1, 2, 2.5, 5, 10):
        if mx <= m * p:
            return m * p
    return 10 * p


def _sr_table(title: str, items: Sequence[tuple], value_fmt=num) -> str:
    """화면 낭독기용 숨은 표 — 그래프와 같은 값을 글로(웹 접근성 · 그래프는 aria-hidden)."""
    rows = "".join(f"<tr><th scope=\"row\">{e(str(it[0]))}</th><td>{e(value_fmt(float(it[1])))}</td></tr>" for it in items)
    return f'<table class="sr-only"><caption>{e(title)}</caption><tbody>{rows}</tbody></table>'


def bar_chart(items: Sequence[tuple], width: int = 640, height: int = 230, color: str = "#0B6FD1", value_fmt=num, title: str = "") -> str:
    """items: [(라벨, 값[, 색])]. 세로 막대 — 주변 UI 와 같은 글자 크기(12~13px · 확대되지 않음) · 가는 눈금선 · 1·2·5 단위 y 눈금 ·
    막대 폭 ≤ 28px · 최대값만 직접 표시(다른 값은 마우스 올리면) · 화면 낭독기용 숨은 표 · 같은 값이면 같은 그림(결정적)."""
    items = list(items)
    if not items:
        return '<p class="empty">데이터가 없습니다.</p>'
    vals = [float(v[1]) for v in items]
    top = _nice_max(max(vals))
    n = len(items)
    pad_l, pad_r, pad_b, pad_t = 48, 12, 34, 18
    plot_w, plot_h = width - pad_l - pad_r, height - pad_b - pad_t
    slot = plot_w / n
    bw = min(28.0, slot * 0.62)
    label = title or "막대 그래프"
    parts = [f'<figure class="fig"><svg class="chart" width="{width}" height="{height}" viewBox="0 0 {width} {height}" aria-hidden="true" focusable="false">']
    ticks = int(top) if 0 < top <= 4 and float(top).is_integer() else 4
    if top == 2.5:
        top, ticks = 3.0, 3
    for i in range(ticks + 1):
        yv = top * i / ticks
        y = pad_t + plot_h - plot_h * i / ticks
        parts.append(f'<line class="grid" x1="{pad_l}" x2="{width - pad_r}" y1="{y:.1f}" y2="{y:.1f}"/>')
        parts.append(f'<text class="axis" x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end">{num(int(yv)) if top >= 4 else f"{yv:g}"}</text>')
    imax = vals.index(max(vals))
    every = max(1, round(n / 8))
    for i, it in enumerate(items):
        lab, val = it[0], float(it[1])
        h = plot_h * val / top if top else 0
        x = pad_l + i * slot + (slot - bw) / 2
        y = pad_t + plot_h - h
        cls = "bar hi" if i == imax else "bar"
        style = f' style="fill:{it[2]}"' if len(it) > 2 else ""
        r = min(4.0, bw / 2, h)
        path = f'M{x:.1f},{pad_t + plot_h:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} H{x + bw - r:.1f} Q{x + bw:.1f},{y:.1f} {x + bw:.1f},{y + r:.1f} V{pad_t + plot_h:.1f} Z'
        parts.append(f'<path class="{cls}" d="{path}"{style}><title>{e(str(lab))}: {e(value_fmt(val))}</title></path>')
        if i == imax and val > 0:
            parts.append(f'<text class="val" x="{x + bw / 2:.1f}" y="{y - 6:.1f}" text-anchor="middle">{e(value_fmt(val))}</text>')
        if (i % every == 0 and n - 1 - i >= max(1, every // 2 + 1)) or i == n - 1:
            parts.append(f'<text class="axis" x="{x + bw / 2:.1f}" y="{height - pad_b + 18}" text-anchor="middle">{e(str(lab))}</text>')
    parts.append(f'<line class="grid base" x1="{pad_l}" x2="{width - pad_r}" y1="{pad_t + plot_h:.1f}" y2="{pad_t + plot_h:.1f}"/>')
    parts.append("</svg>" + _sr_table(label, items, value_fmt) + "</figure>")
    return "".join(parts)


def hbar_chart(items: Sequence[tuple], width: int = 640, row_h: int = 30, color: str = "#0B6FD1", title: str = "") -> str:
    """가로 막대 — 라벨은 본문 글자 크기(13px · 길면 말줄임 + 마우스 올리면 전체) · 값은 막대 끝 · 한 색 · 행 높이 30px(주변 표와 같음) · 숨은 표."""
    items = list(items)
    if not items:
        return '<p class="empty">데이터가 없습니다.</p>'
    mx = max((float(v[1]) for v in items), default=1) or 1
    lab_w = int(width * 0.36)
    max_chars = max(12, lab_w // 8)
    height = row_h * len(items) + 8
    bh = min(18, row_h - 10)
    label = title or "가로 막대 그래프"
    parts = [f'<figure class="fig"><svg class="chart" width="{width}" height="{height}" viewBox="0 0 {width} {height}" aria-hidden="true" focusable="false">']
    for i, it in enumerate(items):
        lab, val = it[0], float(it[1])
        text = str(lab)
        short = text if len(text) <= max_chars else text[:max_chars - 1] + "…"
        w = (width - lab_w - 60) * val / mx
        y = i * row_h + 5
        style = f' style="fill:{it[2]}"' if len(it) > 2 else ""
        r = min(4.0, w / 2)
        parts.append(f'<text class="lab" x="{lab_w - 12}" y="{y + bh * 0.72:.1f}" text-anchor="end"><title>{e(text)}</title>{e(short)}</text>')
        parts.append(f'<path class="bar" d="M{lab_w},{y} H{lab_w + w - r:.1f} Q{lab_w + w:.1f},{y} {lab_w + w:.1f},{y + r:.1f} V{y + bh - r:.1f} Q{lab_w + w:.1f},{y + bh} {lab_w + w - r:.1f},{y + bh} H{lab_w} Z"{style}><title>{e(text)}: {num(val)}</title></path>')
        parts.append(f'<text class="val" x="{lab_w + w + 8:.1f}" y="{y + bh * 0.72:.1f}">{num(val)}</text>')
    parts.append("</svg>" + _sr_table(label, items) + "</figure>")
    return "".join(parts)


def donut(parts_: Sequence[tuple], size: int = 150) -> str:
    """parts: [(라벨, 값, 색)] — 위험도 분포 등."""
    real_total = sum(float(p[1]) for p in parts_)
    total = real_total or 1
    r, c = 60, size / 2
    import math
    out = [f'<svg class="chart donut" viewBox="0 0 {size} {size}">']
    angle = -math.pi / 2
    for lab, val, col in parts_:
        frac = float(val) / total
        if frac <= 0:
            continue
        a2 = angle + frac * 2 * math.pi
        x1, y1 = c + r * math.cos(angle), c + r * math.sin(angle)
        x2, y2 = c + r * math.cos(a2), c + r * math.sin(a2)
        large = 1 if frac > 0.5 else 0
        if frac >= 0.999:
            out.append(f'<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="{col}" stroke-width="22"><title>{e(str(lab))} {num(val)}</title></circle>')
        else:
            out.append(f'<path d="M{x1:.2f},{y1:.2f} A{r},{r} 0 {large} 1 {x2:.2f},{y2:.2f}" fill="none" stroke="{col}" stroke-width="22"><title>{e(str(lab))} {num(val)} ({frac * 100:.0f}%)</title></path>')
        angle = a2
    if not real_total:
        out.append(f'<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="#EBEBEB" stroke-width="22"/>')
    out.append(f'<text x="{c}" y="{c + 5}" text-anchor="middle" font-size="16" font-weight="700" fill="#0B1220">{num(real_total)}</text></svg>')
    legend = "".join(f'<span class="lg"><i style="background:{col}"></i>{e(str(lab))} {num(val)}</span>' for lab, val, col in parts_)
    return f'<div class="donut-wrap">{"".join(out)}<div class="legend">{legend}</div></div>'
