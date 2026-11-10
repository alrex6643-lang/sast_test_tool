# -*- coding: utf-8 -*-
"""발표자료 자동 생성 (v6.4) — 빌드할 때마다 발표자료\\제품소개_v<버전>.pptx 를 현재 수치로 다시 만든다.

수치는 전부 실측·실제 데이터에서 가져온다 : 버전·지표 버전·규칙 수·근거 지침(app.rules) · 자체검증(selftest) ·
품질 게이트 최근 결과(data/reports/품질게이트) · 버전 이력(사용설명서.md 0-NN 절). 그림은 docs/img 의 구성도(정의서와 같은 것).
python-pptx 가 없으면 None 을 돌려주고 빌드는 경고만 남긴다(배포판에는 영향 없음). 콘솔: python -m app.main --pitch [--out 파일]
"""
from __future__ import annotations

import datetime as _dt
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import config, logger

# 디자인 기준 v3 (사이버틱 + 식별) 과 같은 색
NAVY, NAVY2, CYAN, BLUE, INK, MUTED, LINE, BG, WHITE = "0B1E3A", "123A6B", "22D3EE", "0B6FD1", "0B1220", "4E5D70", "C9D3E0", "EEF2F7", "FFFFFF"
RED, ORANGE, GREEN = "DC2626", "F59E0B", "059669"
FONT = "Malgun Gothic"
W, H = 13.333, 7.5


def _facts() -> Dict:
    """발표에 쓰는 사실 묶음 — 실제 데이터에서만."""
    from .rules import load_rules
    rs = load_rules()
    areas: Dict[str, Tuple[str, int]] = {}
    for r in rs.rules:
        k = r.category
        areas[k] = (r.category_name, areas.get(k, ("", 0))[1] + 1)
    sev = {"높음": 0, "중간": 0, "낮음": 0, "정보": 0}
    conf = {"확정": 0, "검토": 0}
    for r in rs.rules:
        sev[r.severity] = sev.get(r.severity, 0) + 1
        conf[r.confidence] = conf.get(r.confidence, 0) + 1
    f: Dict = {
        "version": config.APP_VERSION, "date": _dt.date.today().isoformat(),
        "rules_version": rs.meta.get("ruleset_version", ""), "rules_updated": rs.meta.get("ruleset_updated", ""),
        "rules_name": rs.meta.get("ruleset_name", ""), "rule_count": rs.rule_count,
        "areas": [(k, v[0], v[1]) for k, v in sorted(areas.items())], "sev": sev, "conf": conf,
        "guidelines": [(g.get("issuer", ""), g.get("name", ""), g.get("version", ""), g.get("published", "")) for g in (rs.guidelines or [])],
        "selftest": "", "gate": "", "history": [],
    }
    try:
        from . import selftest
        r = selftest.run(rs, quick=False)
        f["selftest"] = f"{sum(1 for c in r.checks if c.passed)}/{len(r.checks)}" + ("" if r.passed else " 실패")
    except Exception as exc:                        # noqa: BLE001
        logger.quiet("pitch.selftest", exc)
    try:
        reps = sorted((config.REPORT_DIR / "품질게이트").glob("*.txt"), key=lambda p: p.stat().st_mtime)
        if reps:
            m = re.search(r"품질 게이트 (통과|실패) · (\d+/\d+)", reps[-1].read_text(encoding="utf-8", errors="replace"))
            if m:
                f["gate"] = m.group(2) + (" 통과" if m.group(1) == "통과" else " 실패")
    except OSError as exc:
        logger.quiet("pitch.gate", exc)
    try:
        md = (config.ROOT_DIR / "사용설명서.md").read_text(encoding="utf-8", errors="replace")
        hist = re.findall(r"^### 0-\d+\. v(\S+) — (.+?) \((\d{4}-\d{2}-\d{2})\)\s*$", md, re.M)
        f["history"] = hist[:10]
    except OSError as exc:
        logger.quiet("pitch.history", exc)
    return f


def _img(name: str) -> Optional[Path]:
    for base in (config.ROOT_DIR / "docs" / "img", config.ROOT_DIR / "docs"):
        p = base / name
        if p.is_file():
            return p
    return None


class _Deck:
    """python-pptx 얇은 포장 — 16:9 · 디자인 기준 v3."""

    def __init__(self):
        from pptx import Presentation
        from pptx.util import Inches
        self.prs = Presentation()
        self.prs.slide_width = Inches(W)
        self.prs.slide_height = Inches(H)
        self.blank = self.prs.slide_layouts[6]
        self.n = 0

    # -- 기본 요소
    def slide(self, dark: bool = False):
        from pptx.dml.color import RGBColor
        from pptx.util import Inches
        s = self.prs.slides.add_slide(self.blank)
        bg = s.background.fill
        bg.solid()
        bg.fore_color.rgb = RGBColor.from_string(NAVY if dark else BG)
        self.n += 1
        if not dark:
            self.rect(s, 0, 0, W, 0.9, NAVY)                             # 머리글 띠
            self.rect(s, 0, 0.9, W, 0.05, CYAN)
        self.text(s, "[솔리데오] 보안 취약점 자동점검 도구", 0.5, 0.22, 6, 0.45, 12, bold=True, color=CYAN if not dark else "7FB0FF")
        self.text(s, f"v{config.APP_VERSION}  ·  {self.n}", W - 3.5, 0.22, 3, 0.45, 11, color="8FA8C8", align="right")
        self.text(s, "© 2026 Cho Sung Yong · (주)솔리데오 · 로컬 SAST 전용 · 외부 공격 · 인터넷 전송 없음", 0.5, H - 0.45, W - 1, 0.35, 9, color="8FA8C8" if dark else MUTED)
        return s

    def rect(self, s, x, y, w, h, color, line: Optional[str] = None, radius: bool = False):
        from pptx.dml.color import RGBColor
        from pptx.enum.shapes import MSO_SHAPE
        from pptx.util import Inches
        shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
        if radius:
            shp.adjustments[0] = 0.06
        shp.fill.solid()
        shp.fill.fore_color.rgb = RGBColor.from_string(color)
        if line:
            shp.line.color.rgb = RGBColor.from_string(line)
            shp.line.width = Inches(0.012)
        else:
            shp.line.fill.background()
        shp.shadow.inherit = False
        return shp

    def text(self, s, txt, x, y, w, h, size=14, bold=False, color=INK, align="left", valign="top", lines: Optional[List[str]] = None):
        from pptx.dml.color import RGBColor
        from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
        from pptx.util import Inches, Pt
        tb = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = Inches(0.05)
        tf.margin_top = tf.margin_bottom = Inches(0.02)
        tf.vertical_anchor = {"top": MSO_ANCHOR.TOP, "middle": MSO_ANCHOR.MIDDLE, "bottom": MSO_ANCHOR.BOTTOM}[valign]
        items = lines if lines is not None else [txt]
        for i, line in enumerate(items):
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            p.alignment = {"left": PP_ALIGN.LEFT, "center": PP_ALIGN.CENTER, "right": PP_ALIGN.RIGHT}[align]
            r = p.add_run()
            r.text = line
            r.font.name = FONT
            r.font.size = Pt(size)
            r.font.bold = bold
            r.font.color.rgb = RGBColor.from_string(color)
        return tb

    def bullets(self, s, items: List[str], x, y, w, h, size=13, color=INK, gap=4):
        from pptx.util import Pt
        tb = self.text(s, "", x, y, w, h, size, color=color, lines=["•  " + t for t in items])
        for p in tb.text_frame.paragraphs:
            p.space_after = Pt(gap)
        return tb

    def head(self, s, kicker: str, title: str, sub: str = ""):
        self.text(s, kicker, 0.5, 1.1, 12, 0.35, 12, bold=True, color=BLUE)
        self.text(s, title, 0.5, 1.4, 12.3, 0.6, 26, bold=True, color=NAVY)
        if sub:
            self.text(s, sub, 0.5, 2.0, 12.3, 0.4, 12.5, color=MUTED)

    def card(self, s, x, y, w, h, color=WHITE):
        return self.rect(s, x, y, w, h, color, line=LINE, radius=True)

    def stat(self, s, x, y, w, h, big: str, label: str, desc: str, accent: str = BLUE, dark: bool = False):
        self.rect(s, x, y, w, h, "1B3A63" if dark else WHITE, line=None if dark else LINE, radius=True)
        self.rect(s, x, y, w, 0.08, accent)
        self.text(s, big, x + 0.2, y + 0.25, w - 0.4, 0.9, 34, bold=True, color=WHITE if dark else accent)
        self.text(s, label, x + 0.2, y + 1.15, w - 0.4, 0.4, 14, bold=True, color=WHITE if dark else NAVY)
        self.text(s, desc, x + 0.2, y + 1.6, w - 0.4, h - 1.7, 11, color="C9D6EA" if dark else MUTED)

    def image(self, s, path: Path, x, y, w, h):
        from pptx.util import Inches
        pic = s.shapes.add_picture(str(path), Inches(x), Inches(y))
        # 비율 유지하며 상자 안에 맞춘다
        ratio = min(Inches(w) / pic.width, Inches(h) / pic.height)
        pic.width, pic.height = int(pic.width * ratio), int(pic.height * ratio)
        pic.left = Inches(x) + int((Inches(w) - pic.width) / 2)
        pic.top = Inches(y) + int((Inches(h) - pic.height) / 2)
        return pic

    def table(self, s, rows: List[List[str]], x, y, w, col_w: List[float], size=10.5, head=True, row_h=0.32):
        from pptx.dml.color import RGBColor
        from pptx.util import Inches, Pt
        shp = s.shapes.add_table(len(rows), len(rows[0]), Inches(x), Inches(y), Inches(w), Inches(row_h * len(rows)))
        tbl = shp.table
        for j, cw in enumerate(col_w):
            tbl.columns[j].width = Inches(cw)
        for i, row in enumerate(rows):
            for j, val in enumerate(row):
                c = tbl.cell(i, j)
                c.text = ""
                p = c.text_frame.paragraphs[0]
                r = p.add_run()
                r.text = str(val)
                r.font.name = FONT
                r.font.size = Pt(size)
                r.font.bold = head and i == 0
                r.font.color.rgb = RGBColor.from_string(WHITE if (head and i == 0) else INK)
                c.fill.solid()
                c.fill.fore_color.rgb = RGBColor.from_string(NAVY if (head and i == 0) else (WHITE if i % 2 else "F5F8FC"))
                c.margin_left = c.margin_right = Inches(0.06)
                c.margin_top = c.margin_bottom = Inches(0.02)
        return shp

    def bar_chart(self, s, cats: List[str], vals: List[int], x, y, w, h, title: str = ""):
        from pptx.chart.data import CategoryChartData
        from pptx.dml.color import RGBColor
        from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION
        from pptx.util import Inches, Pt
        cd = CategoryChartData()
        cd.categories = cats
        cd.add_series("규칙 수", vals)
        gf = s.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, Inches(x), Inches(y), Inches(w), Inches(h), cd)
        ch = gf.chart
        ch.has_legend = False
        ch.has_title = bool(title)
        if title:
            ch.chart_title.text_frame.text = title
            ch.chart_title.text_frame.paragraphs[0].runs[0].font.size = Pt(11)
            ch.chart_title.text_frame.paragraphs[0].runs[0].font.name = FONT
        pl = ch.plots[0]
        pl.gap_width = 60
        pl.has_data_labels = True
        pl.data_labels.font.size = Pt(9)
        pl.data_labels.font.name = FONT
        pl.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
        ser = pl.series[0]
        ser.format.fill.solid()
        ser.format.fill.fore_color.rgb = RGBColor.from_string(BLUE)
        ch.category_axis.tick_labels.font.size = Pt(9)
        ch.category_axis.tick_labels.font.name = FONT
        ch.category_axis.reverse_order = True
        ch.value_axis.visible = False
        ch.value_axis.has_major_gridlines = False
        return gf


def build(out: Optional[Path] = None) -> Optional[Path]:
    """발표자료 PPTX 를 만들고 경로를 돌려준다. python-pptx 가 없으면 None."""
    try:
        import pptx  # noqa: F401
    except ImportError:
        logger.info("pitch", "python-pptx 가 없어 발표자료를 만들지 않습니다")
        return None
    f = _facts()
    d = _Deck()
    ver = f["version"]

    # 1 표지
    s = d.slide(dark=True)
    d.rect(s, 0, 0, 0.25, H, CYAN)
    logo = config.ROOT_DIR / "server" / "static" / "logo_white.png"
    if logo.is_file():
        d.image(s, logo, 0.8, 1.2, 2.6, 0.9)
    d.text(s, "공공 SI 시큐어코딩  ·  제품 소개", 0.8, 2.25, 11, 0.4, 14, bold=True, color="7FB0FF")
    d.text(s, "보안 취약점 자동점검 도구", 0.8, 2.7, 12, 1.1, 50, bold=True, color=WHITE)
    d.text(s, "인터넷 없이 · 오탐은 최소로 · 공격 없이 — 서버 1대 + 클라이언트 N대", 0.8, 3.85, 12, 0.6, 24, bold=True, color="7FB0FF")
    d.text(s, f"국정원 · 국가정보자원관리원 · KISA · OWASP 지침 기반 SAST  ·  지표 {f['rules_version']} ({f['rules_updated']})  ·  규칙 {f['rule_count']}개", 0.8, 4.55, 12, 0.5, 14, color="C9D6EA")
    px = 0.8
    for t in ("100% 오프라인", "오탐 최소화 엔진", "서버·클라이언트", "보고서 자동 생성", "빌드마다 자체 점검"):
        d.rect(s, px, 5.3, 2.3, 0.55, "1B3A63", line="2E5288", radius=True)
        d.text(s, t, px, 5.3, 2.3, 0.55, 12, bold=True, color=WHITE, align="center", valign="middle")
        px += 2.42
    d.text(s, f"{f['date']}  ·  (주)솔리데오 공공2본부  ·  v{ver}  ·  이 자료의 수치는 빌드 시점 실측값(자동 생성)", 0.8, 6.3, 12, 0.4, 12, color="8FA8C8")

    # 2 30초 요약
    s = d.slide(dark=True)
    d.text(s, "30초 요약", 0.5, 1.1, 12, 0.35, 12, bold=True, color="7FB0FF")
    d.text(s, "숫자 네 개로 먼저 말씀드립니다", 0.5, 1.4, 12, 0.6, 26, bold=True, color=WHITE)
    gate = f["gate"] or "빌드 시 실행"
    tiles = [("100%", "오프라인", "점검 중 소켓 생성을 코드로 차단(netguard) · 클라이언트는 사설망 서버에만 연결 — 인터넷으로 자료가 나가지 않음", CYAN),
             (str(f["rule_count"]), "개 규칙 · 근거 지침 " + str(len(f["guidelines"])) + "종", f"지표 {f['rules_version']} ({f['rules_updated']}) · 확정 {f['conf'].get('확정', 0)} / 검토 {f['conf'].get('검토', 0)} · 지침 버전·날짜를 보고서 머리글에 명기", "7FB0FF"),
             (gate.split(" ")[0], "품질 게이트 · 자체검증 " + (f["selftest"] or ""), "빌드 12단계 · 게이트 12항목(자체검증·결정성·병렬·성능·자체점검·오탐 회귀·개인정보 0건) · 도구 자체 SAST 0건", GREEN),
             ("4종", "보고서 자동 생성", "점검이 끝나면 PDF(책갈피) · DOCX · HTML · CSV 를 버튼 없이 생성 · 서버가 여러 PC 결과를 수집·취합", ORANGE)]
    x = 0.5
    for big, label, desc, acc in tiles:
        d.stat(s, x, 2.3, 2.95, 3.4, big, label, desc, acc, dark=True)
        x += 3.13
    d.text(s, "공공 SI 현장의 다섯 가지 벽 — 폐쇄망 · 비용 · 오탐 · 지침 버전 · 모의해킹 사고 — 를 서버 1대와 클라이언트로 넘습니다", 0.5, 5.95, 12.3, 0.5, 14, bold=True, color="C9D6EA")

    # 3 문제
    s = d.slide()
    d.head(s, "현장의 문제", "공공 SI 시큐어코딩 점검의 다섯 가지 벽", "감리 · 보안성 검토 · 모의해킹 때마다 반복됩니다")
    probs = [("폐쇄망", "개발망에 인터넷이 없다", "클라우드형 도구 · 온라인 규칙 갱신 불가"),
             ("비용", "고가 라이선스 + 서버", "소규모·유지보수 사업은 도입 불가"),
             ("오탐 폭주", "수천 건을 쏟아낸다", "개발자가 결과를 믿지 않는 '보고서용' 점검"),
             ("지침 버전", "어떤 버전을 적용했나", "행안부·KISA 49 · 국정원 · 국정자원 · OWASP 증빙 불가"),
             ("모의해킹 사고", "운영 DB · 조건 없는 DELETE", "실제 고객 문자 발송 — 사고가 반복된다")]
    x = 0.5
    for h1, b1, b2 in probs:
        d.card(s, x, 2.6, 2.37, 3.6)
        d.rect(s, x, 2.6, 2.37, 0.08, RED)
        d.text(s, h1, x + 0.2, 2.85, 2.0, 0.5, 18, bold=True, color=NAVY)
        d.text(s, b1, x + 0.2, 3.4, 2.0, 0.8, 13, bold=True, color=RED)
        d.text(s, b2, x + 0.2, 4.25, 2.0, 1.8, 12, color=INK)
        x += 2.49
    d.text(s, "다섯 벽을 따로 풀지 않고 — 서버 1대 + 클라이언트 N대로 끝나는 점검 플랫폼 하나로 넘습니다", 0.5, 6.4, 12.3, 0.45, 14, bold=True, color=BLUE)

    # 4 구성
    s = d.slide()
    d.head(s, "구성", "서버 1대 + 클라이언트 N대 · 공통 엔진 · LAN 안에서만 통신", "서버 = 수집·대시보드·클라이언트 관리·계정·지표 배포·오탐 관리 · 클라이언트 = 점검·결과·PDF·서버 연결(메뉴 4개)")
    img = _img("v6_architecture.png")
    if img:
        d.image(s, img, 0.5, 2.5, 12.3, 4.4)
    else:
        d.bullets(s, ["서버(웹 서비스 · 관리자 PC 1대) : 대시보드 · 클라이언트 관리 · 점검 결과 수집 · 서버 점검 · 정합성 검증 · 사전점검 · 지표 관리 · 오탐 관리 · 계정 · 이용 이력 · 오류·환경",
                      "클라이언트(데스크톱 · 사용자 PC) : 1 점검하기 · 2 결과 보기 · 3 보고서·이력 · 4 서버 연결",
                      "공통 엔진(app) : 지표 · 스캐너 · 데이터 흐름 · PDF · 정합성 · 사전점검 — 두 시스템이 같은 코드"], 0.7, 2.7, 12, 4)

    # 5 처리 프로세스
    s = d.slide()
    d.head(s, "처리 프로세스", "점검 요청부터 보고서·서버 취합까지", "클라이언트 점검 → 결과 저장 → PDF 자동 → 서버 업로드 → 대시보드 취합 → 지표·오탐 목록 동기화")
    img = _img("v6_process.png")
    if img:
        d.image(s, img, 0.5, 2.5, 12.3, 4.4)

    # 6 검증지표
    s = d.slide()
    d.head(s, "검증지표", f"지표 {f['rules_version']} — 규칙 {f['rule_count']}개 · 근거 지침 {len(f['guidelines'])}종", f"{f['rules_name']} · 지침의 버전과 발행일을 지표·화면·보고서 머리글에 명기 · 지침이 바뀌면 [지표 관리 → 지침 업로드] 로 검토 후 갱신")
    rows = [["발행 기관", "지침", "버전", "발행일"]] + [[a, b, c, e] for a, b, c, e in f["guidelines"][:8]]
    d.table(s, rows, 0.5, 2.5, 7.6, [2.1, 3.4, 1.2, 0.9], size=9, row_h=0.42)
    cats = [f"{k} {n}" for k, n, _c in f["areas"]]
    vals = [c for _k, _n, c in f["areas"]]
    d.bar_chart(s, cats, vals, 8.3, 2.4, 4.6, 4.3, title="영역별 규칙 수")
    d.text(s, f"위험도 높음 {f['sev'].get('높음', 0)} · 중간 {f['sev'].get('중간', 0)} · 낮음 {f['sev'].get('낮음', 0)} · 정보 {f['sev'].get('정보', 0)}   /   신뢰도 확정 {f['conf'].get('확정', 0)} · 검토 {f['conf'].get('검토', 0)}",
           0.5, 6.35, 12, 0.4, 12, bold=True, color=NAVY)

    # 7 기능
    s = d.slide()
    d.head(s, "기능", "클라이언트는 네 가지만 · 서버는 관리자가 필요한 전부", "시니어도 쓰기 쉬운 화면 — 큰 메뉴 · 기능 옆 ! 도움말 · 처음 실행 준비가 환경 16항목을 스스로 확인")
    d.card(s, 0.5, 2.5, 5.9, 4.0)
    d.text(s, "클라이언트 (사용자 PC)", 0.75, 2.65, 5.5, 0.4, 15, bold=True, color=NAVY)
    d.bullets(s, ["1 점검하기 — 폴더 선택 → [취약점 점검 시작] → 끝나면 PDF 자동 · 증분 캐시로 재점검은 즉시",
                  "2 결과 보기 — 위험도·신뢰도·영역 필터 · 왜 위험한가 · 어떻게 고치나 · 걸린 코드",
                  "3 보고서·이력 — PDF/HTML/CSV 열기 · 서버 업로드 · 오류 로그",
                  "4 서버 연결 — 등록키로 등록 · 지표·오탐 목록 자동 동기화 · 연결 확인"], 0.75, 3.1, 5.5, 3.3, 12)
    d.card(s, 6.9, 2.5, 5.9, 4.0)
    d.text(s, "서버 (관리자 PC 1대 · 웹)", 7.15, 2.65, 5.5, 0.4, 15, bold=True, color=NAVY)
    d.bullets(s, ["대시보드 — 전체 현황 · 접속 중 클라이언트 · 연결 구성도 · 운영 환경 12항목 자동 점검",
                  "클라이언트 관리 — 등록 정책(자동/승인제) · 일괄 승인/차단 · 지표 구버전 표시",
                  "점검 결과 수집 · 서버 점검(폴더·ZIP 끌어다 놓기) · 정합성 검증(스패로우·SonarQube·SARIF)",
                  "지표 관리 — 지침 업로드 검토 4단계 · 최신 지표 자동 확인 팝업 · 표준 대응표 · 라이선스",
                  "오탐 관리(확정 → 클라이언트 배포) · 모의해킹 사전점검 · 계정·권한 · 이용 이력 · 오류·환경"], 7.15, 3.1, 5.5, 3.3, 11.5)

    # 8 오탐 최소화
    s = d.slide()
    d.head(s, "오탐 최소화 엔진", "발견 건수를 줄이는 것이 아니라, 믿을 수 있는 건수만 남기는 것", "실제 오픈소스 6종 · 실제 사업 소스 · 스패로우 결과와의 대조로 다듬은 판정 단계")
    steps = ["① 주석·문자열 분리", "② 프리필터", "③ 문맥(메소드 범위·근접)", "④ 데이터 흐름(입력원 → 싱크)", "⑤ 서드파티·테스트 코드 분리", "⑥ 규칙 가족(supersedes)", "⑦ 사람이 확정한 오탐 목록(서버 배포)"]
    x = 0.5
    for i, t in enumerate(steps):
        d.card(s, x, 2.6, 1.68, 1.5)
        d.rect(s, x, 2.6, 1.68, 0.08, CYAN if i % 2 else BLUE)
        d.text(s, t, x + 0.1, 2.75, 1.5, 1.3, 11.5, bold=True, color=NAVY, valign="middle", align="center")
        x += 1.76
    d.card(s, 0.5, 4.4, 12.3, 2.1)
    d.bullets(s, ["신뢰도 두 단계 — '확정'(데이터 흐름까지 확인)과 '검토'(사람이 볼 것) · 정보 등급은 코딩 관행 항목으로 분리 · 근거를 표로 제시",
                  "정합성 검증 — 타 도구 결과를 행안부·KISA 49개 보안약점 번호 단위로 대조 → 정확 일치 · 위치 차이 · 우리만 · 타 도구만",
                  "속도 — 파일 내용 해시 기반 증분 캐시(바뀌지 않은 파일은 즉시) · 병렬 워커 · 결정성(같은 대상 = 같은 결과)을 게이트가 매번 확인"], 0.75, 4.55, 11.9, 1.9, 12)

    # 9 품질 보증 · 빌드
    s = d.slide()
    d.head(s, "품질 보증", "빌드할 때마다 도구 자신을 점검합니다", "품질 게이트 12항목 + 도구 자체 보안·개인정보 점검 — 하나라도 실패하면 배포판을 만들지 않음")
    img = _img("v6_build_pipeline.png")
    if img:
        d.image(s, img, 0.5, 2.45, 8.2, 4.5)
    d.card(s, 8.9, 2.5, 3.9, 4.4)
    d.text(s, "품질 게이트 12", 9.1, 2.6, 3.5, 0.4, 14, bold=True, color=NAVY)
    d.bullets(s, ["G1 지표 자체검증 " + (f["selftest"] or ""), "G2 규칙 위생 · G3 결정성 · G4 병렬=직렬", "G5 프로필 정합성 · G6 성능", "G7 도구 자체 SAST 0건", "G8 엔진=DB=CSV=HTML", "G9 오탐 회귀 0건 · G10 타 도구 왕복",
                  "G11 지표 중복 없음", "G12 개인정보·비밀 하드코딩 0건", f"최근 결과 : {f['gate'] or '빌드 시 실행'}"], 9.1, 3.0, 3.6, 3.8, 10.5, gap=2)

    # 10 보안 원칙
    s = d.slide()
    d.head(s, "보안 원칙", "외부 공격 없음 · 인터넷 전송 없음 · 개인정보 없음", "'하지 않는다'를 코드와 자동 점검으로 보장합니다")
    items = [("네트워크 차단", "점검·사전점검·병렬 워커는 no_network() 안에서만 실행 — 소켓 생성 자체가 예외. 자체검증이 매번 동적으로 증명", BLUE),
             ("사설망 서버만", "클라이언트는 사설 IP·사내 이름의 서버에만 연결(인터넷 주소는 거부) · 점검 중에는 서버 통신을 보류", CYAN),
             ("자료는 PC 안에", "결과·로그·DB 는 프로그램 폴더 안 · 서버로는 발견 요약만(소스 원문 비저장) · 토큰은 해시로만", GREEN),
             ("개인정보 0건", "G12 가 도구 소스·배치·문서에서 주민번호·전화·이메일·카드·비밀번호 상수·개인 경로를 매 빌드 검사", ORANGE),
             ("모의해킹 사전점검", "승인 정보 없으면 잠김 · 공격하지 않고 사고 지점(운영 DB·조건 없는 DELETE·실제 발송)을 정적으로 찾아 PDF", RED),
             ("계정·권한·이력", "admin/운영 관리자/조회 · 첫 로그인 비밀번호 변경 · 5회 실패 잠금 · CSRF·CSP · 모든 작업 이용 이력", NAVY)]
    x, y = 0.5, 2.5
    for i, (h1, b1, c) in enumerate(items):
        d.card(s, x, y, 4.0, 1.95)
        d.rect(s, x, y, 4.0, 0.08, c)
        d.text(s, h1, x + 0.2, y + 0.2, 3.6, 0.4, 14, bold=True, color=NAVY)
        d.text(s, b1, x + 0.2, y + 0.6, 3.6, 1.3, 11, color=INK)
        x += 4.15
        if i == 2:
            x, y = 0.5, 4.65

    # 11 배포
    s = d.slide()
    d.head(s, "배포", "전체 배포판(서버+클라이언트 한 제품) · 클라이언트 배포판", "Python 설치 불필요 · 인터넷 불필요 · 관리자 권한 불필요 · 백신 안내·해시 목록 동봉")
    d.card(s, 0.5, 2.5, 6.0, 4.0)
    d.text(s, f"배포판_전체_v{ver}", 0.75, 2.65, 5.5, 0.4, 15, bold=True, color=NAVY)
    d.bullets(s, ["서버\\  SecurityServer.exe + 서버실행.bat → 브라우저 자동 · 초기 설정(admin 비밀번호) · 기본 등록키",
                  "클라이언트\\  SecurityScanner.exe + 클라이언트실행.bat (처음 한 번 설치.bat)",
                  f"클라이언트_설치_v{ver}.exe  사용자에게 나눠 주는 설치 프로그램(폴더 선택 → 풀기 → 바로가기)",
                  "읽어주세요.txt · 매뉴얼(설치·구동 가이드 · 쉬운 사용 설명서 서버/클라이언트) · 프로그램 정의서"], 0.75, 3.1, 5.5, 3.3, 11.5)
    d.card(s, 6.8, 2.5, 6.0, 4.0)
    d.text(s, f"배포판_클라이언트_v{ver}", 7.05, 2.65, 5.5, 0.4, 15, bold=True, color=NAVY)
    d.bullets(s, ["서버에 붙어 쓰는 사용자에게 클라이언트만 나눠 줄 때", f"클라이언트_설치_v{ver}.exe 하나면 설치 끝 · 설치 없이 쓰는 폴더도 동봉",
                  "설치 → [4 서버 연결] 에 서버 주소·등록키 → 등록 → 점검 결과 자동 업로드",
                  "빌드 PC 에서 만든 exe 를 실제로 실행해 검증한 결과(배포판_검증결과.txt)와 SHA-256 해시 동봉"], 7.05, 3.1, 5.5, 3.3, 11.5)

    # 12 버전 이력
    s = d.slide()
    d.head(s, "버전 이력", "개선할 때마다 버전을 올리고 산출물을 함께 갱신합니다", "사용설명서.md · 프로그램 정의서 · 매뉴얼 · 이 발표자료가 빌드마다 자동으로 다시 만들어집니다")
    hist = f["history"] or [(ver, "현재 버전", f["date"])]
    rows = [["버전", "날짜", "내용"]] + [[v, dt, t[:95]] for v, t, dt in hist[:9]]
    d.table(s, rows, 0.5, 2.5, 12.3, [1.0, 1.2, 10.1], size=9.5, row_h=0.4)

    # 13 마무리
    s = d.slide(dark=True)
    d.rect(s, 0, 0, 0.25, H, CYAN)
    d.text(s, "감사합니다", 0.8, 2.2, 12, 1.0, 44, bold=True, color=WHITE)
    d.text(s, "인터넷 없이 · 오탐은 최소로 · 공격 없이 — 공공기관 소스코드 점검을 서버 1대와 클라이언트로", 0.8, 3.3, 12, 0.6, 20, bold=True, color="7FB0FF")
    d.bullets(s, [f"버전 v{ver} · 지표 {f['rules_version']} ({f['rules_updated']}) · 규칙 {f['rule_count']}개 · 근거 지침 {len(f['guidelines'])}종",
                  f"자체검증 {f['selftest'] or '-'} · 품질 게이트 {f['gate'] or '-'} · 배포판은 전체배포판만들기.bat / 클라이언트배포판만들기.bat",
                  "(주)솔리데오 공공2본부 · 문의는 서버 관리자에게"], 0.8, 4.2, 12, 2, 14, color="C9D6EA")

    out = out or (config.ROOT_DIR / "발표자료" / f"제품소개_v{ver}.pptx")
    out.parent.mkdir(parents=True, exist_ok=True)
    d.prs.save(str(out))
    logger.info("pitch", f"발표자료 생성 {out} · {d.n}장")
    return out
