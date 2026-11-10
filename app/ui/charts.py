# -*- coding: utf-8 -*-
"""점검 결과 그래프 (외부 라이브러리 없이 QPainter 로 직접 그린다).

보기 종류
  전체           : 위험도별 건수(확정=진하게 / 검토=빗금) + 신뢰도 합계
  소스 폴더별     : 폴더마다 위험도별로 쌓은 가로 막대
  점검지표 영역별 : 영역(C1~C9)마다 위험도별로 쌓은 가로 막대
  영역 × 폴더     : 영역(행) × 폴더(열) 건수 히트맵 - 어느 폴더의 어느 영역이 많은지 한눈에

설계 원칙
  - 집계는 이미 화면에 불러온 행(rows)을 한 번만 순회한다 (DB 재조회 없음, O(n)).
  - 색은 위험도(상태) 색을 그대로 쓰고, 숫자는 항상 글자로도 표기한다(색만으로 뜻을 싣지 않음).
  - 막대·칸을 클릭하면 결과 목록 필터에 바로 반영된다(드릴다운).
  - 위젯 크기에 맞춰 다시 그리므로 창을 키우면 그래프도 커진다.
"""
from __future__ import annotations

from collections import Counter
from typing import Dict, List, Optional, Tuple

from PySide6.QtCore import QPoint, QRect, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import (
    QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton,
    QToolTip, QVBoxLayout, QWidget,
)

from .. import config

SEVERITIES = ["높음", "중간", "낮음", "정보"]
# 위험도 색: 높음·중간·낮음은 기존 앱 색(검증 통과), 정보는 의도적으로 무채색(강조 해제)
SEV_COLOR = {"높음": "#DC2626", "중간": "#F59E0B", "낮음": "#2563EB", "정보": "#9CA3AF"}
CONF_COLOR = {"확정": "#059669", "검토": "#9CA3AF"}
# 히트맵용 단일 색상 순차 램프 (연함 → 진함)
SEQ_RAMP = ["#cde2fb", "#b7d3f6", "#9ec5f4", "#86b6ef", "#6da7ec", "#5598e7",
            "#3987e5", "#2a78d6", "#256abf", "#1c5cab", "#184f95", "#104281", "#0d366b"]
TEXT = "#1b2631"
TEXT2 = "#4E5D70"
GRID = "#e3e8ec"
SURFACE = "#ffffff"

VIEWS = ["전체 (위험도·신뢰도)", "소스 폴더별", "점검지표 영역별", "영역 × 소스 폴더"]
MAX_BARS = 14          # 막대 그래프에 그릴 최대 항목 수 (나머지는 '기타'로 접음)
MAX_COLS = 8           # 히트맵 열(폴더) 최대 수


# ------------------------------------------------------------------ 집계
class ChartData:
    """결과 행을 한 번 순회해 그래프에 필요한 집계만 만든다."""

    def __init__(self, rows) -> None:
        self.total = 0
        self.files: set = set()
        self.by_sev: Counter = Counter()
        self.by_conf: Counter = Counter()
        self.sev_conf: Dict[str, Counter] = {s: Counter() for s in SEVERITIES}
        self.by_folder: Dict[str, Counter] = {}
        self.by_cat: Dict[str, Counter] = {}
        self.cat_name: Dict[str, str] = {}
        self.matrix: Dict[str, Counter] = {}          # cat -> folder -> n
        self.folder_depth = 1
        self._build(rows)

    # 폴더 키: 최상위 폴더가 하나뿐이면(예: src/) 한 단계씩 내려가 구분이 생기는 깊이를 쓴다
    @staticmethod
    def _segments(rel_path: str) -> List[str]:
        return (rel_path or "").replace("\\", "/").split("/")

    def _pick_depth(self, paths: List[List[str]]) -> int:
        depth = 1
        while depth < 4:
            keys = {("/".join(p[:depth]) if len(p) > depth else "(루트)") for p in paths}
            if len(keys) > 1:
                break
            if not any(len(p) > depth + 1 for p in paths):
                break
            depth += 1
        return depth

    @staticmethod
    def folder_key(segs: List[str], depth: int) -> str:
        return "/".join(segs[:depth]) if len(segs) > depth else "(루트)"

    def _build(self, rows) -> None:
        segs_all: List[List[str]] = []
        cache: List[Tuple[List[str], str, str, str, str]] = []
        for r in rows:
            keys = r.keys() if hasattr(r, "keys") else r
            sev = r["severity"] or "정보"
            conf = (r["confidence"] if "confidence" in keys else None) or "검토"
            cat = r["category"] or "-"
            name = (r["category_name"] if "category_name" in keys else None) or cat
            segs = self._segments(r["rel_path"])
            segs_all.append(segs)
            cache.append((segs, sev, conf, cat, name))
        if not cache:
            return
        self.folder_depth = self._pick_depth(segs_all)
        d = self.folder_depth
        for segs, sev, conf, cat, name in cache:
            self.total += 1
            self.files.add("/".join(segs))
            self.by_sev[sev] += 1
            self.by_conf[conf] += 1
            self.sev_conf.setdefault(sev, Counter())[conf] += 1
            fk = self.folder_key(segs, d)
            self.by_folder.setdefault(fk, Counter())[sev] += 1
            self.by_cat.setdefault(cat, Counter())[sev] += 1
            self.cat_name[cat] = name
            self.matrix.setdefault(cat, Counter())[fk] += 1

    # 정렬된 (키, Counter) 목록. 상위 limit 개 + 나머지 '기타'
    @staticmethod
    def top(items: Dict[str, Counter], limit: int) -> List[Tuple[str, Counter]]:
        ordered = sorted(items.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
        if len(ordered) <= limit:
            return ordered
        head = ordered[:limit - 1]
        rest: Counter = Counter()
        for _k, c in ordered[limit - 1:]:
            rest.update(c)
        head.append((f"기타 ({len(ordered) - limit + 1}개)", rest))
        return head

    def cats_ordered(self) -> List[str]:
        return sorted(self.by_cat, key=lambda c: (c if c[:1] == "C" and c[1:].isdigit() else "Z" + c))


# ------------------------------------------------------------------ 캔버스
class ChartCanvas(QWidget):
    """그래프를 그리는 위젯. 마우스 올리면 값, 클릭하면 picked(kind, key) 발생."""

    picked = Signal(str, str)         # kind: 'folder' | 'category' | 'severity' | 'confidence'

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self.setMinimumHeight(160)
        self.setAutoFillBackground(False)
        self.data: Optional[ChartData] = None
        self.view = 0
        self._hits: List[Tuple[QRect, str, str, str]] = []   # (rect, kind, key, tooltip)
        self._hover = -1
        self._font = QFont(self.font())
        self._font.setPointSize(10)
        self._bold = QFont(self._font)
        self._bold.setBold(True)
        self._title = QFont(self._font)
        self._title.setPointSize(12)
        self._title.setBold(True)

    def set_data(self, data: Optional[ChartData], view: Optional[int] = None) -> None:
        self.data = data
        if view is not None:
            self.view = view
        self._hover = -1
        self.update()

    # ---------------------------------------------------------------- 그리기
    def paintEvent(self, _event) -> None:      # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setRenderHint(QPainter.TextAntialiasing)
        p.fillRect(self.rect(), QColor(SURFACE))
        self._hits = []
        area = self.rect().adjusted(12, 10, -12, -10)
        if self.data is None or self.data.total == 0:
            p.setFont(self._font)
            p.setPen(QColor(TEXT2))
            p.drawText(area, Qt.AlignCenter, "표시할 결과가 없습니다.\n점검을 실행하거나 필터를 바꿔 보세요.")
            p.end()
            return
        d = self.data
        if self.view == 0:
            self._paint_overview(p, area, d)
        elif self.view == 1:
            items = ChartData.top(d.by_folder, MAX_BARS)
            self._paint_stacked(p, area, f"소스 폴더별 건수 (폴더 깊이 {d.folder_depth}) · 총 {d.total}건",
                                items, "folder")
        elif self.view == 2:
            items = [(c, d.by_cat[c]) for c in d.cats_ordered()]
            self._paint_stacked(p, area, f"점검지표 영역별 건수 · 총 {d.total}건", items, "category",
                                label_of=lambda c: f"{c} {d.cat_name.get(c, '')}")
        else:
            self._paint_heatmap(p, area, d)
        p.end()

    # 공통: 제목 + 범례 → 남은 영역 반환
    def _header(self, p: QPainter, area: QRect, title: str, legend: List[Tuple[str, QColor, Optional[Qt.BrushStyle]]]) -> QRect:
        p.setFont(self._title)
        p.setPen(QColor(TEXT))
        p.drawText(area.left(), area.top() + 16, title)
        y = area.top() + 26
        if legend:
            p.setFont(self._font)
            fm = QFontMetrics(self._font)
            x = area.left()
            for name, color, style in legend:
                r = QRect(x, y + 3, 14, 12)
                p.setPen(QPen(color, 1))
                p.setBrush(QBrush(color, style or Qt.SolidPattern))
                p.drawRoundedRect(r, 2, 2)
                p.setPen(QColor(TEXT2))
                p.drawText(x + 19, y + 13, name)
                x += 19 + fm.horizontalAdvance(name) + 16
            y += 22
        return QRect(area.left(), y + 4, area.width(), area.bottom() - y - 4)

    def _nice_max(self, v: int) -> int:
        if v <= 5:
            return max(v, 1)
        mag = 1
        while v / mag >= 10:
            mag *= 10
        step = mag if v / mag >= 5 else mag / 2
        return int(-(-v // step) * step)

    def _paint_stacked(self, p: QPainter, area: QRect, title: str,
                       items: List[Tuple[str, Counter]], kind: str, label_of=None) -> None:
        legend = [(s, QColor(SEV_COLOR[s]), None) for s in SEVERITIES]
        plot = self._header(p, area, title, legend)
        if not items:
            return
        fm = QFontMetrics(self._font)
        labels = [(label_of(k) if label_of else k) for k, _ in items]
        lab_w = min(max(fm.horizontalAdvance(t) for t in labels) + 10, int(plot.width() * 0.38))
        val_w = 56
        x0 = plot.left() + lab_w
        bar_w = plot.width() - lab_w - val_w
        n = len(items)
        row_h = plot.height() / n
        bar_h = max(8, min(30, int(row_h) - 8))
        vmax = self._nice_max(max(sum(c.values()) for _, c in items))
        # 배경 격자(연하게)
        p.setFont(self._font)
        ticks = 5
        for i in range(ticks + 1):
            x = x0 + bar_w * i / ticks
            p.setPen(QPen(QColor(GRID), 1))
            p.drawLine(int(x), plot.top(), int(x), plot.bottom())
            p.setPen(QColor(TEXT2))
            tv = int(round(vmax * i / ticks))
            p.drawText(QRectF(x - 30, plot.bottom() - 14, 60, 14), Qt.AlignCenter, str(tv))
        for i, ((key, cnt), text) in enumerate(zip(items, labels)):
            cy = plot.top() + row_h * i + row_h / 2 - 8
            y = int(cy - bar_h / 2)
            # 항목 이름
            p.setPen(QColor(TEXT))
            p.setFont(self._font)
            p.drawText(QRectF(plot.left(), y, lab_w - 8, bar_h), Qt.AlignRight | Qt.AlignVCenter,
                       fm.elidedText(text, Qt.ElideMiddle, lab_w - 8))
            total = sum(cnt.values())
            x = float(x0)
            segs = [(s, cnt.get(s, 0)) for s in SEVERITIES if cnt.get(s, 0) > 0]
            for j, (s, v) in enumerate(segs):
                w = bar_w * v / vmax
                rect = QRectF(x + (2 if j else 0), y, max(0.0, w - (2 if j else 0)), bar_h)
                p.setPen(Qt.NoPen)
                p.setBrush(QColor(SEV_COLOR[s]))
                if j == len(segs) - 1:
                    p.drawRoundedRect(rect, 4, 4)
                    p.drawRect(QRectF(rect.left(), rect.top(), min(4.0, rect.width()), rect.height()))
                else:
                    p.drawRect(rect)
                if rect.width() >= 26 and bar_h >= 14:      # 칸이 충분히 넓으면 안에 숫자
                    p.setPen(QColor("#ffffff" if s != "정보" else TEXT))
                    p.setFont(self._bold)
                    p.drawText(rect, Qt.AlignCenter, str(v))
                x += w
            hit = QRect(plot.left(), y - 3, lab_w + bar_w + val_w, bar_h + 6)
            if i == self._hover:
                p.setPen(QPen(QColor("#0B1E3A"), 1, Qt.DashLine))
                p.setBrush(Qt.NoBrush)
                p.drawRoundedRect(hit, 4, 4)
            p.setPen(QColor(TEXT))
            p.setFont(self._bold)
            p.drawText(QRectF(x + 6, y, val_w - 6, bar_h), Qt.AlignLeft | Qt.AlignVCenter, f"{total}")
            tip = f"{text}\n전체 {total}건 · " + " · ".join(f"{s} {cnt.get(s, 0)}" for s in SEVERITIES)
            self._hits.append((hit, kind, key, tip))

    def _paint_overview(self, p: QPainter, area: QRect, d: ChartData) -> None:
        legend = [(s, QColor(SEV_COLOR[s]), None) for s in SEVERITIES] + \
                 [("확정(진하게)", QColor("#4E5D70"), Qt.SolidPattern), ("검토(빗금)", QColor("#4E5D70"), Qt.BDiagPattern)]
        plot = self._header(p, area, f"전체 {d.total}건 · 파일 {len(d.files)}개 · "
                            f"확정 {d.by_conf.get('확정', 0)} / 검토 {d.by_conf.get('검토', 0)}", legend)
        fm = QFontMetrics(self._font)
        # 위쪽: 위험도별 (확정 진하게 + 검토 빗금)
        top_h = int(plot.height() * 0.62)
        lab_w = 60
        val_w = 64
        x0 = plot.left() + lab_w
        bar_w = plot.width() - lab_w - val_w
        vmax = self._nice_max(max(d.by_sev.get(s, 0) for s in SEVERITIES) or 1)
        row_h = top_h / 4
        bar_h = max(10, min(34, int(row_h) - 10))
        p.setFont(self._font)
        for i in range(6):
            x = x0 + bar_w * i / 5
            p.setPen(QPen(QColor(GRID), 1))
            p.drawLine(int(x), plot.top(), int(x), plot.top() + top_h - 16)
            p.setPen(QColor(TEXT2))
            p.drawText(QRectF(x - 30, plot.top() + top_h - 16, 60, 14), Qt.AlignCenter, str(int(round(vmax * i / 5))))
        for i, s in enumerate(SEVERITIES):
            y = int(plot.top() + row_h * i + row_h / 2 - 8 - bar_h / 2)
            p.setPen(QColor(SEV_COLOR[s] if s != "정보" else TEXT))
            p.setFont(self._bold)
            p.drawText(QRectF(plot.left(), y, lab_w - 8, bar_h), Qt.AlignRight | Qt.AlignVCenter, s)
            cf = d.sev_conf.get(s, Counter()).get("확정", 0)
            rv = d.sev_conf.get(s, Counter()).get("검토", 0)
            x = float(x0)
            col = QColor(SEV_COLOR[s])
            segs = [(cf, Qt.SolidPattern), (rv, Qt.BDiagPattern)]
            segs = [(v, st) for v, st in segs if v > 0]
            for j, (v, st) in enumerate(segs):
                w = bar_w * v / vmax
                rect = QRectF(x + (2 if j else 0), y, max(0.0, w - (2 if j else 0)), bar_h)
                p.setPen(Qt.NoPen)
                if st == Qt.BDiagPattern:                 # 빗금은 연한 바탕 위에 겹쳐 그린다
                    light = QColor(col); light.setAlpha(60)
                    p.setBrush(light)
                    p.drawRoundedRect(rect, 4, 4) if j == len(segs) - 1 else p.drawRect(rect)
                    p.setBrush(QBrush(col, Qt.BDiagPattern))
                else:
                    p.setBrush(col)
                if j == len(segs) - 1:
                    p.drawRoundedRect(rect, 4, 4)
                    p.drawRect(QRectF(rect.left(), rect.top(), min(4.0, rect.width()), rect.height()))
                else:
                    p.drawRect(rect)
                if rect.width() >= 28:
                    p.setFont(self._bold)
                    if st == Qt.BDiagPattern:                # 빗금 위에는 흰 바탕 칩을 깔고 숫자를 쓴다
                        tw = QFontMetrics(self._bold).horizontalAdvance(str(v)) + 10
                        chip = QRectF(rect.center().x() - tw / 2, rect.center().y() - 8, tw, 16)
                        p.setPen(Qt.NoPen); p.setBrush(QColor("#ffffff"))
                        p.drawRoundedRect(chip, 3, 3)
                        p.setPen(QColor(TEXT))
                    else:
                        p.setPen(QColor("#ffffff" if s != "정보" else TEXT))
                    p.drawText(rect, Qt.AlignCenter, str(v))
                x += w
            hit = QRect(plot.left(), y - 3, lab_w + bar_w + val_w, bar_h + 6)
            if i == self._hover:
                p.setPen(QPen(QColor("#0B1E3A"), 1, Qt.DashLine)); p.setBrush(Qt.NoBrush)
                p.drawRoundedRect(hit, 4, 4)
            p.setPen(QColor(TEXT)); p.setFont(self._bold)
            p.drawText(QRectF(x + 6, y, val_w - 6, bar_h), Qt.AlignLeft | Qt.AlignVCenter, f"{cf + rv}")
            self._hits.append((hit, "severity", s, f"{s} {cf + rv}건 · 확정 {cf} / 검토 {rv}"))
        # 아래쪽: 신뢰도 합계 (확정=파랑, 검토=회색)
        y0 = plot.top() + top_h + 8
        p.setFont(self._bold); p.setPen(QColor(TEXT))
        p.drawText(plot.left(), y0 + 12, "신뢰도")
        p.setFont(self._font); p.setPen(QColor(TEXT2))
        p.drawText(plot.left() + 50, y0 + 12, "확정 = 지표 조건이 모두 맞아 오탐 가능성이 낮음 · 검토 = 사람이 확인 필요")
        rest_h = plot.bottom() - (y0 + 20)
        bh = max(10, min(30, int(rest_h / 2) - 8))
        cmax = max(d.by_conf.get("확정", 0), d.by_conf.get("검토", 0), 1)
        for i, c in enumerate(["확정", "검토"]):
            y = int(y0 + 24 + i * (bh + 8))
            v = d.by_conf.get(c, 0)
            p.setPen(QColor(TEXT)); p.setFont(self._font)
            p.drawText(QRectF(plot.left(), y, lab_w - 8, bh), Qt.AlignRight | Qt.AlignVCenter, c)
            w = bar_w * v / cmax
            rect = QRectF(x0, y, w, bh)
            p.setPen(Qt.NoPen); p.setBrush(QColor(CONF_COLOR[c]))
            p.drawRoundedRect(rect, 4, 4)
            p.drawRect(QRectF(rect.left(), rect.top(), min(4.0, rect.width()), rect.height()))
            p.setPen(QColor(TEXT)); p.setFont(self._bold)
            p.drawText(QRectF(x0 + w + 6, y, val_w, bh), Qt.AlignLeft | Qt.AlignVCenter,
                       f"{v} ({v * 100 // max(d.total, 1)}%)")
            hit = QRect(plot.left(), y - 3, lab_w + bar_w + val_w, bh + 6)
            if 4 + i == self._hover:
                p.setPen(QPen(QColor("#0B1E3A"), 1, Qt.DashLine)); p.setBrush(Qt.NoBrush)
                p.drawRoundedRect(hit, 4, 4)
            self._hits.append((hit, "confidence", c, f"{c} {v}건"))

    def _paint_heatmap(self, p: QPainter, area: QRect, d: ChartData) -> None:
        legend = [("적음", QColor(SEQ_RAMP[1]), None), ("보통", QColor(SEQ_RAMP[6]), None),
                  ("많음", QColor(SEQ_RAMP[11]), None)]
        plot = self._header(p, area, f"점검지표 영역 × 소스 폴더 (폴더 깊이 {d.folder_depth}) · 총 {d.total}건", legend)
        cats = d.cats_ordered()
        folders = [k for k, _ in ChartData.top(d.by_folder, MAX_COLS)]
        # '기타' 열이 있으면 나머지 폴더를 합친다
        top_set = set(folders)
        other = next((f for f in folders if f.startswith("기타 (")), None)
        cells: Dict[Tuple[str, str], int] = {}
        for c in cats:
            for f, n in d.matrix.get(c, Counter()).items():
                key = f if f in top_set else other
                if key is None:
                    continue
                cells[(c, key)] = cells.get((c, key), 0) + n
        if not cats or not folders:
            return
        # 색 단계는 '기타'(여러 폴더 합계)를 빼고 정한다 - 합계 열이 색을 독차지하지 않도록
        vmax = max([v for (c, f), v in cells.items() if f != other] or [1])
        fm = QFontMetrics(self._font)
        row_lab_w = min(max(fm.horizontalAdvance(f"{c} {d.cat_name.get(c, '')}") for c in cats) + 10,
                        int(plot.width() * 0.34))
        head_h = 34
        tot_w = 52                         # 오른쪽 행 합계
        grid_x = plot.left() + row_lab_w
        grid_y = plot.top() + head_h
        cell_w = (plot.width() - row_lab_w - tot_w) / len(folders)
        cell_h = max(14.0, min(60.0, (plot.height() - head_h - 20) / max(len(cats), 1)))
        # 열 머리글
        p.setFont(self._font)
        for j, f in enumerate(folders):
            r = QRectF(grid_x + j * cell_w, plot.top(), cell_w - 2, head_h - 4)
            p.setPen(QColor(TEXT))
            p.drawText(r, Qt.AlignCenter | Qt.TextWordWrap, fm.elidedText(f, Qt.ElideMiddle, int(cell_w) - 4))
        p.setPen(QColor(TEXT2))
        p.drawText(QRectF(grid_x + len(folders) * cell_w, plot.top(), tot_w, head_h - 4), Qt.AlignCenter, "합계")
        # 셀
        for i, c in enumerate(cats):
            y = grid_y + i * cell_h
            p.setPen(QColor(TEXT)); p.setFont(self._font)
            p.drawText(QRectF(plot.left(), y, row_lab_w - 8, cell_h), Qt.AlignRight | Qt.AlignVCenter,
                       fm.elidedText(f"{c} {d.cat_name.get(c, '')}", Qt.ElideRight, row_lab_w - 8))
            row_total = 0
            for j, f in enumerate(folders):
                v = cells.get((c, f), 0)
                row_total += v
                r = QRectF(grid_x + j * cell_w + 1, y + 1, cell_w - 2, cell_h - 2)
                if v == 0:
                    p.setPen(Qt.NoPen); p.setBrush(QColor("#ffffff"))
                    p.drawRoundedRect(r, 3, 3)
                    continue
                if f == other:                        # 기타 열은 무채색(합계 성격)
                    step = -1
                    p.setPen(Qt.NoPen); p.setBrush(QColor("#dfe4e8"))
                else:
                    step = min(len(SEQ_RAMP) - 1, int(min(v / vmax, 1.0) ** 0.5 * (len(SEQ_RAMP) - 1) + 0.5))
                    p.setPen(Qt.NoPen); p.setBrush(QColor(SEQ_RAMP[step]))
                p.drawRoundedRect(r, 3, 3)
                if cell_h >= 13 and cell_w >= 22:
                    p.setPen(QColor("#ffffff" if step >= 6 else TEXT)); p.setFont(self._bold)
                    p.drawText(r, Qt.AlignCenter, str(v))
                hit = r.toRect()
                idx = len(self._hits)
                if idx == self._hover:
                    p.setPen(QPen(QColor("#0B1E3A"), 2)); p.setBrush(Qt.NoBrush)
                    p.drawRoundedRect(r, 3, 3)
                self._hits.append((hit, "cell", f"{c}\t{f}", f"영역 {c} {d.cat_name.get(c, '')}\n폴더 {f}\n{v}건"))
            p.setPen(QColor(TEXT)); p.setFont(self._bold)
            p.drawText(QRectF(grid_x + len(folders) * cell_w, y, tot_w, cell_h), Qt.AlignCenter, str(row_total))
        # 열 합계
        y = grid_y + len(cats) * cell_h
        p.setPen(QColor(TEXT2)); p.setFont(self._bold)
        for j, f in enumerate(folders):
            col_total = sum(cells.get((c, f), 0) for c in cats)
            p.drawText(QRectF(grid_x + j * cell_w, y, cell_w - 2, 18), Qt.AlignCenter, str(col_total))
        p.drawText(QRectF(grid_x + len(folders) * cell_w, y, tot_w, 18), Qt.AlignCenter, str(d.total))

    # ---------------------------------------------------------------- 마우스
    def _hit_at(self, pos: QPoint) -> int:
        for i, (rect, _k, _key, _tip) in enumerate(self._hits):
            if rect.contains(pos):
                return i
        return -1

    def mouseMoveEvent(self, event) -> None:       # noqa: N802
        i = self._hit_at(event.position().toPoint())
        if i != self._hover:
            self._hover = i
            self.setCursor(Qt.PointingHandCursor if i >= 0 else Qt.ArrowCursor)
            self.update()
        if i >= 0:
            QToolTip.showText(event.globalPosition().toPoint(), self._hits[i][3] + "\n(클릭하면 목록에 필터 적용)", self)
        else:
            QToolTip.hideText()

    def leaveEvent(self, _event) -> None:          # noqa: N802
        if self._hover != -1:
            self._hover = -1
            self.update()

    def mouseReleaseEvent(self, event) -> None:    # noqa: N802
        if event.button() != Qt.LeftButton:
            return
        i = self._hit_at(event.position().toPoint())
        if i >= 0:
            _r, kind, key, _t = self._hits[i]
            self.picked.emit(kind, key)


# ------------------------------------------------------------------ 패널
class ChartPanel(QWidget):
    """보기 선택 + 캔버스 + 크게 보기/이미지 저장 버튼."""

    picked = Signal(str, str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._data: Optional[ChartData] = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        bar = QHBoxLayout()
        lbl = QLabel("그래프")
        lbl.setStyleSheet("font-size:14px;font-weight:bold;color:#0B1E3A;")
        bar.addWidget(lbl)
        self.cb_view = QComboBox()
        self.cb_view.addItems(VIEWS)
        self.cb_view.setMinimumWidth(190)
        self.cb_view.currentIndexChanged.connect(self._view_changed)
        bar.addWidget(self.cb_view, 1)
        lay.addLayout(bar)
        self.canvas = ChartCanvas()
        self.canvas.setStyleSheet("border:1px solid #E3E8F0;border-radius:6px;")
        self.canvas.picked.connect(self.picked)
        lay.addWidget(self.canvas, 1)
        # v2.8 UI: 버튼은 그래프 아래 한 줄(좁은 패널에서도 글자가 잘리지 않게), 안내문은 그 옆
        foot = QHBoxLayout()
        b_big = QPushButton("크게 보기")
        b_big.setObjectName("Ghost")
        b_big.setMinimumHeight(30)
        b_big.clicked.connect(self.show_large)
        foot.addWidget(b_big)
        b_save = QPushButton("이미지 저장")
        b_save.setObjectName("Ghost")
        b_save.setMinimumHeight(30)
        b_save.clicked.connect(self.save_image)
        foot.addWidget(b_save)
        self.lbl_hint = QLabel("막대·칸 클릭 → 목록 필터 · 마우스 올리면 세부 숫자")
        self.lbl_hint.setStyleSheet("color:#4E5D70;font-size:12px;")
        self.lbl_hint.setWordWrap(True)
        from PySide6.QtWidgets import QSizePolicy
        self.lbl_hint.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        foot.addWidget(self.lbl_hint, 1)
        lay.addLayout(foot)

    def set_rows(self, rows) -> None:
        self._data = ChartData(rows)
        self.canvas.set_data(self._data, self.cb_view.currentIndex())

    def _view_changed(self, idx: int) -> None:
        self.canvas.set_data(self._data, idx)

    def show_large(self) -> None:
        if self._data is None or self._data.total == 0:
            QMessageBox.information(self, "안내", "표시할 결과가 없습니다.")
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("점검 결과 그래프 - " + self.cb_view.currentText())
        dlg.resize(1200, 760)
        v = QVBoxLayout(dlg)
        cv = ChartCanvas()
        cv.set_data(self._data, self.cb_view.currentIndex())
        cv.picked.connect(lambda k, key: (self.picked.emit(k, key), dlg.accept()))
        v.addWidget(cv, 1)
        b = QPushButton("닫기")
        b.clicked.connect(dlg.accept)
        v.addWidget(b, 0, Qt.AlignRight)
        dlg.exec()

    def save_image(self) -> None:
        if self._data is None or self._data.total == 0:
            QMessageBox.information(self, "안내", "저장할 그래프가 없습니다.")
            return
        config.ensure_dirs()
        default = str(config.REPORT_DIR / f"그래프_{self.cb_view.currentIndex() + 1}.png")
        path, _ = QFileDialog.getSaveFileName(self, "그래프 이미지 저장", default, "PNG 이미지 (*.png)")
        if not path:
            return
        # 화면 크기와 무관하게 큼직하게 저장한다
        cv = ChartCanvas()
        cv.resize(1400, 900)
        cv.set_data(self._data, self.cb_view.currentIndex())
        ok = cv.grab().save(path, "PNG")
        (QMessageBox.information if ok else QMessageBox.warning)(
            self, "그래프 이미지 저장", ("저장했습니다.\n" if ok else "저장하지 못했습니다.\n") + path)
