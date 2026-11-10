# -*- coding: utf-8 -*-
"""표 열 폭 배치 도우미 (v2.8 UI) — 모든 화면의 그리드가 같은 규칙으로 열 폭을 나눈다."""
from __future__ import annotations

from typing import List

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtWidgets import QHeaderView, QStyledItemDelegate, QTableWidget


class ElideLeftDelegate(QStyledItemDelegate):
    """경로 열 전용: 긴 경로는 앞부분을 '…' 로 줄여 파일명이 항상 보이게 그린다 (v2.8 UI)."""

    def initStyleOption(self, option, index) -> None:  # noqa: N802
        super().initStyleOption(option, index)
        option.textElideMode = Qt.ElideLeft


class _ColumnFitter(QObject):
    """표 폭이 바뀔 때마다 '*' 열(가중치 열)에 남는 폭을 가중치대로 나눠 준다 (v2.8 UI).
    Qt 기본 Stretch 는 늘어나는 열을 모두 같은 폭으로 만들어, 파일 경로·코드 열이 항목명 열과 똑같이
    좁아지는 문제가 있어 직접 계산한다. 사용자가 열 경계를 끌면 그 폭은 다음 크기 변경 전까지 유지된다."""

    def __init__(self, t: QTableWidget, spec: List, min_stretch: int) -> None:
        super().__init__(t)
        self.t = t
        self.spec = list(spec)
        self.min_stretch = min_stretch
        t.viewport().installEventFilter(self)

    @staticmethod
    def weight(w) -> float:
        if isinstance(w, str) and w.startswith("*"):
            return float(w[1:] or 1)
        return 0.0

    def apply(self) -> None:
        t, spec = self.t, self.spec
        h = t.horizontalHeader()
        weights = [self.weight(w) for w in spec]
        total_w = sum(weights)
        if total_w <= 0:
            return
        avail = t.viewport().width()
        fixed = sum(int(w) for w, k in zip(spec, weights) if k == 0)
        n_var = sum(1 for k in weights if k)
        # 늘어나는 열마다 최소 폭을 먼저 주고, 남는 폭만 가중치대로 나눈다 → 표 폭을 넘지 않는다
        rest = max(avail - fixed - n_var * self.min_stretch, 0)
        h.blockSignals(True)
        try:
            acc = 0
            last = [i for i, k in enumerate(weights) if k][-1]
            for i, k in enumerate(weights):
                if not k:
                    continue
                extra = int(rest * k / total_w) if i != last else rest - acc
                if i != last:
                    acc += extra
                t.setColumnWidth(i, self.min_stretch + extra)
        finally:
            h.blockSignals(False)

    def eventFilter(self, obj, ev) -> bool:          # noqa: N802
        if ev.type() == QEvent.Resize:
            self.apply()
        return False


def fit_columns(t: QTableWidget, spec: List, min_stretch: int = 90) -> None:
    """열 폭 배치 (v2.8 UI): spec 의 정수는 고정 폭(px), '*' 는 남는 폭을 나눠 갖는 늘어나는 열,
    '*2' 처럼 숫자를 붙이면 그만큼 더 넓게 갖는다 (예: 파일 경로 '*2', 항목명 '*1').
    숫자·등급 열은 머리글이 잘리지 않는 고정 폭을 갖고, 긴 글 열만 넓어진다. 표 폭이 바뀌면 다시 계산한다."""
    h = t.horizontalHeader()
    stretch = [i for i, w in enumerate(spec) if _ColumnFitter.weight(w)]
    h.setStretchLastSection(not stretch)
    h.setMinimumSectionSize(40)
    for i, w in enumerate(spec):
        h.setSectionResizeMode(i, QHeaderView.Interactive)
        if i not in stretch:
            t.setColumnWidth(i, int(w))
    if stretch:
        old = getattr(t, "_fitter", None)
        if isinstance(old, _ColumnFitter):
            t.viewport().removeEventFilter(old)
        f = _ColumnFitter(t, spec, min_stretch)
        t._fitter = f                                      # 표와 수명을 같이 한다
        f.apply()
