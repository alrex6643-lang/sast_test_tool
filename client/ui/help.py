# -*- coding: utf-8 -*-
"""도움말 '!' 아이콘 — 기능 옆의 작은 파란 동그라미(올리면 남색). 마우스를 올리면 한 줄, 누르면 자세한 설명 창.

시니어 사용자도 매뉴얼을 찾지 않고 그 자리에서 뜻을 알 수 있게 한다. 글은 HELP 사전 한 곳에서 관리한다.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QMessageBox, QToolButton, QWidget

HELP = {
    "target": ("점검할 소스 폴더", "점검할 프로젝트의 최상위 폴더를 고릅니다. 하위 폴더까지 모두 점검하고, jQuery 같은 서드파티 라이브러리 파일과 .git·node_modules 같은 폴더는 자동으로 제외합니다.\n\n지원 언어: Java · JSP · JavaScript/TypeScript · Python · SQL · XML · 설정 파일"),
    "options": ("점검 옵션", "PDF 자동 생성: 점검이 끝나면 버튼을 누르지 않아도 PDF 상세 조치 보고서가 data\\reports\\PDF보고서\\ 에 만들어집니다.\n서버 업로드: [4 서버 연결] 에 등록되어 있으면 점검 결과를 서버로 보냅니다. 서버가 없거나 꺼져 있어도 점검 자체는 정상 동작합니다."),
    "start": ("취약점 점검 시작", "버튼 한 번이면 됩니다. 점검은 이 PC 안에서만, 네트워크를 차단한 채 돕니다(외부 공격·유출 불가). 프로그램이 뜰 때 지표 자체검증(198항목)을 통과하지 못하면 점검 버튼이 잠깁니다."),
    "progress": ("진행 상황", "몇 번째 파일을 보고 있는지, 몇 건이 나왔는지 실시간으로 보입니다. [점검 중지] 를 누르면 현재 파일까지만 처리하고 멈춥니다."),
    "filters": ("결과 필터", "위험도(높음·중간·낮음·정보) · 신뢰도(확정·검토) · 영역 · 검색어로 목록을 좁힙니다.\n\n'확정' 은 패턴이 결정적이거나 데이터 흐름으로 외부 입력이 닿은 것을 확인한 항목, '검토' 는 사람이 문맥을 확인해야 하는 항목입니다. 위험도 '높음' + '확정' 부터 보세요."),
    "detail": ("항목 상세", "목록에서 항목을 누르면 왜 위험한지 · 근거 지침(행안부·KISA 번호, CWE, OWASP) · 어떻게 고치는지 · 걸린 소스코드 줄이 앞뒤 문맥과 함께 보입니다. [파일 열기] 는 편집기로만 엽니다(실행하지 않음)."),
    "chart": ("그래프", "지금 보고 있는(필터 적용된) 결과를 위험도 · 영역 · 폴더별로 그립니다. 막대를 누르면 그 조건으로 목록이 좁혀집니다."),
    "history": ("점검 이력", "이 PC 에서 한 모든 점검이 날짜별로 남습니다. 행을 두 번 누르면 [2 결과 보기] 로 갑니다. 오른쪽 끝 [보고서 열기] 는 그 점검의 PDF 를 PDF 리더로 엽니다(왼쪽 목차가 먼저 펼쳐집니다). 서버에 올린 점검은 '업로드' 열에 서버 점검번호가 보입니다."),
    "pdf": ("PDF 상세 조치 보고서", "개발자가 바로 고칠 수 있게 만든 보고서입니다: 개요 · 요약 · 조치 우선순위 · 항목별 조치 가이드(왜 위험한가 / 어떻게 고치나 / 예시 / 발견 위치) · 파일별 목록 · 부록. 감리·보안성 검토 제출용으로 그대로 쓸 수 있습니다."),
    "server": ("서버 연결", "서버는 여러 PC 의 점검 결과를 모아 대시보드로 보여 주고, 최신 지표를 나눠 주는 곳입니다. 서버 관리자에게 서버 주소(예: http://192.168.0.10:8443)와 등록 키(SK-로 시작)를 받아 [등록] 을 누르세요. 한 번 등록하면 이 PC 가 서버에 기억됩니다.\n\n서버가 없어도 점검 · 결과 · PDF 는 모두 됩니다."),
    "user": ("사용자 이름 · 부서", "여러 사람이 쓰는 PC 라면 지금 점검하는 사람의 이름을 적어 두세요. 점검 결과와 함께 서버에 올라가 '누가 점검했는지' 가 남습니다. 비워 두면 Windows 로그인 이름을 씁니다."),
    "sync": ("지표 동기화", "서버에 있는 최신 점검 지표와 오탐 확정 목록을 받아 이 PC 에 적용합니다. '자동 동기화' 가 켜져 있으면(기본) 서버에서 바뀔 때마다 자동으로 받습니다. 받은 지표는 자체검증(198항목)을 통과해야만 적용되고, 이전 지표는 data\\rules_backup 에 자동 백업됩니다. 서버와 지표 버전이 다르면 서버 대시보드에 표시됩니다."),
    "upload": ("결과 업로드", "선택한 점검 결과(요약 + 발견 항목)를 서버로 보냅니다. 소스 코드 자체는 보내지 않고 파일 경로·행·걸린 코드 한 줄만 갑니다. 자동 업로드가 켜져 있으면 점검이 끝날 때마다 자동으로 보냅니다."),
    "status": ("연결 상태", "마지막으로 서버와 통신한 시각, 서버 이름, 서버 지표 버전이 보입니다. [연결 확인] 은 서버가 켜져 있는지, 이 PC 가 승인 상태인지 바로 확인합니다."),
    "errors": ("오류 로그", "점검 중 생긴 오류는 이 PC 의 data\\logs\\ 폴더에 날짜별 TXT 로 저장되고, 여기서 바로 볼 수 있습니다. 서버 관리자에게 문의할 때 이 내용을 함께 보내면 빠릅니다."),
    "manual": ("사용 설명서", "매뉴얼 폴더의 쉬운 사용 설명서(PDF)를 엽니다. 화면마다 있는 ! 아이콘은 그 자리에서 보는 짧은 도움말입니다."),
}


class HelpDot(QToolButton):
    """작은 파란 '!' 동그라미(올리면 남색). hover 툴팁 + 클릭 상세."""

    def __init__(self, key: str, parent=None) -> None:
        super().__init__(parent)
        title, body = HELP.get(key, ("도움말", ""))
        self._title, self._body = title, body
        self.setText("!")
        self.setObjectName("HelpDot")
        self.setCursor(Qt.WhatsThisCursor)
        self.setToolTip(f"<b>{title}</b><br>{body.splitlines()[0][:140]}<br><span style='color:#9CA3AF'>(누르면 자세히)</span>")
        self.setFixedSize(18, 18)
        self.setFocusPolicy(Qt.NoFocus)
        self.clicked.connect(self.show_detail)

    def show_detail(self) -> None:
        QMessageBox.information(self.window(), f"도움말 — {self._title}", self._body)


def titled(text: str, key: str, size: int = 15) -> QWidget:
    """섹션 제목 + ! 아이콘 한 줄."""
    w = QWidget()
    lay = QHBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(6)
    lbl = QLabel(text)
    lbl.setStyleSheet(f"font-size:{size}px;font-weight:700;color:#0B1E3A;background:transparent;")
    lay.addWidget(lbl)
    lay.addWidget(HelpDot(key))
    lay.addStretch(1)
    return w


HELP_QSS = """
QToolButton#HelpDot { background: #0B6FD1; color: #FFFFFF; border: none; border-radius: 9px; font-weight: 800; font-size: 11px; padding: 0; min-width: 18px; max-width: 18px; min-height: 18px; max-height: 18px; }
QToolButton#HelpDot:hover { background: #0B1E3A; }
"""
