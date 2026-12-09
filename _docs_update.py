# -*- coding: utf-8 -*-
"""산출물(DOCX · PPTX) 버전 갱신 도구 (v7.0 · _docs_update.py)

v6 까지 쓰던 문서 생성기(Node docx 스크립트)가 개발 환경과 함께 사라져, v7 부터는 **이미 만들어진 최신 DOCX/PPTX 를 제자리에서 갱신**한다.
  · 버전 문자열(머리글 · 바닥글 · 표지 · 본문)을 새 버전으로 바꾼다
  · 정의서: 문서 버전 이력 행 · 부록 D 프로그램 버전 이력 행 추가, 새 절(4-9 최신 지표 · 5-x 엔진 · 6-0-3 AI 연동 · 11-3 보안)을 알맞은 자리에 끼워 넣는다
  · 매뉴얼(서버·클라이언트) · 설치 가이드: 새 기능 절 추가
  · 발표자료 PPTX: 버전 문자열 교체 + 'v7.0.1 새 기능' 슬라이드 추가
  · 파일 이름의 버전도 바꿔 저장하고 옛 파일은 지운다(프로그램 폴더에는 최신만)

사용 : python _docs_update.py  [--from 6.9.0] [--to 7.0.1]
"""
from __future__ import annotations

import argparse
import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
IMG = ROOT / "docs" / "img"


# ------------------------------------------------------------------ docx helpers
def _replace_in_par(p, old: str, new: str) -> int:
    n = 0
    for r in p.runs:
        if old in r.text:
            r.text = r.text.replace(old, new)
            n += 1
    if n == 0 and old in p.text:                      # 런이 쪼개져 있으면 첫 런에 합친다
        full = p.text.replace(old, new)
        for r in p.runs[1:]:
            r.text = ""
        if p.runs:
            p.runs[0].text = full
            n = 1
    return n


def _replace_everywhere(doc, pairs, body_limit: int = 0) -> int:
    """버전 문자열 교체. body_limit>0 이면 본문은 앞쪽 문단(표지)만 바꾸고 표(이전 버전 이력)는 건드리지 않는다."""
    n = 0
    pars = list(doc.paragraphs)[:body_limit] if body_limit else list(doc.paragraphs)
    for t in ([] if body_limit else doc.tables):
        for row in t.rows:
            for c in row.cells:
                pars += c.paragraphs
    for sec in doc.sections:
        for part in (sec.header, sec.footer, sec.first_page_header, sec.first_page_footer):
            pars += part.paragraphs
            for t in part.tables:
                for row in t.rows:
                    for c in row.cells:
                        pars += c.paragraphs
    for p in pars:
        for a, b in pairs:
            n += _replace_in_par(p, a, b)
    return n


def _insert_after(doc, anchor_p, texts, style_h=None, images=()):
    """anchor 문단 뒤에 (제목 · 문단들 · 그림+캡션) 을 차례로 끼운다. 새 문단은 anchor 의 서식(Normal)을 따른다."""
    from docx.shared import Mm
    cur = anchor_p
    out = []

    def _new_par(text, style):
        nonlocal cur
        p = copy.deepcopy(anchor_p._p)
        for child in list(p):
            if child.tag.endswith("}r") or child.tag.endswith("}hyperlink"):
                p.remove(child)
        cur._p.addnext(p)
        from docx.text.paragraph import Paragraph
        np_ = Paragraph(p, anchor_p._parent)
        if style is not None:
            np_.style = style
        if text:
            np_.add_run(text)
        cur = np_
        out.append(np_)
        return np_

    for kind, val in texts:
        if kind == "h":
            _new_par(val, style_h)
        elif kind == "p":
            _new_par(val, _style(doc, "Normal") or anchor_p.style)
        elif kind == "img":
            path, cap = val
            if Path(path).is_file():
                ip = _new_par("", _style(doc, "Normal") or anchor_p.style)
                ip.add_run().add_picture(str(path), width=Mm(155))
                cp = _new_par(cap, _style(doc, "Normal") or anchor_p.style)
                for r in cp.runs:
                    r.font.size = __import__("docx.shared", fromlist=["Pt"]).Pt(9)
                    r.italic = True
    return out


def _style(doc, name: str):
    """같은 이름의 스타일이 둘 있어도(생성기 특성) 실제 문단이 쓰는 스타일 객체를 돌려준다."""
    for p in doc.paragraphs:
        if p.style is not None and p.style.name == name:
            return p.style
    try:
        return doc.styles[name]
    except KeyError:
        return None


def _find_par(doc, startswith: str, heading_only: bool = True):
    """본문 제목 문단을 찾는다(목차 항목이 같은 글자로 시작하므로 제목 스타일만 본다)."""
    for p in doc.paragraphs:
        if p.text.strip().startswith(startswith) and (not heading_only or (p.style is not None and p.style.name.startswith("Heading"))):
            return p
    return None


def _add_table_row(table, values):
    row = table.add_row()
    for c, v in zip(row.cells, values):
        c.text = ""
        c.paragraphs[0].add_run(v)
        # 글자 크기는 윗줄을 따른다
        try:
            prev = table.rows[-2].cells[0].paragraphs[0].runs[0].font.size
            if prev:
                c.paragraphs[0].runs[0].font.size = prev
        except (IndexError, AttributeError):
            pass
    return row


# ------------------------------------------------------------------ contents (v7.0.1)
V7_DATE = "2026-12-09"
SPEC_HIST_ROW = ("2.8", V7_DATE, "v7.0.1 반영 — 파이널 판: 4-9 최신 지표 확인·적용 패널 · 5장 엔진 v7.0(리터럴 str.find 프리필터 +41% · 상수식/파일 상수 판정) · 6-0-3 AI 연동(클로드·GPT·제미나이·그록 · 오른쪽 확장 봇창 · 클라이언트 AI 도우미) · 11-3 AI 연동 보안 정책 · 서버 화면 메뉴 12개 · 부록 D 7.0.1")
VER_HIST_ROW = ("7.0.1", V7_DATE,
                "파이널 판(7.x 계열 시작). ① 전체 소스 최적화: pyflakes 경고 전수 정리 · bandit 교차 확인 · 자체 SAST 0건. ② 엔진 속도: 파일 단위 리터럴 프리필터를 대체 정규식 1회 → 리터럴별 str.find + 리터럴별 후보 줄 1회 기록으로 58,108 → 82,212 줄/초(+41%) · 결과 동일. "
                "③ 오탐: 데이터 흐름 분석에 컴파일 타임 상수식(Foo.class.getName() · ENUM.X.name() · Integer.toString(10) · File.separator · os.sep …)과 파일 수준 상수(static final camelCase 필드 · 코틀린 val · 파이썬 모듈 상수 · JS const · 재대입 시 제외) 판정 추가 · 회귀 코퍼스 3종(G9 10개). "
                "④ 지표 관리 맨 위 [⟳ 최신 지표 확인·적용] 강조 패널(원클릭: 출처 확인 → 내려받기 → 검토 작업 · 새 버전 배지). ⑤ 새 메뉴 12 AI 연동: 4개 제공사 키·모델 · 연결 확인 · 기본 꺼짐 · 키 서버 보관(가림) · 모든 화면 오른쪽 확장 봇창(질문+앞 3턴만 전송 · 분당 20회 · 이용 이력 기록) · 클라이언트 [AI 도우미] 도킹 봇창(서버 경유 · 허용 시만 · 점검 중 보류). ⑥ GitHub 번들 v7.0.1.",
                "게이트 12/12 · selfaudit · 클라이언트 smoke(AI 봇창) · 서버 E2E · 리허설 빌드 · PC 검증")

SPEC_4_9 = [
    ("h", "4-9. 최신 지표 확인·적용 패널 (v7.0)"),
    ("p", "[7 지표 관리] 맨 위에 남색 강조 패널을 두어 현재 지표 버전·갱신일·규칙 수·근거 지침 수·마지막 확인 시각을 한눈에 보이고, 큰 단추 [⟳ 최신 지표 확인·적용] 하나로 갱신을 시작한다(views_admin._update_hero · POST /rules/update/now). "
          "누르면 check_rules_update(force) 가 사내 갱신 출처 URL(latest.json · https/http 만)과 rules\\packages 폴더의 ZIP 을 다시 확인하고, 현재보다 높은 버전이 있으면 rules_update_apply 로 이어져 패키지를 내려받아(버전 일치 검증) '새 지표 검토' 작업(preview)으로 넘긴다. "
          "지표가 저절로 바뀌는 일은 없다 — 검토 결과(①읽기·인식 ②갱신안 ③9단계 검증)를 보고 admin 이 [④ 갱신 적용] 을 눌러야 반영되며, 이전 지표는 rules_backup 에 자동 보관되어 [되돌리기] 할 수 있다. 새 버전이 발견되면 패널 배지가 '새 지표 v… 있음' 으로 깜빡이고, 최신이면 '현재 최신 ✓' 과 마지막 확인 시각을 보인다. 조회 권한은 확인만, 적용은 admin."),
    ("img", (IMG / "v7_rules_update.png", "그림 4-9. (v7.0) 지표 관리 — 최신 지표 확인·적용 강조 패널(현재 버전 · 마지막 확인 · 큰 단추 · 패키지 올리기 · 출처 설정)")),
]
SPEC_5_X = [
    ("h", "5-9. v7.0 엔진 최적화 — 리터럴 프리필터 str.find · 상수식/파일 상수 판정"),
    ("p", "속도: 파일마다 '규칙의 필수 리터럴이 파일 어디에 있는가' 를 찾는 프리필터를 거대한 대체 정규식(lit1|lit2|…) 한 번 탐색에서 리터럴마다 C 구현 str.find 반복으로 바꿨다. 파이썬 re 는 대체 그룹이 많을수록 느리고 겹치는 리터럴(query ⊂ executequery) 보정이 필요했지만, 리터럴별 탐색은 그 문제가 없다. "
          "후보 줄 번호도 리터럴별로 한 번만 기록하고 규칙별 후보는 필요할 때 합친다(scanner.line_literal_map). 같은 벤치 코퍼스(75k 줄)에서 58,108 → 82,212 줄/초(+41%), 결과는 규칙·파일·줄 단위로 완전히 같다(G3 결정성 · G4 병렬=직렬 · 벤치 전수 비교)."),
    ("p", "정확도: taint.analyze 에 두 단계를 더했다. ① 컴파일 타임 상수식(_CONST_EXPR_RX) — Foo.class.getName()/getSimpleName() · Status.ACTIVE.name()/toString()(대문자 열거 상수) · String.valueOf(3)/Integer.toString(10) · System.lineSeparator() · File.separator · Locale.KOREA · str(3)/len(\"…\") · __name__ · os.sep · path.sep 는 식별자 추출 전에 리터럴로 치환한다. "
          "② 파일 수준 상수(taint.file_constants) — 메소드 밖에서 리터럴로만 초기화된 이름(Java/Kotlin static final · final 필드(camelCase 포함) · val, 파이썬 들여쓰기 없는 모듈 대입, JS/TS const)을 파일마다 한 번 표로 만들어(scan_file._file_consts · 지연 계산) 분석 시작 집합 literal 에 넣는다. 같은 이름이 파일 안에서 다시 대입되면 상수가 아니므로 제외한다. "
          "따라서 \"SELECT * FROM \" + tableName 처럼 상수만으로 만든 질의·명령은 LITERAL/CLEAN 으로 억제되고, 요청 파라미터가 흘러든 질의는 종전대로 TAINTED(확정)다. 회귀 코퍼스 FpRegressV70.java · fp_regress_v70.py · fp_regress_v70.js 를 G9 에 추가했다."),
]
SPEC_6_0_3 = [
    ("h", "6-0-3. AI 연동 — 클로드 · GPT · 제미나이 · 그록 (v7.0 · 메뉴 12 · 오른쪽 확장 봇창)"),
    ("p", "server/ai.py 가 네 제공사(Anthropic Claude · OpenAI GPT · Google Gemini · xAI Grok)의 공식 API 를 표준 라이브러리 urllib 로 호출한다(주소 고정 목록 · https 만 · 30초 · 답 1,500 토큰). 화면 [12 AI 연동](/ai)에서 제공사별 API 키(설정 DB 에 가림 저장 · 끝 4자리만 표시) · 모델(목록 또는 직접 입력) · [연결 확인] · [기본으로] · [키 삭제]를 다루고, 사용 설정으로 [AI 연동 켜기](기본 꺼짐) · [클라이언트 허용] · ['현재 화면 이름' 포함] 을 둔다. 설정은 admin(settings 권한)만, 봇창 사용은 로그인한 모든 역할."),
    ("p", "봇창: html.layout 이 모든 화면에 <aside id=aibot> 와 [🤖 AI 도우미] 떠 있는 단추를 넣고, app.js 가 열고 닫기(상태는 sessionStorage) · 제공사 선택 · Enter 전송 · 코드 블록 표시(DOM 노드로만 · innerHTML 미사용) · 앞 3턴 동반 전송을 처리한다. 요청은 POST /ai/chat(폼 · _csrf) → JSON {ok, answer, provider, model, ms}. 서버는 사용자당 분당 20회 · 질문 4,000자 · 답 8,000자를 제한하고 모든 호출을 audit('AI 질의' · 제공사/모델 · 글자 수 · 소요 · 성공 여부 · 본문 없음)에 남긴다."),
    ("p", "클라이언트: 머리글 [🤖 AI 도우미] → 오른쪽 QDockWidget(client/ui/aidock.py). 키 없이 서버의 /api/v1/ai/status · /api/v1/ai/chat(클라이언트 토큰 인증)을 거치며, 서버가 '클라이언트 허용' 을 켠 경우에만 동작하고 점검 중(netguard)에는 보류한다. 개발용 모의 응답(SCANNER_AI_STUB=1)은 소스 실행에서만 동작하고 exe 에서는 무시된다."),
    ("img", (IMG / "v7_ai_settings.png", "그림 6-0-3. (v7.0) AI 연동 설정 — 사용 설정 · 제공사 4종 키·모델 · 정책")),
    ("img", (IMG / "v7_ai_bot.png", "그림 6-0-3-1. (v7.0) 오른쪽 확장 봇창 — 제공사 선택 · 질문/답 · 기록 안내")),
]
SPEC_11_3 = [
    ("p", "v7.0 AI 연동 보안 정책: 외부 AI 연결은 폐쇄망 원칙의 예외이므로 가장 보수적으로 설계했다 — 기본 꺼짐(켜기 전에는 어떤 요청도 나가지 않음) · admin 만 설정 · 키는 서버 PC 설정 DB 에만(가림 저장 · 클라이언트 미전달) · 보내는 내용은 사용자가 직접 적은 질문과 앞 3턴뿐(점검 결과 · 소스 · 경로 · 계정 자동 포함 없음) · 제공사 주소 고정(https) · 사용자당 분당 20회 · 모든 호출 이용 이력 기록(본문 미저장) · 점검 프로세스는 여전히 netguard 로 네트워크 차단. 공공기관 운영 시 기관 보안 담당자 승인 뒤 켜도록 화면에 안내한다."),
]
MANUAL_SERVER_SEC = [
    ("h", "14. AI 연동 — 클로드 · GPT · 제미나이 · 그록 (v7.0)"),
    ("p", "메뉴 [12 AI 연동] 에서 네 제공사의 API 키와 모델을 등록하고 [연결 확인] 을 누릅니다. 기본은 꺼짐입니다 — [AI 연동 켜기] 를 켜기 전에는 아무것도 밖으로 보내지 않습니다. 공공기관 폐쇄망에서는 기관 보안 담당자의 승인 뒤에 켜 주세요(폐쇄망이면 연결 확인이 실패하는 것이 정상)."),
    ("p", "켜고 나면 모든 화면 오른쪽 아래 [🤖 AI 도우미] 단추로 오른쪽에 봇창이 열립니다. 위에서 제공사를 고르고 질문을 적어 Enter(줄바꿈은 Shift+Enter). 보내는 것은 직접 적은 질문과 앞 3턴뿐이며 점검 결과·소스는 포함되지 않습니다. 모든 질의는 [10 이용 이력] 에 제공사·모델·글자 수로 남습니다(본문은 저장 안 함). [클라이언트 허용] 을 켜면 사용자 PC 의 클라이언트도 서버를 거쳐 AI 도우미를 쓸 수 있습니다(키는 서버에만)."),
    ("img", (IMG / "v7_ai_settings.png", "그림 14-1. (v7.0) AI 연동 설정 화면")),
    ("img", (IMG / "v7_ai_bot.png", "그림 14-2. (v7.0) 오른쪽 확장 봇창")),
]
MANUAL_SERVER_RULES_P = ("p", "(v7.0) [7 지표 관리] 맨 위 남색 패널의 큰 단추 [⟳ 최신 지표 확인·적용] 을 누르면 사내 갱신 출처와 rules\\packages 폴더를 다시 확인하고, 새 버전이 있으면 바로 내려받아 '새 지표 검토' 작업으로 넘깁니다. 검토 결과를 보고 [④ 갱신 적용] 을 누르면 반영됩니다. 새 버전이 있으면 패널의 배지가 깜빡입니다.")
MANUAL_CLIENT_SEC = [
    ("h", "7-1. AI 도우미 (v7.0 · 오른쪽 봇창)"),
    ("p", "머리글의 [🤖 AI 도우미] 단추를 누르면 창 오른쪽에 봇창이 열립니다. 서버에 연결(등록)되어 있고 서버 관리자가 [AI 연동 → 클라이언트 허용] 을 켠 경우에만 질문할 수 있습니다. 제공사(클로드 · GPT · 제미나이 · 그록)를 고르고 질문을 적어 [보내기](Ctrl+Enter). 보내는 것은 직접 적은 질문뿐이고 점검 결과·소스는 포함되지 않습니다. 점검 중에는 네트워크가 차단되어 쓸 수 없습니다 — 점검이 끝난 뒤 다시 여세요."),
]
GUIDE_SEC = [
    ("h", "2-3. (v7.0) AI 연동을 켜려면"),
    ("p", "서버 화면 [12 AI 연동] 에서 제공사 키를 넣고 [연결 확인] → [AI 연동 켜기]. 서버 PC 가 인터넷(또는 사내 프록시)으로 제공사 주소(api.anthropic.com · api.openai.com · generativelanguage.googleapis.com · api.x.ai · https 443)에 닿아야 합니다. 폐쇄망이면 켜지 않아도 모든 점검 기능은 그대로 동작합니다."),
]


# ------------------------------------------------------------------ main
def update_spec(src: Path, dst: Path) -> None:
    from docx import Document
    d = Document(str(src))
    n = _replace_everywhere(d, [("v6.9.0", "v7.0.1"), ("Version 6.9.0", "Version 7.0.1"), ("(Ver. 6.9.0)", "(Ver. 7.0.1)")], body_limit=22)
    p601 = _find_par(d, "6-0-1.")
    if p601 is not None:
        n += _replace_in_par(p601, "메뉴 11개)", "메뉴 11개 → v7.0 12개: AI 연동 추가)")
    h2 = _style(d, "Heading 2")
    # 문서 버전 이력 · 부록 D
    for t in d.tables:
        hdr = [c.text.strip() for c in t.rows[0].cells]
        if hdr[:3] == ["버전", "일자", "내용"]:
            _add_table_row(t, SPEC_HIST_ROW)
        elif hdr[:4] == ["버전", "일자", "핵심 변경", "검증 수치"]:
            _add_table_row(t, VER_HIST_ROW)
        elif hdr[:1] == ["요청"] and any("ping" in r.cells[0].text for r in t.rows):
            _add_table_row(t, ("GET /api/v1/ai/status (v7.0)", "-", "allowed · provider · providers[{id,name,model}] (키는 내려가지 않음)", "토큰 · 승인 상태"))
            _add_table_row(t, ("POST /api/v1/ai/chat (v7.0)", "q · history[…] · provider · user", "ok · answer · provider · model · ms (서버가 제공사에 대신 질의 · 서버 '클라이언트 허용' 시만 · audit)", "토큰 · 승인 상태"))
    # 4-9 : 4-8 절의 마지막 문단 뒤(= '5. 점검 엔진' 제목 앞)
    p5 = _find_par(d, "5. 점검 엔진")
    prev = p5._p.getprevious()
    from docx.text.paragraph import Paragraph
    anchor = Paragraph(prev, p5._parent) if prev is not None and prev.tag.endswith("}p") else _find_par(d, "4-8.")
    _insert_after(d, anchor, SPEC_4_9, h2)
    # 5-9 : '6. 기능 정의' 앞
    p6 = _find_par(d, "6. 기능 정의")
    prev = p6._p.getprevious()
    anchor = Paragraph(prev, p6._parent) if prev is not None and prev.tag.endswith("}p") else p6
    _insert_after(d, anchor, SPEC_5_X, h2)
    # 6-0-3 : 6-1 제목 앞
    p61 = _find_par(d, "6-1.")
    prev = p61._p.getprevious()
    anchor = Paragraph(prev, p61._parent) if prev is not None and prev.tag.endswith("}p") else p61
    _insert_after(d, anchor, SPEC_6_0_3, h2)
    # 11-3 : 11-4 앞
    p114 = _find_par(d, "11-4.")
    prev = p114._p.getprevious()
    anchor = Paragraph(prev, p114._parent) if prev is not None and prev.tag.endswith("}p") else p114
    _insert_after(d, anchor, SPEC_11_3, h2)
    d.save(str(dst))
    print(f"  정의서 갱신: {dst.name} (문자열 {n}곳)")


def _bump_manual(src: Path, dst: Path, sections, extra_after=None) -> None:
    from docx import Document
    from docx.text.paragraph import Paragraph
    d = Document(str(src))
    n = _replace_everywhere(d, [("v6.9.0", "v7.0.1"), ("6.9.0", "7.0.1"), ("v6.9", "v7.0"), ("(Ver. 6.9.0)", "(Ver. 7.0.1)")])   # 매뉴얼은 전부(설치 파일 이름 포함)
    h1 = _style(d, "Heading 1")
    h2 = _style(d, "Heading 2") or h1
    for anchor_text, items, style in sections:
        p = _find_par(d, anchor_text)
        if p is None:
            print(f"   [경고] 기준 문단 없음: {anchor_text}")
            continue
        prev = p._p.getprevious()
        anchor = Paragraph(prev, p._parent) if (prev is not None and prev.tag.endswith("}p")) else p
        _insert_after(d, anchor, items, h1 if style == 1 else h2)
    if extra_after:
        for anchor_text, item in extra_after:
            p = _find_par(d, anchor_text)
            if p is not None:
                _insert_after(d, p, [item], h2)
    d.save(str(dst))
    print(f"  매뉴얼 갱신: {dst.name} (문자열 {n}곳)")


def update_pptx(src: Path, dst: Path, add_slide: bool) -> None:
    from pptx import Presentation
    from pptx.util import Pt, Emu
    prs = Presentation(str(src))
    n = 0
    for s in prs.slides:
        for sh in s.shapes:
            if sh.has_text_frame:
                for p in sh.text_frame.paragraphs:
                    for r in p.runs:
                        for a, b in (("v6.9.0", "v7.0.1"), ("6.9.0", "7.0.1"), ("v6.9", "v7.0")):
                            if a in r.text:
                                r.text = r.text.replace(a, b)
                                n += 1
    if add_slide:
        layout = prs.slide_layouts[6] if len(prs.slide_layouts) > 6 else prs.slide_layouts[-1]
        s = prs.slides.add_slide(layout)
        W, H = prs.slide_width, prs.slide_height
        tb = s.shapes.add_textbox(Emu(int(W * 0.06)), Emu(int(H * 0.08)), Emu(int(W * 0.88)), Emu(int(H * 0.14)))
        tf = tb.text_frame
        tf.text = "v7.0.1 파이널 — 무엇이 달라졌나"
        tf.paragraphs[0].runs[0].font.size = Pt(30)
        tf.paragraphs[0].runs[0].font.bold = True
        body = s.shapes.add_textbox(Emu(int(W * 0.06)), Emu(int(H * 0.25)), Emu(int(W * 0.88)), Emu(int(H * 0.65)))
        bf = body.text_frame
        bf.word_wrap = True
        lines = ["엔진 속도 +41% (58,108 → 82,212 줄/초) — 리터럴 str.find 프리필터 · 결과 동일(G3·G4)",
                 "오탐 차단 — 컴파일 타임 상수식 · 파일 수준 상수(static final · 모듈 상수 · const) 판정 · 회귀 코퍼스 3종 추가(G9 10개)",
                 "[⟳ 최신 지표 확인·적용] 강조 패널 — 원클릭 확인 → 내려받기 → 검토 → admin 적용",
                 "AI 연동(메뉴 12) — 클로드 · GPT · 제미나이 · 그록 · 기본 꺼짐 · 키 서버 보관 · 오른쪽 확장 봇창 · 클라이언트 AI 도우미(서버 경유)",
                 "정책 — 질문만 전송 · 점검 데이터 비전송 · 분당 20회 · 모든 질의 이용 이력 기록 · 점검 엔진은 netguard 차단 유지",
                 "전체 소스 최적화 — pyflakes/bandit 0 · 자체 SAST 0건 · 게이트 12/12 · GitHub v7.0.1 번들"]
        for i, ln in enumerate(lines):
            p = bf.paragraphs[0] if i == 0 else bf.add_paragraph()
            p.text = "•  " + ln
            p.runs[0].font.size = Pt(16)
            p.space_after = Pt(10)
    prs.save(str(dst))
    print(f"  발표자료 갱신: {dst.name} (문자열 {n}곳{' · 슬라이드 +1' if add_slide else ''})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="v_from", default="6.9.0")
    ap.add_argument("--to", dest="v_to", default="7.0.1")
    a = ap.parse_args()
    mm_from, mm_to = ".".join(a.v_from.split(".")[:2]), ".".join(a.v_to.split(".")[:2])
    out_dir = ROOT / "산출물"
    man = ROOT / "매뉴얼"
    pitch = ROOT / "발표자료"
    src = out_dir / f"프로그램정의서_v{a.v_from}.docx"
    if src.is_file():
        update_spec(src, out_dir / f"프로그램정의서_v{a.v_to}.docx")
        src.unlink()
    m1 = man / f"쉬운_사용설명서_서버_v{mm_from}.docx"
    if m1.is_file():
        _bump_manual(m1, man / f"쉬운_사용설명서_서버_v{mm_to}.docx",
                     [("부록 A.", MANUAL_SERVER_SEC, 1)], [("[프로필 · 룰셋 구성] 에서", MANUAL_SERVER_RULES_P)])
        m1.unlink()
    m2 = man / f"쉬운_사용설명서_클라이언트_v{mm_from}.docx"
    if m2.is_file():
        _bump_manual(m2, man / f"쉬운_사용설명서_클라이언트_v{mm_to}.docx", [("8. 도움말", MANUAL_CLIENT_SEC, 2)])
        m2.unlink()
    m3 = man / f"설치_구동_가이드_v{mm_from}.docx"
    if m3.is_file():
        _bump_manual(m3, man / f"설치_구동_가이드_v{mm_to}.docx", [("3. 클라이언트 설치", GUIDE_SEC, 2)])
        m3.unlink()
    for old in list(man.glob(f"*_v{mm_from}.pdf")) + list(man.glob(f"*_v{mm_from}.docx")):
        old.unlink()
    for pp in list(pitch.glob(f"*_v{a.v_from}.pptx")):
        new = pitch / pp.name.replace(f"_v{a.v_from}", f"_v{a.v_to}")
        update_pptx(pp, new, add_slide="해커톤" in pp.name)
        pp.unlink()
    for md in list(pitch.glob(f"*_v{a.v_from}.md")) + list(pitch.glob(f"*_v{a.v_from}.docx")):
        new = pitch / md.name.replace(f"_v{a.v_from}", f"_v{a.v_to}")
        if md.suffix == ".md":
            new.write_text(md.read_text(encoding="utf-8").replace(a.v_from, a.v_to), encoding="utf-8")
        else:
            from docx import Document
            d = Document(str(md))
            _replace_everywhere(d, [(a.v_from, a.v_to)])
            d.save(str(new))
        md.unlink()
    print("완료")
    return 0


if __name__ == "__main__":
    sys.exit(main())
