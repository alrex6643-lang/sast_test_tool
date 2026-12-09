# -*- coding: utf-8 -*-
"""산출물(DOCX · PPTX) 버전 갱신 도구 (v7.0 · _docs_update.py)

v6 까지 쓰던 문서 생성기(Node docx 스크립트)가 개발 환경과 함께 사라져, v7 부터는 **이미 만들어진 최신 DOCX/PPTX 를 제자리에서 갱신**한다.
  · 버전 문자열(머리글 · 바닥글 · 표지 · 본문)을 새 버전으로 바꾼다
  · 정의서: 문서 버전 이력 행 · 부록 D 프로그램 버전 이력 행 추가, 새 절(4-9 최신 지표 · 5-x 엔진 · 6-0-3 AI 연동 · 11-3 보안)을 알맞은 자리에 끼워 넣는다
  · 매뉴얼(서버·클라이언트) · 설치 가이드: 새 기능 절 추가
  · 발표자료 PPTX: 버전 문자열 교체 + 'v7.0.1 새 기능' 슬라이드 추가
  · 파일 이름의 버전도 바꿔 저장하고 옛 파일은 지운다(프로그램 폴더에는 최신만)

사용 : python _docs_update.py --from 7.0.1 --to 7.0.2      (버전별 내용은 아래 RELEASES 에 추가)
      같은 파일 이름으로 갱신되는 경우(매뉴얼 v7.0 → v7.0)도 안전하다 — 임시 파일에 쓴 뒤 바꿔 넣고, 이름이 바뀐 옛 파일만 지운다.
"""
from __future__ import annotations

import argparse
from typing import Optional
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


_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _is_plain(el) -> bool:
    """본문 서식의 본보기로 쓸 수 있는 문단인가 — 제목 · 목록 · 가운데 정렬 · 짧은 줄(캡션 등)은 제외."""
    if not el.tag.endswith("}p"):
        return False
    ppr = el.find(_W + "pPr")
    if ppr is not None:
        st = ppr.find(_W + "pStyle")
        if st is not None and st.get(_W + "val") not in ("a", "Normal"):
            return False
        if ppr.find(_W + "numPr") is not None:
            return False
        jc = ppr.find(_W + "jc")
        if jc is not None and jc.get(_W + "val") == "center":
            return False
    text = "".join(t.text or "" for t in el.iter(_W + "t"))
    return len(text.strip()) >= 30 and el.find(".//" + _W + "drawing") is None


def _body_ppr(el):
    """el 에서 가까운 본문 문단의 문단 서식(pPr) 사본 — 앞쪽을 먼저, 없으면 뒤쪽. 없으면 None(기본 서식)."""
    for step in ("getprevious", "getnext"):
        cur = el
        while cur is not None:
            if _is_plain(cur):
                ppr = cur.find(_W + "pPr")
                return copy.deepcopy(ppr) if ppr is not None else None
            cur = getattr(cur, step)()
    return None


def _insert_after(doc, anchor_p, texts, style_h=None, images=()):
    """anchor 문단 뒤에 (제목 · 문단들 · 그림+캡션) 을 차례로 끼운다.
    본문은 가까운 본문 문단의 서식을 본뜨고, 제목은 제목 스타일만 쓴다(anchor 가 제목 · 목록이어도 서식이 번지지 않게)."""
    from docx.oxml import OxmlElement
    from docx.shared import Mm
    from docx.text.paragraph import Paragraph
    cur = anchor_p
    out = []
    body_ppr = _body_ppr(anchor_p._p)
    normal = _style(doc, "Normal")

    img_ppr = None                                    # 그림 문단은 문서의 기존 그림 문단(가운데 정렬 · 줄 간격 자동) 서식을 따른다
    for el in doc.element.body.iter(_W + "p"):
        ppr = el.find(_W + "pPr")
        if el.find(".//" + _W + "drawing") is not None and ppr is not None and ppr.find(_W + "pStyle") is None \
                and ppr.find(_W + "jc") is not None:
            img_ppr = ppr
            break

    def _new_par(text, style, body=True, ppr=None):
        nonlocal cur
        p = OxmlElement("w:p")
        if ppr is not None:
            p.append(copy.deepcopy(ppr))
        elif body and body_ppr is not None:
            p.append(copy.deepcopy(body_ppr))
        cur._p.addnext(p)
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
            _new_par(val, style_h, body=False)
        elif kind == "p":
            _new_par(val, normal)
        elif kind == "img":
            path, cap = val
            if Path(path).is_file():
                ip = _new_par("", normal, body=False, ppr=img_ppr)
                pic = ip.add_run().add_picture(str(path), width=Mm(155))
                if pic.height > Mm(125):                   # 세로로 긴 화면은 높이 125mm 에 맞춘다(한 쪽을 다 차지하지 않게)
                    pic.width, pic.height = int(pic.width * Mm(125) / pic.height), Mm(125)
                cp = _new_par(cap, normal)
                for r in cp.runs:
                    r.font.size = __import__("docx.shared", fromlist=["Pt"]).Pt(9)
                    r.italic = True
    return out


def _restyle(doc, block, items, style_h) -> None:
    """옮긴 절의 문단 서식을 다시 맞춘다(이전 판에서 제목 서식을 물려받은 본문 바로잡기)."""
    from docx.text.paragraph import Paragraph
    kinds = []
    for kind, val in items:
        kinds += ["h"] if kind == "h" else (["p"] if kind == "p" else (["p", "p"] if Path(val[0]).is_file() else []))
    normal = _style(doc, "Normal")
    for el, kind in zip(block, kinds):
        if kind != "p" or not el.tag.endswith("}p"):
            continue
        old = el.find(_W + "pPr")
        if old is not None:
            el.remove(old)
        tmpl = _body_ppr(block[0].getprevious()) if block[0].getprevious() is not None else None
        if tmpl is not None:
            el.insert(0, tmpl)
        if normal is not None:
            Paragraph(el, doc._body).style = normal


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


def _row_formatted(tr) -> bool:
    """원래 문서의 표 행인가(칸 테두리 · 바탕색이 있다) — python-docx 의 add_row 로 만든 맨 행과 구분."""
    tc = tr.find(_W + "tc")
    pr = tc.find(_W + "tcPr") if tc is not None else None
    return pr is not None and (pr.find(_W + "tcBorders") is not None or pr.find(_W + "shd") is not None)


def _template_row(table):
    """본보기로 쓸 본문 행(아래에서부터 찾은 '서식 있는' 행). 머리 행은 쓰지 않는다."""
    rows = table._tbl.findall(_W + "tr")
    for tr in reversed(rows[1:]):
        if _row_formatted(tr):
            return tr
    return None


def _clone_row(tmpl_tr, values):
    """본보기 행을 그대로 본떠(테두리 · 여백 · 글꼴) 글자만 바꾼 새 행."""
    from docx.oxml import OxmlElement
    tr = copy.deepcopy(tmpl_tr)
    for tc, v in zip(tr.findall(_W + "tc"), values):
        pars = tc.findall(_W + "p")
        for extra in pars[1:]:
            tc.remove(extra)
        par = pars[0]
        runs = par.findall(_W + "r")
        for extra in runs[1:]:
            par.remove(extra)
        if runs:
            run = runs[0]
            for child in list(run):
                if not child.tag.endswith("}rPr"):
                    run.remove(child)
        else:
            run = OxmlElement("w:r")
            par.append(run)
        t = OxmlElement("w:t")
        t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
        t.text = str(v)
        run.append(t)
    return tr


def _add_table_row(table, values):
    if any(r.cells[0].text.strip() == str(values[0]).strip() for r in table.rows):
        return None                                   # 같은 판을 두 번 실행해도 행이 겹치지 않게
    tmpl = _template_row(table)
    if tmpl is not None:                              # 원래 행의 서식을 그대로(테두리 · 여백 · 글꼴)
        tr = _clone_row(tmpl, values)
        table._tbl.findall(_W + "tr")[-1].addnext(tr)
        return tr
    row = table.add_row()
    for c, v in zip(row.cells, values):
        c.text = ""
        c.paragraphs[0].add_run(v)
    return row


def _fix_plain_rows(doc) -> int:
    """이전 판에서 서식 없이 덧붙은 표 행(테두리가 굵고 글꼴이 다른 행)을 원래 행 서식으로 다시 만든다."""
    n = 0
    for t in doc.tables:
        tmpl = _template_row(t)
        if tmpl is None:
            continue
        for row in list(t.rows)[1:]:
            if _row_formatted(row._tr):
                continue
            new = _clone_row(tmpl, [c.text.strip() for c in row.cells])
            row._tr.addnext(new)
            row._tr.getparent().remove(row._tr)
            n += 1
    return n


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
    ("img", (IMG / "v7_ai_settings.png", "그림 6-0-7. (v7.0) AI 연동 설정 — 사용 설정 · 제공사 4종 키·모델 · 정책")),
    ("img", (IMG / "v7_ai_bot.png", "그림 6-0-8. (v7.0) 오른쪽 확장 봇창 — 제공사 선택 · 질문/답 · 기록 안내")),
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


# ------------------------------------------------------------------ contents (v7.0.2) — 관리자 계정 복구
SPEC_HIST_ROW_702 = ("2.9", V7_DATE, "v7.0.2 반영 — 6-0-4 관리자 계정 복구(서버 PC · 1회용 복구 코드 파일 · /recover) · 11-3 복구 절차 보안 · 부록 D 7.0.2")
VER_HIST_ROW_702 = ("7.0.2", V7_DATE,
                    "① 관리자 계정 복구: 로그인 화면 [관리자 계정·비밀번호를 잊었나요?] → /recover(서버 PC 의 localhost 에서만 · Host/Origin 검사) → [복구 코드 만들기](1회용 10자리 코드를 data_server\\관리자복구코드.txt 에만 기록 · DB 에는 SHA-256 · 10분 · 5회) → 코드 · 관리자 아이디 · 새 비밀번호 입력 → 재설정(잠금 해제 · 세션 전부 종료 · 이용 이력 · 알림). 지금까지는 data_server 폴더를 지워야 했음. "
                    "② GitHub올리기.bat: 커밋 메시지 입력 · 창 유지 + 로그 파일 · 같은 내용이면 생략 · 합쳐지지 않으면 강제 푸시 없이 중단 · 작성자 정보 하드코딩 제거(G12). ③ _docs_update.py 같은 이름 갱신 안전화.",
                    "단위 9종 · HTTP 접근 통제(다른 IP · Host 위조 · Origin 불일치 403) · 게이트 12/12 · selfaudit · 리허설 빌드 · PC 검증")
SPEC_6_0_4 = [
    ("h", "6-0-4. 관리자 계정 복구 — 비밀번호를 잊었을 때 (v7.0.2 · /recover)"),
    ("p", "비밀번호는 PBKDF2-HMAC-SHA256 해시로만 저장하므로 원래 값을 '찾아' 줄 수는 없다. 대신 서버 PC 를 직접 다룰 수 있는 사람(= 데이터 폴더의 파일을 읽을 수 있는 사람)이 새 비밀번호로 다시 정하게 한다. v7.0.1 까지는 data_server 폴더를 지우고 처음부터 다시 시작해야 해서 점검 결과 · 설정 · 이력을 모두 잃었다."),
    ("p", "흐름: 로그인 화면 [관리자 계정·비밀번호를 잊었나요?] → GET /recover → ① POST /recover/code: auth.issue_recovery_code() 가 헷갈리는 글자를 뺀 32자 알파벳으로 10자리 코드(2^50)를 만들어 data_server\\관리자복구코드.txt 에 코드 · 관리자 아이디 목록 · 만료 시각을 적고, 설정에는 SHA-256 해시 · 만료 · 시도 횟수만 둔다(응답 본문 · 로그 · 이용 이력에 코드 없음). "
          "② POST /recover/reset: 코드(대소문자 · 공백 · 하이픈 무시 · hmac.compare_digest) → 관리자 아이디(역할 admin 만) → 비밀번호 규칙(9자 이상 · 2종류 이상) 순으로 확인하고 auth.set_password 로 재설정한다(실패 횟수 · 잠금 해제 · 비활성 계정 활성화 · 그 계정의 세션 전부 삭제). 코드는 10분 · 5회 · 1회용이며 성공 · 만료 · 5회 실패 때 파일과 설정을 지운다."),
    ("p", "접근 통제(views._recover_allowed): 접속 IP 가 루프백(127.0.0.1 · ::1)이고 Host 머리글이 localhost/127.0.0.1/[::1] 일 때만 허용(다른 이름이 127.0.0.1 로 풀리는 DNS 재지정 방어) · POST 는 Origin 이 있으면 Host 와 같아야 함(다른 사이트가 대신 보내는 요청 방어) · 그 밖은 안내 화면과 403(기존 인증 실패 속도 제한 대상). 초기 설정 전이면 /setup 으로 보낸다. 코드 발급 · 실패 · 성공은 audit 에 남고 events 로 로그인 중인 관리자 화면에 알린다."),
    ("img", (IMG / "v7_recover.png", "그림 6-0-9. (v7.0.2) 관리자 계정 복구 화면 — ① 복구 코드 만들기(파일에만 기록) ② 코드 · 아이디 · 새 비밀번호")),
]
SPEC_11_3_702 = [
    ("p", "v7.0.2 관리자 계정 복구의 신뢰 경계: 복구 권한의 근거는 '서버 PC 의 데이터 폴더를 읽을 수 있음' 이다(그 권한이 있으면 DB 파일 자체도 다룰 수 있으므로 새 권한을 주는 것이 아니다). 원격에서는 화면조차 열리지 않고, 서버 PC 안의 다른 프로그램이나 다른 웹 사이트가 localhost 로 요청을 보내더라도 코드 파일을 읽지 못하면 재설정할 수 없다. 서버 PC 에 같은 PC 의 요청으로 보이게 하는 중계 프로그램(리버스 프록시)을 두는 구성에서는 Host 검사와 코드 파일이 마지막 방어선이므로 data_server 폴더의 접근 권한을 관리자 계정으로 제한할 것."),
]
MANUAL_SERVER_SEC_702 = [
    ("h", "3-1. 관리자 비밀번호(아이디)를 잊었을 때 (v7.0.2)"),
    ("p", "저장된 비밀번호는 복원할 수 없어 알려 드릴 수 없습니다. 대신 서버 PC 에서 새 비밀번호로 다시 정합니다. 점검 결과 · 설정 · 이력은 그대로 남습니다(예전처럼 data_server 폴더를 지울 필요가 없습니다)."),
    ("p", "① 서버 PC 의 브라우저에서 로그인 화면(http://localhost:8443/login) 아래 [관리자 계정·비밀번호를 잊었나요?] 를 누릅니다. ② [복구 코드 만들기] 를 누르면 서버가 1회용 코드를 data_server\\관리자복구코드.txt 파일에만 적습니다. ③ 그 파일을 메모장으로 열어 복구 코드와 관리자 아이디를 확인합니다. ④ 화면에 복구 코드 · 관리자 아이디 · 새 비밀번호(9자 이상 · 영문·숫자·특수문자 중 2종류 이상)를 넣고 [새 비밀번호로 정하기] → 새 비밀번호로 로그인."),
    ("p", "코드는 10분 동안 · 5회까지 입력할 수 있고 한 번 쓰면 없어집니다. 이 화면은 서버 PC 의 localhost 주소에서만 열립니다(다른 PC 에서는 안내만 보입니다). 다시 정하면 그 계정의 잠금이 풀리고 열려 있던 로그인은 모두 끊기며, [10 이용 이력] 에 기록됩니다. 직접 요청하지 않았는데 관리자복구코드.txt 가 생겼다면 누군가 서버 PC 에서 복구를 시도한 것이니 이용 이력을 확인하세요. 운영 관리자 · 조회 계정의 비밀번호는 시스템 관리자가 [9 계정·권한] 에서 초기화합니다."),
    ("img", (IMG / "v7_recover.png", "그림 3-1. (v7.0.2) 관리자 계정 복구 화면")),
]
GUIDE_SEC_702 = [
    ("h", "2-4. (v7.0.2) 관리자 비밀번호를 잊었을 때"),
    ("p", "서버 PC 의 브라우저에서 http://localhost:8443/login → [관리자 계정·비밀번호를 잊었나요?] → [복구 코드 만들기] → data_server\\관리자복구코드.txt 를 열어 코드와 아이디 확인 → 새 비밀번호 입력. 데이터는 그대로 유지됩니다. 자세한 내용은 서버 사용 설명서 3-1."),
]

# ------------------------------------------------------------------ contents (v7.0.3) — 빌드 오류(G12 · 사본 파일) 재발 방지 · 매뉴얼 누락 보완
SPEC_HIST_ROW_703 = ("3.0", V7_DATE, "v7.0.3 반영 — 3-2 빌드 2단계(사본·제품 외 파일 자동 정리 · 매뉴얼 PDF 확인) · 부록 C(_docs_update.py --pdf · GitHub올리기.bat) · 부록 D 7.0.3 · 차례 자동 갱신")
VER_HIST_ROW_703 = ("7.0.3", V7_DATE,
                    "① 배포판 빌드 오류 수정: 프로그램 폴더에 생긴 사본(GitHub올리기-1.bat)의 메일 주소 때문에 품질 게이트 G12 가 실패 → 빌드 2단계에서 사본(이름-1 · 이름 (1) · - 복사본 · .bak)과 맨 위 폴더의 제품 외 파일 중 개인정보 검사에 걸리는 것을 backup\\_이전빌드_삭제가능\\사본_자동정리\\ 로 자동 이동(삭제하지 않음) · 게이트 실패 안내 보강. "
                    "② 배포판 매뉴얼 보완: PDF 3종의 차례(2쪽)가 비어 있던 결함 수정(변환 때 차례 갱신) · 서버 설명서(메뉴 표 12 AI 연동 · 최신 지표 확인·적용 패널과 그림 · 설정 표 · API 표 · 문제 해결) · 클라이언트 설명서(AI 도우미 문제 해결 · 지키는 것) · 설치 가이드(admin 비밀번호 분실 조치가 옛 내용 → 복구 절차 · 배포판 만들기 · 운영 체크리스트). "
                    "③ 빌드 2단계에 매뉴얼 PDF 확인(필수 3종 · 차례 · 판) 추가 · 클라이언트 도움말의 자체검증 항목 수 198 로 정정.",
                    "게이트 12/12 · selfaudit · 사본 파일을 일부러 넣은 리허설 빌드 통과 · 매뉴얼 PDF 차례 확인 · PC 검증")
_MENU_H = ("메뉴", "하는 일", "누가")
_SET_H = ("설정", "뜻", "기본")
_API_H = ("요청", "설명", "인증")
_FAQ_H = ("증상", "원인 · 조치")
MANUAL_SERVER_OPS_703 = {
    "rows": [
        (_MENU_H, ("12 AI 연동", "클로드 · GPT · 제미나이 · 그록의 API 키 · 모델 등록 · [연결 확인] · 사용 켬/끔 · 클라이언트 허용 · 오른쪽 확장 봇창(기본 꺼짐 · 직접 적은 질문만 전송)", "봇창은 모두 · 키와 설정은 admin")),
        (_SET_H, ("지표 갱신 출처 URL", "사내 배포 서버 주소(latest.json 과 지표패키지 ZIP) — [⟳ 최신 지표 확인·적용] 이 여기와 rules\\packages 폴더를 확인", "(없음)")),
        (_SET_H, ("접속 허용 범위", "사설망(사내 LAN) 밖 주소의 접속을 허용할지 — 바꾸면 이용 이력에 기록", "사설망 전용")),
        (_SET_H, ("등록 정책", "자동 승인(등록키만 맞으면 바로 사용) ↔ 승인제(관리자가 [승인]) — [2 클라이언트] 화면에서 바꿈", "자동 승인")),
        (_SET_H, ("AI 연동", "사용 켬/끔 · 기본 제공사 · 클라이언트 허용 — [12 AI 연동] 화면에서 바꿈(키는 서버에만 보관)", "꺼짐")),
        (_API_H, ("POST /api/v1/event", "점검 시작 · 완료 알림(관리자 화면 오른쪽 위 알림용 · 저장하지 않음)", "토큰")),
        (_API_H, ("GET /api/v1/ai/status (v7.0)", "AI 도우미 사용 가능 여부 · 제공사 · 모델 목록(키는 내려가지 않음)", "토큰 · 승인 상태")),
        (_API_H, ("POST /api/v1/ai/chat (v7.0)", "질문을 서버가 제공사에 대신 질의(서버에서 '클라이언트 허용' 일 때만 · 이용 이력 기록)", "토큰 · 승인 상태")),
    ],
    "cell_append": [
        (_MENU_H, "7 지표 관리", 1, " · 프로필·룰셋(켬/끔 · 가이드형 · 스패로우형 · 변경 이력) · [⟳ 최신 지표 확인·적용]"),
    ],
    "after": [
        ("그림 13. 지표 관리", [
            ("p", "(v7.0) 맨 위 남색 패널의 큰 단추 [⟳ 최신 지표 확인·적용] 을 누르면 사내 갱신 출처(설정의 '지표 갱신 출처 URL')와 서버의 rules\\packages 폴더를 다시 확인하고, 새 버전이 있으면 바로 내려받아 '새 지표 검토' 작업으로 넘깁니다. 검토 결과(① 읽기 ② 갱신안 ③ 9단계 검증)를 보고 [④ 갱신 적용](admin) 을 눌러야 반영됩니다. 패널에는 현재 지표 버전 · 규칙 수 · 마지막 확인 시각이 보이고 새 버전이 있으면 '새 지표 있음' 배지가 깜빡입니다. 아래 작은 단추로 [지표 패키지 직접 올리기] · [갱신 출처(URL·폴더) 설정] 으로 바로 갈 수 있습니다."),
            ("img", (IMG / "v7_rules_update.png", "그림 13-0. (v7.0) [⟳ 최신 지표 확인·적용] 패널 — 현재 지표 · 마지막 확인 · 새 버전 배지")),
        ]),
        ("클라이언트가 등록되지 않으면", [
            ("p", "admin 비밀번호(아이디)를 잊었으면: 3-1 의 순서대로 서버 PC 에서 복구 코드로 새 비밀번호를 정합니다(점검 결과 · 설정 · 이력은 그대로). data_server 폴더를 지울 필요가 없습니다."),
            ("p", "AI 도우미가 답하지 않으면: [12 AI 연동] 의 [연결 확인] 결과 · 서버 PC 의 인터넷(또는 사내 프록시) · API 키 만료 · 분당 20회 제한을 확인합니다. 폐쇄망에서는 연결 실패가 정상이며 점검 기능에는 영향이 없습니다."),
            ("p", "지표를 바꿨는데 점검에 반영되지 않으면: [7 지표 관리 → 프로필 · 룰셋 구성] 에서 어떤 프로필이 [켬] 인지 확인합니다(켠 프로필들의 규칙 합집합이 서버 점검 기본값). 클라이언트 PC 는 [서버 지표 동기화] 를 해야 새 지표를 받습니다."),
        ]),
    ],
}
MANUAL_CLIENT_OPS_703 = {
    "rows": [
        (_FAQ_H, ("AI 도우미를 쓸 수 없다고 나옴", "① [4 서버 연결] 에 '등록됨' 인지 ② 서버 관리자가 [12 AI 연동 → 클라이언트 허용] 을 켰는지 확인. 점검하는 동안에는 네트워크가 차단되어 쓸 수 없습니다(정상) — 점검이 끝난 뒤 다시 여세요.")),
        (_FAQ_H, ("서버 지표와 다르다는 노란 안내", "[4 서버 연결 → 서버 지표 동기화] 를 누릅니다. 자체검증(198항목)을 통과해야 적용되고 이전 지표는 자동 백업됩니다.")),
    ],
    "after": [
        ("지표 · 소스는 자체 저작물", [
            ("p", "AI 도우미(v7.0)는 서버를 거쳐서만 질의합니다. 보내는 것은 직접 적은 질문뿐이며 점검 결과 · 소스 코드는 보내지 않고, 점검 중에는 차단됩니다. 서버 관리자가 허용하지 않으면 쓸 수 없습니다."),
        ]),
    ],
    "replace": [("· [사용 설명서] · [저장 폴더 열기]", "· [🤖 AI 도우미](v7.0) · [사용 설명서] · [저장 폴더 열기]"),
                ("자체검증(197항목)", "자체검증(198항목)")],
}
GUIDE_OPS_703 = {
    "cell_set": [
        (_FAQ_H, "admin 비밀번호를 잊음", 1, "서버 PC 의 브라우저에서 http://localhost:8443/login → [관리자 계정·비밀번호를 잊었나요?] → [복구 코드 만들기] → data_server\\관리자복구코드.txt 의 코드와 아이디로 새 비밀번호를 정합니다(데이터는 그대로 · 2-4 참조). 다른 admin 계정이 있으면 [9 계정·권한] 에서 초기화해도 됩니다. data_server 폴더를 지울 필요가 없습니다."),
    ],
    "rows": [
        (_FAQ_H, ("AI 도우미가 답하지 않음", "[12 AI 연동] 의 [연결 확인] · 서버 PC 의 인터넷/프록시 · 키 만료를 확인. 폐쇄망이면 실패가 정상이며 켜지 않아도 점검 기능은 모두 동작합니다(2-3 참조).")),
        (("언제", "할 일"), ("배포판을 다시 만들 때", "전체배포판만들기.bat — 2단계에서 사본 파일 정리와 매뉴얼 PDF 확인이 자동으로 돕니다. 멈추면 창의 [오류] 줄과 build\\빌드_오류.txt 를 확인")),
    ],
    "after": [
        ("소스 상태로 바로 쓰려면", [
            ("p", "(v7.0.3) 빌드 2단계에서 프로그램 폴더를 먼저 정리합니다 — 내려받기 · 복사로 생긴 사본(이름-1 · 이름 (1) · - 복사본 · .bak)과, 맨 위 폴더에 둔 제품 외 파일 중 개인정보 검사에 걸리는 것을 backup\\_이전빌드_삭제가능\\사본_자동정리\\ 로 옮깁니다(삭제하지 않으므로 필요하면 되돌릴 수 있음). 이어서 배포판에 들어갈 매뉴얼 PDF 가 3종 모두 있는지 · 차례가 비어 있지 않은지 · 현재 판인지 확인합니다."),
            ("p", "빌드가 멈추면: 창의 [오류] 줄과 build\\빌드로그.txt(자동으로 열림) · build\\빌드_오류.txt 를 봅니다. 품질 게이트 G12(개인정보·비밀)가 가리키는 파일이 제품 파일이면 그 줄을 고치고, 메모 같은 파일이면 프로그램 폴더 밖으로 옮긴 뒤 다시 실행합니다. 매뉴얼에 [경고] 가 나오면 매뉴얼 PDF 를 다시 만들어야 합니다(_docs_update.py --pdf-only)."),
        ]),
    ],
    "replace": [
        ("(서버 배포판 산출물\\ 에도 포함)", "(발표자료 · 정의서 · DOCX 원본은 배포판에 넣지 않습니다)"),
        ("[7 지표 관리 → 최신 지침 온라인 확인] (인터넷 PC)", "[7 지표 관리 → ⟳ 최신 지표 확인·적용](사내 갱신 출처 · rules\\packages) 또는 [최신 지침 온라인 확인](인터넷 PC)"),
    ],
}
SPEC_OPS_703 = {
    "cell_append": [
        (("단계", "내용"), "2 소스 사전 검증", 1, " · (v7.0.3) 맨 먼저 tidy_stray_files(): 제품 파일의 사본(이름-1 · 이름 (1) · - 복사본 · .bak/.old)과 맨 위 폴더의 제품 외 파일 중 self_audit_pii 에 걸리는 것을 backup\\_이전빌드_삭제가능\\사본_자동정리\\ 로 이동(삭제 안 함) → check_manuals(): 매뉴얼 PDF 필수 3종 · 차례(2쪽) · 판 확인(경고)"),
        (("단계", "내용"), "3 품질 게이트", 1, " · (v7.0.3) 실패 안내에 G12 조치 방법 표기"),
    ],
    "rows": [
        (("파일 / 명령", "역할"), ("_docs_update.py --from A --to B [--pdf] / --pdf-only", "정의서 · 매뉴얼 · 발표자료를 제자리에서 다음 판으로 갱신(절 · 표 행 · 칸 · 문단) + 매뉴얼 DOCX → PDF(차례 갱신 · LibreOffice 필요 · 개발 환경) — v7.0.1 · v7.0.3")),
        (("파일 / 명령", "역할"), ("GitHub올리기.bat + sast_test_tool_v버전.bundle", "git 번들을 GitHub 저장소 main 에 올림(커밋 메시지 입력 · 로그 파일 · 강제 푸시 없음) — v7.0.2")),
    ],
}

# ------------------------------------------------------------------ contents (v7.0.4) — 로컬 sLLM (LM Studio) 연결
SPEC_HIST_ROW_704 = ("3.1", V7_DATE, "v7.0.4 반영 — 6-0-5 로컬 sLLM 연결(LM Studio · OpenAI 호환 · 이 PC/사내망 주소만) · 11-3 로컬 sLLM 신뢰 경계 · 부록 D 7.0.4")
VER_HIST_ROW_704 = ("7.0.4", V7_DATE,
                    "AI 도우미에 로컬 sLLM(LM Studio) 연결 추가. ① [12 AI 연동] 맨 위 '로컬 sLLM 연결 — LM Studio' 화면: 사용 켬/끔 · 서버 주소(기본 http://127.0.0.1:1234) · 모델 선택(자동 = 로드된 모델) · API 토큰(선택) · 응답 제한 시간 · 최대 답 길이 · temperature · [모델 목록 불러오기] · [연결 확인] · [기본으로] · LM Studio 모델 표(종류 · 로드 상태 · 컨텍스트 길이 · 양자화) · 준비 순서 안내. "
                    "② server/ai.py: 제공사 local — GET /api/v1/models(없으면 /v1/models) · POST /v1/chat/completions · 주소는 루프백/사설망만(저장·호출 때 모두 확인 · 이름은 확인한 사설 주소로 직접 접속) · 프록시 미사용 · 리다이렉트 거부 · <think> 블록 제거 · 한도(10~180초 · 64~8000토큰). "
                    "③ 봇창 · 클라이언트 AI 도우미의 제공사 목록에 「로컬 sLLM」 표시(클라이언트 대기 시간 200초) · 기본 제공사가 못 쓰게 되면 쓸 수 있는 첫 제공사로.",
                    "단위 43종(주소 18 · 모델 목록 · 토큰 · 리다이렉트 · 시간 초과 · think) · 가짜 LM Studio 서버로 화면 E2E · 게이트 12/12 · selfaudit · 리허설 빌드 · PC 검증")
SPEC_6_0_5 = [
    ("h", "6-0-5. 로컬 sLLM 연결 — LM Studio (v7.0.4 · 메뉴 12 맨 위)"),
    ("p", "외부 AI 제공사를 쓸 수 없는 폐쇄망에서도 AI 도우미를 쓰도록, 서버가 LM Studio 의 로컬 서버(OpenAI 호환 API · 기본 http://127.0.0.1:1234)에 붙는다. LM Studio 는 이 서버 PC 또는 사내망의 다른 PC 에 있을 수 있다(그 PC 에서 Serve on Local Network 사용). 제공사 id 는 local 이며 봇창 · 클라이언트 AI 도우미에는 「로컬 sLLM」 으로 보인다."),
    ("p", "설정(store.settings): ai_local_on · ai_local_url · ai_model_local(비우면 자동) · ai_key_local(선택 · 가림 저장) · ai_local_timeout(10~180초 · 기본 120) · ai_local_max_tokens(64~8000 · 기본 1500) · ai_local_temp(0~2 · 기본 0.3) · ai_local_models(불러온 목록) · ai_local_last(마지막 확인 결과). "
          "경로: POST /ai/local/save · POST /ai/local/models(모델 목록 불러오기) · POST /ai/test(provider=local · 목록 확인 뒤 짧은 질문) · POST /ai/default · POST /ai/clear(토큰 삭제) — 모두 settings 권한(admin) · 이용 이력 기록."),
    ("p", "호출(ai._local_call): ① 모델 목록은 LM Studio 자체 API GET /api/v1/models(종류 llm/embedding · loaded_instances · max_context_length · quantization)를 먼저 보고, 없으면 OpenAI 호환 GET /v1/models 로 대신한다. ② 질의는 POST /v1/chat/completions(model · messages[system + 앞 3턴 + 질문] · max_tokens · temperature · stream=false) → choices[0].message.content. 모델을 고르지 않았으면 로드된 대화용 모델 → 목록의 첫 대화용 모델. 추론 모델의 <think>…</think> 는 답에서 뺀다. 인증을 켠 LM Studio(0.4.0+)에는 Authorization: Bearer 토큰을 보낸다."),
    ("p", "주소 통제(ai.check_local_url): http(s) 만 · 계정/질의/조각/경로 불가(/v1 은 떼어 줌) · 호스트가 루프백 또는 사설망(10/8 · 172.16/12 · 192.168/16 · fc00::/7)일 때만 허용 — 공인 · 링크로컬(169.254/16) · CGNAT(100.64/10) · 미지정 주소는 거부. 이름으로 적으면 풀리는 주소 전부가 사설망이어야 하고, 호출할 때 다시 확인한 사설 주소로 직접 붙는다(확인과 접속 사이에 주소가 바뀌는 것 방지). 시스템 프록시를 쓰지 않고(ProxyHandler({})) 리다이렉트를 따르지 않는다(_NoRedirect)."),
    ("img", (IMG / "v7_ai_local.png", "그림 6-0-10. (v7.0.4) 로컬 sLLM 연결 — LM Studio 설정 · 준비 순서 · 모델 표 (시험용 서버로 찍은 예시 화면)")),
]
SPEC_11_3_704 = [
    ("p", "v7.0.4 로컬 sLLM 의 신뢰 경계: 질문은 서버 PC 에서 관리자가 정한 루프백/사설망 주소의 LM Studio 로만 가며 인터넷으로 나가는 경로가 없다(공인 주소 거부 · 프록시 미사용 · 리다이렉트 거부). 보내는 것은 외부 제공사와 같이 사용자가 직접 적은 질문과 앞 3턴뿐이고 점검 결과 · 소스는 붙이지 않는다. 주소를 정할 수 있는 사람은 admin 뿐이므로 서버가 사내망의 다른 서비스에 요청을 보내게 하는 악용은 admin 권한을 전제로 하며, 요청 경로는 /api/v1/models · /v1/models · /v1/chat/completions 로 고정이고 응답 본문은 답 글자(최대 8,000자)와 오류 요약(200자)만 화면에 나온다. LM Studio 를 사내망에 열 때는 Require Authentication(API 토큰)을 켜는 것을 권장한다."),
]
MANUAL_SERVER_SEC_704 = [
    ("h", "14-1. 로컬 sLLM 연결 — LM Studio (v7.0.4)"),
    ("p", "인터넷이 없는 폐쇄망에서도 AI 도우미를 쓸 수 있습니다. PC 에 설치한 LM Studio 의 로컬 서버에 연결하면 질문이 이 PC(또는 사내망) 안에서만 처리되고 밖으로 나가지 않습니다. 설정은 메뉴 [12 AI 연동] 맨 위의 '로컬 sLLM 연결 — LM Studio' 에서 합니다(admin)."),
    ("p", "① LM Studio 를 열고 쓸 모델을 내려받아 로드합니다. ② LM Studio 왼쪽 Developer 탭에서 Start server 를 켭니다(기본 주소 http://127.0.0.1:1234). ③ 이 화면에서 [로컬 sLLM 사용] 을 체크하고 서버 주소를 확인한 뒤 [저장]. ④ [모델 목록 불러오기] 를 누르면 LM Studio 가 가진 모델이 표와 선택 상자에 나옵니다. 모델을 고르고 [저장] — '자동' 으로 두면 LM Studio 에 로드되어 있는 모델을 씁니다. ⑤ [연결 확인] 을 눌러 '연결 확인 정상' 이 나오면 끝입니다. ⑥ 위쪽 [AI 연동 켜기] 가 켜져 있어야 봇창에서 쓸 수 있습니다."),
    ("p", "LM Studio 가 다른 PC 에 있으면 그 PC 의 LM Studio 에서 Serve on Local Network 를 켜고 사내망 주소(예: http://192.168.0.20:1234)를 적습니다. 주소는 이 PC(127.0.0.1 · localhost)와 사내망(10.x · 172.16~31.x · 192.168.x)만 받고 외부(공인) 주소는 거부합니다. LM Studio 에서 Require Authentication 을 켰다면 API 토큰 칸에 토큰을 넣습니다(선택)."),
    ("p", "응답 제한 시간(10~180초 · 기본 120) · 최대 답 길이(토큰) · 창의성(temperature · 기본 0.3)을 조절할 수 있습니다. 로컬 모델은 PC 성능에 따라 답이 늦을 수 있으니, 시간 초과가 나면 더 작은 모델을 쓰거나 제한 시간을 늘리세요. 외부 제공사와 같이 보내는 것은 직접 적은 질문과 앞 3턴뿐이며 모든 질의는 [10 이용 이력] 에 남습니다(본문은 저장 안 함)."),
    ("img", (IMG / "v7_ai_local.png", "그림 14-3. (v7.0.4) 로컬 sLLM 연결 — LM Studio 설정 · 준비 순서 · 모델 표 (예시 화면)")),
    ("img", (IMG / "v7_ai_local_bot.png", "그림 14-4. (v7.0.4) 봇창에서 「로컬 sLLM」 으로 질문한 모습 (예시 화면)")),
]
MANUAL_SERVER_OPS_704 = {
    "cell_set": [
        (_MENU_H, "12 AI 연동", 1, "로컬 sLLM(LM Studio · 이 PC/사내망 · 인터넷 불필요) 연결 · 클로드 · GPT · 제미나이 · 그록의 API 키 · 모델 등록 · [연결 확인] · 사용 켬/끔 · 클라이언트 허용 · 오른쪽 확장 봇창(기본 꺼짐 · 직접 적은 질문만 전송)"),
        (_SET_H, "AI 연동", 1, "사용 켬/끔 · 기본 제공사 · 클라이언트 허용 · 로컬 sLLM(LM Studio) 주소 · 모델 · 한도 — [12 AI 연동] 화면에서 바꿈(키 · 토큰은 서버에만 보관)"),
    ],
    "after": [
        ("AI 도우미가 답하지 않으면", [
            ("p", "로컬 sLLM 이 답하지 않으면: ① LM Studio 의 Developer 탭에서 서버가 켜져 있는지(Start server) ② 주소 · 포트가 맞는지 ③ 모델이 로드되어 있는지 ④ '초 안에 답하지 않았습니다' 면 제한 시간을 늘리거나 작은 모델로 ⑤ 'HTTP 401' 이면 API 토큰을 확인합니다. [모델 목록 불러오기] 가 되면 서버 연결은 정상입니다."),
        ]),
    ],
}
MANUAL_CLIENT_OPS_704 = {
    "after": [
        ("머리글의 [🤖 AI 도우미]", [
            ("p", "(v7.0.4) 서버 관리자가 로컬 sLLM(LM Studio)을 연결해 두면 제공사 목록에 「로컬 sLLM」 이 나타납니다. 이때 질문은 서버를 거쳐 사내망의 LM Studio 로만 가며 인터넷으로 나가지 않습니다. 로컬 모델은 답이 늦을 수 있어 최대 3분쯤 기다립니다."),
        ]),
    ],
    "rows": [
        (_FAQ_H, ("AI 도우미 답이 아주 늦거나 시간 초과", "로컬 sLLM 은 서버 PC 성능에 따라 느릴 수 있습니다. 질문을 짧게 하거나 서버 관리자에게 더 작은 모델 · 제한 시간 조정을 요청하세요.")),
    ],
}
GUIDE_SEC_704 = [
    ("h", "2-5. (v7.0.4) 로컬 sLLM(LM Studio)을 붙이려면"),
    ("p", "인터넷 없이 AI 도우미를 쓰는 방법입니다. ① 서버 PC(또는 사내망의 다른 PC)에 LM Studio 를 설치하고 모델을 내려받아 로드 ② LM Studio 의 Developer 탭 → Start server(기본 http://127.0.0.1:1234) ③ 서버 화면 [12 AI 연동] 맨 위 '로컬 sLLM 연결 — LM Studio' 에서 [로컬 sLLM 사용] 체크 · 주소 확인 · [저장] → [모델 목록 불러오기] → 모델 선택 → [연결 확인] ④ [AI 연동 켜기]. 다른 PC 의 LM Studio 를 쓰려면 그쪽에서 Serve on Local Network 를 켜고 사내망 주소를 적습니다. 외부(공인) 주소는 받지 않습니다. 자세한 내용은 서버 사용 설명서 14-1."),
]

# 버전별 갱신 내용. spec_sections · manual 항목은 (기준 제목의 앞부분, 끼울 내용, 제목 수준) — 기준 제목 '앞' 에 끼운다.
RELEASES = {
    "7.0.1": {
        "spec_hist": SPEC_HIST_ROW, "ver_hist": VER_HIST_ROW,
        "spec_sections": [("5. 점검 엔진", SPEC_4_9), ("6. 기능 정의", SPEC_5_X), ("6-1.", SPEC_6_0_3), ("11-4.", SPEC_11_3)],
        "spec_heading_edits": [("6-0-1.", "메뉴 11개)", "메뉴 11개 → v7.0 12개: AI 연동 추가)")],
        "api_rows": [("GET /api/v1/ai/status (v7.0)", "-", "allowed · provider · providers[{id,name,model}] (키는 내려가지 않음)", "토큰 · 승인 상태"),
                     ("POST /api/v1/ai/chat (v7.0)", "q · history[…] · provider · user", "ok · answer · provider · model · ms (서버가 제공사에 대신 질의 · 서버 '클라이언트 허용' 시만 · audit)", "토큰 · 승인 상태")],
        "manual_server": [("부록 A.", MANUAL_SERVER_SEC, 1)], "manual_server_after": [("[프로필 · 룰셋 구성] 에서", MANUAL_SERVER_RULES_P)],
        "manual_client": [("8. 도움말", MANUAL_CLIENT_SEC, 2)], "guide": [("3. 클라이언트 설치", GUIDE_SEC, 2)],
        "slide": ("v7.0.1 파이널 — 무엇이 달라졌나",
                  ["엔진 속도 +41% (58,108 → 82,212 줄/초) — 리터럴 str.find 프리필터 · 결과 동일(G3·G4)",
                   "오탐 차단 — 컴파일 타임 상수식 · 파일 수준 상수(static final · 모듈 상수 · const) 판정 · 회귀 코퍼스 3종 추가(G9 10개)",
                   "[⟳ 최신 지표 확인·적용] 강조 패널 — 원클릭 확인 → 내려받기 → 검토 → admin 적용",
                   "AI 연동(메뉴 12) — 클로드 · GPT · 제미나이 · 그록 · 기본 꺼짐 · 키 서버 보관 · 오른쪽 확장 봇창 · 클라이언트 AI 도우미(서버 경유)",
                   "정책 — 질문만 전송 · 점검 데이터 비전송 · 분당 20회 · 모든 질의 이용 이력 기록 · 점검 엔진은 netguard 차단 유지",
                   "전체 소스 최적화 — pyflakes/bandit 0 · 자체 SAST 0건 · 게이트 12/12 · GitHub v7.0.1 번들"]),
    },
    "7.0.2": {
        "spec_hist": SPEC_HIST_ROW_702, "ver_hist": VER_HIST_ROW_702,
        "spec_sections": [("6-1.", SPEC_6_0_4), ("11-4.", SPEC_11_3_702)],
        "spec_heading_edits": [], "api_rows": [],
        "caption_fixes": [("그림 6-0-3. (v7.0) AI", "그림 6-0-7. (v7.0) AI"), ("그림 6-0-3-1. (v7.0)", "그림 6-0-8. (v7.0)")],
        "manual_server": [("4. 대시보드", MANUAL_SERVER_SEC_702, 2)], "manual_server_after": [],
        "manual_client": [], "guide": [("3. 클라이언트 설치", GUIDE_SEC_702, 2)],
        "slide": None,
    },
    "7.0.3": {
        "spec_hist": SPEC_HIST_ROW_703, "ver_hist": VER_HIST_ROW_703,
        "spec_sections": [], "spec_heading_edits": [], "api_rows": [], "spec_ops": SPEC_OPS_703,
        "manual_server": [], "manual_server_after": [], "manual_server_ops": MANUAL_SERVER_OPS_703,
        "manual_client": [], "manual_client_ops": MANUAL_CLIENT_OPS_703,
        "guide": [], "guide_ops": GUIDE_OPS_703,
        "slide": None,
    },
    "7.0.4": {
        "spec_hist": SPEC_HIST_ROW_704, "ver_hist": VER_HIST_ROW_704,
        "spec_sections": [("6-1.", SPEC_6_0_5), ("11-4.", SPEC_11_3_704)], "spec_heading_edits": [], "api_rows": [],
        "manual_server": [("부록 A.", MANUAL_SERVER_SEC_704, 2)], "manual_server_after": [], "manual_server_ops": MANUAL_SERVER_OPS_704,
        "manual_client": [], "manual_client_ops": MANUAL_CLIENT_OPS_704,
        "guide": [("3. 클라이언트 설치", GUIDE_SEC_704, 2)],
        "slide": None,
    },
}


# ------------------------------------------------------------------ 문서 부분 수정(표 행 · 칸 · 문단 뒤 끼우기 · 글자 바꾸기) — v7.0.3
def _find_table(doc, header):
    for t in doc.tables:
        if [c.text.strip() for c in t.rows[0].cells][:len(header)] == list(header):
            return t
    return None


def _find_row(table, first_cell_prefix: str):
    for r in table.rows[1:]:
        if r.cells[0].text.strip().startswith(first_cell_prefix):
            return r
    return None


def _find_header_row(doc, header, first_cell_prefix: str):
    """표머리가 같은 표가 여럿이어도(예: '단계 | 내용') 그 행이 있는 표에서 찾는다."""
    for t in doc.tables:
        if [c.text.strip() for c in t.rows[0].cells][:len(header)] == list(header):
            r = _find_row(t, first_cell_prefix)
            if r is not None:
                return r
    return None


def _set_cell(cell, text: str) -> None:
    """칸의 글자만 바꾼다(첫 런의 글꼴 · 크기는 그대로)."""
    par = cell.paragraphs[0]
    for extra in cell.paragraphs[1:]:
        extra._p.getparent().remove(extra._p)
    if par.runs:
        par.runs[0].text = text
        for r in par.runs[1:]:
            r.text = ""
    else:
        par.add_run(text)


def _apply_ops(doc, ops: dict, style_h=None) -> int:
    """ops = {rows:[(표머리, 값들)], cell_set:[(표머리, 행머리, 열, 글)], cell_append:[(표머리, 행머리, 열, 덧붙일 글)],
              after:[(기준 문단 앞부분, [항목…])], replace:[(옛 글, 새 글)]} — 모두 두 번 실행해도 겹치지 않는다."""
    n = 0
    for header, values in ops.get("rows", []):
        t = _find_table(doc, header)
        if t is None:
            print(f"   [경고] 표 없음: {header}")
        elif _add_table_row(t, values) is not None:
            n += 1
    for header, row_prefix, col, text in ops.get("cell_set", []):
        r = _find_header_row(doc, header, row_prefix)
        if r is None:
            print(f"   [경고] 표 행 없음: {row_prefix}")
        elif r.cells[col].text.strip() != text:
            _set_cell(r.cells[col], text)
            n += 1
    for header, row_prefix, col, text in ops.get("cell_append", []):
        r = _find_header_row(doc, header, row_prefix)
        if r is None:
            print(f"   [경고] 표 행 없음: {row_prefix}")
        elif text not in r.cells[col].text:
            _set_cell(r.cells[col], r.cells[col].text.strip() + text)
            n += 1
    whole = "\n".join(p_.text for p_ in doc.paragraphs)
    for anchor_text, items in ops.get("after", []):
        first = next((v if k != "img" else v[1] for k, v in items), "")
        if first[:24] and first[:24] in whole:
            continue
        p_ = _find_par(doc, anchor_text, heading_only=False)
        if p_ is None:
            print(f"   [경고] 기준 문단 없음: {anchor_text}")
            continue
        _insert_after(doc, p_, items, style_h)
        n += 1
    if ops.get("replace"):
        whole = "\n".join(p_.text for p_ in doc.paragraphs) + "\n" + "\n".join(c.text for t in doc.tables for r in t.rows for c in r.cells)
        pairs = [(old, new) for old, new in ops["replace"] if not (old in new and new in whole)]      # 새 글이 옛 글을 품고 있으면 두 번 바꾸지 않는다
        n += _replace_everywhere(doc, pairs) if pairs else 0
    return n


def _set_update_fields(doc) -> None:
    """Word 로 열 때 차례(목차) · 쪽 번호 필드를 새로 고치게 한다 — 절을 끼워 넣은 뒤 차례가 옛 상태로 남지 않게."""
    from docx.oxml import OxmlElement
    st = doc.settings.element
    if st.find(_W + "updateFields") is None:
        el = OxmlElement("w:updateFields")
        el.set(_W + "val", "true")
        st.append(el)


def to_pdf(files, outdir=None) -> int:
    """DOCX → PDF. LibreOffice 를 화면 없이 띄워 '차례(목차)를 갱신한 뒤' 내보낸다(그냥 변환하면 차례 쪽이 비어 나온다 — v7.0.2 까지의 결함).
    개발 환경 전용(LibreOffice + python uno 필요). 없으면 안내만 하고 1 을 돌려준다."""
    import subprocess
    import time
    import uuid
    try:
        import uno
        from com.sun.star.beans import PropertyValue
        from com.sun.star.connection import NoConnectException
        from com.sun.star.lang import DisposedException
    except ImportError:
        print("   [안내] LibreOffice(python uno)가 없어 PDF 로 바꾸지 못했습니다 — Word 에서 차례를 갱신(F9)한 뒤 PDF 로 저장하세요.")
        return 1

    def pv(name, value):
        v = PropertyValue()
        v.Name, v.Value = name, value
        return v

    pipe = "sc" + uuid.uuid4().hex[:10]
    proc = subprocess.Popen(["soffice", "--headless", "--invisible", "--norestore", "--nologo", f"--accept=pipe,name={pipe};urp;"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        local = uno.getComponentContext()
        resolver = local.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver", local)
        ctx = None
        for _ in range(80):
            try:
                ctx = resolver.resolve(f"uno:pipe,name={pipe};urp;StarOffice.ComponentContext")
                break
            except NoConnectException:                            # 아직 뜨는 중
                time.sleep(0.5)
        if ctx is None:
            print("   [오류] LibreOffice 에 연결하지 못했습니다.")
            return 1
        desktop = ctx.ServiceManager.createInstanceWithContext("com.sun.star.frame.Desktop", ctx)
        for f in files:
            f = Path(f).resolve()
            out = (Path(outdir).resolve() if outdir else f.parent) / (f.stem + ".pdf")
            doc = desktop.loadComponentFromURL(uno.systemPathToFileUrl(str(f)), "_blank", 0, (pv("Hidden", True),))
            idx = doc.getDocumentIndexes()
            n_idx = idx.getCount()
            for _ in range(2):                                    # 차례 길이에 따라 쪽이 밀릴 수 있어 두 번
                for i in range(n_idx):
                    idx.getByIndex(i).update()
            doc.storeToURL(uno.systemPathToFileUrl(str(out)), (pv("FilterName", "writer_pdf_Export"),))
            doc.close(True)
            print(f"  PDF 변환: {out.name} (차례 {n_idx}개 갱신)")
        try:
            desktop.terminate()
        except DisposedException:                                 # 종료하면서 연결이 끊기는 것은 정상
            print("  (LibreOffice 종료)")
    finally:
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
    return 0


# ------------------------------------------------------------------ main
def _save(doc_or_prs, dst: Path) -> None:
    """임시 파일에 쓴 뒤 바꿔 넣는다 — 원본과 같은 이름으로 갱신해도 안전."""
    tmp = dst.with_name(dst.stem + ".tmp" + dst.suffix)
    doc_or_prs.save(str(tmp))
    tmp.replace(dst)


def _already(doc, items) -> bool:
    """끼우려는 절의 제목(제목이 없으면 첫 문단의 앞부분)이 문서에 이미 있으면 True — 같은 판으로 두 번 실행해도 겹치지 않게."""
    for kind, val in items:
        if kind == "h":
            return _find_par(doc, val) is not None
    first = next((v for k, v in items if k == "p"), "")
    return bool(first) and any(first[:30] in p_.text for p_ in doc.paragraphs)


def _before(doc, heading_prefix: str):
    """제목 문단 바로 앞 문단 — 그 뒤에 끼우면 제목 '앞' 에 들어간다.
    앞 요소가 표 · 그림 틀처럼 문단이 아니면(v7.0.1 에서는 제목 자신을 돌려줘 새 절이 제목 '뒤' 로 들어갔다)
    가까운 본문 문단의 서식을 본뜬 빈 문단을 제목 앞에 하나 만들어 기준으로 쓴다."""
    from docx.text.paragraph import Paragraph
    p = _find_par(doc, heading_prefix)
    if p is None:
        return None
    prev = p._p.getprevious()
    if prev is not None and prev.tag.endswith("}p"):
        return Paragraph(prev, p._parent)
    blank = __import__("docx.oxml", fromlist=["OxmlElement"]).OxmlElement("w:p")
    ppr = _body_ppr(prev) if prev is not None else None
    if ppr is not None:
        blank.append(ppr)
    p._p.addprevious(blank)
    return Paragraph(blank, p._parent)


def _block_len(items) -> int:
    """_insert_after 가 만드는 본문 요소 수(제목 1 · 문단 1 · 그림은 그림+캡션 2)."""
    n = 0
    for kind, val in items:
        n += 2 if (kind == "img" and Path(val[0]).is_file()) else (0 if kind == "img" else 1)
    return n


def _repair_order(doc, sections) -> int:
    """이전 판에서 기준 제목 '뒤' 로 잘못 들어간 절을 기준 제목 '앞' 으로 옮긴다(이미 바르면 그대로)."""
    moved = 0
    for sec in sections:
        prefix, items = sec[0], sec[1]
        title = next((v for k, v in items if k == "h"), None)
        if title is None:
            continue
        hp, ap = _find_par(doc, title), _find_par(doc, prefix)
        if hp is None or ap is None or hp._p.getprevious() is not ap._p:
            continue
        block, el = [], hp._p
        for _ in range(_block_len(items)):
            if el is None:
                break
            block.append(el)
            el = el.getnext()
        for b in block:
            ap._p.addprevious(b)
        _restyle(doc, block, items, None)
        moved += 1
    return moved


def _heading_style_id(doc, level: int) -> Optional[str]:
    """그 수준 제목의 스타일 id — 문서에서 실제로 쓰는 것을 우선(Word 가 저장한 문서는 id 가 '1' · '2' 처럼 다르다)."""
    for p_ in doc.paragraphs:
        if p_.style is not None and p_.style.name == f"Heading {level}":
            return p_.style.style_id
    for st in doc.styles.element.iter(_W + "style"):
        if st.get(_W + "styleId") == f"Heading{level}":
            return f"Heading{level}"
    return None


def _normalize_inserted(doc, sections, default_level: int = 2) -> int:
    """끼워 넣은 절의 서식을 문서의 원래 절과 같게 맞춘다 — 제목은 같은 수준 원래 제목의 문단 서식(쪽 나눔 · 간격)을,
    본문은 가까운 본문 문단 서식을 따른다. v7.0.1 에서 목록 문단을 본떠 제목·본문에 번호(목록)가 붙던 것을 바로잡는다."""
    from docx.oxml import OxmlElement
    titles = set()
    for sec in sections:
        titles |= {v for k, v in sec[1] if k == "h"}
    ref = {}                                                      # 수준 → 원래 제목의 pPr
    for p_ in doc.paragraphs:
        if p_.style is None or not p_.style.name.startswith("Heading ") or p_.text.strip() in titles:
            continue
        lv = p_.style.name[-1]
        ppr = p_._p.find(_W + "pPr")
        if lv.isdigit() and int(lv) not in ref and ppr is not None and ppr.find(_W + "numPr") is None:
            ref[int(lv)] = ppr
    img_ref = cap_ref = None
    for el in doc.element.body.iter(_W + "p"):
        ppr = el.find(_W + "pPr")
        if ppr is None or ppr.find(_W + "pStyle") is not None or ppr.find(_W + "jc") is None:
            continue
        text = "".join(t.text or "" for t in el.iter(_W + "t")).strip()
        if img_ref is None and el.find(".//" + _W + "drawing") is not None:
            img_ref = ppr
        elif cap_ref is None and text.startswith("그림 ") and el.find(".//" + _W + "drawing") is None:
            cap_ref = ppr
    n = 0
    for sec in sections:
        items = sec[1]
        level = sec[2] if len(sec) > 2 else default_level
        title = next((v for k, v in items if k == "h"), None)
        hp = _find_par(doc, title) if title else None
        if hp is None:
            continue
        sid = _heading_style_id(doc, level) or _heading_style_id(doc, 1)
        old = hp._p.find(_W + "pPr")
        if old is not None:
            hp._p.remove(old)
        if level in ref:
            new = copy.deepcopy(ref[level])
        else:                                                     # 그 수준 제목이 문서에 없으면 작은 제목 간격만
            new = OxmlElement("w:pPr")
            sp = OxmlElement("w:spacing")
            sp.set(_W + "before", "280")
            sp.set(_W + "after", "140")
            new.append(sp)
        st = new.find(_W + "pStyle")
        if st is None:
            st = OxmlElement("w:pStyle")
            new.insert(0, st)
        if sid:
            st.set(_W + "val", sid)
        if level > 1:                                             # 작은 제목은 쪽을 나누지 않는다
            for br in new.findall(_W + "pageBreakBefore"):
                new.remove(br)
        hp._p.insert(0, new)
        body = _body_ppr(hp._p.getprevious()) if hp._p.getprevious() is not None else None
        el = hp._p.getnext()
        for kind, val in items[1:] if items and items[0][0] == "h" else items:
            kinds = ["p"] if kind == "p" else (["img", "cap"] if (kind == "img" and Path(val[0]).is_file()) else [])
            for k in kinds:
                if el is None or not el.tag.endswith("}p"):
                    break
                want = body if k == "p" else (img_ref if k == "img" else (cap_ref if cap_ref is not None else body))
                cur = el.find(_W + "pPr")
                if cur is not None:
                    el.remove(cur)
                if want is not None:
                    el.insert(0, copy.deepcopy(want))
                el = el.getnext()
        n += 1
    return n


def _earlier(v_to: str, key: str) -> list:
    """v_to 보다 앞선 판들의 절 목록 — 순서 바로잡기에 쓴다."""
    def tup(v):
        return tuple(int(x) for x in v.split("."))
    out = []
    for ver, rel in RELEASES.items():
        if tup(ver) < tup(v_to):
            out += rel.get(key, [])
    return out


def _ver_pairs(v_from: str, v_to: str):
    mf, mt = ".".join(v_from.split(".")[:2]), ".".join(v_to.split(".")[:2])
    pairs = [(f"v{v_from}", f"v{v_to}"), (f"Version {v_from}", f"Version {v_to}"), (f"(Ver. {v_from})", f"(Ver. {v_to})"), (v_from, v_to)]
    if mf != mt:
        pairs.append((f"v{mf}", f"v{mt}"))
    return pairs


def update_spec(src: Path, dst: Path, v_from: str, v_to: str, rel: dict) -> None:
    from docx import Document
    d = Document(str(src))
    n = _replace_everywhere(d, _ver_pairs(v_from, v_to)[:3], body_limit=22)      # 표지 · 머리글 · 바닥글만(본문 표의 이전 버전 이력은 그대로)
    for prefix, old, new in rel.get("spec_heading_edits", []):
        ph = _find_par(d, prefix)
        if ph is not None:
            n += _replace_in_par(ph, old, new)
    for p_ in d.paragraphs:                                                      # 겹치던 그림 번호 바로잡기
        for a_, b_ in rel.get("caption_fixes", []):
            n += _replace_in_par(p_, a_, b_)
    fixed = _repair_order(d, _earlier(v_to, "spec_sections"))
    h2 = _style(d, "Heading 2")
    for t in d.tables:
        hdr = [c.text.strip() for c in t.rows[0].cells]
        if hdr[:3] == ["버전", "일자", "내용"] and rel.get("spec_hist"):
            _add_table_row(t, rel["spec_hist"])
        elif hdr[:4] == ["버전", "일자", "핵심 변경", "검증 수치"] and rel.get("ver_hist"):
            _add_table_row(t, rel["ver_hist"])
        elif hdr[:1] == ["요청"] and any("ping" in r.cells[0].text for r in t.rows):
            for row in rel.get("api_rows", []):
                _add_table_row(t, row)
    for prefix, items in rel.get("spec_sections", []):
        if _already(d, items):
            print(f"   (이미 있음 · 건너뜀) {items[0][1][:30]}")
            continue
        anchor = _before(d, prefix)
        if anchor is None:
            print(f"   [경고] 정의서 기준 제목 없음: {prefix}")
            continue
        _insert_after(d, anchor, items, h2)
    n += _apply_ops(d, rel.get("spec_ops", {}), h2)
    _normalize_inserted(d, _earlier(v_to, "spec_sections") + rel.get("spec_sections", []))
    _fix_plain_rows(d)
    _set_update_fields(d)
    _save(d, dst)
    print(f"  정의서 갱신: {dst.name} (문자열 {n}곳 · 절 {len(rel.get('spec_sections', []))}개 · 순서 바로잡음 {fixed}개)")


def _bump_manual(src: Path, dst: Path, v_from: str, v_to: str, sections, extra_after=None, earlier=(), ops=None) -> None:
    from docx import Document
    d = Document(str(src))
    keep = "(v\u2063"                                                           # '(v7.0.2)' 처럼 기능이 들어온 판을 적은 표시는 그대로 둔다
    _replace_everywhere(d, [(f"(v{v_from}", keep)])
    n = _replace_everywhere(d, _ver_pairs(v_from, v_to))                         # 매뉴얼은 전부(설치 파일 이름 포함)
    _replace_everywhere(d, [(keep, f"(v{v_from}")])
    fixed = _repair_order(d, earlier)
    h1 = _style(d, "Heading 1")
    h2 = _style(d, "Heading 2") or h1
    for prefix, items, level in sections:
        if _already(d, items):
            print(f"   (이미 있음 · 건너뜀) {items[0][1][:30]}")
            continue
        anchor = _before(d, prefix)
        if anchor is None:
            print(f"   [경고] 기준 제목 없음: {prefix}")
            continue
        _insert_after(d, anchor, items, h1 if level == 1 else h2)
    for anchor_text, item in (extra_after or []):
        p = _find_par(d, anchor_text, heading_only=False)
        if p is not None:
            _insert_after(d, p, [item], h2)
    m = _apply_ops(d, ops or {}, h2)
    _normalize_inserted(d, list(earlier) + list(sections))
    _fix_plain_rows(d)
    _save(d, dst)
    print(f"  매뉴얼 갱신: {dst.name} (문자열 {n}곳 · 절 {len(sections)}개 · 순서 바로잡음 {fixed}개 · 부분 수정 {m}곳)")


def update_pptx(src: Path, dst: Path, v_from: str, v_to: str, slide) -> None:
    from pptx import Presentation
    from pptx.util import Pt, Emu
    prs = Presentation(str(src))
    n = 0
    pairs = _ver_pairs(v_from, v_to)
    for s in prs.slides:
        if any(sh.has_text_frame and "무엇이 달라졌나" in sh.text_frame.text for sh in s.shapes):
            continue                                        # 특정 버전의 변경 요약 슬라이드 — 그 버전 표기를 그대로 둔다
        for sh in s.shapes:
            if sh.has_text_frame:
                for p in sh.text_frame.paragraphs:
                    for r in p.runs:
                        for a, b in pairs:
                            if a in r.text:
                                r.text = r.text.replace(a, b)
                                n += 1
                                break
    if slide:
        title, lines = slide
        layout = prs.slide_layouts[6] if len(prs.slide_layouts) > 6 else prs.slide_layouts[-1]
        s = prs.slides.add_slide(layout)
        W, H = prs.slide_width, prs.slide_height
        tb = s.shapes.add_textbox(Emu(int(W * 0.06)), Emu(int(H * 0.08)), Emu(int(W * 0.88)), Emu(int(H * 0.14)))
        tb.text_frame.text = title
        tb.text_frame.paragraphs[0].runs[0].font.size = Pt(30)
        tb.text_frame.paragraphs[0].runs[0].font.bold = True
        body = s.shapes.add_textbox(Emu(int(W * 0.06)), Emu(int(H * 0.25)), Emu(int(W * 0.88)), Emu(int(H * 0.65)))
        bf = body.text_frame
        bf.word_wrap = True
        for i, ln in enumerate(lines):
            p = bf.paragraphs[0] if i == 0 else bf.add_paragraph()
            p.text = "•  " + ln
            p.runs[0].font.size = Pt(16)
            p.space_after = Pt(10)
    _save(prs, dst)
    print(f"  발표자료 갱신: {dst.name} (문자열 {n}곳{' · 슬라이드 +1' if slide else ''})")


def _retire(src: Path, dst: Path) -> None:
    """이름이 바뀐 경우에만 옛 파일을 지운다(같은 이름이면 방금 갱신한 파일이므로 그대로)."""
    if src.resolve() != dst.resolve() and src.is_file():
        src.unlink()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="v_from", required=True)
    ap.add_argument("--to", dest="v_to", required=True)
    ap.add_argument("--pdf", action="store_true", help="갱신한 뒤 매뉴얼 DOCX 를 PDF 로 바꾼다(차례 갱신 · LibreOffice 필요)")
    ap.add_argument("--pdf-only", action="store_true", help="문서는 건드리지 않고 매뉴얼 PDF 만 다시 만든다")
    a = ap.parse_args()
    if a.pdf_only:
        return to_pdf(sorted((ROOT / "매뉴얼").glob("*.docx")))
    rel = RELEASES.get(a.v_to)
    if rel is None:
        print(f"[오류] RELEASES 에 {a.v_to} 내용이 없습니다 — _docs_update.py 에 먼저 추가하세요.")
        return 2
    mm_from, mm_to = ".".join(a.v_from.split(".")[:2]), ".".join(a.v_to.split(".")[:2])
    out_dir, man, pitch = ROOT / "산출물", ROOT / "매뉴얼", ROOT / "발표자료"
    src, dst = out_dir / f"프로그램정의서_v{a.v_from}.docx", out_dir / f"프로그램정의서_v{a.v_to}.docx"
    if src.is_file():
        update_spec(src, dst, a.v_from, a.v_to, rel)
        _retire(src, dst)
    else:
        print(f"   [경고] 원본 없음: {src.name}")
    for stem, key, after in (("쉬운_사용설명서_서버", "manual_server", rel.get("manual_server_after", [])),
                             ("쉬운_사용설명서_클라이언트", "manual_client", []),
                             ("설치_구동_가이드", "guide", [])):
        sections = rel.get(key, [])
        src, dst = man / f"{stem}_v{mm_from}.docx", man / f"{stem}_v{mm_to}.docx"
        if src.is_file():
            _bump_manual(src, dst, a.v_from, a.v_to, sections, after, _earlier(a.v_to, key), rel.get(key + "_ops"))
            _retire(src, dst)
        else:
            print(f"   [경고] 원본 없음: {src.name}")
    if mm_from != mm_to:                                    # 매뉴얼 이름의 버전이 바뀐 경우에만 옛 PDF 를 치운다(새 PDF 는 다시 변환)
        for old in man.glob(f"*_v{mm_from}.pdf"):
            old.unlink()
    for pp in list(pitch.glob(f"*_v{a.v_from}.pptx")):
        new = pitch / pp.name.replace(f"_v{a.v_from}", f"_v{a.v_to}")
        update_pptx(pp, new, a.v_from, a.v_to, rel.get("slide") if "해커톤" in pp.name else None)
        _retire(pp, new)
    for md in list(pitch.glob(f"*_v{a.v_from}.md")) + list(pitch.glob(f"*_v{a.v_from}.docx")):
        new = pitch / md.name.replace(f"_v{a.v_from}", f"_v{a.v_to}")
        if md.suffix == ".md":
            new.write_text(md.read_text(encoding="utf-8").replace(a.v_from, a.v_to), encoding="utf-8")
        else:
            from docx import Document
            d = Document(str(md))
            _replace_everywhere(d, [(a.v_from, a.v_to)])
            _save(d, new)
        _retire(md, new)
    if a.pdf:
        return to_pdf(sorted(man.glob("*.docx")))
    print("완료 — 매뉴얼 PDF 는 --pdf 로 다시 만드세요(차례 갱신 포함).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
