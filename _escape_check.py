# -*- coding: utf-8 -*-
"""잘못된 이스케이프(백슬래시 + 문자) 검사 — 파이썬 버전에 관계없이(f-string 포함) 같은 결과. 빌드 2단계와 개발 PC 검사에서 쓴다."""
import re
import sys
import tokenize
from pathlib import Path

VALID = set("\\'\"abfnrtv01234567xNuU\n")


def check_file(path: Path):
    out = []
    try:
        toks = list(tokenize.generate_tokens(open(path, encoding="utf-8").readline))
    except Exception as exc:                        # noqa: BLE001
        return [(path, 0, f"tokenize 실패: {exc}")]
    raw_f = False                                   # 3.12+ : f-string 은 FSTRING_START(접두어) / MIDDLE / END 로 나뉜다
    for t in toks:
        if hasattr(tokenize, "FSTRING_START") and t.type == tokenize.FSTRING_START:
            raw_f = "r" in t.string.lower().split("'")[0].split('"')[0]
            continue
        if hasattr(tokenize, "FSTRING_END") and t.type == tokenize.FSTRING_END:
            raw_f = False
            continue
        if t.type == tokenize.STRING or (hasattr(tokenize, "FSTRING_MIDDLE") and t.type == tokenize.FSTRING_MIDDLE):
            s = t.string
            m = re.match(r"^([A-Za-z]*)", s)
            prefix = (m.group(1) if m else "").lower()
            if "r" in prefix or (t.type != tokenize.STRING and raw_f):
                continue
            body = s[len(prefix):] if t.type == tokenize.STRING else s
            i = 0
            while i < len(body):
                if body[i] == "\\":
                    nxt = body[i + 1] if i + 1 < len(body) else ""
                    if nxt not in VALID and not (t.type != tokenize.STRING and nxt == "{"):
                        line = t.start[0] + body[:i].count("\n")
                        out.append((path, line, f"잘못된 이스케이프 '\\{nxt}' (\\\\ 로 쓰거나 r'' 사용)"))
                    i += 2
                    continue
                i += 1
    return out


def main(argv):
    roots = argv or ["app", "server", "client", "installer", "."]
    bad = []
    for r in roots:
        p = Path(r)
        files = [p] if p.is_file() else (sorted(p.glob("*.py")) if r == "." else sorted(p.rglob("*.py")))
        for f in files:
            if any(x in f.parts for x in ("backup", "build", "dist", ".venv", "__pycache__")):
                continue
            bad += check_file(f)
    for f, ln, msg in bad:
        print(f"{f}:{ln}: {msg}")
    print("이스케이프 검사 통과" if not bad else f"[실패] {len(bad)}건")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
