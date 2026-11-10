# -*- coding: utf-8 -*-
# sast-scan: ignore-file (규칙 템플릿의 취약 코드 예시를 문자열 데이터로 담은 지식베이스 - 실행되지 않음)
"""보안약점 지식베이스 (지침 문서 → 표준지표 갱신의 기준).

지침 문서(PDF·한글·워드 등)에는 "무엇을 점검해야 하는가"(보안약점 이름·분류)가 적혀 있지 정규식이
적혀 있지는 않다. 그래서 갱신 알고리즘은 두 단계로 나뉜다.

  1) 문서에서 **어떤 보안약점이 어떤 버전·날짜의 지침에 실려 있는가**를 인식한다 (이 파일의 이름·별칭으로 매칭)
  2) 인식된 약점마다 이 지식베이스가 가진 **검증된 탐지 규칙 템플릿**을 표준지표에 병합한다
     (이미 규칙이 있으면 지침 참조만 갱신, 없으면 템플릿 규칙을 추가, 정적 분석으로 잡을 수 없는 항목은 수동 점검 목록에)

기준 목록
  - 행정안전부·KISA 「소프트웨어 개발보안 가이드」 2021 개정판의 49개 보안약점 (7개 유형)
  - OWASP Top 10:2025 의 10개 범주
  - CWE 번호 (문서에 CWE-### 로만 적힌 경우도 매칭)

템플릿 규칙은 모두 bad(검출되어야 함)·good(검출되면 안 됨) 예시를 갖고 있어 병합 전 자체검증을 통과해야만 적용된다.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Weakness:
    no: int                      # KISA 가이드 일련번호 (OWASP 전용 항목은 100번대)
    name: str
    category: str                # C1~C9
    cwe: str = ""
    owasp: str = ""
    aliases: List[str] = field(default_factory=list)
    covered_by: List[str] = field(default_factory=list)      # 이미 있는 표준지표 규칙 id
    templates: List[Dict] = field(default_factory=list)      # 없을 때 추가할 규칙(들)
    manual: str = ""             # 정적 분석으로 잡을 수 없는 이유 (수동 점검 항목)


def _t(rid, name, sev, langs, pattern, bad, good, desc, fix, conf="검토", **extra) -> Dict:
    d = {"id": rid, "name": name, "severity": sev, "languages": langs, "pattern": pattern,
         "bad": bad, "good": good, "description": desc, "remediation": fix, "confidence": conf}
    d.update(extra)
    return d


A = {  # OWASP Top 10:2025
    "A01": "A01:2025 Broken Access Control", "A02": "A02:2025 Security Misconfiguration",
    "A03": "A03:2025 Software Supply Chain Failures", "A04": "A04:2025 Cryptographic Failures",
    "A05": "A05:2025 Injection", "A06": "A06:2025 Insecure Design",
    "A07": "A07:2025 Authentication Failures", "A08": "A08:2025 Software or Data Integrity Failures",
    "A09": "A09:2025 Security Logging and Alerting Failures",
    "A10": "A10:2025 Mishandling of Exceptional Conditions",
}

WEAKNESSES: List[Weakness] = [
    # ---------------------------------------------------------------- C1 입력데이터 검증 및 표현 (17)
    Weakness(1, "SQL 삽입", "C1", "CWE-89", A["A05"], ["SQL Injection", "SQL인젝션", "SQL 인젝션"],
             ["KR-C1-001", "KR-C1-002", "KR-C1-003", "KR-C1-004"]),
    Weakness(2, "코드 삽입", "C1", "CWE-94", A["A05"], ["Code Injection", "코드 인젝션"],
             ["KR-C5-001", "KR-C5-005"]),
    Weakness(3, "경로 조작 및 자원 삽입", "C1", "CWE-22", A["A01"],
             ["경로 조작", "자원 삽입", "Path Traversal", "디렉터리 순회", "디렉토리 트래버설"],
             ["KR-C1-030", "KR-C1-031", "KR-C1-032"]),
    Weakness(4, "크로스사이트 스크립트", "C1", "CWE-79", A["A05"],
             ["크로스 사이트 스크립트", "크로스사이트 스크립팅", "XSS", "Cross-Site Scripting"],
             ["KR-C1-010", "KR-C1-011", "KR-C1-012"]),
    Weakness(5, "운영체제 명령어 삽입", "C1", "CWE-78", A["A05"],
             ["OS 명령어 삽입", "운영체제 명령 삽입", "Command Injection", "명령어 삽입"],
             ["KR-C1-020", "KR-C1-021", "KR-C1-022"]),
    Weakness(6, "위험한 형식 파일 업로드", "C1", "CWE-434", A["A01"],
             ["파일 업로드", "Unrestricted Upload", "위험한 파일 업로드"], [],
             [_t("KR-C1-070", "위험한 형식 파일 업로드 - 확장자 검증 없는 저장", "높음", ["java", "jsp"],
                 r"\.transferTo\s*\(|\bMultipartRequest\s*\(|FileUtils\.copyInputStreamToFile\s*\(",
                 'file.transferTo(new File(uploadDir, file.getOriginalFilename()));',
                 'if (ALLOWED.contains(ext)) { file.transferTo(new File(uploadDir, safeName)); }',
                 "업로드 파일을 확장자·크기 검증 없이 그대로 저장하면 웹셸(JSP 등)이 업로드될 수 있습니다.",
                 "허용 확장자 목록(allowlist)·크기 검증 후 실행 권한 없는 별도 경로에 난수 파일명으로 저장하십시오.",
                 not_pattern=r"(?i)(allow|whitelist|ALLOWED|permitted|isAllowed|extension.*(check|valid))",
                 requires_in_file=r"(?i)(getOriginalFilename|MultipartFile|MultipartRequest)"),
              _t("KR-C1-071", "위험한 형식 파일 업로드 - Python 업로드 파일 저장", "높음", ["python"],
                 r"request\.files\s*\[[^\]]+\]\s*\.save\s*\(|\.save\s*\(\s*os\.path\.join\([^)]*\.filename",
                 "request.files['f'].save(os.path.join(UPLOAD_DIR, f.filename))",
                 "if allowed_file(f.filename): f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))",
                 "업로드 파일을 검증 없이 원래 이름으로 저장하면 실행 파일·스크립트가 서버에 놓일 수 있습니다.",
                 "허용 확장자 검사와 secure_filename 을 적용하고 웹 루트 밖에 저장하십시오.",
                 not_pattern=r"(?i)(allowed_file|secure_filename|allow)")]),
    Weakness(7, "신뢰되지 않는 URL 주소로 자동접속 연결", "C1", "CWE-601", A["A01"],
             ["오픈 리다이렉트", "Open Redirect", "URL 재지정", "신뢰되지 않은 URL 주소로 자동접속 연결"],
             ["KR-C1-042"]),
    Weakness(8, "부적절한 XML 외부 개체 참조", "C1", "CWE-611", A["A02"],
             ["XML 외부 개체", "XXE", "XML External Entity", "XML 외부개체 참조"], ["KR-C1-050"]),
    Weakness(9, "XML 삽입", "C1", "CWE-91", A["A05"], ["XML Injection", "XPath 삽입", "XQuery 삽입"],
             ["KR-C1-051"],
             [_t("KR-C1-072", "XML 삽입 - 문자열 결합으로 XML 생성", "중간", ["java", "jsp", "python", "javascript", "typescript"],
                 r"""["']<[A-Za-z][A-Za-z0-9_:-]*>["']\s*\+\s*[A-Za-z_][A-Za-z0-9_.()]*\s*\+\s*["']</""",
                 'String xml = "<user>" + name + "</user>";',
                 'Element e = doc.createElement("user"); e.setTextContent(name);',
                 "외부 입력을 문자열 결합으로 XML 에 넣으면 태그·개체를 삽입해 문서 구조를 바꿀 수 있습니다.",
                 "DOM/JAXB 등 XML API 로 생성하거나 입력값을 XML 이스케이프 처리하십시오.")]),
    Weakness(10, "LDAP 삽입", "C1", "CWE-90", A["A05"], ["LDAP Injection", "LDAP 인젝션"], ["KR-C1-051"]),
    Weakness(11, "크로스사이트 요청 위조", "C1", "CWE-352", A["A01"],
             ["CSRF", "Cross-Site Request Forgery", "크로스 사이트 요청 위조"], ["KR-C1-040"]),
    Weakness(12, "서버사이드 요청 위조", "C1", "CWE-918", A["A01"],
             ["SSRF", "Server-Side Request Forgery", "서버 사이드 요청 위조"], ["KR-C1-041", "KR-C1-046"]),
    Weakness(13, "HTTP 응답분할", "C1", "CWE-113", A["A05"],
             ["HTTP 응답 분할", "Response Splitting", "헤더 삽입"], ["KR-C1-043"]),
    Weakness(14, "정수형 오버플로우", "C1", "CWE-190", A["A06"], ["Integer Overflow", "정수 오버플로우"], ["KR-C1-060"]),
    Weakness(15, "보안기능 결정에 사용되는 부적절한 입력값", "C1", "CWE-807", A["A01"],
             ["부적절한 입력값", "보안결정에 사용되는 입력값", "Untrusted Inputs in a Security Decision"], [],
             [_t("KR-C1-073", "보안기능 결정에 사용되는 외부 입력값 (권한·역할 파라미터)", "높음",
                 ["java", "jsp", "python", "javascript", "typescript"],
                 r"""(?i)(getParameter|request\.args\.get|request\.form\.get|req\.(query|body|params))\s*[\[(]\s*["'][^"']*(role|admin|auth|grade|level|priv|isadmin)[^"']*["']""",
                 'String role = request.getParameter("role"); if ("admin".equals(role)) { grantAll(); }',
                 'String role = userService.findRole(session.getUserId());',
                 "권한·역할 같은 보안 결정값을 요청 파라미터에서 그대로 읽으면 사용자가 값을 바꿔 권한을 얻을 수 있습니다.",
                 "보안 결정값은 세션·DB 등 서버 측 신뢰 저장소에서 가져오십시오.")]),
    Weakness(16, "메모리 버퍼 오버플로우", "C1", "CWE-119", A["A06"], ["버퍼 오버플로우", "Buffer Overflow"], [],
             manual="C/C++ 메모리 조작 취약점으로 이 도구의 점검 대상 언어(Java·JSP·Python·JS·설정)에서는 해당 없음. C/C++ 소스는 별도 도구로 점검"),
    Weakness(17, "포맷 스트링 삽입", "C1", "CWE-134", A["A05"], ["Format String", "포맷스트링 삽입"], [],
             [_t("KR-C1-074", "포맷 스트링 삽입 - 외부 입력을 포맷 문자열로 사용", "중간",
                 ["java", "jsp", "python"],
                 r"""(?i)(String\.format|\.printf)\s*\(\s*(request\.getParameter\([^)]*\)|[A-Za-z_]*(input|param|userMsg|fmt)[A-Za-z_]*)\s*[,)]""",
                 'System.out.printf(request.getParameter("msg"));',
                 'System.out.printf("%s", request.getParameter("msg"));',
                 "외부 입력을 포맷 문자열 자리에 넣으면 %n·%x 등으로 메모리 내용 노출이나 예외를 유발할 수 있습니다.",
                 "포맷 문자열은 상수로 두고 외부 입력은 인자로만 전달하십시오.")]),
    # ---------------------------------------------------------------- C2 보안기능 (16)
    Weakness(18, "적절한 인증 없는 중요기능 허용", "C2", "CWE-306", A["A07"],
             ["인증 없는 중요기능", "Missing Authentication"], ["KR-C2-032"]),
    Weakness(19, "부적절한 인가", "C2", "CWE-285", A["A01"], ["Improper Authorization", "인가 미흡"], ["KR-C2-032", "KR-C2-033"]),
    Weakness(20, "중요한 자원에 대한 잘못된 권한 설정", "C2", "CWE-732", A["A02"],
             ["잘못된 권한 설정", "Incorrect Permission Assignment", "파일 권한 설정"], [],
             [_t("KR-C2-040", "중요한 자원에 대한 잘못된 권한 설정 - 모든 사용자 쓰기 허용", "중간",
                 ["java", "python", "config", "sql", "javascript", "typescript"],
                 r"""(chmod\s*\(?[^,)]*,?\s*0o?777\b|chmod\s+(-R\s+)?777\b|fromString\s*\(\s*["']rwxrwxrwx["']|setWritable\s*\(\s*true\s*,\s*false\s*\)|setReadable\s*\(\s*true\s*,\s*false\s*\))""",
                 "os.chmod(path, 0o777)", "os.chmod(path, 0o640)",
                 "모든 사용자에게 읽기·쓰기·실행을 허용하면 다른 계정이 중요 파일을 바꾸거나 읽을 수 있습니다.",
                 "필요한 최소 권한(예: 640/750)만 부여하십시오.", conf="확정")]),
    Weakness(21, "취약한 암호화 알고리즘 사용", "C2", "CWE-327", A["A04"],
             ["취약한 암호 알고리즘", "Weak Cryptography", "DES", "RC4", "MD5", "SHA-1", "SHA1"],
             ["KR-C2-010", "KR-C2-011", "KR-C2-012"]),
    Weakness(22, "암호화되지 않은 중요정보", "C2", "CWE-311", A["A04"],
             ["중요정보 평문 저장", "중요정보 평문 전송", "Cleartext Storage", "Cleartext Transmission"],
             ["KR-C2-021", "KR-C8-001"]),
    Weakness(23, "하드코드된 중요정보", "C2", "CWE-798", A["A07"],
             ["하드코드된 비밀번호", "하드코딩된 비밀번호", "하드코딩된 중요정보", "Hard-coded Credentials", "하드코드된 암호화 키"],
             ["KR-C2-001", "KR-C2-002", "KR-C2-003", "KR-C2-004", "KR-C2-014"]),
    Weakness(24, "충분하지 않은 키 길이 사용", "C2", "CWE-326", A["A04"],
             ["키 길이", "Inadequate Encryption Strength", "충분하지 않은 키길이"], [],
             [_t("KR-C2-041", "충분하지 않은 키 길이 사용 (RSA 1024 이하 · 대칭키 64비트 이하)", "중간",
                 ["java", "python", "javascript", "typescript"],
                 r"""(initialize\s*\(\s*(512|768|1024)\s*[,)]|key_size\s*=\s*(512|768|1024)\b|modulusLength\s*:\s*(512|768|1024)\b|KeyGenerator[^\n;]*\.init\s*\(\s*(56|64)\s*\))""",
                 "keyGen.initialize(1024);", "keyGen.initialize(2048);",
                 "RSA 1024비트 이하, 대칭키 64비트 이하는 현재 기준에서 안전하지 않습니다.",
                 "RSA 2048비트 이상(권장 3072), AES 128비트 이상을 사용하십시오(KCMVP 기준 참조).", conf="확정")]),
    Weakness(25, "적절하지 않은 난수 값 사용", "C2", "CWE-330", A["A04"],
             ["예측 가능한 난수", "Insufficiently Random", "취약한 난수"], ["KR-C2-013"]),
    Weakness(26, "취약한 비밀번호 허용", "C2", "CWE-521", A["A07"],
             ["취약한 패스워드", "Weak Password Requirements", "비밀번호 복잡도"], [],
             [_t("KR-C2-042", "취약한 비밀번호 허용 - 8자 미만 길이 검사", "낮음",
                 ["java", "jsp", "python", "javascript", "typescript"],
                 r"""(?i)(password|passwd|pwd)[A-Za-z_]*\s*(\.length(\(\))?|\.size\(\))\s*(<|>=)\s*[1-7]\b|len\(\s*(password|passwd|pwd)[A-Za-z_]*\s*\)\s*(<|>=)\s*[1-7]\b""",
                 "if (password.length() < 4) { throw new IllegalArgumentException(); }",
                 "if (password.length() < 8 || !hasMixedTypes(password)) { throw new IllegalArgumentException(); }",
                 "비밀번호 최소 길이를 8자 미만으로 허용하고 있습니다.",
                 "8자 이상(관리자 10자 이상)과 문자 종류 조합을 요구하십시오(국정원 기본지침·KISA 패스워드 가이드).")]),
    Weakness(27, "부적절한 전자서명 확인", "C2", "CWE-347", A["A08"],
             ["전자서명 확인", "Improper Verification of Cryptographic Signature", "서명 검증"], [],
             [_t("KR-C2-043", "부적절한 전자서명 확인 - 서명 검증을 끈 JAR/패키지 로드", "중간", ["java"],
                 r"""new\s+JarFile\s*\([^)]*,\s*false\s*\)|setVerify\s*\(\s*false\s*\)""",
                 "JarFile jar = new JarFile(path, false);", "JarFile jar = new JarFile(path, true);",
                 "서명 검증을 끄고 JAR 를 로드하면 변조된 코드가 실행될 수 있습니다.",
                 "서명 검증을 켜고(verify=true) 신뢰된 서명자만 허용하십시오.", conf="확정")]),
    Weakness(28, "부적절한 인증서 유효성 검증", "C2", "CWE-295", A["A04"],
             ["인증서 검증", "Improper Certificate Validation", "SSL 인증서 검증"], ["KR-C2-020"]),
    Weakness(29, "사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출", "C2", "CWE-539", A["A04"],
             ["쿠키를 통한 정보 노출", "Persistent Cookie", "영구 쿠키"], ["KR-C2-030"],
             [_t("KR-C2-044", "쿠키를 통한 정보 노출 - 중요정보를 담은 쿠키 생성", "중간",
                 ["java", "jsp", "python", "javascript", "typescript"],
                 r"""(?i)(new\s+Cookie\s*\(\s*["'][^"']*(pass|pwd|ssn|주민|card|token|secret)[^"']*["']|set_cookie\s*\(\s*["'][^"']*(pass|pwd|ssn|주민|card|secret)[^"']*["']|res\.cookie\s*\(\s*["'][^"']*(pass|pwd|ssn|secret)[^"']*["'])""",
                 'Cookie c = new Cookie("password", pw);', 'Cookie c = new Cookie("JSESSIONID", sid);',
                 "비밀번호·주민번호 등 중요정보를 쿠키에 담으면 디스크에 남아 노출될 수 있습니다.",
                 "중요정보는 서버 세션에 두고 쿠키에는 세션 식별자만 담으십시오.")]),
    Weakness(30, "주석문 안에 포함된 시스템 주요정보", "C2", "CWE-615", A["A02"],
             ["주석문 안의 주요정보", "주석 내 인증정보", "Information Exposure Through Comments"], ["KR-C6-002"]),
    Weakness(31, "솔트 없이 일방향 해시 함수 사용", "C2", "CWE-759", A["A04"],
             ["솔트 없는 해시", "Use of a One-Way Hash without a Salt", "솔트"], [],
             [_t("KR-C2-045", "솔트 없이 일방향 해시 함수 사용 - 비밀번호를 직접 해시", "중간", ["java", "python", "javascript", "typescript"],
                 r"""(?i)(hashlib\.(sha1|sha256|sha512|md5)\s*\(\s*[A-Za-z_]*(password|passwd|pwd)[A-Za-z_]*(\.encode\([^)]*\))?\s*\)|\.digest\s*\(\s*[A-Za-z_]*(password|passwd|pwd)[A-Za-z_]*\.getBytes\(|createHash\([^)]*\)\.update\(\s*[A-Za-z_]*(password|pwd)[A-Za-z_]*\s*\))""",
                 "hashed = hashlib.sha256(password.encode()).hexdigest()",
                 "hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200000)",
                 "솔트 없이 비밀번호를 해시하면 레인보우 테이블로 원문을 되찾을 수 있습니다.",
                 "PBKDF2·bcrypt·scrypt·Argon2 등 솔트가 포함된 비밀번호 전용 해시를 사용하십시오.")]),
    Weakness(32, "무결성 검사 없는 코드 다운로드", "C2", "CWE-494", A["A08"],
             ["코드 다운로드", "Download of Code Without Integrity Check", "무결성 검사"], ["KR-C9-001"],
             [_t("KR-C2-046", "무결성 검사 없는 코드 다운로드 - 원격 코드 로드·실행", "높음", ["java", "python", "javascript", "typescript"],
                 r"""(new\s+URLClassLoader\s*\(|exec\s*\(\s*(urlopen|requests\.get)\s*\(|eval\s*\(\s*(urlopen|requests\.get|fetch)\s*\()""",
                 "exec(urlopen(url).read())", "module = importlib.import_module(verified_local_module)",
                 "원격에서 받은 코드를 검증 없이 실행하면 변조된 코드가 그대로 실행됩니다.",
                 "코드 다운로드 후 서명·해시를 검증하고 검증된 코드만 로드하십시오.", conf="확정")]),
    Weakness(33, "반복된 인증시도 제한 기능 부재", "C2", "CWE-307", A["A07"],
             ["인증시도 제한", "Improper Restriction of Excessive Authentication Attempts", "계정 잠금", "누락된 로그인 제어", "로그인 입력 횟수 제한 누락"], ["KR-C2-034"],
             manual="'제한 기능이 없다'는 것은 코드의 부재라 정규식으로 확정하기 어려움. KR-C2-034 는 같은 파일에 시도 제한 흔적이 없는 로그인 호출을 '검토'로 표시하며, 실패 횟수 계산·계정 잠금·지연이 있는지 수동 확인 (모의해킹 사전점검의 PT-07 계정 잠금 정책 참고)"),
    # ---------------------------------------------------------------- C3 시간 및 상태 (2)
    Weakness(34, "경쟁조건: 검사 시점과 사용 시점(TOCTOU)", "C3", "CWE-367", A["A06"],
             ["경쟁조건", "TOCTOU", "검사 시점과 사용 시점", "Race Condition"], ["KR-C3-001", "KR-C3-002"]),
    Weakness(35, "종료되지 않는 반복문 또는 재귀 함수", "C3", "CWE-835", A["A06"],
             ["종료되지 않는 반복문", "무한 루프", "Infinite Loop", "재귀 함수"], ["KR-C3-003"]),
    # ---------------------------------------------------------------- C4 에러처리 (3)
    Weakness(36, "오류 메시지 정보노출", "C4", "CWE-209", A["A10"],
             ["오류 메시지 정보 노출", "오류메시지 정보노출", "Error Message Information Exposure", "스택트레이스"],
             ["KR-C4-002", "KR-C4-003"]),
    Weakness(37, "오류 상황 대응 부재", "C4", "CWE-390", A["A10"],
             ["오류상황 대응 부재", "Detection of Error Condition Without Action", "빈 catch"], ["KR-C4-001"]),
    Weakness(38, "부적절한 예외 처리", "C4", "CWE-755", A["A10"],
             ["부적절한 예외처리", "Improper Handling of Exceptional Conditions", "광범위한 예외"], ["KR-C4-001", "KR-C4-005"],
             [_t("KR-C4-010", "부적절한 예외 처리 - Python 모든 예외를 무시(bare except)", "낮음", ["python"],
                 r"""^\s*except\s*:\s*(pass\s*)?$|^\s*except\s+(BaseException|Exception)\s*:\s*pass\s*$""",
                 "except:\n    pass", "except ValueError as exc:\n    logger.warning('입력 오류: %s', exc)",
                 "모든 예외를 잡아 무시하면 오류 상황이 은폐되어 잘못된 상태로 계속 실행됩니다.",
                 "구체적인 예외만 잡고 로그·복구 처리를 하십시오.")]),
    # ---------------------------------------------------------------- C5 코드오류 (5)
    Weakness(39, "Null Pointer 역참조", "C5", "CWE-476", A["A10"],
             ["널 포인터 역참조", "NULL Pointer Dereference", "Null 역참조", "널 반환 값 역참조"], ["KR-C5-003", "KR-C5-006"]),
    Weakness(40, "부적절한 자원 해제", "C5", "CWE-404", A["A10"],
             ["자원 해제", "Improper Resource Shutdown", "자원 미해제", "자원 누수"], ["KR-C5-004", "KR-C5-007"]),
    Weakness(41, "해제된 자원 사용", "C5", "CWE-416", A["A06"], ["Use After Free", "해제된 자원"], [],
             manual="메모리 해제 후 사용(Use After Free)은 C/C++ 취약점으로 점검 대상 언어에서는 해당 없음. 스트림·커넥션을 close() 뒤 재사용하는 경우는 KR-C5-004 와 코드 리뷰로 확인"),
    Weakness(42, "초기화되지 않은 변수 사용", "C5", "CWE-457", A["A06"], ["초기화되지 않은 변수", "Uninitialized Variable"], [],
             manual="Java·Python·JS 는 컴파일러/인터프리터가 미초기화 사용을 막거나 예외를 내므로 정적 패턴 점검 대상이 아님(C/C++ 한정)"),
    Weakness(43, "신뢰할 수 없는 데이터의 역직렬화", "C5", "CWE-502", A["A08"],
             ["역직렬화", "Deserialization of Untrusted Data", "Deserialization"], ["KR-C5-002"]),
    # ---------------------------------------------------------------- C6 캡슐화 (4)
    Weakness(44, "잘못된 세션에 의한 데이터 정보 노출", "C6", "CWE-488", A["A01"],
             ["잘못된 세션에 의한 정보 노출", "잘못된 세션", "Exposure of Data Element to Wrong Session", "세션 간 데이터 누출"], ["KR-C6-001", "KR-C6-004"]),
    Weakness(45, "제거되지 않고 남은 디버그 코드", "C6", "CWE-489", A["A02"],
             ["디버그 코드", "Leftover Debug Code", "남은 디버그 코드"], ["KR-C4-004", "KR-C6-002", "KR-C6-003"]),
    Weakness(46, "Public 메소드로부터 반환된 Private 배열", "C6", "CWE-495", A["A06"],
             ["Private 배열 반환", "Private Array-Typed Field Returned From A Public Method"], [],
             [_t("KR-C6-010", "Public 메소드로부터 반환된 Private 배열", "낮음", ["java"],
                 r"""public\s+[A-Za-z_][A-Za-z0-9_<>]*(\[\])+\s+get[A-Za-z0-9_]*\s*\(\s*\)\s*\{\s*return\s+(this\.)?[a-z_][A-Za-z0-9_]*\s*;\s*\}?""",
                 "public String[] getItems() { return items; }",
                 "public String[] getItems() { return items.clone(); }",
                 "private 배열을 그대로 반환하면 호출자가 내부 배열 내용을 바꿀 수 있습니다.",
                 "복사본(clone)이나 불변 컬렉션을 반환하십시오.")]),
    Weakness(47, "Private 배열에 Public 데이터 할당", "C6", "CWE-496", A["A06"],
             ["Private 배열에 Public 데이터", "Public Data Assigned to Private Array-Typed Field"], [],
             [_t("KR-C6-011", "Private 배열에 Public 데이터 할당", "낮음", ["java"],
                 r"""public\s+void\s+set[A-Za-z0-9_]*\s*\(\s*[A-Za-z_][A-Za-z0-9_<>]*(\[\])+\s+([a-z_][A-Za-z0-9_]*)\s*\)\s*\{\s*(this\.)?[a-z_][A-Za-z0-9_]*\s*=\s*\2\s*;\s*\}?""",
                 "public void setItems(String[] v) { this.items = v; }",
                 "public void setItems(String[] v) { this.items = v.clone(); }",
                 "외부 배열 참조를 그대로 private 필드에 저장하면 호출자가 나중에 내부 상태를 바꿀 수 있습니다.",
                 "복사본을 저장하십시오.")]),
    # ---------------------------------------------------------------- C7 API 오용 (2)
    Weakness(48, "DNS lookup에 의존한 보안결정", "C7", "CWE-350", A["A07"],
             ["DNS lookup", "DNS 룩업", "Reliance on Reverse DNS Resolution"], [],
             [_t("KR-C7-010", "DNS lookup 에 의존한 보안결정 - 호스트명 비교로 접근 제어", "중간", ["java", "python", "javascript", "typescript"],
                 r"""(getHostName\s*\(\s*\)|getCanonicalHostName\s*\(\s*\)|gethostbyaddr\s*\(|socket\.getfqdn\s*\()\s*[^;\n]*(\.equals|\.endsWith|\.contains|==|\bin\b|\.endswith|\.includes)""",
                 'if (addr.getHostName().endsWith("trusted.go.kr")) { allow(); }',
                 'if (TRUSTED_IPS.contains(addr.getHostAddress())) { allow(); }',
                 "역방향 DNS 결과는 위조할 수 있으므로 호스트명으로 접근을 허용하면 우회됩니다.",
                 "IP 주소·인증서·토큰 등 위조하기 어려운 근거로 접근을 결정하십시오.")]),
    Weakness(49, "취약한 API 사용", "C7", "CWE-676", A["A06"],
             ["취약한 API", "Use of Potentially Dangerous Function", "위험한 함수"], ["KR-C7-001", "KR-C7-002", "KR-C7-003"]),
    # ---------------------------------------------------------------- OWASP 2025 전용 범주 (KISA 목록에 없는 것)
    Weakness(103, "소프트웨어 공급망 실패", "C9", "CWE-1395", A["A03"],
             ["Software Supply Chain Failures", "공급망", "Supply Chain", "Vulnerable and Outdated Components", "취약하고 오래된 구성요소"],
             ["KR-C9-001", "KR-C9-002"]),
    Weakness(102, "보안 설정 오류", "C8", "CWE-16", A["A02"],
             ["Security Misconfiguration", "보안 설정오류", "잘못된 보안 구성"],
             ["KR-C8-002", "KR-C8-003", "KR-C8-004", "KR-C8-005"]),
    Weakness(109, "보안 로깅 및 경보 실패", "C8", "CWE-778", A["A09"],
             ["Security Logging and Alerting Failures", "로깅 및 모니터링 실패", "보안 로깅"],
             ["KR-C8-006", "KR-C8-007"]),
]

# 지침 문서 식별 - 문서 제목·본문에서 출처(code)를 알아내는 단서
GUIDELINE_HINTS = [
    ("MOIS-KISA-SDS", ["소프트웨어 개발보안 가이드", "개발보안 가이드", "시큐어코딩 가이드", "시큐어 코딩 가이드"]),
    ("MOIS-DIAG", ["보안약점 진단가이드", "진단가이드", "진단 가이드"]),
    ("KISA-CII", ["주요정보통신기반시설", "기반시설 기술적 취약점", "취약점 분석·평가 상세가이드", "취약점 분석 평가 상세가이드"]),
    ("KISA-SCS", ["공급망 보안 가이드", "SW 공급망", "소프트웨어 공급망"]),
    ("NIS-ISBG", ["국가 사이버보안 기본지침", "국가 정보보안 기본지침", "국가정보원", "KCMVP", "암호모듈 검증"]),
    ("NIRS-SEC", ["국가정보자원관리원", "정보시스템 보안 운영기준", "국정자원"]),
    ("OWASP-T10", ["OWASP Top 10", "OWASP Top10", "OWASP"]),
]
ISSUER_OF = {
    "MOIS-KISA-SDS": "행정안전부 · 한국인터넷진흥원(KISA)", "MOIS-DIAG": "행정안전부",
    "KISA-CII": "과학기술정보통신부 · KISA", "KISA-SCS": "과학기술정보통신부 · KISA",
    "NIS-ISBG": "국가정보원", "NIRS-SEC": "국가정보자원관리원(국정자원)", "OWASP-T10": "OWASP Foundation",
}
NAME_OF = {
    "MOIS-KISA-SDS": "소프트웨어 개발보안 가이드 (49개 보안약점)", "MOIS-DIAG": "소프트웨어 보안약점 진단가이드",
    "KISA-CII": "주요정보통신기반시설 기술적 취약점 분석·평가 상세가이드", "KISA-SCS": "SW 공급망 보안 가이드라인 / 로드맵",
    "NIS-ISBG": "국가 사이버보안 기본지침 / 국가용 암호모듈 검증(KCMVP) 기준",
    "NIRS-SEC": "국가정보자원관리원 정보시스템 보안 운영기준", "OWASP-T10": "OWASP Top 10",
}


def by_no() -> Dict[int, Weakness]:
    return {w.no: w for w in WEAKNESSES}


def by_cwe() -> Dict[str, Weakness]:
    return {w.cwe.upper(): w for w in WEAKNESSES if w.cwe}


def all_template_ids() -> List[str]:
    return [t["id"] for w in WEAKNESSES for t in w.templates]


def find_template(rule_id: str) -> Optional[Dict]:
    for w in WEAKNESSES:
        for t in w.templates:
            if t["id"] == rule_id:
                return t
    return None
