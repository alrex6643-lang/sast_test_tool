"""안전한 파이썬 코드 묶음.

docstring 안의 예시는 코드가 아니다:
    subprocess.run(cmd, shell=True)
    requests.get("http://api.example.internal/x", verify=False)
"""
import json
import os
import secrets
import subprocess
import hashlib
import requests
import yaml

DB_PASSWORD = os.environ["DB_PASSWORD"]
API_KEY = os.getenv("API_KEY", "")
DEBUG = os.environ.get("APP_DEBUG") == "1"
note = "# 문자열 안의 샵은 주석이 아니다"

# subprocess.run(cmd, shell=True)   <- 주석 처리된 옛 코드
# cur.execute(f"SELECT * FROM t WHERE id={uid}")


def run(args, uid, cur):
    subprocess.run(["ls", "-l"], shell=False, check=False)
    cur.execute("SELECT * FROM t WHERE id = ?", (uid,))
    h = hashlib.sha256(b"x").hexdigest()
    r = requests.get("https://api.internal.go.kr/data", timeout=(5, 30))
    obj = json.loads(r.text)
    cfg = yaml.safe_load(open(os.path.join(BASE_DIR, "conf", "db.yml"), encoding="utf-8"))
    token = secrets.token_hex(32)
    return h, obj, cfg, token


def read(p):
    try:
        with open(p, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def proxy(request):
    host = urlparse(request.args["url"]).hostname
    if host not in ALLOWED_HOSTS:
        abort(400)
    return requests.get(request.args["url"], timeout=5).text


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)


def warm_cache(cache_dir, log):
    if os.path.exists(cache_dir):          # 존재 확인만, 파일을 열지 않음
        log.info("cache ready")
    log.info("user=%s", mask(user_id))
    log.debug("password length ok: %d", len(pwd))
