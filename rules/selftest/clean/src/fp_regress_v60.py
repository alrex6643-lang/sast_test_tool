# v6.0 오탐 회귀: 바로 위 함수의 마지막 줄(return ctx)이 다음 함수의 진입점 판정에 섞이면 안 된다.
import ssl
import urllib.request


def _ctx(ca_file: str):
    if not ca_file:
        return None
    ctx = ssl.create_default_context(cafile=ca_file)
    return ctx


def _call(base_url: str, path: str, timeout: int = 20):
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, headers={"User-Agent": "client"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def update_job(conn, job_id: int, status=None, log=None):
    conn.execute("UPDATE jobs SET status=COALESCE(?, status), log=COALESCE(?, log) WHERE id=?", (status, log, job_id))
