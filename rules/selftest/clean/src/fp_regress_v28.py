"""v2.8 데이터 흐름 분석 오탐 회귀 — 외부 입력이 없는 싱크는 걸리면 안 된다."""
import subprocess
import sqlite3


def fixed_command():
    cmd = "ls -la"
    subprocess.run(cmd, shell=True)


def constant_query(conn):
    tbl = "users"
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM {tbl} ORDER BY id")
    cur.execute("SELECT * FROM %s" % tbl)


def sanitized(request):
    n = int(request.args.get("n"))
    cur = sqlite3.connect("x.db").cursor()
    cur.execute("SELECT * FROM t LIMIT %d" % n)
