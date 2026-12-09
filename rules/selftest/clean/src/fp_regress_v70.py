# v7.0 오탐 회귀 코퍼스 — 모듈 수준 상수(소문자 이름 포함)·상수식으로만 만든 질의는 보고하지 않는다
import os
import subprocess

table_name = "accounts"
LIMIT = 10


def lower_const(cur):
    cur.execute("SELECT * FROM %s LIMIT %s" % (table_name, str(LIMIT)))
    cur.execute(f"SELECT * FROM {table_name} WHERE n={len('abc')}")


def cmd():
    subprocess.call("ls -l " + table_name + os.sep + "log", shell=True)
