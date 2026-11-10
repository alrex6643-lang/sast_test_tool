import os, hashlib, pickle, subprocess, requests, yaml
API_KEY = "sk_live_9f2b8c7d1e4a6b3c8899"
DEBUG = True
def run(cmd, uid):
    subprocess.run(cmd, shell=True)
    os.system("ls " + cmd)
    cur.execute(f"SELECT * FROM t WHERE id={uid}")
    h = hashlib.md5(b"x").hexdigest()
    r = requests.get("http://api.example.internal/data", verify=False)
    obj = pickle.loads(r.content)
    cfg = yaml.load(open("../../conf/db.ini"))
    eval(cmd)
    try:
        pass
    except Exception:
        pass
app.run(host='0.0.0.0', debug=True)
