
import os,sys,datetime as dt,json,tempfile
from pathlib import Path
from unittest.mock import patch
import pilot as p
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
a={"state":"approved","user":{"id":p.OWNER},"environments":[{"id":123}]}
assert p.fixed_worker()==4840
assert p.review_ok([a],123)
assert not p.review_ok([],123)
assert not p.review_ok([a,a],123)
assert not p.review_ok([a],124)
assert not p.review_ok([{**a,"state":"rejected"}],123)
assert not p.review_ok([{**a,"user":{"id":p.BOT}}],123)
now=dt.datetime.now(dt.timezone.utc)
p.bounded_time(now,now+dt.timedelta(minutes=15))
for bad in (now, now-dt.timedelta(seconds=1), now+dt.timedelta(minutes=31)):
    try: p.bounded_time(now,bad)
    except p.Stop: pass
    else: raise AssertionError("expiry")
records={}; lock=Lock()
def api(route, method="GET", body=None, ok=(200,)):
    if method=="PUT":
        import base64
        assert ok==(201,) and "sha" not in body, "write must never update"
        with lock:
            if route in records: raise p.Stop("CONFLICT")
            records[route]=json.loads(base64.b64decode(body["content"]))
    else:
        import base64
        return {"content":base64.b64encode(p.encode(records[route.split("?")[0]])).decode()}
def reserve(_):
    try: p.put_once(p.CLAIM, {"attempt":1}); return True
    except p.Stop: return False
with patch.object(p,"api",api), ThreadPoolExecutor(max_workers=8) as ex:
    assert sum(ex.map(reserve,range(8)))==1
    assert p.read(p.CLAIM)=={"attempt":1}
print("PASS: fixed amount, 6 review checks, 4 time-window checks, one winner in mock atomic reservation.")
