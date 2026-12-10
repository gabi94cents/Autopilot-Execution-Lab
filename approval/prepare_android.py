"""Offline-only; takes a user-controlled existing Ed25519 key. Never creates one."""
import argparse
import base64
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
import protocol as P

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--policy",type=Path,required=True)
    parser.add_argument("--key",type=Path,required=True)
    args=parser.parse_args()
    p=P.json_load(args.policy.read_bytes())
    for k in ("workflowId","environmentId","botId"): p[k]=P.positive(p[k])
    p["sha"]=P.git_oid(p["sha"])
    p["workerSha256"]=P.hex_value(p["workerSha256"],64)
    t=datetime.now(timezone.utc).replace(microsecond=0)
    fmt=lambda date:date.strftime("%Y-%m-%dT%H:%M:%SZ")
    payload=P.build(p,fmt(t),fmt(t+timedelta(minutes=15)))
    data=P.seal(payload); p["mandateSha256"]=P.digest(data)
    P.validate(data,p,t)
    print(P.seal(payload).decode(),end="")
    print("SHA-256:",p["mandateSha256"],flush=True)
    if input("Signer uniquement ce mandat fictif (OUI) ? ")!="OUI": return
    with tempfile.TemporaryDirectory() as f:
        m=Path(f,"mandat.json"); m.write_bytes(data)
        subprocess.run(["ssh-keygen","-Y","sign","-n",P.NAMESPACE,"-f",str(args.key),str(m)],check=True)
        s=Path(str(m)+".sig").read_bytes()
    print("mandate_b64="+base64.b64encode(data).decode())
    print("signature_b64="+base64.b64encode(s).decode())

if __name__=="__main__": main()
