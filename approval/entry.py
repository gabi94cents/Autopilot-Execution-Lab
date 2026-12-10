"""Entrypoint used only by the two explicitly allowed lab workflows."""
import base64
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPRedirectHandler, Request

import protocol as P

def now():
    return datetime.now(timezone.utc)

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class GitHub:
    def __init__(self, token):
        self.token = token
        self.opener = build_opener(NoRedirect)
    def call(self, endpoint, method="GET", body=None, ok=(200,)):
        P.require(endpoint.startswith("/") and not endpoint.startswith("//"), "BAD_API_PATH")
        h = {"Accept":"application/vnd.github+json","Authorization":"Bearer "+self.token,
             "X-GitHub-Api-Version":"2026-03-10","Content-Type":"application/json","User-Agent":"autopilot-lab-candidate"}
        req = Request("https://api.github.com"+endpoint, headers=h, method=method,
                      data=None if body is None else P.seal(body))
        try:
            with self.opener.open(req, timeout=12) as res:
                P.require(res.status in ok, "UNEXPECTED_API_STATUS")
                raw = res.read(2_000_001)
                P.require(len(raw) <= 2_000_000, "API_RESPONSE_TOO_LARGE")
                return P.json_load(raw) if raw else {}
        except HTTPError as exc:
            raise P.Stop("GITHUB_HTTP_"+str(exc.code)) from None
        except (URLError, TimeoutError):
            raise P.Stop("GITHUB_NETWORK_UNCERTAIN_NO_RETRY") from None
    def repo(self, route, *args, **kwargs):
        return self.call("/repos/"+P.REPO+route, *args, **kwargs)

class Ledger:
    def __init__(self, api, genesis):
        self.api = api
        self.genesis = genesis
    def read(self):
        ref = self.api.repo("/git/ref/"+P.LEDGER_REF)
        tip = P.git_oid(ref["object"]["sha"])
        commit = self.api.repo("/git/commits/"+tip)
        tree = P.git_oid(commit["tree"]["sha"])
        raw = self.api.repo("/contents/ledger.json?ref="+tip)
        rows = P.json_load(P.b64("".join(raw["content"].split()),24000))
        P.require(isinstance(rows,list) and len(rows)<=2, "LEDGER_SCHEMA")
        if not rows:
            P.require(tip == self.genesis,"LEDGER_GENESIS_MOVED")
        else:
            c = self.api.repo("/compare/"+self.genesis+"..."+tip)
            P.require(c.get("status") == "ahead" and c.get("ahead_by") == len(rows)
                      and c.get("behind_by") == 0, "LEDGER_HISTORY_MISMATCH")
        return tip, tree, rows
    def publish(self, parent, base_tree, rows, message):
        blob = self.api.repo("/git/blobs","POST",{"content":base64.b64encode(P.seal(rows)).decode(),"encoding":"base64"},(201,))
        tree = self.api.repo("/git/trees","POST",{"base_tree":base_tree,"tree":[{"path":"ledger.json","mode":"100644","type":"blob","sha":P.git_oid(blob["sha"])}]},(201,))
        obj = self.api.repo("/git/commits","POST",{"message":message,"tree":P.git_oid(tree["sha"]),"parents":[parent]},(201,))
        sha = P.git_oid(obj["sha"])
        updated = self.api.repo("/git/refs/"+P.LEDGER_REF,"PATCH",{"sha":sha,"force":False})
        P.require(updated.get("object",{}).get("sha")==sha, "LEDGER_UPDATE_NOT_CONFIRMED")
        return sha

def policy():
    e=os.environ
    P.require(e["APPROVAL_ENABLED"]=="true" and e["APPROVAL_ENV_POLICY_CONFIRMED"]=="true", "CANDIDATE_DISABLED")
    p={"sha":P.git_oid(e["APPROVAL_LOCKED_SHA"]),
       "mandateSha256":P.hex_value(e["APPROVAL_ALLOWED_MANDATE_SHA256"],64),
       "workflowId":P.positive(e["APPROVAL_WORKFLOW_ID"]),"botId":P.positive(e["APPROVAL_BOT_USER_ID"]),
       "environmentId":P.positive(e["APPROVAL_ENVIRONMENT_ID"]),
       "workerSha256":P.hex_value(e["APPROVAL_WORKER_SHA256"],64),
       "genesis":P.git_oid(e["APPROVAL_LEDGER_GENESIS"]),
       "public_key":e["APPROVAL_OWNER_ED25519_PUB"]}
    P.require(P.digest(Path(P.__file__).read_bytes())==p["workerSha256"],"WORKER_SOURCE_HASH")
    return p

def context(p):
    e=os.environ
    P.require(e["GITHUB_REPOSITORY"]==P.REPO and int(e["GITHUB_REPOSITORY_ID"])==P.RID
              and e["GITHUB_SHA"]==p["sha"] and e["GITHUB_REF"]==P.REF
              and e["GITHUB_EVENT_NAME"]=="workflow_dispatch" and e["GITHUB_RUN_ATTEMPT"]=="1","WRONG_RUN_CONTEXT")
    ev=P.json_load(Path(e["GITHUB_EVENT_PATH"]).read_bytes())
    inputs=ev["inputs"]
    P.require(set(inputs)=={"mandate_b64","signature_b64"},"UNEXPECTED_WORKFLOW_INPUTS")
    data=P.b64(inputs["mandate_b64"]); sig=P.b64(inputs["signature_b64"])
    mandate=P.validate(data,p,now())
    P.owner_signature(data,sig,p["public_key"])
    return ev, inputs, mandate, data, sig

def app_jwt(app_id, pem):
    t=int(now().timestamp())
    url=lambda b:base64.urlsafe_b64encode(b).rstrip(b"=")
    pre=url(P.seal({"alg":"RS256","typ":"JWT"}))+b"."+url(P.seal({"iat":t-30,"exp":t+480,"iss":str(app_id)}))
    with tempfile.TemporaryDirectory() as d:
        path=Path(d,"app.pem")
        path.touch(mode=0o600); path.write_text(pem)
        signed=subprocess.run(["openssl","dgst","-sha256","-sign",str(path)],input=pre,capture_output=True,timeout=5)
        P.require(signed.returncode==0,"APP_SIGNING_FAILED")
    return (pre+b"."+url(signed.stdout)).decode("ascii")

def bootstrap(p):
    ev, inputs, m, _, _=context(p)
    P.require(ev.get("sender",{}).get("id")==P.OWNER and ev["sender"].get("type")=="User"
              and int(os.environ["GITHUB_ACTOR_ID"])==P.OWNER and os.environ["GITHUB_TRIGGERING_ACTOR"]=="gabi94cents",
              "BOOTSTRAP_NOT_OWNER")
    app=P.positive(os.environ["APPROVAL_APP_ID"]); iid=P.positive(os.environ["APPROVAL_INSTALLATION_ID"])
    P.require(iid!=172630310, "CHATGPT_INSTALLATION_FORBIDDEN")
    app_api=GitHub(app_jwt(app,os.environ["AUTOPILOT_APP_PRIVATE_KEY"]))
    tok=app_api.call(f"/app/installations/{iid}/access_tokens","POST",
                     {"repository_ids":[P.RID],"permissions":{"actions":"write","metadata":"read"}},(201,))
    token=tok["token"]
    # Masks the short-lived token; never writes it to outputs or artifacts.
    print("::add-mask::"+token,flush=True)
    gh=GitHub(token)
    try:
        scopes=gh.call("/installation/repositories")
        repos=scopes.get("repositories",[])
        P.require(scopes.get("total_count")==1 and len(repos)==1 and repos[0].get("id")==P.RID,
                  "APP_INSTALLATION_SCOPE_MISMATCH")
        P.require(tok.get("permissions",{}).get("actions")=="write"
                  and not set(tok.get("permissions",{}))-{"actions","metadata"}, "BROADER_APP_TOKEN")
        P.require(now()<P.utc(m["approval"]["expiresAtUtc"]),"EXPIRED_BEFORE_DISPATCH")
        response=gh.repo(f"/actions/workflows/{p['workflowId']}/dispatches","POST",
                         {"ref":P.BRANCH,"inputs":inputs},(200,204))
        print("DETERMINISTIC_DISPATCH_ACCEPTED",response.get("workflow_run_id","voir Actions"))
    finally:
        try:
            gh.call("/installation/token","DELETE",ok=(204,))
        except P.Stop:
            print("EPHEMERAL_TOKEN_REVOCATION_NOT_CONFIRMED")

def controller(p):
    _, _, m, data, sig=context(p)
    gh=GitHub(os.environ["CONTROLLER_GITHUB_TOKEN"])
    run_id=P.positive(os.environ["GITHUB_RUN_ID"])
    P.check_run(gh.repo(f"/actions/runs/{run_id}"),p,run_id,m,now())
    env=gh.repo("/environments/"+P.ENV)
    P.check_environment(env,gh.repo("/environments/"+P.ENV+"/deployment-branch-policies"),p)
    review=P.check_review(gh.repo(f"/actions/runs/{run_id}/approvals"),p)
    ledger=Ledger(gh,p["genesis"])
    tip,tree,rows=ledger.read()
    entry=P.reserve(rows,m,P.digest(data),run_id,review,now())
    # No retry or worker start on conflict/timeout, even when GitHub may have accepted the reservation.
    claim=ledger.publish(tip,tree,[entry],"Autopilot: reserve fixed mobile fixture")
    tip2,tree2,rows2=ledger.read()
    P.require(tip2==claim and rows2==[entry], "CLAIM_NOT_VERIFIED")
    P.require(now()<P.utc(m["approval"]["expiresAtUtc"]),"EXPIRED_BEFORE_WORKER")
    answer=P.run_worker(m["test"])
    P.require(answer==m["test"]["expectedCents"],"FIXTURE_RESULT_MISMATCH")
    receipt={"status":"PASS","missionId":m["missionId"],"mandateSha256":P.digest(data),
             "signatureSha256":P.digest(sig),"runId":run_id,"attempt":1,"claimCommit":claim,
             "actorBotId":p["botId"],"review":review,"workerStartsObservedByController":1,
             "resultCents":answer,"aiCalls":0,"holds":P.HOLDS}
    final=ledger.publish(tip2,tree2,P.complete(rows2,entry,receipt),"Autopilot: record fixed fixture result")
    tip3,_,rows3=ledger.read()
    P.require(tip3==final and rows3[-1].get("receipt")==receipt,"RECEIPT_NOT_VERIFIED")
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as out:
        out.write("### Autopilot deterministic fixture\n\n```json\n"+P.seal(receipt).decode()+"```\n")
        out.write(f"\n[Ledger receipt](https://github.com/{P.REPO}/blob/{final}/ledger.json)\n")

if __name__=="__main__":
    try:
        role=sys.argv[1]
        P.require(role in ("bootstrap","controller"),"ROLE")
        {"bootstrap":bootstrap,"controller":controller}[role](policy())
    except P.Stop as exc:
        print("HOLD:",exc)
        sys.exit(2)
    except Exception as exc:
        # Never render token, PEM, HTTP response bodies or user-supplied content in logs.
        print("HOLD: INVALID_OR_UNAVAILABLE_EVIDENCE",type(exc).__name__)
        sys.exit(2)
