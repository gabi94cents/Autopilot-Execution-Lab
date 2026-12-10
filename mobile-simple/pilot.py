"""Fixed arithmetic, public sandbox only. No local or AI dispatch."""
import base64
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = "gabi94cents/Autopilot-Execution-Lab"
RID = "1488954687"
OWNER = 328353781
BOT = 41898282
BRANCH = "mobile-simple-v1"
LEDGER = "mobile-simple-ledger"
ENV = "mobile-approval-simple-lab"
CONTROLLER = "mobile-simple-controller.yml"
REQUEST = "/contents/mobile-simple/request.json"
CLAIM = "/contents/mobile-simple/claim.json"
RESULT = "/contents/mobile-simple/result.json"

class Stop(Exception):
    pass

def require(test, code):
    if not test:
        raise Stop(code)

def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def bounded_time(now, expiry):
    require(now < expiry <= now + dt.timedelta(minutes=30), "WINDOW_CLOSED")

def review_ok(reviews, eid):
    return (len(reviews) == 1 and reviews[0].get("state") == "approved"
            and reviews[0].get("user", {}).get("id") == OWNER
            and [e.get("id") for e in reviews[0].get("environments", [])] == [eid])

def fixed_worker():
    return sum(quantity * unit_cents for quantity, unit_cents in ((2, 1250), (3, 780)))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def api(route, method="GET", body=None, ok=(200,)):
    req = urllib.request.Request("https://api.github.com/repos/" + REPO + route,
        data=None if body is None else encode(body), method=method, headers={
            "Authorization": "Bearer " + os.environ["TOKEN"],
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
            "Content-Type": "application/json",
            "User-Agent": "autopilot-simple-lab"})
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=10) as res:
            require(res.status in ok, "UNEXPECTED_API_STATUS")
            data = res.read(1000001)
            require(len(data) <= 1000000, "API_RESPONSE_TOO_LARGE")
            return json.loads(data) if data else None
    except urllib.error.HTTPError as error:
        raise Stop("GITHUB_HTTP_" + str(error.code)) from None
    except (urllib.error.URLError, TimeoutError):
        raise Stop("GITHUB_UNCERTAIN_NO_RETRY") from None

def put_once(path, record):
    # No blob SHA: an existing file cannot be updated through this operation.
    api(path, "PUT", {"message": "Record one fixed lab test",
        "content": base64.b64encode(encode(record)).decode(), "branch": LEDGER}, (201,))
    require(read(path) == record, "RECORD_NOT_CONFIRMED")

def read(path):
    item = api(path + "?ref=" + LEDGER)
    return json.loads(base64.b64decode(item["content"]))

def main():
    e = os.environ
    role = sys.argv[1]
    require(role in ("reserve", "dispatch", "controller"), "INVALID_ROLE")
    sha = e["PIN"]
    require(e["GITHUB_REPOSITORY"] == REPO and e["GITHUB_REPOSITORY_ID"] == RID
        and e["GITHUB_REF"] == "refs/heads/" + BRANCH and e["GITHUB_SHA"] == sha
        and bool(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", sha))
        and e["GITHUB_EVENT_NAME"] == "workflow_dispatch" and e["GITHUB_RUN_ATTEMPT"] == "1",
        "BAD_CONTEXT")
    expiry = dt.datetime.strptime(e["EXPIRES"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    def live():
        bounded_time(dt.datetime.now(dt.timezone.utc), expiry)
    live()
    run = e["GITHUB_RUN_ID"]
    require(run.isascii() and run.isdecimal(), "BAD_RUN_ID")
    if role in ("reserve", "dispatch"):
        require(e["GITHUB_ACTOR_ID"] == str(OWNER)
            and e["GITHUB_TRIGGERING_ACTOR"] == "gabi94cents", "BAD_REQUESTER")
        request = {"run": run, "sha": sha, "expires": e["EXPIRES"], "owner": OWNER}
        if role == "reserve":
            put_once(REQUEST, request)
            return
        require(read(REQUEST) == request, "MISSING_REQUEST")
        api("/actions/workflows/" + CONTROLLER + "/dispatches", "POST",
            {"ref": BRANCH, "inputs": {"request_id": run}}, (200, 204))
        return
    require(e["GITHUB_ACTOR_ID"] == str(BOT) and e["GITHUB_ACTOR"] == "github-actions[bot]", "BAD_BOT")
    event = json.loads(Path(e["GITHUB_EVENT_PATH"]).read_bytes())
    inputs = event.get("inputs") or {}
    require(set(inputs) == {"request_id"}, "BAD_INPUTS")
    require(read(REQUEST) == {"run": inputs["request_id"], "sha": sha,
        "expires": e["EXPIRES"], "owner": OWNER}, "BAD_RESERVATION")
    eid = int(e["EXPECTED_ENV_ID"])
    metadata = api("/actions/runs/" + run)
    require(metadata.get("id") == int(run) and metadata.get("head_sha") == sha
        and metadata.get("head_branch") == BRANCH and metadata.get("event") == "workflow_dispatch"
        and metadata.get("run_attempt") == 1 and metadata.get("actor", {}).get("id") == BOT
        and metadata.get("path", "").split("@")[0] == ".github/workflows/" + CONTROLLER, "BAD_RUN_EVIDENCE")
    env = api("/environments/" + ENV)
    rules = [r for r in env.get("protection_rules", []) if r.get("type") == "required_reviewers"]
    require(env.get("id") == eid and len(rules) == 1 and rules[0].get("prevent_self_review") is True
        and [(r.get("type"), r.get("reviewer", {}).get("id"))
             for r in rules[0].get("reviewers", [])] == [("User", OWNER)], "BAD_REVIEW_POLICY")
    policy = api("/environments/" + ENV + "/deployment-branch-policies")
    require(policy.get("total_count") == 1 and
            [(r.get("name"), r.get("type")) for r in policy.get("branch_policies", [])] ==
            [(BRANCH, "branch")], "BAD_BRANCH_POLICY")
    require(review_ok(api("/actions/runs/" + run + "/approvals"), eid), "REVIEW_NOT_PROVED")
    live()
    claim = {"run": run, "sha": sha, "request": inputs["request_id"], "reviewer": OWNER}
    put_once(CLAIM, claim)
    live()
    amount = fixed_worker()
    require(amount == 4840, "BAD_WORKER_RESULT")
    put_once(RESULT, {**claim, "resultCents": amount, "workerStarts": 1, "aiCalls": 0, "status": "PASS"})

if __name__ == "__main__":
    try:
        main()
    except Stop as stop:
        print("HOLD:", stop)
        sys.exit(2)
    except Exception as error:
        print("HOLD: INVALID_EVIDENCE", type(error).__name__)
        sys.exit(2)
