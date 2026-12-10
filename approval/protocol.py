"""One-shot synthetic lab only. No generic execution or provider interface."""
import base64
import hashlib
import json
import re
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO = "gabi94cents/Autopilot-Execution-Lab"
RID = 1488954687
OWNER = 328353781
REF = "refs/heads/mobile-approval-v1"
BRANCH = "mobile-approval-v1"
LEDGER_REF = "heads/mobile-approval-ledger"
ENV = "mobile-approval-lab"
CONTROLLER = ".github/workflows/mobile-approval-controller.yml"
FIXTURE_PATH = Path(__file__).with_name("MANDAT_MOBILE_LAB_FIXTURE_02.json")
HOLDS = {"financial": "FINANCIAL_POSTCHECK_UNVERIFIED_HOLD", "dispatch": "HOLD_REMOTE_AUTOMATIC_DISPATCH"}
NAMESPACE = "autopilot-mobile-approval-v1"

class Stop(Exception):
    pass

def require(condition, label):
    if not condition:
        raise Stop(label)

def json_load(data):
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, "DUPLICATE_FIELD")
            result[k] = v
        return result
    return json.loads(data, object_pairs_hook=pairs)

def seal(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + chr(10)).encode("ascii")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def positive(v):
    require(bool(re.fullmatch(r"[1-9][0-9]{0,18}", str(v))), "POSITIVE_ID_REQUIRED")
    return int(v)

def hex_value(v, length):
    require(isinstance(v, str) and bool(re.fullmatch(f"[0-9a-f]{{{length}}}", v)) and int(v, 16) != 0, "HEX_REQUIRED")
    return v

def git_oid(value):
    require(isinstance(value, str) and len(value) in (40, 64), "GIT_OID_LENGTH")
    return hex_value(value, len(value))

def utc(v):
    require(isinstance(v, str) and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", v)), "UTC_REQUIRED")
    return datetime.fromisoformat(v[:-1] + "+00:00")

def uuid4(v):
    require(isinstance(v, str), "UUID_REQUIRED")
    a = uuid.UUID(v)
    require(a.version == 4 and str(a) == v, "UUID4_REQUIRED")
    return v

def b64(data, limit=6000):
    require(isinstance(data, str) and 0 < len(data) <= limit, "ENCODING_LENGTH")
    return base64.b64decode(data, validate=True)

def build(policy, issued, expires, mission=None, nonce=None):
    f = json_load(FIXTURE_PATH.read_bytes())
    f["status"] = "SEALED"
    f["missionId"] = mission or str(uuid.uuid4())
    f["nonce"] = nonce or str(uuid.uuid4())
    f["execution"].update(workflowPath=CONTROLLER, workflowId=policy["workflowId"],
                          workflowRevision=policy["sha"], ref=REF, environmentId=policy["environmentId"],
                          controllerRevision=policy["sha"], workerSha256=policy["workerSha256"])
    f["approval"].update(initiatorBotUserId=policy["botId"], issuedAtUtc=issued, expiresAtUtc=expires)
    return f

def validate(data, policy, now):
    m = json_load(data)
    deliver = m["approval"]
    mission, nonce = uuid4(m["missionId"]), uuid4(m["nonce"])
    require(mission != nonce, "NONCE_EQUALS_MISSION")
    issued, expiry = utc(deliver["issuedAtUtc"]), utc(deliver["expiresAtUtc"])
    require(0 < (expiry - issued).total_seconds() <= 900 and issued <= now < expiry, "EXPIRED_OR_INVALID_TTL")
    require(policy["botId"] != OWNER, "SELF_REVIEW_IDENTITY")
    expected = build(policy, deliver["issuedAtUtc"], deliver["expiresAtUtc"], mission, nonce)
    require(data == seal(m) == seal(expected), "MANDATE_SCOPE_OR_BYTES")
    require(digest(data) == policy["mandateSha256"], "MANDATE_NOT_ON_ONE_SHOT_ALLOWLIST")
    return m

def owner_signature(data, sig, public_key):
    parts = public_key.split(" ")
    require(len(parts) == 2 and parts[0] == "ssh-ed25519" and bool(re.fullmatch(r"[A-Za-z0-9+/=]+", parts[1])), "OWNER_PUBLIC_KEY_FORMAT")
    require(sig.startswith(b"-----BEGIN SSH SIGNATURE-----"), "SIGNATURE_FORMAT")
    with tempfile.TemporaryDirectory() as folder:
        allowed = Path(folder, "allowed")
        allowed.write_text("gabriel " + public_key + chr(10), encoding="ascii")
        sf = Path(folder, "signature"); sf.write_bytes(sig)
        res = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "gabriel",
                              "-n", NAMESPACE, "-s", str(sf)], input=data, capture_output=True, timeout=5)
        require(res.returncode == 0, "OWNER_SIGNATURE_INVALID")

def check_run(run, p, rid, mandate, now):
    a = mandate["approval"]
    require(run.get("id") == rid and run.get("event") == "workflow_dispatch"
            and run.get("run_attempt") == 1 and run.get("head_sha") == p["sha"]
            and run.get("head_branch") == BRANCH and run.get("path") == CONTROLLER
            and run.get("workflow_id") == p["workflowId"]
            and run.get("repository", {}).get("id") == RID and run.get("head_repository", {}).get("id") == RID
            and run.get("actor", {}).get("id") == p["botId"] and run.get("actor", {}).get("type") == "Bot"
            and run.get("triggering_actor", {}).get("id") == p["botId"], "UNTRUSTED_RUN")
    created = utc(run["created_at"])
    require(utc(a["issuedAtUtc"]) <= created <= now < utc(a["expiresAtUtc"]), "RUN_OUTSIDE_VALIDITY_WINDOW")

def check_review(reviews, p):
    require(isinstance(reviews, list) and len(reviews) == 1, "MISSING_OR_AMBIGUOUS_REVIEW")
    r = reviews[0]
    environments = r.get("environments")
    require(r.get("state") == "approved" and r.get("user", {}).get("id") == OWNER
            and r.get("user", {}).get("type") == "User"
            and isinstance(environments, list) and len(environments) == 1
            and environments[0].get("id") == p["environmentId"] and environments[0].get("name") == ENV,
            "UNTRUSTED_REVIEW")
    return {"reviewerUserId":OWNER, "environmentId":p["environmentId"], "state":"approved"}

def check_environment(env, branch_policies, p):
    rules = [x for x in env.get("protection_rules", []) if x.get("type") == "required_reviewers"]
    require(env.get("id") == p["environmentId"] and env.get("name") == ENV and len(rules) == 1, "ENVIRONMENT_NOT_PROTECTED")
    rs = rules[0]
    people = rs.get("reviewers", [])
    require(rs.get("prevent_self_review") is True and len(people) == 1 and people[0].get("type") == "User"
            and people[0].get("reviewer", {}).get("id") == OWNER, "SELF_REVIEW_OR_WRONG_REVIEWER")
    # Some GitHub JSON representations omit this setting; its UI proof is a mandatory configuration checkpoint.
    require(env.get("can_admins_bypass", False) is False, "ADMIN_BYPASS_REPORTED")
    require(env.get("deployment_branch_policy") == {"protected_branches": False, "custom_branch_policies": True}
            and branch_policies.get("total_count") == 1
            and len(branch_policies.get("branch_policies", [])) == 1
            and branch_policies["branch_policies"][0].get("name") == BRANCH
            and branch_policies["branch_policies"][0].get("type", "branch") == "branch", "ENVIRONMENT_BRANCH_POLICY")

def reserve(rows, m, hash_, runid, review, now):
    # The entire ledger is a one-off experiment. No second reservation, even with another nonce.
    require(rows == [], "ALREADY_RESERVED_OR_LEDGER_NOT_EMPTY")
    require(now < utc(m["approval"]["expiresAtUtc"]), "EXPIRED_BEFORE_RESERVATION")
    return {"state":"RESERVED", "claimId":str(uuid.uuid4()), "missionId":m["missionId"], "nonce":m["nonce"],
            "sha256":hash_, "workflowRevision":m["execution"]["workflowRevision"],
            "runId":runid, "attempt":1, "approval":review, "reservedAtUtc":now.isoformat()}

def complete(rows, reservation, receipt):
    require(rows == [reservation], "RESERVATION_STATE_CHANGED")
    return rows + [{"state":"COMPLETE", "claimId":reservation["claimId"], "receipt":receipt}]

def run_worker(fixture):
    require(fixture == {"fixtureId":"sum-cents-v1", "amountsCents":[120000,3450], "expectedCents":123450}, "UNKNOWN_FIXTURE")
    return sum(fixture["amountsCents"])
