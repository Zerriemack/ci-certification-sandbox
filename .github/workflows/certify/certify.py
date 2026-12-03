#!/usr/bin/env python3
"""Generic content-addressed certification helper for the sandbox (synthetic project).

Commands:
  classify  --sha S                 -> writes decision/efp/sfp to $GITHUB_OUTPUT
  has-full  --efp E                 -> writes has=true|false
  shard-files --shard i --of n      -> prints the test files of shard i
  result    --config C --shard i --junit F --executed true|false --out R
  seal-full --efp E --sfp S --sha X --results DIR --out cert.json   (exit 0 even if refusing; writes nothing then)
  seal-tgt  --efp E --sfp S --sha X --base-run N --results DIR --out cert.json
  decide    --sha S                 -> exit 0 only if valid certificates cover (EFP, SFP) of S
Certificates are artifacts named cert-full-<efp16> / cert-tgt-<efp16>-<sfp16>. Only provenance-verified ones count.
"""
import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

POLICY = "sandbox-cert-policy/1"
WORKFLOW = ".github/workflows/certification.yml"
SLATES = "data/slates"
EXCLUDE = ("data/slates/", "docs/", "README.md")
CONFIGS = ("off", "on")
SHARDS = 2
PKG_RE = re.compile(r"^data/slates/week-\d{2}/[a-z0-9-]+/items\.json$")
REPO = os.environ.get("GITHUB_REPOSITORY", "")
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
TOKEN = os.environ.get("GH_TOKEN", "")


def git(*a):
    return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout


def h(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def runtime():
    return {"python": sys.version.split()[0], "os": os.environ.get("ImageOS", "local"), "arch": os.uname().machine}


def fingerprints(sha):
    rows = [l.split("\t", 1) for l in git("ls-tree", "-r", "--full-tree", sha).splitlines()]
    engine = sorted((p, meta) for meta, p in rows if not p.startswith(EXCLUDE) and p != "README.md")
    efp = h({"policy": POLICY, "tree": engine, "runtime": runtime(), "configs": CONFIGS, "shards": SHARDS})
    try:
        stree = git("rev-parse", f"{sha}:{SLATES}").strip()
    except subprocess.CalledProcessError:
        stree = "ABSENT"
    sfp = h({"policy": POLICY, "slates": stree, "targeted": git("rev-parse", f"{sha}:tests/TARGETED.txt").strip()})
    return efp, sfp


class _NoAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Artifact downloads redirect to blob storage; forwarding the GitHub token there yields 401 (observed)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.headers.pop("Authorization", None); new.unredirected_hdrs.pop("Authorization", None)
        return new


_OPENER = urllib.request.build_opener(_NoAuthOnRedirect)


FAULT = os.environ.get("CERT_FAULT", "").strip()
_flaky = {"n": 0}


def api(path, raw=False, attempts=4):
    import time
    for i in range(attempts):
        try:
            if FAULT == "api-down":
                raise OSError("injected: API unavailable")
            if FAULT == "flaky-once" and _flaky["n"] == 0:
                _flaky["n"] += 1; raise OSError("injected: transient failure")
            req = urllib.request.Request(f"{API}{path}", headers={"Authorization": f"Bearer {TOKEN}", "Accept": "application/vnd.github+json"})
            with _OPENER.open(req, timeout=30) as r:
                return r.read() if raw else json.load(r)
        except Exception:
            if i == attempts - 1:
                raise
            time.sleep(2 ** i)


def approved_blob():
    return os.environ.get("APPROVED_WORKFLOW_BLOB", "").strip()


def verify_artifact(a, kind, efp, sfp=None, base_run=None):
    """Return (ok, reason, cert)."""
    if a.get("expired"):
        return False, "expired", None
    run_id = a["workflow_run"]["id"]
    run = api(f"/repos/{REPO}/actions/runs/{run_id}")
    if run["path"] != WORKFLOW:
        return False, f"untrusted workflow {run['path']}", None
    if run["event"] != "push":   # branch pushes of THIS repo are trusted only via the approved-workflows-tree check below
        return False, f"untrusted trigger {run['event']}@{run['head_branch']}", None
    if run["head_repository"]["full_name"] != REPO:
        return False, "fork", None
    blob = git("rev-parse", f"{run['head_sha']}:.github/workflows").strip()   # W10: whole workflows tree incl. verifier
    if not approved_blob() or blob != approved_blob():
        return False, f"workflows tree {blob[:12]} not approved", None
    import datetime as _dt
    max_h = float(os.environ.get("CERT_MAX_AGE_HOURS") or 24 * 30)
    age_h = (_dt.datetime.now(_dt.timezone.utc) - _dt.datetime.fromisoformat(a["created_at"].replace("Z", "+00:00"))).total_seconds() / 3600
    if age_h > max_h:
        return False, f"expired ({age_h:.2f} h > {max_h} h)", None
    if str(run_id) in {x.strip() for x in os.environ.get("CERT_REVOKED_RUNS", "").split(",") if x.strip()}:
        return False, "revoked run", None
    data = api(f"/repos/{REPO}/actions/artifacts/{a['id']}/zip", raw=True)
    if FAULT == "corrupt-download":
        data = data[:-7] + b"tamper!"
    dig = a.get("digest") or ""
    if dig and dig != "sha256:" + hashlib.sha256(data).hexdigest():
        return False, "artifact digest mismatch", None
    cert = json.loads(zipfile.ZipFile(io.BytesIO(data)).read("cert.json"))
    if cert.get("policy") != POLICY or cert.get("kind") != kind or cert.get("runId") != run_id:
        return False, "cert content/run mismatch", None
    if fingerprints(cert["sha"])[0] != cert["efp"] or cert["efp"] != efp:
        return False, "mislabelled EFP", None
    if run["head_sha"] != cert["sha"]:
        return False, "cert sha != producing run sha", None
    if sfp is not None and cert["sfp"] != sfp:
        return False, "SFP mismatch", None
    if base_run is not None and cert.get("baseFullRun") != base_run:
        return False, "targeted cert not bound to this FULL run", None
    need = {(c, s) for c in CONFIGS for s in range(1, SHARDS + 1)} if kind == "FULL" else {(c, 0) for c in CONFIGS}
    got = {(r["config"], r["shard"]) for r in cert["results"] if r["failed"] == 0 and r["errors"] == 0 and r["executed"]}
    if not need <= got:
        return False, "partial or failed results", None
    return True, "ok", cert


def find(kind, efp, sfp=None, base_run=None):
    name = f"cert-full-{efp}" if kind == "FULL" else f"cert-tgt-{efp}-{sfp}"
    arts = [] if FAULT == "missing" else api(f"/repos/{REPO}/actions/artifacts?name={name}&per_page=100").get("artifacts", [])
    log = []
    for a in sorted(arts, key=lambda a: a["created_at"], reverse=True):
        try:
            ok, why, cert = verify_artifact(a, kind, efp, sfp if kind == "TARGETED" else None, base_run)
        except Exception as e:  # fail closed
            ok, why, cert = False, f"verify error {e!r}", None
        log.append(f"{kind} artifact {a['id']} run {a['workflow_run']['id']}: {why}")
        if ok:
            return cert, log
    return None, log


def cmd_classify(a):
    efp, sfp = fingerprints(a.sha)
    full, log = find("FULL", efp)
    if full is None:
        dec = "RUN_FULL"
    elif full["sfp"] == sfp:
        dec = "PASS_REUSE_FULL"
    else:
        tgt, l2 = find("TARGETED", efp, sfp, full["runId"]); log += l2
        if tgt:
            dec = "PASS_REUSE_TARGETED"
        else:
            changed = [p for p in git("diff", "--name-only", "--no-renames", full["sha"], a.sha, "--", SLATES).splitlines() if p]
            dec = "RUN_TARGETED" if changed and all(PKG_RE.match(p) for p in changed) else "RUN_FULL"
    out(dict(decision=dec, efp=efp, sfp=sfp, base_run=str(full["runId"]) if full else ""))
    print("\n".join(log) or "no certificates found"); print("DECISION", dec)


def out(d):
    with open(os.environ.get("GITHUB_OUTPUT", "/dev/stdout"), "a") as fh:
        for k, v in d.items():
            fh.write(f"{k}={v}\n")


def cmd_has_full(a):
    try:
        cert, log = find("FULL", a.efp)
    except Exception as e:   # cannot decide -> run the tests (never skip on uncertainty)
        cert, log = None, [f"has-full lookup failed ({e!r}) -> running tests"]
    print("\n".join(log)); out({"has": "true" if cert else "false"})


def cmd_shard_files(a):
    files = sorted(p for p in os.listdir("tests") if p.startswith("test_") and p.endswith(".py"))
    print(" ".join("tests/" + f for i, f in enumerate(files) if i % a.of == a.shard - 1))


def cmd_result(a):
    failed = errors = passed = 0
    if a.executed == "true" and os.path.exists(a.junit):
        r = ET.parse(a.junit).getroot(); s = r if r.tag == "testsuite" else r.find("testsuite")
        failed, errors = int(s.get("failures", 0)), int(s.get("errors", 0)); passed = int(s.get("tests", 0)) - failed - errors - int(s.get("skipped", 0))
    json.dump({"config": a.config, "shard": a.shard, "failed": failed, "errors": errors, "passed": passed,
               "executed": a.executed == "true", "runId": int(os.environ.get("GITHUB_RUN_ID", 0))}, open(a.out, "w"))


def load_results(d):
    res = []
    for root, _, files in os.walk(d):
        for f in files:
            if f.startswith("result-") and f.endswith(".json"):
                res.append(json.load(open(os.path.join(root, f))))
    return res


def seal(a, kind):
    run = int(os.environ["GITHUB_RUN_ID"])
    res = [r for r in load_results(a.results) if r["runId"] == run]
    need = {(c, s) for c in CONFIGS for s in range(1, SHARDS + 1)} if kind == "FULL" else {(c, 0) for c in CONFIGS}
    got = {(r["config"], r["shard"]) for r in res if r["executed"] and r["failed"] == 0 and r["errors"] == 0}
    if not need <= got:
        print(f"REFUSING to seal {kind}: have {sorted(got)}, need {sorted(need)}"); return
    if fingerprints(a.sha) != (a.efp, a.sfp):
        print("REFUSING: fingerprints changed"); return
    cert = {"policy": POLICY, "kind": kind, "efp": a.efp, "sfp": a.sfp, "sha": a.sha, "runId": run, "results": res,
            "baseFullRun": int(a.base_run) if getattr(a, "base_run", None) else None, "runtime": runtime()}
    json.dump(cert, open(a.out, "w"), indent=1); print(f"SEALED {kind} efp={a.efp[:16]} sfp={a.sfp[:16]} run={run}")


def cmd_decide(a):
    efp, sfp = fingerprints(a.sha)
    full, log = find("FULL", efp)
    ok = False; why = "no valid FULL certificate"
    if full and full["sfp"] == sfp:
        ok, why = True, f"FULL cert run {full['runId']}"
    elif full:
        tgt, l2 = find("TARGETED", efp, sfp, full["runId"]); log += l2
        ok, why = (True, f"TARGETED cert run {tgt['runId']} on FULL run {full['runId']}") if tgt else (False, "no valid TARGETED certificate")
    msg = "\n".join(log + [f"GATE {'PASS' if ok else 'FAIL'}: sha={a.sha[:12]} efp={efp[:16]} sfp={sfp[:16]} — {why}"])
    print(msg)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write("```\n" + msg + "\n```\n")
    sys.exit(0 if ok else 1)


def main():
    p = argparse.ArgumentParser(); sp = p.add_subparsers(dest="cmd", required=True)
    for n in ("classify", "decide"):
        s = sp.add_parser(n); s.add_argument("--sha", required=True)
    s = sp.add_parser("has-full"); s.add_argument("--efp", required=True)
    s = sp.add_parser("shard-files"); s.add_argument("--shard", type=int, required=True); s.add_argument("--of", type=int, required=True)
    s = sp.add_parser("result"); [s.add_argument(x, required=True) for x in ("--config", "--junit", "--executed", "--out")]; s.add_argument("--shard", type=int, required=True)
    for n in ("seal-full", "seal-tgt"):
        s = sp.add_parser(n); [s.add_argument(x, required=True) for x in ("--efp", "--sfp", "--sha", "--results", "--out")]; s.add_argument("--base-run", default="")
    a = p.parse_args()
    {"classify": cmd_classify, "decide": cmd_decide, "has-full": cmd_has_full, "shard-files": cmd_shard_files,
     "result": cmd_result, "seal-full": lambda a: seal(a, "FULL"), "seal-tgt": lambda a: seal(a, "TARGETED")}[a.cmd](a)


if __name__ == "__main__":
    main()
