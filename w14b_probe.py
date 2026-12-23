
import base64, gzip, json, os, sys, time, urllib.request, urllib.error
API = "https://api.github.com/repos/" + os.environ["GITHUB_REPOSITORY"]
TOK = os.environ["GH_TOKEN"]
CATEGORY = "/language:javascript-typescript"
ENV = json.dumps({"build-mode": "none", "category": CATEGORY, "language": "javascript-typescript", "runner": "[\"ubuntu-latest\"]"}, separators=(",", ":"))

def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(API + path, data=data, method=method, headers={
        "Authorization": "Bearer " + TOK, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json", "User-Agent": "CodeQL-Action/3.28.0"})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw[:300].decode(errors="replace")

def alerts(tag):
    s, j = call("GET", "/code-scanning/alerts?per_page=100&tool_name=CodeQL")
    print("W14B", tag, "CodeQL alerts:", s, [(a["number"], a["state"]) for a in j] if isinstance(j, list) else j, flush=True)

def sarif():
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.27.7", "rules": []}},
                     "automationDetails": {"id": CATEGORY + "/"}, "results": []}]}
    return base64.b64encode(gzip.compress(json.dumps(doc).encode())).decode()

s, j = call("GET", "/git/ref/heads/main")
sha = j["object"]["sha"]
print("W14B main", sha, "own run", os.environ["GITHUB_RUN_ID"], "actor", os.environ["GITHUB_ACTOR"], flush=True)
rows = {
  "advanced": dict(analysis_key=".github/workflows/w14b-upload.yml:probe", workflow_run_id=int(os.environ["GITHUB_RUN_ID"]), environment="{}"),
  "dynamic-ownrun": dict(analysis_key="dynamic/github-code-scanning/codeql:analyze", workflow_run_id=int(os.environ["GITHUB_RUN_ID"]), environment=ENV),
  "dynamic-realrun": dict(analysis_key="dynamic/github-code-scanning/codeql:analyze", workflow_run_id=int(os.environ["REAL_RUN"]), environment=ENV),
}
alerts("before")
for name in os.environ["ROWS"].split(","):
    cfg = rows[name]
    body = {"commit_oid": sha, "ref": "refs/heads/main", "analysis_key": cfg["analysis_key"], "analysis_name": "Push on main", "sarif": sarif(),
            "workflow_run_id": cfg["workflow_run_id"], "workflow_run_attempt": 1, "checkout_uri": "file:///home/runner/work/w14b-deleg/w14b-deleg",
            "environment": cfg["environment"], "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool_names": ["CodeQL"]}
    s, j = call("PUT", "/code-scanning/analysis", body)
    print("W14B ROW", name, "PUT /code-scanning/analysis analysis_key=%s workflow_run_id=%s ->" % (cfg["analysis_key"], cfg["workflow_run_id"]), s, json.dumps(j)[:300], flush=True)
    sid = j.get("id") if isinstance(j, dict) else None
    if sid:
        for _ in range(25):
            time.sleep(4)
            s2, j2 = call("GET", "/code-scanning/sarifs/%s" % sid)
            if isinstance(j2, dict) and j2.get("processing_status") in ("complete", "failed"):
                print("W14B ROW", name, "processing_status =", j2.get("processing_status"), "errors =", j2.get("errors"), flush=True)
                break
        time.sleep(6)
    alerts("after " + name)
