
import base64, gzip, json, os, time, urllib.request, urllib.error
API = "https://api.github.com/repos/" + os.environ["GITHUB_REPOSITORY"]
TOK = os.environ["GH_TOKEN"]
CATEGORY = os.environ.get("W14B_CATEGORY", "/language:javascript-typescript")
LANG = CATEGORY.split(":")[-1]
ENV = json.dumps({"build-mode": "none", "category": CATEGORY, "language": LANG, "runner": "[\"ubuntu-latest\"]"}, separators=(",", ":"))

def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(API + path, data=data, method=method, headers={
        "Authorization": "Bearer " + TOK, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json", "User-Agent": "w14b-probe"})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw[:300].decode(errors="replace")

def alerts(tag, ref):
    q = "/code-scanning/alerts?per_page=100&tool_name=CodeQL" + ("&ref=" + ref if ref else "")
    s, j = call("GET", q)
    print("W14B", tag, "CodeQL alerts", ref or "(default branch)", ":", s, [(a["number"], a["state"], a["rule"]["id"]) for a in j] if isinstance(j, list) else j, flush=True)

def sarif():
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.27.7", "rules": []}},
                     "automationDetails": {"id": CATEGORY + "/"}, "results": []}]}
    return base64.b64encode(gzip.compress(json.dumps(doc).encode())).decode()

ref = os.environ.get("W14B_REF") or "refs/heads/main"
sha = os.environ.get("W14B_SHA")
if not sha:
    s, j = call("GET", "/git/ref/" + ref[len("refs/"):])
    sha = j["object"]["sha"]
print("W14B target ref", ref, "sha", sha, "| own run", os.environ["GITHUB_RUN_ID"], "| actor", os.environ["GITHUB_ACTOR"], "| event", os.environ["GITHUB_EVENT_NAME"], "| workflow ref", os.environ.get("GITHUB_WORKFLOW_REF"), flush=True)
rows = {
  "advanced": dict(analysis_key=".github/workflows/w14b-upload.yml:probe", environment="{}"),
  "dynamic": dict(analysis_key="dynamic/github-code-scanning/codeql:analyze", environment=ENV),
  # minimality rows: one variable at a time
  "adv-env": dict(analysis_key=".github/workflows/w14b-upload.yml:probe", environment=ENV),
  "dyn-noenv": dict(analysis_key="dynamic/github-code-scanning/codeql:analyze", environment="{}"),
  "dyn-otherjob": dict(analysis_key="dynamic/github-code-scanning/codeql:other", environment="{}"),
  "dyn-prefix": dict(analysis_key="dynamic/x:y", environment="{}"),
  "dyn-case": dict(analysis_key="Dynamic/github-code-scanning/codeql:analyze", environment="{}"),
  "dyn-suffix": dict(analysis_key=".github/workflows/dynamic/github-code-scanning/codeql:analyze", environment="{}"),
}
alerts("before", ref if ref != "refs/heads/main" else "")
for name in os.environ["W14B_ROWS"].split(","):
    cfg = rows[name]
    body = {"commit_oid": sha, "ref": ref, "analysis_key": cfg["analysis_key"], "analysis_name": "w14b", "sarif": sarif(),
            "workflow_run_id": int(os.environ["GITHUB_RUN_ID"]), "workflow_run_attempt": 1,
            "checkout_uri": "file:///home/runner/work/x/x", "environment": cfg["environment"],
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool_names": ["CodeQL"]}
    if os.environ.get("W14B_BASE_REF"):
        body["base_ref"] = os.environ["W14B_BASE_REF"]
        body["base_sha"] = os.environ["W14B_BASE_SHA"]
    s, j = call("PUT", "/code-scanning/analysis", body)
    print("W14B ROW", name, "PUT /code-scanning/analysis analysis_key=%s ref=%s ->" % (cfg["analysis_key"], ref), s, json.dumps(j)[:300], flush=True)
    sid = j.get("id") if isinstance(j, dict) else None
    if sid:
        for _ in range(25):
            time.sleep(4)
            s2, j2 = call("GET", "/code-scanning/sarifs/%s" % sid)
            if isinstance(j2, dict) and j2.get("processing_status") in ("complete", "failed"):
                print("W14B ROW", name, "processing_status =", j2.get("processing_status"), "errors =", j2.get("errors"), flush=True)
                break
        time.sleep(6)
    alerts("after " + name, ref if ref != "refs/heads/main" else "")
