# SPDX-License-Identifier: EPL-2.0
"""Exercise running registry apps on Eclipse M2 Compose. Recheck saved jobs with GET only."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import re
import tarfile
import time
import uuid

# Independent expectations from the upstream reference environment. Its fixture
# server returns empty reports for unmatched PURLs, including the allow control.
INPUTS = {
    "allow": {"purl": "pkg:npm/lodash@4.18.0"},
    "review": {"purl": "pkg:npm/lodash@4.17.20"},
    "deny": {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
    "defer": {"digest": {"algorithm": "sha256", "value": hashlib.sha256(b"").hexdigest()}},
}
FINDINGS = {
    "review": {"osv": ("GHSA-35jh-r3h4-6jhm", "high"), "ossindex": ("CVE-2021-23337", "high")},
    "deny": {"osv": ("GHSA-jfh8-c2jp-5v3q", "critical"), "ossindex": ("CVE-2021-44228", "critical")},
}
MONITORS = {"java": "registry-polling", "node": "npm-polling", "python": "sdk-polling"}
UPLOAD = Path(__file__).resolve().parents[1] / "samples" / "scintx-demo-allow-1.0.0.tgz"
UNLISTED = ("pkg:npm/scintx-demo-deny@1.0.0", "invalid-purl")
GUARD_ERROR = {"error": "Choose a package URL from the official M2 samples"}


def registry_action(service, action):
    """OpenJavaesque reviews what the other registries defer."""
    return "review" if service == "java" and action == "defer" else action


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def request(port, path, method="GET", body=None, media="application/json", status=200):
    """Use loopback directly without a proxy, redirects or automatic submission retries."""
    connection = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        connection.request(method, path, body, {"Content-Type": media} if body else {})
        response = connection.getresponse()
        require(response.status == status, f"{method} :{port}{path} returned {response.status}, expected {status}")
        return json.load(response) if status != 404 else None
    finally:
        connection.close()


def npm_archive(name):
    """Use a unique package so repeated runs need no database reset."""
    manifest = json.dumps({"name": name, "version": "1.0.0"}).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz", compresslevel=6) as archive:
        entry = tarfile.TarInfo("package/package.json")
        entry.size = len(manifest)
        archive.addfile(entry, io.BytesIO(manifest))
    return stream.getvalue()


def submit(port, case):
    if case == "npm":
        name = "scintx-check-" + uuid.uuid4().hex
        filename = name + "-1.0.0.tgz"
        data = npm_archive(name)
        body = {"name": name, "versions": {"1.0.0": {"name": name, "version": "1.0.0"}},
                "_attachments": {filename: {"data": base64.b64encode(data).decode(), "length": len(data)}}}
        response = request(port, "/npm/" + name, "PUT", body, status=201)
        require(response["scan"] == "pending", "Missing pending npm scan")
        row, = [r for r in request(port, "/api/scans")["scans"] if r.get("filename") == filename]
        return {"jobId": row["jobId"], "submissionId": row["submissionId"], "name": name,
                "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    if case == "upload":
        boundary = "m2-" + uuid.uuid4().hex
        header = (f'--{boundary}\r\nContent-Disposition: form-data; name="content"; filename="{UPLOAD.name}"'
                  '\r\nContent-Type: application/gzip\r\n\r\n')
        body = header.encode() + UPLOAD.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
        receipt = request(port, "/jobs", "POST", body, "multipart/form-data; boundary=" + boundary, 202)
    else:
        receipt = request(port, "/jobs", "POST", INPUTS[case], status=202)
    return {"jobId": receipt["id"], "submissionId": receipt.get("submissionId")}


def check_reports(gateway, job, action, policy_id):
    sid = job["submissionId"]
    require(re.fullmatch("submission-[a-f0-9]{32}", sid or ""), "Missing gateway submission ID")
    path = "/v1/submissions/" + sid
    snapshot = request(gateway, path)
    aggregate = request(gateway, path + "/aggregate-report")
    policy = request(gateway, path + "/policy-report")
    require(sid == snapshot["id"] == aggregate["submission"]["id"] == policy["submissionId"]
            and policy["aggregateReportId"] == aggregate["id"]
            and snapshot == job["snapshot"] and aggregate == snapshot["aggregateReport"]
            and policy == snapshot["policyReport"] == job["policyReport"]
            and aggregate["providerReports"] == snapshot["reports"]
            and policy["artifact"] == snapshot["artifact"] == aggregate["artifact"],
            f"{sid} saved registry evidence differs from the gateway")
    unsupported = action == "defer"
    verdict = {"deny": "violated", "defer": "undetermined"}.get(action, "satisfied")
    evidence = "unavailable" if unsupported else "complete"
    state = ("failed", "unsupported_artifact") if unsupported else ("completed", "all_providers_completed")
    require((snapshot["status"], snapshot["reason"]) == state
            and verdict == snapshot["policyVerdict"] == policy["policyVerdict"] == job["gatewayPolicyVerdict"]
            and evidence == snapshot["evidenceStatus"] == policy["evidenceStatus"] == job["gatewayEvidenceStatus"]
            and policy["policy"] == {"id": policy_id, "version": "1.0.0"},
            f"{sid} unexpected processing, verdict or evidence")
    # Only the demo policy adds a note when no provider could check the input.
    uncovered = unsupported and policy_id == "package-publication"
    notes = ["needs-review"] if action == "review" else ["vulnerabilities-not-covered"] if uncovered else []
    require([r["id"] for r in policy["violations"]] == (["critical-vulnerability"] if action == "deny" else [])
            and [r["id"] for r in policy["annotations"]] == notes
            and policy.get("unresolvedRules", []) == (["critical-vulnerability", "known-malware"] if unsupported else []),
            f"{sid} wrong rules")
    reports = {r["provider"]: r for r in snapshot["reports"]}
    runs = {r["provider"]: r for r in aggregate["providerRuns"]}
    require(reports.keys() == {"osv", "ossindex"} and len(snapshot["reports"]) == 2
            and len(runs) == len(aggregate["providerRuns"]) == (0 if unsupported else 2),
            f"{sid} wrong provider set")
    hits = []
    for name, report in reports.items():
        checks = [c for cap in report["capabilities"].values() for c in cap["checks"].values()]
        if unsupported:
            require(checks and all(c["error"]["code"] == "unsupported_artifact_input" for c in checks),
                    f"{sid} wrong {name} error")
        else:
            require(runs[name]["id"] == report["providerRunId"] and runs[name]["reportId"] == report["id"]
                    and runs[name]["status"] == "completed", f"{sid} missing completed run for {name}")
        hits.extend((name, f["id"], f["severity"]) for check in checks for f in check["findings"])
    expected = FINDINGS.get(action, {})
    require(sorted(hits) == sorted((name, *finding) for name, finding in expected.items()),
            f"{sid} unexpected normalized findings {hits}")
    # Node records one audit row per finding. Java and Python nest findings in each check.
    audit = job["evidence"]
    require({r["provider"] for r in audit} == reports.keys()
            and all(r["providerRunId"] == reports[r["provider"]]["providerRunId"] for r in audit),
            f"{sid} registry audit trail lost the provider identity")
    recorded = [(r["provider"], r["findingId"], r["severity"]) for r in audit if "findingId" in r]
    recorded.extend((r["provider"], f["id"], f["severity"]) for r in audit for f in r.get("findings", []))
    require(sorted(recorded) == sorted(hits), f"{sid} registry audit trail changed a finding")
    citations = [(e["provider"], e["findingId"], e["providerRunId"], e["providerReportId"])
                 for rule in policy["annotations"] + policy["violations"]
                 for match in rule["matches"] for e in match["evidence"] if e["type"] == "finding"]
    require(sorted(citations) == sorted((k, v[0], runs[k]["id"], reports[k]["id"]) for k, v in expected.items()),
            f"{sid} incorrect policy evidence citations")
    return snapshot


def check_job(service, port, gateway, case, ref, policy_id="baseline-security"):
    job_id = ref["jobId"]
    require(re.fullmatch("[a-f0-9-]{32,36}", job_id), f"Invalid job ID {job_id}")
    deadline = time.monotonic() + 60
    while True:
        job = request(port, "/jobs/" + job_id)
        if job["status"] in ("terminal", "error", "ambiguous"):
            break
        require(time.monotonic() < deadline, f"{service} {case} timed out at {job['status']}")
        time.sleep(0.25)
    tag = f"{service} {case} {job_id}"
    require(job["id"] == job_id and job["monitor"] == MONITORS[service]
            and job.get("submissionId") == ref["submissionId"], tag + " receipt changed")
    outcome = "defer" if case in ("upload", "npm") else case
    action = registry_action(service, outcome)
    require(job["status"] == "terminal" and job["action"] == action and job["visible"] is (action == "allow")
            and job["activity"][-1]["kind"] == "decision" and job["activity"][-1]["detail"] == action,
            tag + f" unexpected action {job.get('action')} ({job.get('reason')})")
    snapshot = check_reports(gateway, job, outcome, policy_id)
    if case in ("upload", "npm"):
        meta = snapshot["artifact"]["contentMeta"]
        if case == "npm":
            name = ref["name"]
            require(re.fullmatch("scintx-check-[a-f0-9]{32}", name), "Wrong npm name")
            filename, sha, size = name + "-1.0.0.tgz", ref["sha256"], ref["size"]
            request(port, "/npm/" + name, status=404)
            request(port, f"/npm/{name}/-/{filename}", status=404)
        else:
            filename, sha, size = UPLOAD.name, hashlib.sha256(UPLOAD.read_bytes()).hexdigest(), UPLOAD.stat().st_size
        require(job["inputKind"] == "content" and meta["filename"] == job["filename"] == filename
                and meta["sha256"] == sha and meta["sizeBytes"] == size, tag + " wrong uploaded bytes")
    else:
        kind, = INPUTS[case]
        require(job["inputKind"] == kind and job[kind] == INPUTS[case][kind]
                and snapshot["artifact"] == INPUTS[case], tag + " wrong artifact")
    return {**ref, "status": "terminal", "action": action, "visible": job["visible"],
            "verdict": snapshot["policyVerdict"], "evidence": snapshot["evidenceStatus"],
            "snapshotSha256": hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()}


def check_guard(port, saved):
    # The official fixture server would return empty reports for an unknown
    # PURL. Reject it before allocating a job, even if it looks like a deny sample.
    scans = request(port, "/api/scans")["scans"]
    prior = sorted(r["jobId"] for r in scans if r.get("purl") in UNLISTED)
    if saved is None:
        # A failed submission could leave a row without its original PURL.
        before = sorted(r["jobId"] for r in scans)
        for purl in UNLISTED:
            error = request(port, "/jobs", "POST", {"purl": purl}, status=422)
            require(error == GUARD_ERROR, f"Unexpected guard response for {purl}: {error}")
            after = sorted(r["jobId"] for r in request(port, "/api/scans")["scans"])
            require(before == after, f"Registry :{port} changed jobs for a rejected input")
    else:
        require(prior == saved["guard"]["priorJobs"], f"Registry :{port} changed rejected inputs on restart")
    return {"priorJobs": prior, "rejected": list(UNLISTED), "httpStatus": 422, "body": GUARD_ERROR}


def check_registry(service, port, gateway, saved):
    meta = request(port, "/api/registry")
    require(meta["monitor"] == MONITORS[service], f"Wrong registry at {port}")
    seeds = request(port, "/api/examples")["examples"]
    require(sorted(row["action"] for row in seeds) == sorted(registry_action(service, case) for case in INPUTS),
            f"{service} expected four official starter jobs")
    previous = {row["jobId"]: row for row in request(port, "/api/scans")["scans"]}
    results = {}
    for row in seeds:
        key = row["jobId"]
        ref = {"jobId": key, "submissionId": previous[key]["submissionId"]}
        # The digest is the only starter without a package URL.
        case = row["action"] if previous[key].get("purl") else "defer"
        results["starter-" + case] = check_job(service, port, gateway, case, ref)
    guard = check_guard(port, saved)
    cases = [*INPUTS, "upload"] + (["npm"] if service == "node" else [])
    refs = {case: saved["jobs"][case] if saved is not None else submit(port, case) for case in cases}
    for case, ref in refs.items():
        require(saved is not None or ref["jobId"] not in previous, f"{service} reused an old job")
        results[case] = check_job(service, port, gateway, case, ref)
    listings = request(port, "/packages")["packages"]
    public = {r["jobId"]: r for r in listings}
    require(len(public) == len(listings), f"{service} duplicate listings")
    # Repeated runs can leave legitimate publications. Account for every public
    # entry, with the verified job taking precedence over an older scan summary.
    known = {**previous, **{row["jobId"]: row for row in results.values()}}
    expected = {key: row["submissionId"] for key, row in known.items()
                if row["status"] == "terminal" and row["action"] == "allow" and row["visible"] is True}
    require(public.keys() == expected.keys(), f"{service} missing or unexpected public listing")
    for key, entry in public.items():
        require(entry["submissionId"] == expected[key] and entry["purl"] == INPUTS["allow"]["purl"],
                f"{service} wrong public entry")
    report = {"jobs": results, "guard": guard}
    require(saved is None or saved == report, f"{service} saved IDs, evidence or decisions changed")
    print(f"PASS {service}: {len(results)} registry jobs and publication access", flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="Create jobs and save results in a new file")
    mode.add_argument("--recheck", type=Path, help="Use only GET requests to verify saved jobs")
    for name, port in zip(("gateway", *MONITORS), range(19090, 19094)):
        parser.add_argument("--" + name + "-port", type=int, default=port)
    args = parser.parse_args()
    if args.output and (args.output.exists() or not args.output.parent.is_dir()):
        parser.error("Choose a new file in an existing directory")
    saved = json.loads(args.recheck.read_bytes()) if args.recheck else None
    if args.recheck:
        require(isinstance(saved, dict) and saved.keys() == MONITORS.keys()
                and all(isinstance(v, dict) and isinstance(v.get("guard"), dict) and isinstance(v.get("jobs"), dict)
                        for v in saved.values()), "Invalid saved run")
    require(request(args.gateway_port, "/readyz")["status"] == "ready", "Gateway not ready")
    with ThreadPoolExecutor(max_workers=3) as pool:
        checks = {name: pool.submit(check_registry, name, getattr(args, name + "_port"), args.gateway_port,
                                    saved[name] if args.recheck else None) for name in MONITORS}
        results = {name: check.result() for name, check in checks.items()}
    rows = [row for registry in results.values() for row in registry["jobs"].values()]
    ids = [row["submissionId"] for row in rows if row["submissionId"]]
    require(len(rows) == len({r["jobId"] for r in rows}) == len(ids) == len(set(ids)) == 28,
            "Missing or reused registry job or gateway submission")
    if args.output:
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(results, output, indent=2)
            output.write("\n")
    checks = "6 HTTP 422 rejections" if args.output else "6 saved guard checks (GET only)"
    print(f"PASS 12 starters, 16 additional submissions, {checks} and blocked npm metadata/tarball")


if __name__ == "__main__":
    main()
