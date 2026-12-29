# SPDX-License-Identifier: EPL-2.0
"""Check the default registries and SDK conformance in separate Compose projects."""
import concurrent.futures
from functools import partial
import hashlib
import importlib.util
import json
import os
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1]
GATEWAY = Path(os.environ.get("SCINTX_GATEWAY_DIR", DEMO.parent / "scintx")).resolve()
SDK_TESTS = Path(os.environ.get("SCINTX_FIXTURES_DIR", DEMO.parent / "scintx-sdk-python/tests")).resolve()
FIXTURES = SDK_TESTS / "fixtures/m2"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text())
# The gateway reports a verdict; each registry chooses its own action from it.
ACTIONS = json.loads((DEMO / "samples" / "conformance-actions.json").read_text())["cases"]
# OpenJavaesque has no defer action. It reviews what the other registries defer.
HELD = {"java": "review", "node": "defer", "python": "defer"}
PROJECT = "scintx-m2-test-" + uuid.uuid4().hex[:10]
ENV = {**os.environ, "SCINTX_TOKEN": secrets.token_hex(24),
       "GATEWAY_PORT": "0", "JAVA_PORT": "0", "TYPESCRIPT_PORT": "0", "PYTHON_PORT": "0",
       "SCINTX_GATEWAY_DIR": str(GATEWAY), "SCINTX_FIXTURES_DIR": str(SDK_TESTS),
       "POLL_INTERVAL_MS": "300", "SCINTX_SEED_SAMPLES": "0"}
PATTERNS = {"java": "registry-polling", "python": "sdk-polling", "node": "npm-polling"}
LANGUAGES = {"java": ("java", "Java"), "python": ("python", "Python"), "node": ("typescript", "JS/TS")}
BRANDS = {"java": "OpenJavaesque", "python": "The Pip Stop", "node": "The Node Lode"}
ACTIVITY = {"java": ["submitted", "registry_poll", "decision"],
            "python": ["submitted", "sdk_wait", "sdk_callback", "decision"],
            "node": ["submitted", "snapshot_fetch", "decision"]}
UPLOAD = bytes(range(256)) * 513 + b"\x00\xff\r\n"
UPLOAD_NAME = "reference-upload.jar"
UPLOAD_MEDIA = "application/octet-stream"
POLICY = "package-publication"
# Gateway verdict, evidence status, violations and annotations for each Java starter.
JAVA_RULES = {
    "inkwell-syntax": ("satisfied", "complete", [], []),
    "canopy-outline": ("satisfied", "complete", [], []),
    "atlas-export-3.1.0": ("satisfied", "complete", [], ["accepted-risk"]),
    "folio-preview": ("satisfied", "complete", [], ["needs-review"]),
    "atlas-export-3.2.0": ("violated", "complete", ["critical-vulnerability"], []),
    "brass-indent": ("violated", "complete", ["known-malware"], []),
    "glyph-bridge": ("satisfied", "partial", [], ["provider-run-incomplete"]),
    "java-archive-upload": ("undetermined", "unavailable", [], ["vulnerabilities-not-covered"]),
}


def expected_action(service, action):
    return HELD[service] if action == "defer" else action


def comparable(job):
    """Replace the IDs, times and counts that differ between two scans of one package."""
    def clean(value, name=""):
        if isinstance(value, dict):
            return {key: clean(item, key) for key, item in value.items() if key != "count"}
        if isinstance(value, list):
            return [clean(item, name) for item in value]
        if name == "durationMs":
            return 0
        if not isinstance(value, str):
            return value
        value = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+Z", "TIME", value)
        value = re.sub(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", "JOB", value)
        # The gateway derives its configuration revision from its settings.
        return re.sub(r"\b[0-9a-f]{32}\b|\b[0-9a-f]{12}\b", "ID", value)
    return clean(job)


def check_decision(job, key):
    """The registry must record its decision apart from the verdict it started from."""
    decision, policy = job["decision"], job["policyReport"]
    by_verdict = {"satisfied": "allow", "violated": "deny", "undetermined": "review"}[policy["policyVerdict"]]
    basis = "verdict" if job["action"] == by_verdict else (
        "annotation" if policy["policyVerdict"] == "satisfied" else "baseline_exception")
    require((decision["byVerdict"], decision["action"], decision["basis"]) == (by_verdict, job["action"], basis)
            and decision["at"] and decision["reason"] == job["reason"], f"{key}: wrong decision record {decision}")
    marks = job["policyRules"]
    # The registry only explains reports from the policy file it can read.
    require(marks["available"] is (policy["policy"]["id"] == POLICY), f"{key}: wrong policy file")
    if marks["available"]:
        matched = sorted(rule["id"] for rule in marks["rules"] if rule["mark"] == "matched")
        unresolved = sorted(rule["id"] for rule in marks["rules"] if rule["mark"] == "not_evaluated")
        require(matched == sorted(rule["id"] for rule in policy["violations"] + policy["annotations"])
                and unresolved == sorted(policy.get("unresolvedRules", [])), f"{key}: wrong rule marks {marks}")


def compose_project(project, env, files, *args, capture=False):
    cmd = ["docker", "compose", "--env-file", str(DEMO / ".env.example"), "-p", project]
    for path in files:
        cmd.extend(["-f", str(DEMO / path)])
    return subprocess.run([*cmd, *args], check=True, env=env, stdout=subprocess.PIPE if capture else None,
                          text=True).stdout


compose = partial(compose_project, PROJECT, ENV, ("compose.m2.yaml", "tests/compose.sdk.yaml"))


def endpoint(service, port=3000):
    return "http://" + compose("port", service, str(port), capture=True).strip()


def http(url, data=None, headers=None):
    raw = data if isinstance(data, bytes) else json.dumps(data).encode() if data is not None else None
    headers = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, raw, headers)
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.load(response)


def wait(get, predicate, seconds=60):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            last = get()
            if predicate(last):
                return last
        except (OSError, ValueError) as exc:
            last = type(exc).__name__
        time.sleep(0.15)
    raise AssertionError(f"condition timed out (last status: {last.get('status') if isinstance(last, dict) else last})")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def evidence(snapshot):
    return sorted((r["provider"], cap, name, check["status"], check.get("error", {}).get("code"),
                   tuple(sorted((f["id"], f["severity"]) for f in check["findings"])))
                  for r in snapshot.get("reports", []) for cap, coverage in r["capabilities"].items()
                  for name, check in coverage["checks"].items())


def verify_saved_reports(job, gateway):
    url = gateway + "/v1/submissions/" + job["submissionId"]
    headers = {"Authorization": "Bearer " + ENV["SCINTX_TOKEN"]}
    snapshot = http(url, headers=headers)
    policy = http(url + "/policy-report", headers=headers)
    aggregate = http(url + "/aggregate-report", headers=headers)
    require(job["snapshot"] == snapshot and snapshot["id"] == job["submissionId"]
            and snapshot["aggregateReport"] == aggregate
            and job["policyReport"] == policy == snapshot["policyReport"]
            and job["gatewayPolicyVerdict"] == policy["policyVerdict"]
            and job["gatewayEvidenceStatus"] == policy["evidenceStatus"],
            f"Saved submission, evidence or policy differs from gateway for {job['id']}")
    return snapshot


def upload(base, content=UPLOAD, filename=UPLOAD_NAME, media_type=UPLOAD_MEDIA):
    boundary = "scintx-" + uuid.uuid4().hex
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="content"; filename="{filename}"\r\n'
            f"Content-Type: {media_type}\r\n\r\n").encode() + content + f"\r\n--{boundary}--\r\n".encode()
    return http(base + "/jobs", body, {"Content-Type": "multipart/form-data; boundary=" + boundary})


def run_case(service, case, urls, gateway):
    base = urls[service]
    is_file = "contentBase64" in case["input"]
    receipt = upload(base) if is_file else http(base+"/jobs", case["input"]["artifact"])
    path = base+"/jobs/"+receipt["id"]
    job = wait(lambda: http(path), lambda j: j["status"] in {"terminal","error","ambiguous"})
    if case["httpStatus"] == 422:
        require(job["status"] == "error" and not job.get("submissionId") and not job.get("action")
                and job["visible"] is False and not job.get("snapshot"),
                f"{service} accepted an invalid package URL")
        print(service, case["name"], "rejected, private", flush=True)
        return None
    expected = json.loads((FIXTURES / case["terminal"]).read_text())
    require(job["id"] == receipt["id"] and job["submissionId"] == receipt["submissionId"],
            f"{service} {case['name']} lost its saved identity")
    require(job["status"]=="terminal" and job["monitor"]==PATTERNS[service], f"{service} {case['name']} job state")
    require(job["action"]==expected_action(service, ACTIONS[case["name"]]) and job["visible"]==(job["action"]=="allow"),
            f"{service} {case['name']} registry decision {job['action']}")
    events = job["activity"]
    require([event["kind"] for event in events] == ACTIVITY[service]
            and all(event["at"] for event in events) and events[-1]["detail"] == job["action"],
            f"{service} {case['name']} recorded unexpected activity: {events}")
    snapshot = verify_saved_reports(job, gateway)
    require(job["snapshot"]==snapshot and snapshot["status"]==case["status"] and
            evidence(snapshot)==evidence(expected), f"{service} {case['name']} evidence")
    if service == "java":
        check_decision(job, f"java {case['name']}")
    require(job["gatewayPolicyVerdict"] == case["expectedPolicyVerdict"]
            and job["gatewayEvidenceStatus"] == case["expectedEvidenceStatus"],
            f"{service} {case['name']} unexpected gateway verdict or evidence")
    if is_file:
        meta = snapshot["artifact"]["contentMeta"]
        require(meta["sha256"] == hashlib.sha256(UPLOAD).hexdigest()
                and meta["sizeBytes"] == len(UPLOAD) and meta["filename"] == UPLOAD_NAME
                and meta["mediaType"] == UPLOAD_MEDIA, f"{service} changed the uploaded file")
        require(job["inputKind"] == "content" and job["filename"] == UPLOAD_NAME and job["purl"] is None
                and job["action"] == HELD[service] and job["visible"] is False, f"{service} file publication")
        require(all(item["jobId"] != job["id"] for item in http(base + "/packages")["packages"]),
                f"{service} private upload appeared in the public catalog")
    elif digest := case["input"]["artifact"].get("digest"):
        require(job["inputKind"] == "digest" and job["digest"] == digest == snapshot["artifact"]["digest"]
                and job["purl"] is None and job["filename"] is None and job["action"] == HELD[service]
                and not job["visible"], f"{service} digest identity and private decision")
    else:
        require(job["inputKind"] == "purl" and job["purl"] == case["input"]["artifact"]["purl"],
                f"{service} {case['name']} PURL identity")
    if service == "node":
        require(job["completionSource"] == "npm-polling", "Expected npm worker completion")
    print(service, case["name"], snapshot["status"], job["action"], flush=True)
    return job["submissionId"]


def scan_index(base):
    scans = http(base + "/api/scans")["scans"]
    indexed = {row["jobId"]: row for row in scans}
    require(len(scans) == len(indexed), "Scan list contains a duplicate job")
    return indexed


def check_shared_inputs(service, base, manifest, gateway):
    submissions = set()
    require(http(base + "/samples/outcomes.json") == manifest, f"{service}: wrong sample download manifest")
    algorithm = {"java": "sha256", "node": "sha384", "python": "sha512"}[service]
    for sample in manifest["samples"]:
        with urllib.request.urlopen(base + "/samples/" + sample["file"], timeout=10) as response:
            archive = response.read()
        require(hashlib.sha256(archive).hexdigest() == sample["sha256"], f"{service}: wrong sample archive")
        digest = {"algorithm": algorithm, "value": sample[algorithm]}
        for kind in ("purl", "digest", "content"):
            if kind == "content":
                receipt = upload(base, archive, "renamed.tgz", "application/gzip")
            elif kind == "digest":
                receipt = http(base + "/jobs", {"digest": digest})
            else:
                receipt = http(base + "/jobs", {"purl": sample["purl"]})
            job = wait(lambda: http(base + "/jobs/" + receipt["id"]), lambda j: j["status"] == "terminal")
            snapshot = verify_saved_reports(job, gateway)
            tag = f"{service} {kind} {sample['action']}"
            require(snapshot["id"] not in submissions, tag + ": reused submission")
            submissions.add(snapshot["id"])
            action = expected_action(service, sample["action"] if kind == "purl" else "defer")
            require(job["inputKind"] == kind and job["action"] == action
                    and job["visible"] is (action == "allow"), tag + ": wrong decision")
            reports = snapshot["reports"]
            require({r["provider"] for r in reports} == {"osv", "ossindex"} and evidence(snapshot),
                    tag + ": missing provider evidence")
            if kind != "purl":
                require(snapshot["status"] == "failed" and job["gatewayEvidenceStatus"] == "unavailable"
                        and job["gatewayPolicyVerdict"] == "undetermined"
                        and all("resolvedPurl" not in (r.get("responseMetadata") or {}) for r in reports),
                        tag + ": raw inputs must stay private without a supporting adapter")
            if kind == "content":
                meta = snapshot["artifact"]["contentMeta"]
                require(meta["sha256"] == sample["sha256"] and meta["filename"] == "renamed.tgz",
                        tag + ": original upload lost")
            elif kind == "digest":
                require(snapshot["artifact"]["digest"] == digest, tag + ": original hash lost")
    changed = upload(base, archive + b"changed", sample["file"], "application/gzip")
    job = wait(lambda: http(base + "/jobs/" + changed["id"]), lambda j: j["status"] == "terminal")
    require(job["action"] == HELD[service] and job["snapshot"]["status"] == "failed"
            and all("resolvedPurl" not in (r.get("responseMetadata") or {}) for r in job["snapshot"]["reports"]),
            f"{service}: resolved different bytes using a sample filename")
    return submissions


def check_npm(base, gateway):
    """An accepted npm publish receipt is not permission to serve the package."""
    name = "scintx-demo-allow"
    archive = DEMO / "samples" / f"{name}-1.0.0.tgz"
    before = set(scan_index(base))
    subprocess.run(["node", str(DEMO / "scripts/npm-publish-sample.mjs"),
                    str(archive), base + "/npm/"], check=True, timeout=30)
    added = set(scan_index(base)) - before
    require(len(added) == 1, "npm publish must create one job")
    job_id = added.pop()
    job = wait(lambda: http(base + "/jobs/" + job_id), lambda j: j["status"] == "terminal")
    snapshot = verify_saved_reports(job, gateway)
    require(snapshot["artifact"]["contentMeta"]["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
            and job["action"] == "defer" and not job["visible"]
            and job["gatewayEvidenceStatus"] == "unavailable", "Unsupported npm publication was allowed")
    for path in (f"/npm/{name}", f"/npm/{name}/-/{archive.name}"):
        try:
            with urllib.request.urlopen(base + path, timeout=10):
                raise AssertionError(f"Unapproved npm artifact visible at {path}")
        except urllib.error.HTTPError as error:
            require(error.code == 404, f"Unexpected npm status {error.code}")
    print("Verified deferred npm publication hides both metadata and tarball.", flush=True)


def check_resets(urls):
    before = {service: set(scan_index(base)) for service, base in urls.items()}
    for service, base in urls.items():
        seeds = {row["jobId"] for row in http(base + "/api/examples")["examples"]}
        removed = before[service] - seeds
        require(len(seeds) == 8 and removed, f"{service}: missing reset fixtures")
        require(http(base + "/api/reset-submissions", {"confirm": True}) == {"removed": len(removed)},
                f"{service}: wrong reset count")
        before[service] = seeds
        for app, url in urls.items():
            require(set(scan_index(url)) == before[app], f"{service}: reset changed the wrong scans in {app}")
        for row in http(base + "/packages")["packages"]:
            require(row["jobId"] in seeds, f"{service}: removed job still published")
        for job_id in removed:
            try:
                http(base + "/jobs/" + job_id)
            except urllib.error.HTTPError as exc:
                require(exc.code == 404, f"{service}: wrong error for removed job")
            else:
                raise AssertionError(f"{service}: reset left manual job accessible")
        require(http(base + "/api/reset-submissions", {"confirm": True}) == {"removed": 0},
                f"{service}: repeated reset removed a sample")
    compose("restart", "java", "node", "python")
    for service, seeds in before.items():
        base = endpoint(service)
        wait(lambda: set(scan_index(base)), lambda ids: ids == seeds)
    print("Verified isolated, durable resets.")


def check_sample(service, sample, example, row, job, gateway):
    key = f"{service}/{sample['key']}"
    kind = "content" if "file" in sample else "digest" if "digest" in sample else "purl"
    require(example == {"key": sample["key"], "label": sample["label"], "jobId": job["id"],
                        "action": sample["action"], "status": sample["status"], "inputKind": kind},
            f"{key}: example does not match the manifest and saved job")
    require(row["jobId"] == job["id"] and row["submissionId"] == job["submissionId"]
            and row["gatewayStatus"] == sample["status"] and row["label"]
            and row["createdAt"] and row["updatedAt"], f"{key}: missing scan identity or timestamps")
    visible = sample["action"] == "allow"
    for record in (job, row):
        require(record["action"] == sample["action"] and record["visible"] is visible
                and record["status"] == "terminal" and record["inputKind"] == kind
                and record.get("purl") == sample.get("purl") and record.get("digest") == sample.get("digest")
                and record.get("filename") == sample.get("file"), f"{key}: wrong artifact or decision")
    snapshot = verify_saved_reports(job, gateway)
    require(snapshot == job["snapshot"] and snapshot["id"] == job["submissionId"]
            and snapshot["status"] == sample["status"] and evidence(snapshot) and job["evidence"],
            f"{key}: saved evidence does not match the gateway")
    policy = snapshot["policyReport"]
    require(policy["policy"] == {"id": POLICY, "version": "1.0.0"}, f"{key}: wrong gateway policy")
    if service == "java":
        rules = (policy["policyVerdict"], policy["evidenceStatus"],
                 [r["id"] for r in policy["violations"]], [r["id"] for r in policy["annotations"]])
        require(rules == JAVA_RULES[sample["key"]], f"{key}: unexpected policy result {rules}")
        check_decision(job, key)
        if sample["key"] == "folio-preview":
            documented = json.loads((DEMO / "docs/expected-job.json").read_text(encoding="utf-8"))
            require(comparable(job) == comparable(documented), f"{key}: differs from docs/expected-job.json")
    require(job["monitor"] == PATTERNS[service] and job["activity"][-1]["kind"] == "decision"
            and job["activity"][-1]["detail"] == sample["action"], f"{key}: missing terminal decision")
    artifact = snapshot["artifact"]
    if kind == "content":
        data = (DEMO / "samples" / sample["file"]).read_bytes()
        meta = artifact["contentMeta"]
        require(meta["sizeBytes"] == len(data) and meta["sha256"] == hashlib.sha256(data).hexdigest()
                and meta["filename"] == sample["file"], f"{key}: gateway received the wrong upload")
        if service == "python":
            file = job["releaseFile"]
            require(file["id"] == job["id"] and file["filename"] == meta["filename"]
                    and file["size"] == meta["sizeBytes"] and file["sha256Digest"] == meta["sha256"],
                    f"{key}: persisted release file and gateway content differ")
            if sample["file"] == "pip_stop_demo-0.0.1-py3-none-any.whl":
                require(file["project"] == "pip-stop-demo" and file["version"] == "0.0.1",
                        f"{key}: wrong wheel project or version")
    elif kind == "digest":
        require(artifact["digest"] == sample["digest"], f"{key}: gateway received the wrong digest")
    else:
        require(sample["purl"] in (artifact.get("purl"), artifact.get("submittedPurl")),
                f"{key}: gateway received the wrong PURL")


def check_seeded_catalogs(urls):
    manifest = json.loads((DEMO / "samples" / "catalog.json").read_text(encoding="utf-8"))
    require(set(manifest) == set(urls), "Expected one sample catalog per registry")
    old_scans = {service: set(scan_index(base)) for service, base in urls.items()}
    for service, base in urls.items():
        require(http(base + "/api/examples") == {"examples": []}, f"{service} seeded before opt-in")
    ENV["SCINTX_SEED_SAMPLES"] = "1"
    gateway = endpoint("gateway", 8080)
    compose("up", "-d", "--no-deps", "--wait", "--wait-timeout", "300", "sample-catalog")
    before = {}
    all_jobs, all_submissions, published = set(), set(), set()
    for service, base in urls.items():
        samples = manifest[service]
        examples = http(base + "/api/examples")["examples"]
        require(len(samples) == len(examples) == 8 and [x["key"] for x in samples] == [x["key"] for x in examples]
                and {x["action"] for x in samples} == {"allow", "review", "deny", HELD[service]},
                f"{service}: missing sample or publication action")
        scans = scan_index(base)
        example_jobs = {example["jobId"] for example in examples}
        require(len(example_jobs) == len(examples) and set(scans) - old_scans[service] == example_jobs
                and old_scans[service] <= set(scans) and not (example_jobs & all_jobs),
                f"{service}: scans should include every old job and each new public and private example")
        all_jobs.update(example_jobs)
        for sample, example in zip(samples, examples):
            job_id = example["jobId"]
            job = http(base + "/jobs/" + job_id)
            check_sample(service, sample, example, scans[job_id], job, gateway)
            require(job["submissionId"] not in all_submissions, "Seeded gateway submission was reused")
            all_submissions.add(job["submissionId"])
        listings = http(base + "/packages")["packages"]
        allowed = {job_id for job_id, row in scans.items() if row["action"] == "allow"}
        require(len(listings) == len(allowed) and {row["jobId"] for row in listings} == allowed
                and all(row["submissionId"] == scans[row["jobId"]]["submissionId"] for row in listings),
                f"{service}: public package list includes a private scan or omits an allowed package")
        allowed_purls = {row["purl"] for row in listings if row["jobId"] in example_jobs}
        require(len(allowed_purls) >= 3 and not (allowed_purls & published), "Expected distinct public catalogs")
        published.update(allowed_purls)
        before[service] = (examples, scans)

    compose("up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "300", "sample-catalog")
    for service, base in urls.items():
        require((http(base + "/api/examples")["examples"], scan_index(base)) == before[service],
                f"{service}: recreating the seeder changed or duplicated saved jobs")
    print(f"{len(all_jobs)} seeded jobs passed across all three catalogs; IDs remained stable after recreation.")


    return len(all_jobs)


def check_default_recordings():
    """Apply the Eclipse reference assertions to the default demo before switching fixtures."""
    spec = importlib.util.spec_from_file_location("official_reference", DEMO / "tests/official_reference.py")
    official = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(official)
    project = "scintx-m2-default-" + uuid.uuid4().hex
    env = {**ENV, "SCINTX_TOKEN": "", "SCINTX_SEED_SAMPLES": "0"}
    default = partial(compose_project, project, env, ("compose.yaml",))

    def port(service, internal):
        address = default("port", service, str(internal), capture=True).strip()
        host, _, number = address.rpartition(":")
        require(host == "127.0.0.1", f"{service} must bind to loopback")
        return int(number)

    try:
        default("up", "-d", "--build", "--wait", "--wait-timeout", "150")
        gateway = port("gateway", 8080)
        submissions = set()
        outcomes = {}
        for service in PATTERNS:
            registry = port(service, 3000)
            refs = {case: official.submit(registry, case) for case in official.INPUTS}
            for case, ref in refs.items():
                job = official.check_job(service, registry, gateway, case, ref, POLICY)
                submissions.add(job["submissionId"])
                outcomes[f"{service}.{case}"] = [job[key] for key in ("verdict", "evidence", "action", "visible")]
            listings = official.request(registry, "/packages")["packages"]
            allowed = refs["allow"]
            require(len(listings) == 1 and listings[0]["jobId"] == allowed["jobId"]
                    and listings[0]["submissionId"] == allowed["submissionId"]
                    and listings[0]["purl"] == official.INPUTS["allow"]["purl"],
                    f"{service} default catalog must list only the approved release")
        require(len(submissions) == 12, "Expected four distinct reference submissions per registry")
        print("Default demo matched the Eclipse reference reports and publication actions in all three registries.",
              flush=True)
        return outcomes
    finally:
        default("down", "--volumes", "--remove-orphans", "--rmi", "local")


def check_java_previews(base):
    previews = http(base + "/sdk-symbols.json")
    if ENV.get("SDK_INPUT") == "package":
        require(previews == {}, "Do not attribute source to a standalone Java SDK package")
        return
    for key, preview in previews.items():
        helpers = preview.get("implementation")
        require(isinstance(helpers, list), f"Missing implementation list for {key}")
        for source in (preview, *helpers):
            require(source["line"] > 0 and source["file"].endswith(".java") and source["code"].strip(),
                    f"Missing Java SDK source or location for {key}")

    # The first fragment should match the public overload used by the example.
    signatures = {
        "ScintxClient.ScintxClient": r"ScintxClient\(Config\s+\w+,\s*HttpClient\s+\w+\)",
        "Assessments.evaluate": r"evaluate\(",
        "Submission.highestSeverity": r"highestSeverity\(",
        "Submissions.create": r"create\(\s*ArtifactInput\s+\w+\s*\)",
        "PolicyReport.policyVerdict": r"policyVerdict\(",
        "SubmissionHandle.fetch": r"fetch\(\s*\)",
        "SubmissionHandle.waitForCompletion": r"waitForCompletion\(\s*WaitOptions\s+\w+\s*\)",
    }
    for key, signature in signatures.items():
        code = previews[key]["code"]
        require(re.search(signature, code) and "{" in code, f"Wrong public SDK excerpt for {key}")

    # Look beyond forwarding methods. Related overloads may share one source fragment.
    computations = {
        "Submission.hasCompleteCoverage": ("SubmissionStatus.COMPLETED", ".capabilities()",
                                           "CheckReport::isEvaluated"),
        "Submission.highestSeverity": ("severityLevel()", ".max("),
        "PolicyReport.policyVerdict": ("PolicyVerdict fromWire", "return UNKNOWN"),
        "SubmissionHandle.acceptedSnapshot": ("receiptCopy(", ".deepCopy()"),
        "SubmissionHandle.waitForCompletion": ("Submission waitUntil(", ".read("),
        "Submissions.create": ("createSubmission(", "new SubmissionHandle("),
    }
    for key, markers in computations.items():
        code = "\n".join(part["code"] for part in previews[key]["implementation"])
        for marker in markers:
            require(marker in code, f"Missing {marker} in SDK implementation for {key}")
    for key, signature in {
        "Submissions.create": r"SubmissionHandle\s+create\(\s*ArtifactInput\s+\w+,\s*long\s+\w+\s*\)",
        "SubmissionHandle.fetchPolicyReport": r"PolicyReport\s+readPolicyReport\(",
        "DigestArtifact": r"DigestArtifact\(\s*String\s+\w+,\s*String\s+\w+\s*\)",
    }.items():
        helper = previews[key]["implementation"][0]
        require(re.search(signature, helper["code"]), f"Missing delegated declaration for {key}")


def run(measurements=None):
    results = {} if measurements is None else measurements
    results["shared_samples"] = check_default_recordings()
    compose("up", "-d", "--build", "--wait", "--wait-timeout", "150")
    urls = {service:endpoint(service) for service in PATTERNS}
    gateway = endpoint("gateway",8080)
    for service,base in urls.items():
        wait(lambda: http(base+("/healthz" if service=="java" else "/health")), lambda _: True)
        metadata = http(base + "/api/registry")
        require((metadata.get("language"), metadata.get("name")) == LANGUAGES[service]
                and metadata.get("monitor") == PATTERNS[service], f"{service} registry identity")
        with urllib.request.urlopen(base+"/", timeout=10) as page:
            markup = page.read().decode("utf-8")
            language, name = LANGUAGES[service]
            require(page.headers.get_content_type() == "text/html" and "/jobs" in markup
                    and f'data-language="{language}"' in markup
                    and f'data-monitor="{PATTERNS[service]}"' in markup
                    and f'<span>{BRANDS[service]}</span>' in markup
                    and f'<title>{BRANDS[service]} · {name} package registry</title>' in markup
                    and f'<span id="language">{name}</span>' in markup and "__REGISTRY_" not in markup,
                    f"{service} form should identify its registry before JavaScript runs")
    check_java_previews(urls["java"])
    cases = MANIFEST["cases"]
    require({c["name"] for c in cases if c["httpStatus"] == 202} == ACTIONS.keys()
            and sum(c["httpStatus"] == 422 for c in cases) == 1,
            "Expected the seven submission cases and the invalid package URL")
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        running = [pool.submit(run_case,s,c,urls,gateway) for s in PATTERNS for c in cases]
        outcomes = [task.result() for task in running]
        ids = [value for value in outcomes if value is not None]
        results.update(accepted=len(ids), rejected=outcomes.count(None))
    require(len(ids)==len(set(ids)), "submissions must be allocated independently")
    published_purls = sorted(c["input"]["artifact"]["purl"] for c in cases if ACTIONS.get(c["name"])=="allow")
    for service, base in urls.items():
        listings = http(base+"/packages")["packages"]
        require(all(item.get("purl") for item in listings), f"{service} published a private file")
        require(sorted(item["purl"] for item in listings)==published_purls, f"{service} public catalog")
        for item in listings:
            job = http(base+"/jobs/"+item["jobId"])
            require(job["visible"] and job["submissionId"]==item["submissionId"], f"{service} published job")
    counts = provider_counts()
    for name in ("osv", "ossindex"):
        expected = sum(c["providerCalls"][name] for c in cases) * len(PATTERNS)
        require(counts[name] == expected, f"{name} request count {counts[name]} != {expected}")
    require(counts["unmatched"] == 0, "Unexpected provider request")
    print(f"{len(ids)} accepted jobs across three registries plus three private rejections.", flush=True)
    # Leave a durable receipt pending, then resume it from the worker's startup scan.
    ENV["POLL_INTERVAL_MS"] = "600000"
    compose("up", "-d", "--no-deps", "--wait", "node")
    node = endpoint("node")
    receipt = http(node + "/jobs", {"purl": "pkg:npm/left-pad@1.3.0"})
    path = "/jobs/" + receipt["id"]
    wait(lambda: http(gateway + "/v1/submissions/" + receipt["submissionId"],
                      headers={"Authorization": "Bearer " + ENV["SCINTX_TOKEN"]}),
         lambda s: s["status"] == "completed")
    require(http(node + path)["status"] == "pending", "Expected pending receipt before restart")
    previous = provider_counts()
    ENV["POLL_INTERVAL_MS"] = "300"
    compose("up", "-d", "--no-deps", "--wait", "node")
    urls["node"] = endpoint("node")
    recovered = wait(lambda: http(urls["node"] + path), lambda j: j["status"] == "terminal")
    require(recovered["action"] == "allow" and recovered["submissionId"] == receipt["submissionId"]
            and [e["kind"] for e in recovered["activity"]] == ACTIVITY["node"]
            and provider_counts() == previous, "Restart lost a receipt or duplicated provider work")
    verify_saved_reports(recovered, gateway)
    print("Node resumed the saved submission without a duplicate scan.", flush=True)
    results["node_resume"] = recovered["submissionId"] == receipt["submissionId"]
    ENV["SCINTX_TEST_POLICY"] = POLICY
    compose("up", "-d", "--no-deps", "--wait", "gateway")
    gateway = endpoint("gateway", 8080)
    results["seeded"] = check_seeded_catalogs(urls)
    seeded = provider_counts()
    # Nineteen catalog PURLs, and two extra attempts per provider for the
    # intentionally unavailable npm package.
    require(seeded == {"osv": previous["osv"] + 21, "ossindex": previous["ossindex"] + 21,
                       "unmatched": 0}, f"Unexpected catalog provider totals: {seeded}")
    manifest = json.loads((DEMO / "samples" / "outcomes.json").read_text(encoding="utf-8"))
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        runs = [pool.submit(check_shared_inputs, name, base, manifest, gateway) for name, base in urls.items()]
        submissions = set().union(*(task.result() for task in runs))
    results["sample_submissions"] = len(submissions)
    require(len(submissions) == len(urls) * len(manifest["samples"]) * 3, "Missing shared submission")
    check_npm(urls["node"], gateway)
    results["npm_private"] = True
    check_resets(urls)
    results["reset_persistence"] = True
    expected = len(urls) * len(manifest["samples"])
    actual = provider_counts()
    require(actual == {"osv": seeded["osv"] + expected, "ossindex": seeded["ossindex"] + expected,
                       "unmatched": 0}, f"Unexpected replay provider totals: {actual}")
    results["providers"] = actual
    return {service: endpoint(service) for service in urls}


def provider_counts():
    script = "import urllib.request; print(urllib.request.urlopen('http://localhost:8081/counts').read().decode())"
    return json.loads(compose("exec", "-T", "providers", "python", "-c", script, capture=True))


def stop():
    compose("down", "--volumes", "--remove-orphans", "--rmi", "local")


def main():
    try:
        run()
    finally:
        stop()


if __name__ == "__main__":
    main()
