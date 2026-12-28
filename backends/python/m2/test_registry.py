# SPDX-License-Identifier: EPL-2.0
from types import SimpleNamespace
from datetime import datetime
from pathlib import Path
from base64 import b64decode
import io
import os
import hashlib
import json
import sqlite3
import time
from email import policy
from email.parser import BytesParser

import pytest
import httpx
from scintx import PolicyReport, PollTimeoutError, RequestTimeoutError, ScintxClient, Submission
from server import LifecycleStatus, ObservationKind, Registry, ReleaseDecision, handler
from upload import CHUNK, MAX_CONTENT, FRAMING_LIMIT, InputError, read_upload


def snapshot(severities, status="completed", id="submission-demo"):
    reports = []
    for provider in ("osv", "ossindex"):
        findings = (
            [{"id": str(i), "severity": s, "title": "Demo finding", "type": "vulnerability"}
             for i, s in enumerate(severities)]
            if provider == "osv"
            else []
        )
        reports.append(
            {
                "schemaVersion": "1",
                "id": "report-run-" + provider,
                "provider": provider,
                "providerVerdict": None,
                "adapterVersion": "1.0.0",
                "providerRunId": "run-" + provider,
                "capabilities": {
                    "vulnerabilities": {
                        "status": "completed",
                        "checks": {
                            "known-vulnerabilities": {
                                "status": "evaluated",
                                "findings": findings,
                            }
                        },
                    }
                },
            }
        )
    return Submission.parse({
        "schemaVersion": "1", "id": id, "status": status, "reports": reports,
        "reason": "all_providers_completed", "completedAt": "2026-11-30T12:00:01Z",
        "acceptedAt": "2026-11-30T12:00:00Z", "artifact": {"purl": "pkg:pypi/example@1"},
    })


DEMO = Path(__file__).resolve().parents[3]
SDK = Path(os.environ.get("SCINTX_PYTHON_SDK_DIR", DEMO.parent / "scintx-sdk-python"))
FIXTURES = Path(os.environ.get("SCINTX_CONFORMANCE_DIR", SDK / "tests" / "fixtures" / "m2"))


def policy_report(action="allow", id="submission-demo", violations=()):
    """An upstream-shaped policy report that this registry maps to ``action``."""
    verdict, evidence, annotations, unresolved = {
        "allow": ("satisfied", "complete", [], None),
        "review": ("satisfied", "complete", [rule("needs-review", "vulnerabilities", "H-1")], None),
        "deny": ("violated", "complete", [], None),
        "defer": ("undetermined", "unavailable", [], ["known-malware"]),
    }.get(action, (action, "complete", [], None))
    raw = {
        "schemaVersion": "1", "id": "policy-report-" + id, "submissionId": id,
        "policy": {"id": "baseline-security", "version": "1.0.0"},
        "artifact": {"purl": "pkg:pypi/example@1"}, "evaluationStatus": "completed",
        "evidenceStatus": evidence, "policyVerdict": verdict,
        "violations": list(violations), "annotations": annotations,
    }
    if unresolved:
        raw["unresolvedRules"] = unresolved
    return PolicyReport.parse(raw, id)


def rule(id, capability, finding="F-1"):
    check = "malware" if capability == "threats" else "known-vulnerabilities"
    return {"id": id, "description": f"Demo {id}", "matches": [{
        "artifact": {"purl": "pkg:pypi/example@1"},
        "evidence": [{"type": "finding", "provider": "osv", "capability": capability,
                      "check": check, "findingId": finding}]}]}


ACTIONS = json.loads((DEMO / "samples" / "conformance-actions.json").read_text())["cases"]
CASES = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))["cases"]


def manifest_cases():
    return [case for case in CASES if case.get("policyReport")]


@pytest.mark.parametrize("case", manifest_cases(), ids=lambda case: case["name"])
def test_gateway_policy_report_decides_each_conformance_case(case):
    raw = json.loads((FIXTURES / case["policyReport"]).read_text())
    report = PolicyReport.parse(raw, raw["submissionId"])
    decision = ReleaseDecision.from_policy_report(report)
    assert decision.action == ACTIONS[case["name"]]
    assert str(report.policy_verdict) == case["expectedPolicyVerdict"]
    assert (decision.lifecycle_status is LifecycleStatus.QuarantineEnter) == (decision.action == "deny")
    assert (decision.observation is not None) == (decision.action in ("deny", "review"))


INCOMPLETE = {"id": "provider-run-incomplete", "description": "A selected provider run did not complete",
              "matches": [{"artifact": {"purl": "pkg:pypi/example@1"}, "evidence": [
                  {"type": "providerRun", "provider": "ossindex", "status": "errored"}]}]}


@pytest.mark.parametrize(
    ("report", "action", "rule_id", "status", "kind"),
    [
        (policy_report("deny", violations=[rule("known-malware", "threats")]), "deny", "known-malware",
         LifecycleStatus.QuarantineEnter, ObservationKind.IsMalware),
        (policy_report("deny", violations=[rule("critical-vulnerability", "vulnerabilities")]), "deny",
         "critical-vulnerability", LifecycleStatus.QuarantineEnter, ObservationKind.SomethingElse),
        (policy_report("deny", violations=[INCOMPLETE]), "defer", "provider-run-incomplete", None, None),
        (policy_report("review"), "review", "needs-review", None, ObservationKind.SomethingElse),
        (policy_report("defer"), "defer", "known-malware", None, None),
        (policy_report("waived"), "defer", None, None, None),
        (policy_report("allow"), "allow", None, None, None),
    ],
)
def test_release_decision_uses_registry_actions(report, action, rule_id, status, kind):
    decision = ReleaseDecision.from_policy_report(report)
    assert (decision.action, decision.rule, decision.lifecycle_status, decision.observation) == (
        action, rule_id, status, kind)
    assert decision.reason


def test_satisfied_with_partial_evidence_is_not_published():
    raw = dict(policy_report("allow"), evidenceStatus="partial")
    assert ReleaseDecision.from_policy_report(PolicyReport(raw)).action == "defer"


def test_deny_quarantines_and_records_an_observation(tmp_path):
    class Submissions:
        def create(self, artifact):
            return SimpleNamespace(id="submission-demo", accepted_snapshot={"id": "submission-demo", "status": "accepted"})

    registry = Registry(tmp_path / "jobs.sqlite", SimpleNamespace(submissions=Submissions()))
    job = registry.create("pkg:npm/example@1.0.0")
    report = policy_report("deny", violations=[rule("known-malware", "threats", "MAL-1")])
    registry.apply_release_decision(job["id"], snapshot(["critical"]), report)
    saved = registry.get(job["id"])
    assert saved["action"] == "deny" and not saved["visible"]
    assert saved["lifecycleStatus"] == "quarantine-enter"
    assert saved["gatewayPolicyVerdict"] == "violated" and saved["gatewayEvidenceStatus"] == "complete"
    assert saved["policyReport"] == report and saved["rule"] == "known-malware"
    assert [(o["kind"], o["payload"]["violations"]) for o in saved["observations"]] == [
        ("is_malware", ["known-malware"])]
    assert registry.queue.qsize() == 1


def test_restart_reattaches_to_persisted_id_without_resubmitting(tmp_path):
    calls = []

    class Submissions:
        def create(self, artifact):
            calls.append("create")
            return SimpleNamespace(
                id="submission-demo",
                accepted_snapshot={"id": "submission-demo", "status": "accepted"},
            )

        def get(self, id):
            calls.append(("get", id))

            def wait(**options):
                snap = snapshot([], id=id)
                options["on_complete"](snap)
                return snap

            return SimpleNamespace(
                wait_for_completion=wait,
                fetch_policy_report=lambda **_: policy_report("allow", id),
            )

    client = SimpleNamespace(submissions=Submissions())
    path = tmp_path / "jobs.sqlite"
    first = Registry(path, client)
    job = first.create("pkg:pypi/example@1")
    assert job["status"] == "pending" and not job["visible"]
    assert first.packages() == []
    second = Registry(path, client)
    second.scan_release_file(job["id"])
    result = second.get(job["id"])
    assert (
        result["status"] == "terminal"
        and result["action"] == "allow"
        and result["visible"]
    )
    assert [entry["kind"] for entry in result["activity"]] == [
        "submitted",
        "sdk_wait",
        "sdk_callback",
        "decision",
    ]
    assert result["activity"][1]["count"] == 1
    assert result["activity"][-1]["detail"] == "allow"
    second.apply_release_decision(result["id"], snapshot(["critical"]), policy_report("deny"))
    assert second.get(job["id"])["action"] == "allow"
    assert second.get(job["id"])["activity"] == result["activity"]
    assert second.packages() == [
        {
            "purl": job["purl"],
            "jobId": job["id"],
            "submissionId": job["submissionId"],
            "inputKind": "purl",
            "filename": None,
            "digest": None,
        }
    ]
    assert calls == ["create", ("get", "submission-demo")]


@pytest.mark.parametrize("elapsed, expected", [(1, "terminal"), (3, "pending")])
def test_policy_read_respects_scan_budget(tmp_path, monkeypatch, elapsed, expected):
    # The direct policy call has its own request timeout. A late response
    # must not publish the release after the worker's two-second budget.
    now = 100.0
    monkeypatch.setattr("server.time", SimpleNamespace(
        monotonic=lambda: now, time_ns=time.time_ns, time=time.time,
    ))

    def fetch_policy_report(*, cancel):
        nonlocal now
        now += elapsed
        return policy_report()

    handle = SimpleNamespace(
        wait_for_completion=lambda **opts: opts["on_complete"](snapshot([])),
        fetch_policy_report=fetch_policy_report,
    )
    client = SimpleNamespace(submissions=SimpleNamespace(get=lambda _: handle))
    registry = Registry(tmp_path / "budget.sqlite", client)
    job = registry.register_scan("purl", {"purl": "pkg:pypi/example@1"}, False)
    registry.save_receipt(job, "submission-demo", None)
    registry.process_job(job)
    saved = registry.get(job)
    assert saved["status"] == expected
    assert saved["visible"] is (expected == "terminal")
    assert ("retryAt" in saved) is (expected == "pending")


def test_mismatched_artifact_stays_private(tmp_path):
    registry = Registry(tmp_path / "private.sqlite", None)
    job = registry.register_scan("purl", {"purl": "pkg:pypi/other@1"}, False)
    registry.save_receipt(job, "submission-demo", None)
    with pytest.raises(ValueError, match="scanned artifact"):
        registry.apply_release_decision(job, snapshot([]), policy_report())
    assert registry.packages() == []


@pytest.mark.parametrize("status,retry", [(401, False), (404, False), (408, True), (429, True), (500, True)])
def test_worker_classifies_read_errors(tmp_path, status, retry):
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(status))) as http:
        registry = Registry(tmp_path / "jobs.db", ScintxClient("http://gateway", max_retries=0, http_client=http))
        job = registry.register_scan("purl", {"purl": "pkg:pypi/example@1"}, False)
        registry.save_receipt(job, "submission-demo", None)
        registry.process_job(job)
        saved = registry.get(job)
        assert saved["status"] == ("pending" if retry else "error")
        assert ("retryAt" in saved) is retry
        assert saved.get("readFailures", 0) == int(retry)


def test_retry_clock_and_saved_id_survive_worker_restarts(tmp_path, monkeypatch):
    now = 1_800_000_000_000
    monkeypatch.setattr(time, "time_ns", lambda: now * 1_000_000)
    path = tmp_path / "jobs.db"
    calls = []
    delays = [1000, 2000, 4000, 8000, 16000, 30000, 30000]

    def respond(request):
        calls.append((request.method, request.url.path))
        if len(calls) == len(delays):
            raise httpx.ReadTimeout("request budget exhausted", request=request)
        if len(calls) < len(delays):
            return httpx.Response(500)
        if request.url.path.endswith("/policy-report"):
            return httpx.Response(200, json=policy_report())
        return httpx.Response(200, json=snapshot([]))

    with httpx.Client(transport=httpx.MockTransport(respond)) as http:
        sdk = ScintxClient("http://gateway", timeout=0.5, max_retries=0, http_client=http)
        registry = Registry(path, sdk)
        job = registry.register_scan("purl", {"purl": "pkg:pypi/example@1"}, False)
        registry.save_receipt(job, "submission-demo", None)
        for attempt, delay in enumerate(delays, 1):
            Registry(path, sdk).process_job(job)
            saved = registry.get(job)
            assert saved["status"] == "pending" and not saved["visible"]
            now += delay - 1
            Registry(path, sdk).process_job(job)
            assert registry.get(job) == saved
            assert len(calls) == attempt
            assert saved["retryAt"] == now + 1
            now += 1
        Registry(path, sdk).process_job(job)
        recovered = registry.get(job)
        assert recovered["status"] == "terminal" and recovered["visible"]
        assert "retryAt" not in recovered and "readFailures" not in recovered
        endpoint = "/v1/submissions/submission-demo"
        assert calls == [("GET", endpoint)] * (len(delays) + 1) + [("GET", endpoint + "/policy-report")]


def test_worker_isolates_unexpected_failure(tmp_path):
    registry = Registry(tmp_path / "jobs.db", None)
    job = registry.register_scan("purl", {"purl": "pkg:pypi/example@1"}, False)
    registry.save_receipt(job, "submission-demo", None)
    registry.process_job(job)
    assert registry.get(job)["status"] == "error" and not registry.packages()


def test_crash_before_receipt_is_ambiguous(tmp_path):
    path = tmp_path / "jobs.sqlite"
    registry = Registry(path, None)
    with registry.database() as db:
        db.execute(
            "INSERT INTO jobs(id,purl,status) VALUES ('j','pkg:npm/example@1','awaiting_submission')"
        )
    recovered = Registry(path, None).get("j")
    assert (
        recovered["status"] == "ambiguous"
        and recovered["submissionId"] is None
        and not recovered["visible"]
    )
    assert Registry(path, None).packages() == []


def test_wait_timeouts_coalesce_and_only_terminal_callback_records_a_decision(
    tmp_path, monkeypatch
):
    # A job saved by an older registry starts recording at the next real waiter.
    path = tmp_path / "jobs.sqlite"
    old = Registry(path, None)
    with old.database() as db:
        db.execute(
            """INSERT INTO jobs(id,purl,submissionId,status) VALUES
                      ('old','pkg:npm/example@1','submission-demo','pending')"""
        )
    calls = []

    def respond(req):
        calls.append((req.method, req.url.path))
        if req.url.path.endswith("/policy-report"):
            return httpx.Response(200, json=policy_report("defer"))
        terminal = len(calls) == 4
        body = {
            "id": "submission-demo",
            "schemaVersion": "1",
            "artifact": {"purl": "pkg:npm/example@1"},
            "acceptedAt": "2026-11-30T12:00:00Z",
            "status": "failed" if terminal else "running",
        }
        if terminal:
            body.update(reason="all_providers_failed", error="Provider failure",
                        completedAt="2026-11-30T12:00:01Z")
        return httpx.Response(200, json=body)

    with httpx.Client(transport=httpx.MockTransport(respond)) as http:
        client = ScintxClient("http://gateway", http_client=http)
        monkeypatch.setattr("server.SCAN_BUDGET_SECONDS", 0.04)
        registry = Registry(path, client)
        assert registry.get("old")["activity"] == []
        for attempt in (1, 2):
            registry.scan_release_file("old")
            job = registry.get("old")
            assert job["status"] == "pending" and not job["visible"]
            assert [e["kind"] for e in job["activity"]] == ["sdk_wait"]
            assert job["activity"][0]["count"] == attempt
            if attempt == 1:
                first_wait = job["activity"][0]["at"]
            else:
                assert job["activity"][0]["at"] > first_wait
        registry = Registry(path, client)
        monkeypatch.undo()
        registry.scan_release_file("old")
        finished = registry.get("old")
        registry.scan_release_file("old")
        assert finished == registry.get("old")
    assert calls == [("GET", "/v1/submissions/submission-demo")] * 4 + [
        ("GET", "/v1/submissions/submission-demo/policy-report")]
    assert finished["status"] == "terminal" and finished["action"] == "defer"
    assert [e["kind"] for e in finished["activity"]] == [
        "sdk_wait",
        "sdk_callback",
        "decision",
    ]
    assert finished["activity"][0]["count"] == 3
    assert finished["activity"][-1]["detail"] == "defer"
    stamps = [datetime.fromisoformat(e["at"]) for e in finished["activity"]]
    assert all(
        e["at"].endswith("Z") for e in finished["activity"]
    ) and stamps == sorted(stamps)


def request(registry, path, body=None, media=None, length=None, expected_type=None, headers=None, samples_dir=Path("/app/samples")):
    method = "GET" if body is None else "POST"
    data = f"{method} {path} HTTP/1.0\r\n".encode()
    if body is not None:
        data += f"Content-Type: {media}\r\nContent-Length: {len(body) if length is None else length}\r\n".encode()
    for key, value in {"Host": "localhost", **(headers or {})}.items():
        data += f"{key}: {value}\r\n".encode()
    data += b"\r\n" + (body or b"")
    output = bytearray()
    sock = SimpleNamespace(makefile=lambda *_: io.BytesIO(data), sendall=output.extend)
    handler(registry, samples_dir)(sock, ("127.0.0.1", 10000), None)
    headers, response = output.split(b"\r\n\r\n", 1)
    if expected_type:
        assert ("Content-Type: " + expected_type).encode() in headers.split(b"\r\n")
    if expected_type == "application/gzip":
        assert f'Content-Disposition: attachment; filename="{path.rsplit("/", 1)[1]}"'.encode() in headers.split(b"\r\n")
        return int(headers.split()[1]), bytes(response)
    return int(headers.split()[1]), (
        response.decode() if b"Content-Type: text/" in headers else json.loads(response)
    )


def test_untrusted_request_cannot_modify_jobs(tmp_path):
    reg = Registry(tmp_path / "jobs.db", None)
    for headers in ({"Host": "other.invalid"}, {"Origin": "http://other.invalid"}, {"Origin": "null"}):
        assert request(reg, "/jobs", b"{}", "application/json", headers=headers)[0] == 403
    assert reg.scans() == []


def test_initial_html_matches_registry_identity(tmp_path, monkeypatch):
    template = tmp_path / "registry.html"
    template.write_text(
        '<html data-language="__REGISTRY_LANGUAGE__"><title>__REGISTRY_NAME__</title>'
        "<h1>__REGISTRY_BRAND__</h1><p>__REGISTRY_NAME__ __REGISTRY_MONITOR__</p></html>",
        encoding="utf-8",
    )
    monkeypatch.setenv("REGISTRY_UI", str(template))
    status, identity = request(None, "/api/registry")
    assert status == 200
    assert request(None, "/") == (
        200,
        f'<html data-language="{identity["language"]}"><title>{identity["name"]}</title>'
        f'<h1>The Pip Stop</h1><p>{identity["name"]} {identity["monitor"]}</p></html>',
    )


def test_examples_only_read_the_curated_registry_file(tmp_path, monkeypatch):
    monkeypatch.setenv("REGISTRY_CATALOG_DIR", str(tmp_path))
    row = {"key": "sample", "label": "Published sample", "jobId": "job-1",
           "action": "allow", "status": "completed", "inputKind": "purl"}
    (tmp_path / "java.json").write_text(json.dumps({"examples": [row]}))
    registry = Registry(tmp_path / "jobs.db", None)
    assert request(registry, "/api/examples") == (200, {"examples": []})
    catalog = tmp_path / "python.json"
    catalog.write_text(json.dumps({"examples": [{**row, "internal": "hidden"}]}))
    assert request(registry, "/api/examples") == (200, {"examples": [row]})
    assert request(registry, "/api/examples") == (200, {"examples": [row]})
    assert request(registry, "/packages") == (200, {"packages": []})
    for invalid in ('{"examples":', '{"examples":[{"key":"sample"}]}'):
        catalog.write_text(invalid)
        assert request(registry, "/api/examples") == (503, {"error": "Example catalog unavailable"})


def test_reset_preserves_seeds_and_does_not_resurrect_a_late_receipt_or_decision(tmp_path, monkeypatch):
    monkeypatch.setenv("REGISTRY_CATALOG_DIR", str(tmp_path))
    token = "a" * 64
    (tmp_path / "seed-token").write_text(token + "\n")
    count = 0

    def submit(artifact):
        nonlocal count
        count += 1
        return SimpleNamespace(id=f"submission-{count}", accepted_snapshot={"id": f"submission-{count}", "status": "accepted"})

    path = tmp_path / "jobs.db"
    reg = Registry(path, SimpleNamespace(submissions=SimpleNamespace(create=submit)))
    body = b'{"purl":"pkg:pypi/example@1"}'
    reset_path = "/api/reset-submissions"
    legacy = request(reg, "/jobs", body, "application/json")[1]
    seeded = request(reg, "/jobs", body, "application/json", headers={"X-Scintx-Seed": token})[1]
    assert request(reg, "/jobs", body, "application/json", headers={"X-Scintx-Seed": "bad"})[0] == 403
    manual = request(reg, "/jobs", body, "application/json")[1]
    reg.apply_release_decision(manual["id"], snapshot([], id=manual["submissionId"]),
                               policy_report("allow", manual["submissionId"]))
    assert len(reg.packages()) == 1
    with reg.database() as db:
        db.execute("INSERT INTO jobs(id,purl,status) VALUES ('in-flight','pkg:npm/one@1','awaiting_submission')")
    for payload in (b'{}', b'{"confirm":1}', b'{"confirm":false}', b'{"confirm":true,"extra":1}'):
        assert request(reg, reset_path, payload, "application/json")[0] == 400
    assert request(reg, reset_path, b'{"confirm":true}', "text/plain")[0] == 415
    catalog = tmp_path / "python.json"
    catalog.write_text("{")
    assert request(reg, reset_path, b'{"confirm":true}', "application/json")[0] == 503
    catalog.write_text(json.dumps({"examples":[{"key":"legacy", "label":"Legacy seed", "action":"allow",
        "status":"completed", "inputKind":"purl", "jobId":legacy["id"]}]}))
    assert request(reg, reset_path, b'{"confirm":true}', "application/json") == (200, {"removed":2})
    reg.save_receipt("in-flight", "submission-late", {})
    reg.apply_release_decision(manual["id"], snapshot([], id=manual["submissionId"]),
                               policy_report("allow", manual["submissionId"]))
    reg = Registry(path, None)
    assert [row["jobId"] for row in reg.scans()] == [seeded["id"], legacy["id"]]
    assert request(reg, "/jobs/" + manual["id"])[0] == 404
    assert reg.packages() == []
    assert request(reg, reset_path, b'{"confirm":true}', "application/json") == (200, {"removed":0})


def test_downloads_use_only_fixed_sample_files(tmp_path):
    (tmp_path / "outcomes.json").write_text('{"samples":[]}')
    assert request(None, "/samples/outcomes.json", expected_type="application/json", samples_dir=tmp_path) == (200, {"samples":[]})
    for action in ("allow", "review", "deny", "defer"):
        name = f"scintx-demo-{action}-1.0.0.tgz"
        (tmp_path / name).write_bytes(b"\x00\xfftest")
        assert request(None, "/samples/" + name, expected_type="application/gzip", samples_dir=tmp_path) == (200, b"\x00\xfftest")
    assert request(Registry(tmp_path / "jobs.db", None), "/samples/seed-token", samples_dir=tmp_path)[0] == 404


def test_registry_source_is_fixed_and_has_all_snippet_ranges():
    code, source = request(
        None, "/api/registry-source", expected_type="text/plain; charset=utf-8"
    )
    assert (
        code == 200
        and source == Path(__file__).with_name("server.py").read_bytes().decode()
    )
    lines = [line.strip() for line in source.splitlines()]
    for snippet in (
        "imports", "client", "lifecycle", "release_file", "input", "registration",
        "submit", "receipt", "sdk_wait", "bind", "worker", "report_read",
        "sdk_callback", "decision", "visibility",
    ):
        start, end = f"# snippet:start {snippet}", f"# snippet:end {snippet}"
        assert lines.count(start) == lines.count(end) == 1
        assert lines.index(start) + 1 < lines.index(end)
    assert request(None, "/api/registry-source?path=other.py")[0] == 404


def test_ui_assets_are_fixed_siblings_of_the_configured_template(tmp_path, monkeypatch):
    monkeypatch.setenv("REGISTRY_UI", str(tmp_path / "view.html"))
    for name, media, body in (
        ("activity.mjs", "text/javascript", "export const activity = true;"),
        ("catalog.mjs", "text/javascript", "export const catalog = [];"),
        ("registry.css", "text/css", "body { margin: 0; }"),
    ):
        (tmp_path / name).write_text(body, encoding="utf-8")
        assert request(None, "/" + name, expected_type=media + "; charset=utf-8") == (
            200,
            body,
        )
    (tmp_path / "other.mjs").write_text("unlisted", encoding="utf-8")
    assert request(None, "/other.mjs")[0] == 404
    assert request(None, "/activity.mjs?path=other.mjs")[0] == 404


BOUNDARY = "sdk-test-boundary"
MEDIA = "multipart/form-data; boundary=" + BOUNDARY


def form(data, name="package.vsix", field="content", media_type="application/zip"):
    return (
        (
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\n'
            f"Content-Type: {media_type}\r\n\r\n"
        ).encode()
        + data
        + f"\r\n--{BOUNDARY}--\r\n".encode()
    )


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_registry_replays_gateway_exchange_through_sdk(case, tmp_path):
    def capture(key):
        return json.loads((FIXTURES / case[key]).read_text(encoding="utf-8"))

    calls = []
    receipt = capture("receipt")
    wire = case["input"]

    def gateway(req):
        calls.append((req.method, req.url.path))
        if req.method == "POST":
            if "artifact" in wire:
                assert json.loads(req.content) == wire
            else:
                message = BytesParser(policy=policy.default).parsebytes(
                    b"Content-Type: " + req.headers["content-type"].encode() + b"\r\n\r\n" + req.read()
                )
                part, = message.iter_parts()
                assert part.get_filename() == wire["filename"]
                assert part.get_content_type() == wire["mediaType"]
                assert part.get_payload(decode=True) == b64decode(wire["contentBase64"])
            return httpx.Response(case["httpStatus"], json=receipt)
        key = "policyReport" if req.url.path.endswith("/policy-report") else "terminal"
        return httpx.Response(200, json=capture(key))

    with httpx.Client(transport=httpx.MockTransport(gateway)) as http:
        sdk = ScintxClient("http://gateway", http_client=http)
        path = tmp_path / "jobs.sqlite"
        registry = Registry(path, sdk)
        if "artifact" in wire:
            data = json.dumps(wire["artifact"]).encode()
            status, job = request(registry, "/jobs", data, "application/json")
        else:
            data = form(b64decode(wire["contentBase64"]), wire["filename"], media_type=wire["mediaType"])
            status, job = request(registry, "/jobs", data, MEDIA)
        assert status == 202 and not job["visible"]
        assert calls == [("POST", "/v1/submissions")]
        if "terminal" not in case:
            assert job["status"] == "error" and str(case["httpStatus"]) in job["reason"]
            assert job["action"] is job["submissionId"] is job["snapshot"] is None
            assert not registry.packages()
            return

        assert job["status"] == "pending" and job["snapshot"] == receipt
        worker = Registry(path, sdk)
        worker.scan_release_file(job["id"])
        result = worker.get(job["id"])
        resource = "/v1/submissions/" + receipt["id"]
        assert calls[1:] == [("GET", resource), ("GET", resource + "/policy-report")]
        assert result["status"] == "terminal"
        assert result["snapshot"] == capture("terminal")
        assert result["policyReport"] == result["snapshot"]["policyReport"] == capture("policyReport")
        assert result["gatewayPolicyVerdict"] == case["expectedPolicyVerdict"]
        assert result["gatewayEvidenceStatus"] == case["expectedEvidenceStatus"]
        assert result["action"] == ACTIONS[case["name"]]
        assert result["visible"] == bool(worker.packages()) == (result["action"] == "allow")


@pytest.mark.parametrize("timeout", [PollTimeoutError, RequestTimeoutError])
def test_timeout_with_validated_receipt_keeps_the_body_id(tmp_path, timeout):
    case = next(c for c in CASES if c["name"] == "02-clean-package")
    body = json.loads((FIXTURES / case["receipt"]).read_text(encoding="utf-8"))

    def create(artifact):
        raise timeout(Submission.parse(body))

    client = SimpleNamespace(submissions=SimpleNamespace(create=create))
    registry = Registry(tmp_path / "jobs.sqlite", client)
    job = registry.create(case["input"]["artifact"])
    assert job["status"] == "pending" and job["submissionId"] == body["id"]
    assert job["snapshot"] == body and not job["visible"]


def test_only_valid_202_body_supplies_an_id_for_polling(tmp_path):
    case = next(c for c in CASES if c["name"] == "02-clean-package")
    receipt = json.loads((FIXTURES / case["receipt"]).read_text(encoding="utf-8"))
    calls = []

    def gateway(req):
        calls.append(req.method)
        if len(calls) == 1:
            return httpx.Response(202, content=b"{", headers={
                "Location": "/v1/submissions/" + receipt["id"],
            })
        return httpx.Response(202, json=receipt, headers={
            "Location": "/v1/submissions/submission-" + "b" * 32,
        })

    with httpx.Client(transport=httpx.MockTransport(gateway)) as http:
        sdk = ScintxClient("http://gateway", http_client=http)
        path = tmp_path / "jobs.sqlite"
        registry = Registry(path, sdk)
        missing = registry.create(case["input"]["artifact"])
        assert missing["status"] == "ambiguous" and missing["submissionId"] is None
        assert not missing["visible"] and registry.queue.empty()
        restarted = Registry(path, sdk)
        assert restarted.queue.empty()
        known = restarted.create(case["input"]["artifact"])
        assert known["status"] == "pending" and known["submissionId"] == receipt["id"]
        assert calls == ["POST", "POST"]


def test_conflicting_policy_read_keeps_terminal_evidence_private(tmp_path):
    case = next(c for c in CASES if c["name"] == "01-readme-lodash")
    terminal = json.loads((FIXTURES / case["terminal"]).read_text(encoding="utf-8"))
    conflicting = {**terminal["policyReport"], "policyVerdict": "satisfied", "violations": []}

    def gateway(req):
        if req.method == "POST":
            receipt = json.loads((FIXTURES / case["receipt"]).read_text(encoding="utf-8"))
            return httpx.Response(202, json=receipt)
        return httpx.Response(200, json=conflicting if req.url.path.endswith("/policy-report") else terminal)

    with httpx.Client(transport=httpx.MockTransport(gateway)) as http:
        registry = Registry(tmp_path / "jobs.sqlite", ScintxClient("http://gateway", http_client=http))
        job = registry.create(case["input"]["artifact"])
        registry.scan_release_file(job["id"])
        saved = registry.get(job["id"])
        assert saved["status"] == "error" and "differs" in saved["reason"]
        assert saved["snapshot"] == terminal and saved["evidence"]
        assert saved["action"] is saved["policyReport"] is None
        assert not saved["visible"] and not registry.packages()


# policy-summary-consistency
@pytest.mark.parametrize(("variant", "allowed"), [
    ("matching", True),
    ("policyVerdict", False),
    ("evidenceStatus", False),
    ("aggregateReportId", False),
    ("omittedReference", True),
])
def test_policy_summary_without_embedded_report(tmp_path, variant, allowed):
    case = next(c for c in CASES if c["name"] == "02-clean-package")
    receipt = json.loads((FIXTURES / case["receipt"]).read_text(encoding="utf-8"))
    terminal = json.loads((FIXTURES / case["terminal"]).read_text(encoding="utf-8"))
    report = terminal.pop("policyReport")
    if variant == "aggregateReportId":
        terminal["aggregateReport"]["id"] = "aggregate-other"
    elif variant == "omittedReference":
        del report["aggregateReportId"]
    elif not allowed:
        terminal[variant] = {"policyVerdict": "violated", "evidenceStatus": "partial"}[variant]

    def gateway(req):
        if req.method == "POST":
            return httpx.Response(202, json=receipt)
        return httpx.Response(200, json=report if req.url.path.endswith("/policy-report") else terminal)

    with httpx.Client(transport=httpx.MockTransport(gateway)) as http:
        registry = Registry(tmp_path / "jobs.sqlite", ScintxClient("http://gateway", http_client=http))
        job = registry.create(case["input"]["artifact"])
        registry.scan_release_file(job["id"])
        saved = registry.get(job["id"])
        assert saved["snapshot"] == terminal and saved["evidence"]
        if not allowed:
            assert saved["status"] == "error" and "Fetched policy report" in saved["reason"]
            assert saved["action"] is saved["policyReport"] is None
            assert saved["activity"][-1]["kind"] == "error"
            assert not saved["visible"] and not registry.packages()
        else:
            assert saved["status"] == "terminal" and saved["action"] == "allow"
            assert saved["visible"] and saved["policyReport"] == report
            assert [row["jobId"] for row in registry.packages()] == [job["id"]]


def test_http_upload_forwards_exact_binary_through_sdk_and_binds_id(tmp_path):
    payload = b"\x00\xff" + b"#" * CHUNK + b"\r\n--sdk-test-boundaryXYZ\r\n\x00"
    calls = []

    def gateway(req):
        calls.append(req.method)
        assert req.method == "POST" and req.url.path == "/v1/submissions"
        mime = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: "
            + req.headers["content-type"].encode()
            + b"\r\n\r\n"
            + req.read()
        )
        parts = list(mime.iter_parts())
        assert len(parts) == 1
        part = parts[0]
        assert (
            part.get_filename() == "package.vsix"
            and part.get_content_type() == "application/zip"
        )
        assert part.get_param("name", header="content-disposition") == "content"
        assert part.get_payload(decode=True) == payload
        return httpx.Response(
            202,
            json={
                "schemaVersion": "1",
                "id": "submission-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "status": "accepted",
                "acceptedAt": "2026-11-30T12:00:00Z",
                "artifact": {
                    "contentMeta": {
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "sizeBytes": len(payload),
                        "filename": "package.vsix",
                        "mediaType": "application/zip",
                    }
                },
            },
        )

    with httpx.Client(transport=httpx.MockTransport(gateway)) as http:
        registry = Registry(
            tmp_path / "jobs.db", ScintxClient("http://gateway", http_client=http)
        )
        code, job = request(registry, "/jobs", form(payload), MEDIA)
    assert code == 202 and job["status"] == "pending" and calls == ["POST"]
    assert (
        job["inputKind"] == "content"
        and job["filename"] == "package.vsix"
        and job["purl"] is None
    )
    assert job["releaseFile"] == {
        "id": job["id"], "project": None, "version": None, "filename": "package.vsix",
        "size": len(payload), "sha256Digest": hashlib.sha256(payload).hexdigest(),
    }
    assert request(registry, "/jobs/" + job["id"]) == (200, job)
    terminal = snapshot([], id=job["submissionId"])
    report = policy_report("allow", job["submissionId"])
    terminal["artifact"] = report["artifact"] = job["snapshot"]["artifact"]
    registry.apply_release_decision(job["id"], terminal, report)
    assert request(registry, "/packages")[1]["packages"] == [
        {
            "jobId": job["id"],
            "submissionId": job["submissionId"],
            "inputKind": "content",
            "purl": None,
            "filename": "package.vsix",
            "digest": None,
        }
    ]
    assert request(registry, "/api/registry") == (
        200,
        {"language": "python", "name": "Python", "monitor": "sdk-polling"},
    )


def test_upload_hook_and_worker_assess_a_wheel_by_its_durable_file_id(tmp_path, monkeypatch):
    wheel = Path(__file__).resolve().parents[3] / "samples" / "pip_stop_demo-0.0.1-py3-none-any.whl"
    content = wheel.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    artifact = {"contentMeta": {"sha256": digest, "sizeBytes": len(content),
                                "filename": wheel.name, "mediaType": "application/zip"}}
    terminal = {**snapshot(["medium"], id="submission-" + "b" * 32), "artifact": artifact}
    calls = []

    def gateway(request):
        calls.append(request.method)
        if request.method == "POST":
            body = {"id": terminal["id"], "schemaVersion": "1", "status": "accepted",
                    "acceptedAt": terminal["acceptedAt"], "artifact": artifact}
            return httpx.Response(202, json=body)
        if request.url.path.endswith("/policy-report"):
            return httpx.Response(200, json=policy_report("review", terminal["id"]))
        return httpx.Response(200, json=terminal)

    path = tmp_path / "registry.sqlite"
    with httpx.Client(transport=httpx.MockTransport(gateway)) as http:
        sdk = ScintxClient("http://gateway", http_client=http)
        registry = Registry(path, sdk)
        code, pending = request(registry, "/jobs", form(content, name=wheel.name), MEDIA)
        assert code == 202 and not pending["visible"]
        file = pending["releaseFile"]
        assert file == {"id": pending["id"], "project": "pip-stop-demo", "version": "0.0.1",
                        "filename": wheel.name, "size": len(content), "sha256Digest": digest}
        worker = Registry(path, sdk)
        worker.scan_release_file(file["id"])
        result = worker.get(file["id"])
        assert result["releaseFile"] == file and result["snapshot"] == terminal
        assert result["action"] == "review" and not result["visible"]
        assert [o["kind"] for o in result["observations"]] == ["something_else"]
        assert result["evidence"][0]["findings"] == [{"id": "0", "severity": "medium"}]
        worker.scan_release_file(file["id"])
        assert calls == ["POST", "GET", "GET"]
        monkeypatch.setenv("REGISTRY_CATALOG_DIR", str(tmp_path))
        assert worker.reset_submissions() == 1
        with worker.database() as db:
            assert db.execute("SELECT count(*) FROM release_files").fetchone()[0] == 0


@pytest.mark.parametrize(
    "body,media,length,status",
    [
        (form(b""), MEDIA, None, 400),
        (form(b"binary", field="wrong"), MEDIA, None, 400),
        (form(b"binary", name="../escape"), MEDIA, None, 400),
        (form(b"binary")[:-6], MEDIA, None, 400),
        (form(b"binary") + b"extra", MEDIA, None, 400),
        (form(b"binary"), MEDIA, MAX_CONTENT + FRAMING_LIMIT + 1, 413),
        (b"x", "multipart/form-data", None, 400),
        (b"x", "text/plain", None, 415),
        (form(b"a\r\n--sdk-test-boundary\r\nanother file"), MEDIA, None, 400),
    ],
)
def test_invalid_upload_never_submits_or_creates_job(
    tmp_path, body, media, length, status
):
    registry = Registry(tmp_path / "jobs.db", None)
    assert request(registry, "/jobs", body, media, length)[0] == status
    with registry.database() as db:
        assert db.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0


def test_file_limit_and_temporary_cleanup(monkeypatch):
    monkeypatch.setattr("upload.MAX_CONTENT", 8)
    stream = io.BytesIO(form(b"x" * 8))
    with read_upload(stream, len(stream.getvalue()), BOUNDARY) as artifact:
        assert artifact.content.read() == b"x" * 8
    assert artifact.content.closed
    body = form(b"x" * 9)
    with pytest.raises(InputError) as exc:
        with read_upload(io.BytesIO(body), len(body), BOUNDARY):
            pytest.fail("oversized file accepted")
    assert exc.value.status == 413


@pytest.mark.parametrize(
    ("algorithm", "digits"), [("sha256", 64), ("sha384", 96), ("sha512", 128)]
)
def test_http_digest_reaches_sdk_normalized_and_survives_restart(
    tmp_path, algorithm, digits
):
    raw = "Af" * (digits // 2)
    normalized = {"algorithm": algorithm, "value": raw.lower()}
    calls = []

    def gateway(req):
        calls.append(req.method)
        body = {
            "id": "submission-dddddddddddddddddddddddddddddddd",
            "schemaVersion": "1",
            "artifact": {"digest": normalized},
            "acceptedAt": "2026-11-30T12:00:00Z",
            "status": "accepted",
        }
        if req.method == "POST":
            assert req.url.path == "/v1/submissions"
            assert json.loads(req.content) == {"artifact": {"digest": normalized}}
            return httpx.Response(202, json=body)
        if req.url.path.endswith("/policy-report"):
            return httpx.Response(200, json=policy_report("defer", "submission-dddddddddddddddddddddddddddddddd"))
        assert req.url.path == "/v1/submissions/submission-dddddddddddddddddddddddddddddddd"
        return httpx.Response(200, json={**body, "status": "failed", "reason": "unsupported_artifact",
                                         "error": "Unsupported digest", "completedAt": "2026-11-30T12:00:01Z"})

    with httpx.Client(transport=httpx.MockTransport(gateway)) as http:
        client = ScintxClient("http://gateway", http_client=http)
        path = tmp_path / "jobs.db"
        registry = Registry(path, client)
        code, saved = request(
            registry,
            "/jobs",
            json.dumps({"digest": {"algorithm": algorithm, "value": raw}}).encode(),
            "application/json",
        )
        assert (
            code == 202
            and saved["inputKind"] == "digest"
            and saved["digest"] == normalized
        )
        assert saved["purl"] is None and saved["filename"] is None
        code, index = request(registry, "/api/scans")
        assert code == 200 and len(index["scans"]) == 1
        scan = index["scans"][0]
        assert scan["jobId"] == saved["id"] and scan["gatewayStatus"] == "accepted"
        assert scan["status"] == "pending" and scan["action"] is None and not scan["visible"]
        assert scan["digest"] == normalized and scan["label"] == algorithm + ":" + normalized["value"]
        assert scan["createdAt"].endswith("Z") and scan["updatedAt"].endswith("Z")
        assert "snapshot" not in scan and "evidence" not in scan
        resumed = Registry(path, client)
        assert resumed.get(saved["id"]) == saved
        resumed.scan_release_file(saved["id"])
        job = resumed.get(saved["id"])
        assert job["snapshot"]["artifact"] == {"digest": normalized}
        assert (
            job["action"] == "defer" and not job["visible"] and not resumed.packages()
        )
        terminal = resumed.scans()[0]
        assert terminal["status"] == "terminal" and terminal["gatewayStatus"] == "failed" and terminal["action"] == "defer"
        with resumed.database() as db:
            db.execute("INSERT INTO jobs(id,purl,status) VALUES ('new','pkg:npm/new@1','awaiting_submission')")
        latest, prior = resumed.scans()
        assert latest["jobId"] == "new" and latest["gatewayStatus"] is None and prior == terminal
        assert calls == ["POST", "GET", "GET"]


@pytest.mark.parametrize(
    "body",
    [
        {"digest": {"algorithm": "md5", "value": "a" * 32}},
        {"digest": {"algorithm": "SHA256", "value": "a" * 64}},
        {"digest": {"algorithm": "sha256", "value": "a" * 63}},
        {"digest": {"algorithm": "sha384", "value": "a" * 97}},
        {"digest": {"algorithm": "sha512", "value": "g" * 128}},
        {"digest": {"algorithm": "sha512", "value": 8}},
        {"digest": {"algorithm": "sha256", "hex": "a" * 64}},
        {"digest": {"algorithm": "sha256", "value": "a" * 64, "other": True}},
        {"digest": "sha256:abcdef"},
        {"digest": None},
        {
            "digest": {"algorithm": "sha256", "value": "a" * 64},
            "purl": "pkg:npm/demo@1",
        },
        {"digest": {"algorithm": "sha256", "value": "a" * 64}, "extra": False},
        {"content": "base64-file"},
    ],
)
def test_invalid_json_artifacts_create_no_job(tmp_path, body):
    registry = Registry(tmp_path / "jobs.db", None)
    assert (
        request(registry, "/jobs", json.dumps(body).encode(), "application/json")[0]
        == 400
    )
    with registry.database() as db:
        assert db.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0


def test_file_era_database_upgrade_keeps_content_job(tmp_path):
    path = tmp_path / "jobs.db"
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE jobs (
            id TEXT PRIMARY KEY,purl TEXT,inputKind TEXT NOT NULL DEFAULT 'purl',filename TEXT,
            submissionId TEXT,status TEXT NOT NULL,action TEXT,visible INTEGER NOT NULL DEFAULT 0,
            reason TEXT,evidence TEXT NOT NULL DEFAULT '[]',snapshot TEXT)"""
        )
        db.execute(
            """INSERT INTO jobs(id,inputKind,filename,submissionId,status,action)
                      VALUES('file','content','demo.vsix','sub-file','terminal','defer')"""
        )
    result = Registry(path, None).get("file")
    assert result["inputKind"] == "content" and result["filename"] == "demo.vsix"
    assert (
        result["digest"] is None
        and result["submissionId"] == "sub-file"
        and result["action"] == "defer"
    )


def test_database_upgrade_preserves_existing_jobs(tmp_path):
    path = tmp_path / "jobs.db"
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE jobs (id TEXT PRIMARY KEY,purl TEXT NOT NULL,submissionId TEXT,
            status TEXT NOT NULL,action TEXT,visible INTEGER NOT NULL DEFAULT 0,reason TEXT,
            evidence TEXT NOT NULL DEFAULT '[]',snapshot TEXT)"""
        )
        db.execute(
            """INSERT INTO jobs(id,purl,submissionId,status,action,visible,reason)
                      VALUES ('old','pkg:npm/demo@1','sub-old','terminal','allow',1,'clean')"""
        )
    for _ in range(2):
        registry = Registry(path, None)
        job = registry.get("old")
        assert (
            job["inputKind"] == "purl"
            and job["filename"] is None
            and job["digest"] is None
        )
        assert job["activity"] == []
        assert (
            job["visible"]
            and job["submissionId"] == "sub-old"
            and job["reason"] == "clean"
        )
        assert registry.packages()[0]["jobId"] == "old"
