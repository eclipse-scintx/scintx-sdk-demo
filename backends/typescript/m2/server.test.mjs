// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { ScintxClient } from "@eclipse-scintx/sdk";
import { publicationDecision, registry, registryAction } from "./server.mjs";
import { ScintxManifestFilter, filterBlockedVersions } from "./scintx-plugins.mjs";

const id = "submission-00000000000000000000000000000001";
const receipt = {
  id,
  schemaVersion: "1",
  status: "accepted",
  acceptedAt: "2026-01-01T00:00:00Z",
  artifact: { purl: "pkg:npm/demo@1" },
};
function report(provider, severity) {
  const findings = severity
    ? [{ id: "mock-finding", type: "vulnerability", title: "test", severity }]
    : [];
  return {
    id: "report-" + provider,
    provider,
    adapterVersion: "1",
    schemaVersion: "1",
    providerRunId: "run-" + provider,
    providerVerdict: null,
    capabilities: {
      vulnerabilities: {
        status: "completed",
        checks: {
          "known-vulnerabilities": { status: "evaluated", findings },
        },
      },
    },
  };
}
function terminal(osv, ossindex, status = "completed") {
  return {
    ...receipt,
    status,
    reason: "all_providers_completed",
    completedAt: "2026-01-01T00:00:01Z",
    reports: [report("osv", osv), report("ossindex", ossindex)],
  };
}
// A stand-in for the gateway's baseline-security policy (internal/policy in the gateway), so these
// tests exercise the real SDK call to /policy-report. The gateway's own tests cover the rules.
function referencePolicy(snapshot) {
  const rule = (id, findings = []) => ({
    id, description: "Test " + id,
    matches: [{ artifact: snapshot.artifact ?? {}, evidence: findings }],
  });
  let complete = snapshot.status === "completed";
  const critical = [], review = [];
  for (const report of snapshot.reports ?? [])
    for (const [capability, group] of Object.entries(report.capabilities)) {
      if (group.status !== "completed") complete = false;
      for (const [name, check] of Object.entries(group.checks)) {
        if (check.status !== "evaluated") { complete = false; continue; }
        for (const finding of check.findings) {
          const cited = { type: "finding", provider: report.provider, capability, check: name,
                          providerReportId: report.id, findingId: finding.id };
          if (finding.severity === "critical") critical.push(cited);
          else if (finding.severity === "high") review.push(cited);
        }
      }
    }
  const violations = critical.length ? [rule("critical-vulnerability", critical)] : [];
  if (!complete) violations.push(rule("provider-run-incomplete"));
  return {
    schemaVersion: "1", id: "policy-" + snapshot.id, submissionId: snapshot.id,
    policy: { id: "baseline-security", version: "1.0.0" }, artifact: snapshot.artifact ?? {},
    evaluationStatus: "completed", evidenceStatus: complete ? "complete" : "partial",
    policyVerdict: violations.length ? "violated" : "satisfied",
    violations, annotations: review.length ? [rule("needs-review", review)] : [],
  };
}
function withPolicy(gateway) {
  const seen = new Map();
  return async (url, init = {}) => {
    const match = new URL(String(url)).pathname.match(/^\/v1\/submissions\/([^/]+)\/policy-report$/);
    if (match) {
      const snapshot = seen.get(match[1]);
      return snapshot
        ? Response.json(snapshot.policyReport ?? referencePolicy(snapshot))
        : Response.json({ title: "report_not_ready", status: 409 }, { status: 409 });
    }
    const response = await gateway(url, init);
    if ((init.method ?? "GET") === "GET") {
      try {
        const body = await response.clone().json();
        if (body?.id) seen.set(body.id, body);
      } catch {}
    }
    return response;
  };
}
const conformance = process.env.SCINTX_CONFORMANCE_DIR ?? join(import.meta.dirname, "fixtures", "m2");
// The CI workspace copies the shared actions file next to this test.
const actionsFile = ["./conformance-actions.json", "../../../samples/conformance-actions.json"]
  .map(path => new URL(path, import.meta.url)).find(url => existsSync(url));
const actions = JSON.parse(readFileSync(actionsFile, "utf8")).cases;
const fixture = name => JSON.parse(readFileSync(join(conformance, "cases", name + ".json"), "utf8"));
test("the registry maps the gateway policy report of every conformance case", () => {
  const manifest = JSON.parse(readFileSync(join(conformance, "manifest.json"), "utf8"));
  const cases = manifest.cases.filter(c => c.policyReport);
  assert.equal(cases.length, 7);
  assert.deepEqual(cases.map(c => c.name).sort(), Object.keys(actions).sort());
  for (const c of cases) {
    const report = JSON.parse(readFileSync(join(conformance, c.policyReport), "utf8"));
    assert.equal(registryAction(report), actions[c.name], c.name);
    assert.equal(report.policyVerdict, c.expectedPolicyVerdict, c.name);
    assert.equal(report.evidenceStatus, c.expectedEvidenceStatus, c.name);
  }
});

test("the registry chooses its own action from verdict, evidence status and rule IDs", () => {
  const base = { policyVerdict: "satisfied", evidenceStatus: "complete", violations: [], annotations: [] };
  const incomplete = { id: "provider-run-incomplete", matches: [] };
  const malware = { id: "known-malware", description: "Known malware", matches: [] };
  const review = { id: "needs-review", description: "Needs review", matches: [] };
  assert.deepEqual(publicationDecision(base),
    { action: "allow", rule: null, reason: "Policy satisfied with complete provider evidence" });
  assert.deepEqual(publicationDecision({ ...base, annotations: [review] }),
    { action: "review", rule: "needs-review", reason: "Needs review" });
  assert.deepEqual(publicationDecision({ ...base, policyVerdict: "violated", violations: [incomplete, malware] }),
    { action: "deny", rule: "known-malware", reason: "Known malware" });
  assert.equal(publicationDecision({ ...base, policyVerdict: "violated", evidenceStatus: "partial",
    violations: [incomplete] }).rule, "provider-run-incomplete");
  assert.equal(registryAction({ ...base, evidenceStatus: "partial" }), "defer");
  assert.equal(registryAction({ ...base, policyVerdict: "waived" }), "defer");
  assert.equal(publicationDecision({ ...base, policyVerdict: "undetermined", evidenceStatus: "unavailable",
    unresolvedRules: ["known-malware"] }).rule, "known-malware");
});
test("the manifest filter hides unapproved versions and fails closed", async () => {
  const manifest = {
    name: "demo",
    versions: { "1.0.0": {}, "1.1.0": {}, "2.0.0": {} },
    time: { "1.0.0": "a", "1.1.0": "b", "2.0.0": "c" },
    "dist-tags": { latest: "2.0.0", beta: "1.1.0" },
  };
  const errors = [];
  const logger = { info() {}, error: (fields, message) => errors.push(message) };
  const filter = new ScintxManifestFilter({ scans: { allowedVersions: () => ["1.0.0", "1.1.0"] } }, { logger });
  const shown = await filter.filter_metadata(manifest);
  assert.deepEqual(Object.keys(shown.versions), ["1.0.0", "1.1.0"]);
  assert.deepEqual(shown["dist-tags"], { beta: "1.1.0", latest: "1.1.0" });
  assert.ok(!("2.0.0" in shown.time) && "2.0.0" in manifest.versions);
  const broken = new ScintxManifestFilter({ scans: { allowedVersions: () => { throw new Error("db down"); } } }, { logger });
  const hidden = await broken.filter_metadata(manifest);
  assert.deepEqual(hidden.versions, {});
  assert.deepEqual(hidden["dist-tags"], {});
  assert.deepEqual(errors, ["SCINTX decisions unavailable"]);
  assert.equal(filterBlockedVersions(manifest, []), manifest);
});
test("npm publish goes through the SCINTX middleware and install sees only allowed versions", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-npm-"));
  const submissions = new Map();
  let posts = 0;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (url, init) => {
      if (init.method === "POST") {
        const file = init.body.get("content");
        assert.equal(file.name, posts === 0 ? "demo-1.0.0.tgz" : "demo-2.0.0.tgz");
        assert.equal(await file.text(), posts === 0 ? "clean package" : "critical payload");
        const sid = "submission-" + String(++posts).padStart(32, "0");
        // Exercise both filter branches with a test provider that can scan tarballs.
        const artifact = {contentMeta: {
          sha256: createHash("sha256").update(Buffer.from(await file.arrayBuffer())).digest("hex"),
          sizeBytes: file.size,
        }};
        submissions.set(sid, { ...terminal(posts === 2 ? "critical" : undefined), artifact });
        return Response.json({ ...receipt, id: sid }, { status: 202, headers: { Location: "/v1/submissions/" + sid } });
      }
      const sid = new URL(String(url)).pathname.split("/").at(-1);
      return Response.json({ ...submissions.get(sid), id: sid });
    }),
  });
  const app = await open(client, dataDir, 20);
  try {
    const publish = (version, text) => app.call("/npm/demo", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "demo",
        versions: { [version]: { name: "demo", version, dist: { tarball: `http://x/demo/-/demo-${version}.tgz` } } },
        "dist-tags": { latest: version },
        _attachments: { [`demo-${version}.tgz`]: { data: Buffer.from(text).toString("base64") } },
      }),
    });
    assert.equal((await publish("1.0.0", "clean package")).status, 201);
    assert.equal((await publish("1.0.0", "again")).status, 409);
    assert.equal((await publish("2.0.0", "critical payload")).status, 201);
    const duplicate = await app.call("/npm/demo", {
      method: "PUT", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({name: "demo", versions: {"3.0.0": {name: "demo", version: "3.0.0"}},
        _attachments: {"demo-3.0.0.tgz": {data: "YQ=="}, "other-3.0.0.tgz": {data: "Yg=="}}}),
    });
    assert.equal(duplicate.status, 400);
    assert.equal(posts, 2);
    let packument;
    for (let i = 0; i < 200; i++) {
      const response = await app.call("/npm/demo");
      if (response.status === 200) { packument = await response.json(); break; }
      await delay(10);
    }
    assert.deepEqual(Object.keys(packument.versions), ["1.0.0"]);
    assert.equal(packument["dist-tags"].latest, "1.0.0");
    const tarball = await app.call(new URL(packument.versions["1.0.0"].dist.tarball).pathname);
    assert.equal(Buffer.from(await tarball.arrayBuffer()).toString(), "clean package");
    const scans = (await (await app.call("/api/scans")).json()).scans;
    const denied = scans.find(row => row.filename === "demo-2.0.0.tgz");
    const job = await readJobState(app, denied.jobId, "terminal");
    assert.equal(job.action, "deny");
    assert.equal(job.gatewayPolicyVerdict, "violated");
    assert.equal(job.gatewayEvidenceStatus, "complete");
    assert.equal(job.rule, "critical-vulnerability");
    assert.equal(job.policyReport.violations[0].id, "critical-vulnerability");
    assert.equal((await app.call("/npm/demo/-/demo-2.0.0.tgz")).status, 404);
    assert.equal((await app.call("/npm/Bad%20Name")).status, 400);
    const db = new DatabaseSync(join(dataDir, "registry.sqlite"));
    db.prepare("UPDATE npm_versions SET tarball=? WHERE version='1.0.0'").run(Buffer.from("changed"));
    db.close();
    assert.equal((await app.call("/npm/demo/-/demo-1.0.0.tgz")).status, 404);
    assert.equal((await app.call("/npm/demo")).status, 404);
  } finally {
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});
function publishContent(app, data) {
  return app.call("/npm/sample", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: "sample",
      versions: { "1.0.0": { name: "sample", version: "1.0.0" } },
      _attachments: { "sample-1.0.0.tgz": { data } },
    }),
  });
}

test("the default gateway keeps a published but unsupported tarball private", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-npm-unsupported-"));
  const manifest = JSON.parse(readFileSync(join(conformance, "manifest.json"), "utf8"));
  const { input } = manifest.cases.find(row => row.name === "11-content-upload");
  const accepted = fixture("11-content-upload.receipt");
  const snapshot = fixture("11-content-upload.terminal");
  for (const row of [accepted, snapshot, snapshot.aggregateReport, snapshot.policyReport])
    Object.assign(row.artifact.contentMeta, {
      filename: "sample-1.0.0.tgz", mediaType: "application/octet-stream",
    });
  const calls = [];
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: async (url, init) => {
      calls.push(init.method + " " + new URL(url).pathname);
      if (init.method === "POST") {
        const file = init.body.get("content");
        assert.equal(file.name, accepted.artifact.contentMeta.filename);
        assert.equal(file.type, accepted.artifact.contentMeta.mediaType);
        assert.equal(Buffer.from(await file.arrayBuffer()).toString("base64"), input.contentBase64);
        return Response.json(accepted, { status: 202 });
      }
      return Response.json(url.endsWith("/policy-report") ? snapshot.policyReport : snapshot);
    },
  });
  const app = await open(client, dataDir, 15);
  try {
    assert.equal((await publishContent(app, input.contentBase64)).status, 201);
    const [scan] = (await (await app.call("/api/scans")).json()).scans;
    const job = await readJobState(app, scan.jobId, "terminal");
    assert.deepEqual(job.snapshot, snapshot);
    assert.deepEqual(job.policyReport, snapshot.policyReport);
    assert.equal(job.gatewayPolicyVerdict, "undetermined");
    assert.equal(job.gatewayEvidenceStatus, "unavailable");
    assert.equal(job.action, "defer");
    assert.equal(job.visible, false);
    assert.equal(job.purl, null);
    assert.equal((await app.call("/npm/sample")).status, 404);
    assert.equal((await app.call("/npm/sample/-/sample-1.0.0.tgz")).status, 404);
    const path = "/v1/submissions/" + accepted.id;
    assert.deepEqual(calls, ["POST /v1/submissions", "GET " + path, "GET " + path + "/policy-report"]);
  } finally {
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("npm refuses a publish when SCINTX did not accept the submission", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-npm-refused-"));
  const calls = [];
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: async (url, init) => {
      calls.push(init.method + " " + new URL(url).pathname);
      return Response.json({ title: "Unauthorized" }, { status: 401 });
    },
  });
  const app = await open(client, dataDir, 15);
  try {
    assert.equal((await publishContent(app, "YWJj")).status, 503);
    assert.equal((await app.call("/npm/sample")).status, 404);
    assert.equal((await app.call("/npm/sample/-/sample-1.0.0.tgz")).status, 404);
    const [scan] = (await (await app.call("/api/scans")).json()).scans;
    assert.equal(scan.status, "error");
    assert.equal(scan.visible, false);
    assert.deepEqual(calls, ["POST /v1/submissions"]);
  } finally {
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

async function open(client, dataDir, intervalMs) {
  const uiFile = join(dataDir, "test.html");
  writeFileSync(
    uiFile,
    '<html data-language="__REGISTRY_LANGUAGE__" data-monitor="__REGISTRY_MONITOR__"><title>__REGISTRY_BRAND__ · __REGISTRY_NAME__</title><h1>__REGISTRY_BRAND__</h1></html>',
  );
  const server = registry({
    client,
    dataDir,
    intervalMs,
    uiFile,
    catalogDir: dataDir,
    samplesDir: dataDir,
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return {
    call: (url, options) =>
      fetch("http://127.0.0.1:" + server.address().port + url, options),
    close: async () => {
      const closed = once(server, "close");
      server.close();
      await closed;
    },
  };
}
async function readJobState(app, jobId, status) {
  for (let i = 0; i < 100; i++) {
    const result = await (await app.call("/jobs/" + jobId)).json();
    if (result.status === status) return result;
    if (["terminal", "error", "ambiguous"].includes(result.status))
      assert.fail(`Expected ${status}, got ${result.status} (action=${result.action}, visible=${result.visible})`);
    await delay(10);
  }
  assert.fail("job did not reach " + status);
}
const createJob = (app) =>
  app.call("/jobs", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(receipt.artifact) });
function assertActivity(job, expected) {
  assert.deepEqual(
    job.activity.map((item) => item.kind),
    expected,
  );
  let previous = 0;
  for (const item of job.activity) {
    const ms = Date.parse(item.at);
    assert.equal(new Date(ms).toISOString(), item.at);
    assert.ok(ms >= previous);
    previous = ms;
  }
}
test("polling starts after the receipt and a terminal job survives restart without further reads", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-registry-"));
  let started, release;
  const inFlight = new Promise((r) => {
    started = r;
  });
  const released = new Promise((r) => {
    release = r;
  });
  let posts = 0,
    reads = 0;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (_url, init) => {
      if (init.method === "POST") {
        posts++;
        started();
        await released;
        return Response.json(receipt, { status: 202 });
      }
      reads++;
      return Response.json(terminal());
    }),
  });
  let app = await open(client, dataDir, 15);
  try {
    const firstPage = await app.call("/");
    assert.match(firstPage.headers.get("content-type"), /^text\/html/);
    const identity = await (await app.call("/api/registry")).json();
    assert.equal(
      await firstPage.text(),
      `<html data-language="${identity.language}" data-monitor="${identity.monitor}"><title>The Node Lode · ${identity.name}</title><h1>The Node Lode</h1></html>`,
    );
    const pending = createJob(app);
    await inFlight;
    const initial = (await (await app.call("/api/scans")).json()).scans;
    assert.equal(initial.length, 1);
    assert.equal(initial[0].status, "awaiting_submission");
    assert.equal(initial[0].label, receipt.artifact.purl);
    assert.equal(initial[0].gatewayStatus, null);
    assert.ok(initial[0].createdAt.endsWith("Z") && !initial[0].visible);
    assert.ok(!("snapshot" in initial[0]) && !("evidence" in initial[0]));
    await delay(35);
    assert.equal(reads, 0);
    release();
    const { id: jobId } = await (await pending).json();
    const entry = await readJobState(app, jobId, "terminal");
    const completed = (await (await app.call("/api/scans")).json()).scans[0];
    assert.equal(completed.jobId, initial[0].jobId);
    assert.equal(completed.gatewayStatus, "completed");
    assert.equal(completed.action, "allow");
    assert.ok(completed.visible && completed.updatedAt >= completed.createdAt);
    assert.equal(entry.monitor, "npm-polling");
    assert.equal(entry.completionSource, "npm-polling");
    assert.equal(entry.action, "allow");
    assert.equal(entry.visible, true);
    assertActivity(entry, ["submitted", "snapshot_fetch", "decision"]);
    assert.equal(entry.activity[1].count, 1);
    assert.equal(entry.activity[2].detail, "allow");
    assert.deepEqual(await (await app.call("/packages")).json(), {
      packages: [{ purl: receipt.artifact.purl, jobId, submissionId: id }],
    });
    assert.equal(entry.snapshot.id, id);
    assert.equal(entry.evidence.length, 2);
    await app.close();
    app = await open(client, dataDir, 10);
    await delay(35);
    assert.deepEqual(await readJobState(app, jobId, "terminal"), entry);
    assert.deepEqual([posts, reads], [1, 1]);
  } finally {
    release();
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});
test("an allowed result for another artifact remains private", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-mismatch-"));
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (_, init) => init.method === "POST"
      ? Response.json(receipt, {status: 202})
      : Response.json({...terminal(), artifact: {purl: "pkg:npm/other@1"}})),
  });
  const app = await open(client, dir, 10);
  try {
    const job = await (await createJob(app)).json();
    const result = await readJobState(app, job.id, "error");
    assert.match(result.reason, /scanned artifact/);
    assert.deepEqual((await (await app.call("/packages")).json()).packages, []);
  } finally {
    await app.close();
    rmSync(dir, {recursive: true, force: true});
  }
});

test("a pending known ID resumes without a second create after a restart", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-resume-"));
  let creates = 0,
    reads = 0;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (_url, init) => {
      if (init.method === "POST") {
        creates++;
        return Response.json(receipt, { status: 202 });
      }
      reads++;
      return Response.json(terminal("high"));
    }),
  });
  let app = await open(client, dataDir, 600000);
  try {
    const pending = await (await createJob(app)).json();
    assert.equal(pending.status, "pending");
    assert.equal(pending.inputKind, "purl");
    assert.equal((await (await app.call("/api/scans")).json()).scans[0].gatewayStatus, "accepted");
    assert.equal(pending.filename, null);
    assertActivity(pending, ["submitted"]);
    await app.close();
    app = await open(client, dataDir, 600000);
    const resumed = await readJobState(app, pending.id, "terminal");
    assert.deepEqual([creates, reads], [1, 1]);
    assert.equal(resumed.completionSource, "npm-polling");
    assert.equal(resumed.action, "review");
    assert.equal(resumed.visible, false);
    assertActivity(resumed, ["submitted", "snapshot_fetch", "decision"]);
    assert.equal(resumed.activity[1].count, 1);
    assert.equal(resumed.activity[2].detail, "review");
    assert.deepEqual(await (await app.call("/packages")).json(), {
      packages: [],
    });
  } finally {
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("a 401 stops polling while a 500 backs off by saved ID across restarts", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-retry-"));
  const temporary = "submission-00000000000000000000000000000002";
  const completed = { ...terminal(), id: temporary };
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const reads = [];
  let creates = 0;
  let failures = 2;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    maxRetries: 0,
    fetch: async (url, init) => {
      if (init.method === "POST")
        return Response.json({ ...receipt, id: ++creates === 1 ? id : temporary }, { status: 202 });
      if (url.endsWith("/policy-report")) return Response.json(referencePolicy(completed));
      const submissionId = new URL(url).pathname.split("/").at(-1);
      reads.push(submissionId);
      if (submissionId === id) return Response.json({ title: "unauthorized" }, { status: 401 });
      if (failures-- > 0) return Response.json({ title: "unavailable" }, { status: 500 });
      return Response.json(completed);
    },
  });
  // Each start schedules one sweep. Keep the interval dormant and
  // advance only the clock used to decide when the next read becomes eligible.
  let app = await open(client, dir, 600000);
  async function restart(elapsed) {
    await app.close();
    now += elapsed;
    app = await open(client, dir, 600000);
  }
  const saved = async job => (await app.call("/jobs/" + job.id)).json();
  try {
    const permanent = await (await createJob(app)).json();
    const pending = await (await createJob(app)).json();
    await restart(0);
    const stopped = await saved(permanent);
    assert.equal(stopped.status, "error");
    assert.equal(stopped.visible, false);
    assert.match(stopped.reason, /401/);
    assert.deepEqual(reads.toSorted(), [id, temporary]);
    let retry = await saved(pending);
    assert.equal(retry.status, "pending");
    assert.equal(retry.visible, false);
    assert.equal(retry.retryAt, now + 1000);
    await restart(999);
    assert.deepEqual(await saved(pending), retry);
    assert.equal(reads.length, 2);
    await restart(1);
    retry = await saved(pending);
    assert.equal(retry.status, "pending");
    assert.equal(retry.retryAt, now + 2000);
    assert.equal(retry.activity.at(-1).count, 2);
    assert.equal(reads.length, 3);
    await restart(1999);
    assert.deepEqual(await saved(pending), retry);
    assert.deepEqual((await (await app.call("/packages")).json()).packages, []);
    await restart(1);
    const recovered = await saved(pending);
    assert.equal(recovered.status, "terminal");
    assert.equal(recovered.action, "allow");
    assert.equal(recovered.submissionId, temporary);
    assert.equal(recovered.retryAt, undefined);
    assert.equal(recovered.readFailures, undefined);
    await restart(30000);
    assert.deepEqual(await saved(permanent), stopped);
    assert.deepEqual(await saved(pending), recovered);
    assert.deepEqual(reads.toSorted(), [id, temporary, temporary, temporary]);
    assert.equal(creates, 2);
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("only a valid 202 body supplies a submission ID for polling after restart", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-receipt-"));
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const snapshot = fixture("02-clean-package.terminal");
  const path = "/v1/submissions/" + snapshot.id;
  const calls = [];
  let creates = 0, reports = 0;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    maxRetries: 0,
    fetch: async (url, init) => {
      const route = new URL(url).pathname;
      calls.push(init.method + " " + route);
      if (init.method === "POST") {
        if (++creates === 1)
          return Response.json(fixture("02-clean-package.receipt"), {
            status: 202,
            headers: { Location: "/v1/submissions/" + id },
          });
        return new Response("{", { status: 202, headers: { Location: path } });
      }
      if (route === path) return Response.json(snapshot);
      if (++reports === 1)
        return Response.json({ status: 409 }, { status: 409, headers: { "Retry-After": "0" } });
      return Response.json(snapshot.policyReport);
    },
  });
  let app = await open(client, dir, 600000);
  try {
    const submit = async () => (await (await app.call("/jobs", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(snapshot.artifact),
    })).json());
    const known = await submit();
    assert.equal(known.submissionId, snapshot.id);
    assert.equal(known.status, "pending");
    const unknown = await submit();
    assert.equal(unknown.submissionId, null);
    assert.equal(unknown.status, "ambiguous");
    assert.equal(unknown.visible, false);
    await app.close();
    app = await open(client, dir, 600000);
    const deferred = await readJobState(app, known.id, "pending");
    assert.equal(deferred.retryAt, now + 1000);
    assert.deepEqual(deferred.snapshot, snapshot);
    assert.equal(deferred.visible, false);
    await app.close();
    now = deferred.retryAt;
    app = await open(client, dir, 600000);
    const result = await readJobState(app, known.id, "terminal");
    assert.deepEqual(result.snapshot, snapshot);
    assert.deepEqual(result.policyReport, snapshot.policyReport);
    assert.equal(result.action, "allow");
    assertActivity(result, ["submitted", "snapshot_fetch", "decision"]);
    assert.equal(result.activity[1].count, 2);
    assert.deepEqual(await readJobState(app, unknown.id, "ambiguous"), unknown);
    assert.deepEqual(calls, [
      "POST /v1/submissions", "POST /v1/submissions",
      "GET " + path, "GET " + path + "/policy-report",
      "GET " + path, "GET " + path + "/policy-report",
    ]);
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a fetched policy that contradicts the terminal evidence cannot publish a version", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-report-"));
  const accepted = fixture("01-readme-lodash.receipt");
  const snapshot = fixture("01-readme-lodash.terminal");
  const report = {
    ...snapshot.policyReport,
    policyVerdict: "satisfied", evidenceStatus: "complete", annotations: [], violations: [],
  };
  assert.equal(registryAction(report), "allow");
  assert.equal(registryAction(snapshot.policyReport), "deny");
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: async (url, init) => {
      if (init.method === "POST") return Response.json(accepted, { status: 202 });
      return Response.json(url.endsWith("/policy-report") ? report : snapshot);
    },
  });
  const app = await open(client, dir, 15);
  try {
    const job = await (await app.call("/jobs", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(accepted.artifact),
    })).json();
    const result = await readJobState(app, job.id, "error");
    assert.match(result.reason, /differs from the terminal snapshot/);
    assert.equal(result.action, null);
    assert.equal(result.visible, false);
    assert.deepEqual(result.snapshot, snapshot);
    assert.deepEqual((await (await app.call("/packages")).json()).packages, []);
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// The terminal snapshot may omit the embedded report and still summarize the policy.
for (const [name, change, allowed] of [
  ["matching summary", () => {}, true],
  ["conflicting verdict", snapshot => { snapshot.policyVerdict = "violated"; }, false],
  ["conflicting evidence", snapshot => { snapshot.evidenceStatus = "partial"; }, false],
  ["conflicting aggregate", snapshot => { snapshot.aggregateReport.id = "another-aggregate"; }, false],
  ["optional aggregate reference omitted", (_, report) => { delete report.aggregateReportId; }, true],
]) {
  test("policy-summary-consistency: " + name, async () => {
    const accepted = fixture("02-clean-package.receipt");
    const { policyReport: report, ...snapshot } = fixture("02-clean-package.terminal");
    change(snapshot, report);
    assert.equal(registryAction(report), "allow");
    const client = new ScintxClient({
      baseUrl: "http://gateway",
      fetch: async (url, init) => {
        if (init.method === "POST") return Response.json(accepted, { status: 202 });
        return Response.json(url.endsWith("/policy-report") ? report : snapshot);
      },
    });
    const dir = mkdtempSync(join(tmpdir(), "scintx-summary-"));
    const app = await open(client, dir, 15);
    try {
      const job = await (await app.call("/jobs", {
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(accepted.artifact),
      })).json();
      const result = await readJobState(app, job.id, allowed ? "terminal" : "error");
      assert.deepEqual(result.snapshot, snapshot);
      assert.equal(result.action, allowed ? "allow" : null);
      assert.equal(result.visible, allowed);
      if (allowed) assert.deepEqual(result.policyReport, report);
      else assert.match(result.reason, /differs from the terminal snapshot/);
      const { packages } = await (await app.call("/packages")).json();
      assert.deepEqual(packages.map(row => row.jobId), allowed ? [job.id] : []);
    } finally {
      await app.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test("an unfamiliar gateway lifecycle remains private and stops polling across restart", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-unknown-"));
  const snapshot = { ...terminal(), status: "future-state" };
  let reads = 0;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (_url, init) => {
      if (init.method === "POST")
        return Response.json(receipt, { status: 202 });
      reads++;
      return Response.json(snapshot);
    }),
  });
  let app = await open(client, dataDir, 10);
  try {
    const pending = await (await createJob(app)).json();
    const failed = await readJobState(app, pending.id, "error");
    assert.deepEqual(failed.snapshot, snapshot);
    assert.match(failed.reason, /future-state/);
    assert.equal(failed.action, null);
    assert.equal(failed.visible, false);
    assertActivity(failed, ["submitted", "snapshot_fetch", "error"]);
    await app.close();
    app = await open(client, dataDir, 10);
    await delay(35);
    assert.deepEqual(await readJobState(app, pending.id, "error"), failed);
    assert.deepEqual(await (await app.call("/packages")).json(), {
      packages: [],
    });
    assert.equal(reads, 1);
  } finally {
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});
test("the content route forwards the original binary file through the SDK and retains gateway errors", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-registry-upload-"));
  const bytes = Buffer.concat([
    Buffer.from([0, 255, 13, 10]),
    Buffer.alloc(65532, 0xaf),
    Buffer.from("\r\n--payloadX\r\n"),
  ]);
  const originalName = "package.bin";
  let posts = 0,
    reject = false;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (_url, init) => {
      assert.equal(init.method, "POST");
      posts++;
      const form = await new Response(init.body, {
        headers: init.headers,
      }).formData();
      assert.deepEqual([...form.keys()], ["content"]);
      const received = form.get("content");
      assert.equal(received.name, originalName);
      assert.equal(received.type, "application/x-fixture");
      assert.deepEqual(Buffer.from(await received.arrayBuffer()), bytes);
      return reject
        ? Response.json({ title: "payload too large" }, { status: 413 })
        : Response.json(receipt, { status: 202 });
    }),
  });
  const app = await open(client, dataDir, 600000);
  try {
    assert.deepEqual(await (await app.call("/api/registry")).json(), {
      language: "typescript",
      name: "JS/TS",
      monitor: "npm-polling",
    });
    const form = new FormData();
    form.set(
      "content",
      new Blob([bytes], { type: "application/x-fixture" }),
      originalName,
    );
    for (const expected of ["pending", "error"]) {
      const response = await app.call("/jobs", { method: "POST", body: form });
      assert.equal(response.status, 202);
      const job = await response.json();
      assert.equal(job.status, expected);
      assert.equal(job.inputKind, "content");
      assert.equal(job.purl, null);
      assert.equal(job.filename, originalName);
      assert.equal(job.visible, false);
      if (reject) assert.match(job.reason, /413/);
      reject = true;
    }
    assert.equal(posts, 2);
    const scans = (await (await app.call("/api/scans")).json()).scans;
    assert.deepEqual(scans.map(x => x.status), ["error", "pending"]);
    assert.ok(scans.every(x => x.inputKind === "content" && x.label === originalName && !x.visible));
    assert.deepEqual((await (await app.call("/packages")).json()).packages, []);
  } finally {
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("duplicate JSON fields and padded multipart separators create no job", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-ambiguous-input-"));
  let calls = 0;
  const app = await open(new ScintxClient({
    baseUrl: "http://gateway",
    fetch: async () => {
      calls++;
      return Response.json(receipt, { status: 202 });
    },
  }), dir, 600000);
  const post = (body, type) =>
    app.call("/jobs", { method: "POST", headers: { "Content-Type": type }, body });
  try {
    for (const body of [
      '{"purl":"invalid-purl","purl":"pkg:npm/lodash@4.18.0"}',
      '{"purl":"invalid-purl","p\\u0075rl":"pkg:npm/lodash@4.18.0"}',
      `{"digest":{"algorithm":"sha512","algorithm":"sha256","value":"${"ab".repeat(32)}"}}`,
    ]) assert.equal((await post(body, "application/json")).status, 400);

    const type = "multipart/form-data; boundary=payload";
    const header = '--payload\r\nContent-Disposition: form-data; name="content"; filename="a.bin"\r\n\r\n';
    const close = "\r\n--payload--\r\n";
    for (const suffix of [" \t", "--\t ", " ".repeat(65536)]) {
      const extra = `\r\n--payload${suffix}\r\nContent-Disposition: form-data; name="purl"\r\n\r\nx`;
      assert.equal((await post(header + "x".repeat(65530) + extra + close, type)).status, 400);
    }
    assert.equal(calls, 0);
    assert.deepEqual((await (await app.call("/api/scans")).json()).scans, []);
    // A boundary prefix in binary content is legal unless it ends the line.
    assert.equal((await post(header + "x\r\n--payload \tmore" + close, type)).status, 202);
    assert.equal(calls, 1);
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("invalid, duplicate, empty and oversized upload inputs are rejected before submission", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "scintx-invalid-upload-"));
  let calls = 0;
  const app = await open(
    new ScintxClient({
      baseUrl: "http://gateway",
      fetch: withPolicy(async (_url, init) => {
        calls++;
        let wireBytes = 0;
        for await (const chunk of init.body) wireBytes += chunk.length;
        assert.ok(
          wireBytes > 64 * 1024 * 1024 && wireBytes < 64 * 1024 * 1024 + 1024,
        );
        return Response.json(receipt, { status: 202 });
      }),
    }),
    dataDir,
    600000,
  );
  try {
    assert.equal((await app.call("/jobs", {method: "POST", body: "{}"})).status, 415);
    assert.equal((await app.call("/jobs", {method: "POST", headers: {
      "Content-Type": "application/json", Origin: "http://other.invalid"
    }, body: "{}"})).status, 403);
    function form(...parts) {
      const body = new FormData();
      for (const [name, value] of parts) body.append(name, value);
      return body;
    }
    const file = new File(["abc"], "a.bin", {
      type: "application/octet-stream",
    });
    for (const invalid of [
      form(),
      form(["content", new File([], "empty.bin")]),
      form(["content", "string"]),
      form(["other", file]),
      form(["content", file], ["content", file]),
      form(["content", file], ["purl", "x"]),
    ]) {
      assert.equal(
        (await app.call("/jobs", { method: "POST", body: invalid })).status,
        400,
      );
    }
    const headers = { "Content-Type": "multipart/form-data; boundary=payload" };
    const first = Buffer.from(
      '--payload\r\nContent-Disposition: form-data; name="content"; filename="large"\r\n\r\n',
    );
    assert.equal(
      (
        await app.call("/jobs", {
          method: "POST",
          headers,
          body: Buffer.concat([first, Buffer.from("incomplete")]),
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await app.call("/jobs", {
          method: "POST",
          headers: { "Content-Type": "multipart/form-data" },
          body: "missing",
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await app.call("/jobs", {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
        })
      ).status,
      415,
    );
    async function* largeUpload(extra) {
      yield first;
      const block = Buffer.alloc(64 * 1024);
      for (let i = 0; i < 1024; i++) yield block;
      yield Buffer.from(extra + "\r\n--payload--\r\n");
    }
    assert.equal(
      (
        await app.call("/jobs", {
          method: "POST",
          headers,
          body: largeUpload("x"),
          duplex: "half",
        })
      ).status,
      413,
    );
    assert.equal(calls, 0);
    const response = await app.call("/jobs", {
      method: "POST",
      headers,
      body: largeUpload(""),
      duplex: "half",
    });
    assert.equal(response.status, 202);
    assert.equal((await response.json()).status, "pending");
    assert.equal(calls, 1);
  } finally {
    await app.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});
test("examples come only from the curated Node index without publishing jobs", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-examples-"));
  const app = await open(new ScintxClient({baseUrl: "http://unused"}), dir, 600000);
  try {
    const row = {key: "sample", label: "Published sample", jobId: "job-1", action: "allow", status: "completed", inputKind: "purl"};
    writeFileSync(join(dir, "python.json"), JSON.stringify({examples: [row]}));
    assert.deepEqual(await (await app.call("/api/examples")).json(), {examples: []});
    const file = join(dir, "node.json");
    writeFileSync(file, JSON.stringify({examples: [{...row, internal: "hidden"}]}));
    for (let i = 0; i < 2; i++) {
      const result = await app.call("/api/examples");
      assert.equal(result.status, 200);
      assert.deepEqual(await result.json(), {examples: [row]});
    }
    assert.deepEqual(await (await app.call("/packages")).json(), {packages: []});
    for (const invalid of ['{"examples":', '{"examples":[{"key":"sample"}]}']) {
      writeFileSync(file, invalid);
      const result = await app.call("/api/examples");
      assert.equal(result.status, 503);
      assert.deepEqual(await result.json(), {error: "Example catalog unavailable"});
    }
  } finally {
    await app.close();
    rmSync(dir, {recursive: true, force: true});
  }
});

test("reset removes manual submissions, including a late receipt, and keeps old and in-progress seeds", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-reset-"));
  const token = "a".repeat(64);
  writeFileSync(join(dir, "seed-token"), token + "\n");
  let counter = 0, release;
  const client = {submissions: {
    async create() {
      const index = ++counter;
      if (index === 4) await new Promise(resolve => { release = resolve; });
      return {id: "submission-" + index.toString(16).padStart(32, "0"), acceptedSnapshot: receipt};
    },
    get(id) {
      return {
        async fetch({onComplete}) {
          const result = {...terminal(id.endsWith("3") ? undefined : "high"), id};
          await onComplete(result);
          return result;
        },
        async fetchPolicyReport() {
          return referencePolicy({...terminal(id.endsWith("3") ? undefined : "high"), id});
        },
      };
    },
  }};
  let app = await open(client, dir, 15);
  const reset = (body = {confirm: true}, type = "application/json") =>
    app.call("/api/reset-submissions", {method: "POST", headers: {"content-type": type}, body: JSON.stringify(body)});
  const submit = seed => app.call("/jobs", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(receipt.artifact),
    headers: {"content-type": "application/json", ...(seed ? {"X-Scintx-Seed": seed} : {})}});
  try {
    const legacy = await (await submit()).json();
    const current = await (await submit(token)).json();
    const manual = await (await submit()).json();
    await readJobState(app, manual.id, "terminal");
    assert.equal((await (await app.call("/packages")).json()).packages.length, 1);
    assert.equal((await submit("b".repeat(64))).status, 403);
    const outstanding = submit();
    while (!release) await delay(5);
    assert.equal((await reset({confirm: false})).status, 400);
    assert.equal((await reset({confirm: true}, "text/plain")).status, 415);
    writeFileSync(join(dir, "node.json"), "{");
    assert.equal((await reset()).status, 503);
    writeFileSync(join(dir, "node.json"), JSON.stringify({examples: [{
      key:"seed", label:"Legacy seed", action:"allow", status:"completed", inputKind:"purl", jobId: legacy.id,
    }]}));
    assert.deepEqual(await (await reset()).json(), {removed: 2});
    release();
    assert.equal((await outstanding).status, 409);
    assert.equal((await app.call("/jobs/" + manual.id)).status, 404);
    assert.deepEqual(await (await app.call("/packages")).json(), {packages: []});
    await app.close();
    app = await open(client, dir, 1000000);
    const scans = (await (await app.call("/api/scans")).json()).scans;
    assert.deepEqual(scans.map(row => row.jobId), [current.id, legacy.id]);
    assert.deepEqual(await (await reset()).json(), {removed: 0});
  } finally {
    release?.();
    await app.close();
    rmSync(dir, {recursive: true, force: true});
  }
});

test("only the five fixed sample paths are downloadable", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-download-"));
  const app = await open({}, dir, 1000000);
  try {
    writeFileSync(join(dir, "outcomes.json"), '{"samples":[]}');
    assert.deepEqual(await (await app.call("/samples/outcomes.json")).json(), {samples: []});
    for (const name of ["allow", "review", "deny", "defer"]) {
      const filename = `scintx-demo-${name}-1.0.0.tgz`;
      const data = Buffer.from([0, 255, 42]);
      writeFileSync(join(dir, filename), data);
      const response = await app.call("/samples/" + filename);
      assert.equal(response.headers.get("Content-Type"), "application/gzip");
      assert.equal(response.headers.get("Content-Disposition"), `attachment; filename="${filename}"`);
      assert.deepEqual(Buffer.from(await response.arrayBuffer()), data);
    }
    assert.equal((await app.call("/samples/registry.sqlite")).status, 404);
    assert.equal((await app.call("/samples/outcomes.json?file=seed-token")).status, 404);
  } finally {
    await app.close();
    rmSync(dir, {recursive: true, force: true});
  }
});

test("the fixed source and UI routes serve only registry assets", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-source-"));
  const app = await open(
    new ScintxClient({ baseUrl: "http://unused" }),
    dir,
    600000,
  );
  try {
    const response = await app.call("/api/registry-source");
    assert.match(
      response.headers.get("content-type"),
      /^text\/plain; charset=utf-8/,
    );
    const sourceCode = await response.text();
    assert.equal(
      sourceCode,
      readFileSync(new URL("./server.mjs", import.meta.url), "utf8"),
    );
    for (const kind of [
      "imports", "client", "shutdown", "input", "npm_upload", "submit",
      "resume", "snapshot_fetch", "decision", "policy_rules", "visibility", "download",
    ]) {
      const start = "// snippet:start " + kind;
      const end = "// snippet:end " + kind;
      assert.equal(sourceCode.split(start).length, 2);
      assert.equal(sourceCode.split(end).length, 2);
      assert.ok(sourceCode.indexOf(end) > sourceCode.indexOf(start));
    }
    const plugin = await app.call("/api/plugin-source");
    const pluginCode = await plugin.text();
    assert.equal(
      pluginCode,
      readFileSync(new URL("./scintx-plugins.mjs", import.meta.url), "utf8"),
    );
    for (const kind of ["publish_hook", "filter_metadata"]) {
      assert.ok(pluginCode.includes("// snippet:start " + kind));
      assert.ok(pluginCode.includes("// snippet:end " + kind));
    }
    for (const [name, type, body] of [
      ["activity.mjs", "text/javascript", "export const activity = true;"],
      ["catalog.mjs", "text/javascript", "export const catalog = [];"],
      ["registry.css", "text/css", "body { margin: 0; }"],
    ]) {
      writeFileSync(join(dir, name), body);
      const asset = await app.call("/" + name);
      assert.equal(asset.status, 200);
      assert.equal(asset.headers.get("content-type"), type + "; charset=utf-8");
      assert.equal(await asset.text(), body);
    }
    writeFileSync(join(dir, "other.mjs"), "unlisted");
    assert.equal((await app.call("/other.mjs")).status, 404);
    assert.equal((await app.call("/activity.mjs?path=other.mjs")).status, 404);
    assert.equal(
      (await app.call("/api/registry-source?path=registry.sqlite")).status,
      404,
    );
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("overlapping timer ticks share an in-flight read and resume polling when it completes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-timeline-race-"));
  let firstRead, releaseRead;
  const started = new Promise((resolve) => {
    firstRead = resolve;
  });
  const released = new Promise((resolve) => {
    releaseRead = resolve;
  });
  let gets = 0;
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (_url, init) => {
      if (init.method === "POST")
        return Response.json(receipt, { status: 202 });
      if (++gets === 1) {
        firstRead();
        await released;
        return Response.json({ ...receipt, status: "running" });
      }
      return Response.json(terminal("critical"));
    }),
  });
  let app = await open(client, dir, 600000);
  try {
    const pending = await (await createJob(app)).json();
    await app.close();
    app = await open(client, dir, 10);
    await started;
    await delay(35);
    assert.equal(gets, 1);
    const observation = await (await app.call("/jobs/" + pending.id)).json();
    assertActivity(observation, ["submitted", "snapshot_fetch"]);
    assert.equal(observation.activity[1].count, 1);
    assert.equal(observation.visible, false);
    releaseRead();
    const entry = await readJobState(app, pending.id, "terminal");
    assertActivity(entry, ["submitted", "snapshot_fetch", "decision"]);
    assert.equal(entry.activity[1].count, 2);
    assert.equal(entry.activity.at(-1).detail, "deny");
    assert.equal(entry.completionSource, "npm-polling");
    assert.equal(gets, 2);
  } finally {
    releaseRead();
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("legacy jobs gain only newly observed activity and repeated reads share their latest observation time", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-old-jobs-"));
  const db = new DatabaseSync(join(dir, "registry.sqlite"));
  db.exec(
    "CREATE TABLE jobs (id TEXT PRIMARY KEY, submissionId TEXT UNIQUE,status TEXT NOT NULL,entry TEXT NOT NULL)",
  );
  const insert = db.prepare("INSERT INTO jobs VALUES(?,?,?,?)");
  const historical = {
    id: "old",
    visible: false,
    action: "review",
    snapshot: terminal("medium"),
  };
  insert.run("old", "old-submission", "terminal", JSON.stringify(historical));
  insert.run(
    "resumed",
    id,
    "pending",
    JSON.stringify({ id: "resumed", purl: receipt.artifact.purl, visible: false, action: null }),
  );
  db.close();
  const times = [];
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async () => {
      times.push(Date.now());
      return Response.json(
        times.length === 4 ? terminal() : { ...receipt, status: "running" },
      );
    }),
  });
  const app = await open(client, dir, 15);
  try {
    const old = await readJobState(app, "old", "terminal");
    assertActivity(old, []);
    assert.deepEqual(old.snapshot, historical.snapshot);
    const resumed = await readJobState(app, "resumed", "terminal");
    assertActivity(resumed, ["snapshot_fetch", "decision"]);
    assert.equal(resumed.activity[0].count, 4);
    assert.ok(Date.parse(resumed.activity[0].at) >= times[3]);
    assert.equal(resumed.activity[1].detail, "allow");
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
test("SHA inputs are normalized, submitted exactly once through the SDK, and persisted by saved ID", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scintx-digest-"));
  const submitted = new Map();
  const client = new ScintxClient({
    baseUrl: "http://gateway",
    fetch: withPolicy(async (url, init) => {
      if (init.method === "POST") {
        const { artifact } = JSON.parse(init.body);
        assert.deepEqual(Object.keys(artifact), ["digest"]);
        const submissionId =
          "submission-" + String(submitted.size + 1).padStart(32, "0");
        submitted.set(submissionId, artifact);
        return Response.json(
          { ...receipt, id: submissionId, artifact },
          { status: 202 },
        );
      }
      const submissionId = new URL(url).pathname.split("/").at(-1);
      const artifact = submitted.get(submissionId);
      const snapshot = fixture("09-digest-sha256.terminal");
      const policyReport = { ...snapshot.policyReport, submissionId, artifact };
      const submission = { ...snapshot.aggregateReport.submission, id: submissionId };
      const aggregateReport = { ...snapshot.aggregateReport, submission, artifact };
      return Response.json({ ...snapshot, id: submissionId, artifact, aggregateReport, policyReport });
    }),
  });
  let app = await open(client, dir, 600000);
  const jobs = [];
  const post = (body) =>
    app.call("/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  try {
    const valid = { algorithm: "sha256", value: "ab".repeat(32) };
    for (const input of [
      { digest: {} },
      { digest: null },
      { digest: [] },
      { digest: { ...valid, extra: true } },
      { digest: { ...valid, algorithm: "sha1" } },
      { digest: { ...valid, algorithm: "SHA256" } },
      { digest: { ...valid, value: "ab" } },
      { digest: { ...valid, value: "g".repeat(64) } },
      { digest: { ...valid, value: "a".repeat(63) + "\n" } },
      { digest: { ...valid, value: 1 } },
      { digest: valid, purl: "pkg:npm/demo@1" },
      { digest: valid, filename: "x" },
      { sha256: valid.value },
    ]) {
      assert.equal((await post(input)).status, 400);
    }
    assert.equal(submitted.size, 0);
    for (const [algorithm, size] of [
      ["sha256", 32],
      ["sha384", 48],
      ["sha512", 64],
    ]) {
      const response = await post({
        digest: { algorithm, value: "Ab".repeat(size) },
      });
      assert.equal(response.status, 202);
      const job = await response.json();
      assert.equal(job.inputKind, "digest");
      assert.equal(job.filename, null);
      assert.equal(job.purl, null);
      assert.deepEqual(job.digest, { algorithm, value: "ab".repeat(size) });
      assert.deepEqual(submitted.get(job.submissionId), { digest: job.digest });
      jobs.push(job);
    }
    await app.close();
    app = await open(client, dir, 600000);
    for (const initial of jobs) {
      const restored = await readJobState(app, initial.id, "terminal");
      assert.deepEqual(restored.digest, initial.digest);
      assert.deepEqual(restored.snapshot.artifact, { digest: initial.digest });
      assert.equal(restored.action, "defer");
      assert.equal(restored.visible, false);
      assert.equal(restored.gatewayPolicyVerdict, "undetermined");
      assert.equal(restored.gatewayEvidenceStatus, "unavailable");
      assert.ok(restored.evidence.some(row => row.error?.code === "unsupported_artifact_input"));
    }
    assert.deepEqual((await (await app.call("/packages")).json()).packages, []);
    assert.equal(submitted.size, 3);
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
