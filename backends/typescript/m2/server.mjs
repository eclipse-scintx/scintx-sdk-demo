// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import { createServer } from "node:http";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { withUpload } from "./upload.mjs";
import { parsePublication, ScintxManifestFilter, ScintxPublishMiddleware } from "./scintx-plugins.mjs";
// snippet:start imports
import {
  AmbiguousSubmissionError,
  HttpStatusError,
  PolicyReportPendingError,
  ProtocolError,
  ScintxClient,
  evidence,
  isTerminalStatus,
} from "@eclipse-scintx/sdk";
// snippet:end imports

const identity = { language: "typescript", name: "JS/TS", monitor: "npm-polling" };
const digestLengths = { sha256: 64, sha384: 96, sha512: 128 };
const uiAssets = new Map([
  ["/activity.mjs", "text/javascript; charset=utf-8"],
  ["/catalog.mjs", "text/javascript; charset=utf-8"],
  ["/registry.css", "text/css; charset=utf-8"],
]);
const sampleFiles = new Set(["outcomes.json", ...["allow", "review", "deny", "defer"].map(action => `scintx-demo-${action}-1.0.0.tgz`)]);

// snippet:start input
function jsonArtifact(raw) {
  const input = JSON.parse(raw);
  if (
    !input ||
    typeof input !== "object" ||
    Array.isArray(input) ||
    Object.keys(input).length !== 1
  )
    return;
  // JSON.parse keeps the last duplicate key. Count field separators outside
  // strings too: a PURL has one field and a digest has three including its wrapper.
  const fields = raw.replace(/"(?:[^"\\]|\\.)*"/g, "").match(/:/g)?.length;
  if (fields === 1 && typeof input.purl === "string" && input.purl.trim())
    return { purl: input.purl };
  const digest = input.digest;
  if (
    fields !== 3 ||
    !digest ||
    typeof digest !== "object" ||
    Array.isArray(digest) ||
    Object.keys(digest).length !== 2
  )
    return;
  const { algorithm, value } = digest;
  if (
    typeof algorithm !== "string" ||
    !Object.hasOwn(digestLengths, algorithm) ||
    typeof value !== "string" ||
    value.length !== digestLengths[algorithm] ||
    /[^a-f\d]/i.test(value)
  )
    return;
  return { digest: { algorithm, value: value.toLowerCase() } };
}
// snippet:end input

// Coalesce repeated SDK reads so long-running jobs keep a bounded history.
function recordActivity(entry, kind, detail) {
  const history = (entry.activity ??= []);
  const index = history.findIndex((item) => item.kind === kind);
  const isFetch = kind === "snapshot_fetch";
  if (index >= 0 && !isFetch) return false;
  const previous = index < 0 ? undefined : history.splice(index, 1)[0];
  history.push({
    kind,
    at: new Date().toISOString(),
    ...(isFetch
      ? { count: Math.min(Number.MAX_SAFE_INTEGER, (previous?.count ?? 0) + 1) }
      : {}),
    ...(detail ? { detail } : {}),
  });
  return true;
}

/** Attributed checks and findings, kept with the job for the audit trail. */
export function evidenceOf(snapshot) {
  const rows = [];
  for (const check of evidence(snapshot).checks()) {
    const { provider, providerRunId, capability, status, error } = check;
    const ref = { provider, providerRunId, capability, check: check.name };
    rows.push({ ...ref, status, ...(error ? { error } : {}) });
    for (const { id, severity } of check.findings)
      rows.push({ ...ref, findingId: id, severity });
  }
  return rows;
}

/** A failed or refused provider run is a violation upstream. This registry defers it. */
const INCOMPLETE_RUN = "provider-run-incomplete";

/**
 * This registry's publication rule over the gateway's policy verdict, evidence status and rule
 * IDs. A verdict or evidence status it does not know keeps the version private.
 */
// snippet:start policy_rules
export function publicationDecision(report) {
  const blocking = (report.violations ?? []).filter(rule => rule.id !== INCOMPLETE_RUN);
  const describe = rules => rules.map(rule => rule.description ?? rule.id).join("; ");
  if (report.policyVerdict === "violated" && blocking.length)
    return { action: "deny", rule: blocking[0].id, reason: describe(blocking) };
  if (report.policyVerdict !== "satisfied" || report.evidenceStatus !== "complete") {
    const incomplete = (report.violations ?? []).some(rule => rule.id === INCOMPLETE_RUN);
    return {
      action: "defer",
      rule: incomplete ? INCOMPLETE_RUN : (report.unresolvedRules?.[0] ?? null),
      reason: `Policy ${report.policyVerdict} with ${report.evidenceStatus} evidence`,
    };
  }
  const review = (report.annotations ?? []).filter(rule => rule.id === "needs-review");
  if (review.length) return { action: "review", rule: "needs-review", reason: describe(review) };
  return { action: "allow", rule: null, reason: "Policy satisfied with complete provider evidence" };
}
// snippet:end policy_rules

export function registryAction(report) {
  return publicationDecision(report).action;
}

function matchesArtifact(entry, artifact) {
  if (entry.purl) return [artifact?.purl, artifact?.submittedPurl].includes(entry.purl.trim());
  if (entry.digest) return isDeepStrictEqual(entry.digest, artifact?.digest);
  return Boolean(entry.contentSha256) && entry.contentSha256 === artifact?.contentMeta?.sha256;
}

export function registry({
  client,
  dataDir,
  catalogDir = process.env.REGISTRY_CATALOG_DIR || "/catalog",
  samplesDir = "/app/samples",
  intervalMs = 2500,
  uiFile = process.env.REGISTRY_UI ||
    new URL("../../../ui/m2/registry.html", import.meta.url),
}) {
  if (
    !client ||
    !Number.isInteger(intervalMs) ||
    intervalMs < 1 ||
    intervalMs > 2147483647
  )
    throw new Error("Invalid registry configuration");
  // The reference fixture server treats unmatched PURLs as clean.
  let referencePurls;
  if (process.env.SCINTX_REFERENCE_MODE === "official") {
    const catalog = JSON.parse(readFileSync(join(samplesDir, "outcomes.json"), "utf8"));
    if (catalog.referenceMode !== "official") throw new Error("Expected the official M2 samples");
    referencePurls = new Set(catalog.samples.map(item => item.purl).filter(purl => typeof purl === "string"));
    if (!referencePurls.size) throw new Error("Missing official M2 package URLs");
  }
  mkdirSync(dataDir, { recursive: true });
  const db = new DatabaseSync(join(dataDir, "registry.sqlite"));
  db.exec(`
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS jobs (
      id TEXT PRIMARY KEY, submissionId TEXT UNIQUE, status TEXT NOT NULL, entry TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS npm_versions (
      name TEXT NOT NULL, version TEXT NOT NULL, filename TEXT NOT NULL, manifest TEXT NOT NULL,
      tarball BLOB, jobId TEXT, PRIMARY KEY(name, version)
    );
    DELETE FROM npm_versions WHERE jobId IS NULL;
    UPDATE jobs SET status='ambiguous', entry=json_set(entry,'$.updatedAt',strftime('%Y-%m-%dT%H:%M:%fZ','now'))
    WHERE status='awaiting_submission';
  `);
  if (!db.prepare("PRAGMA table_info(jobs)").all().some(row => row.name === "seeded"))
    db.exec("ALTER TABLE jobs ADD COLUMN seeded INTEGER NOT NULL DEFAULT 0");
  const busy = new Set();
  let workerHealthy = true;
  let closed = false;
  const read = db.prepare("SELECT * FROM jobs WHERE id=?");
  const pending = db.prepare("SELECT * FROM jobs WHERE status='pending'");
  const shutdown = new AbortController();
  const job = (row) =>
    row && {
      inputKind: "purl",
      filename: null,
      digest: null,
      activity: [],
      ...JSON.parse(row.entry),
      submissionId: row.submissionId,
      status: row.status,
    };
  function save(id, status, submissionId, entry) {
    entry.updatedAt = new Date().toISOString();
    db.prepare(
      "UPDATE jobs SET status=?,submissionId=?,entry=? WHERE id=?",
    ).run(status, submissionId, JSON.stringify(entry), id);
  }

  function transaction(action) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = action();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  function saveKnownId(id, submissionId, entry) {
    recordActivity(entry, "submitted");
    save(id, "pending", submissionId, entry);
  }

  function finish(row, status, patch) {
    transaction(() => {
      const current = read.get(row.id);
      if (current?.status !== "pending") return;
      const entry = { ...JSON.parse(current.entry), ...patch };
      delete entry.retryAt;
      delete entry.readFailures;
      if (status === "terminal")
        recordActivity(entry, "decision", entry.action);
      else
        recordActivity(entry, "error", entry.reason);
      save(row.id, status, row.submissionId, entry);
    });
  }

  function applyDecision(row, snapshot, report) {
    // snippet:start decision
    const aggregateId = snapshot.aggregateReport?.id;
    if (
      (snapshot.policyReport && !isDeepStrictEqual(snapshot.policyReport, report)) ||
      (snapshot.policyVerdict !== undefined && snapshot.policyVerdict !== report.policyVerdict) ||
      (snapshot.evidenceStatus !== undefined && snapshot.evidenceStatus !== report.evidenceStatus) ||
      (aggregateId !== undefined &&
        report.aggregateReportId !== undefined &&
        aggregateId !== report.aggregateReportId)
    )
      throw new ProtocolError("Stored policy differs from the terminal snapshot");
    const { action, rule, reason } = publicationDecision(report);
    if (action === "allow") {
      const entry = JSON.parse(row.entry);
      if (!matchesArtifact(entry, snapshot.artifact) || !matchesArtifact(entry, report.artifact))
        throw new ProtocolError("Cannot verify the scanned artifact");
    }
    finish(row, "terminal", {
      action,
      visible: action === "allow",
      reason,
      rule,
      gatewayPolicyVerdict: report.policyVerdict,
      gatewayEvidenceStatus: report.evidenceStatus,
      policyReport: report,
      evidence: evidenceOf(snapshot),
      snapshot,
      completionSource: identity.monitor,
    });
    // snippet:end decision
  }

  async function observe(row) {
    const { id, submissionId } = row;
    if (busy.has(submissionId)) return;
    const entry = JSON.parse(row.entry);
    if (entry.retryAt > Date.now()) return;
    busy.add(submissionId);
    try {
      entry.monitor = identity.monitor;
      recordActivity(entry, "snapshot_fetch");
      save(id, "pending", submissionId, entry);
      const saveSnapshot = (snapshot) => {
        entry.activity.at(-1).at = new Date().toISOString();
        entry.snapshot = snapshot;
        save(id, "pending", submissionId, entry);
      };
      const { signal } = shutdown;
      // snippet:start snapshot_fetch
      const handle = client.submissions.get(submissionId);
      const snapshot = await handle.fetch({
        signal,
        onComplete: async (terminal) => {
          // The provider evidence remains private until the policy is available.
          saveSnapshot(terminal);
          const report = await handle.fetchPolicyReport({ signal });
          applyDecision(row, terminal, report);
        },
      });
      // snippet:end snapshot_fetch
      if (isTerminalStatus(snapshot.status)) return;
      if (snapshot.status === "accepted" || snapshot.status === "running") {
        delete entry.retryAt;
        delete entry.readFailures;
        saveSnapshot(snapshot);
      } else {
        finish(row, "error", {
          action: null,
          visible: false,
          snapshot,
          reason: "Unrecognized submission status: " + snapshot.status,
        });
      }
    } catch (error) {
      if (closed) return;
      if (
        error instanceof ProtocolError ||
        (error instanceof HttpStatusError && error.status < 500 &&
          ![408, 429].includes(error.status))
      ) {
        finish(row, "error", { action: null, visible: false, reason: error.message });
      } else {
        // Keep the delay with the pending job so restarts respect the same
        // retry window, including failures while fetching the stored policy.
        entry.readFailures = Math.min(6, (entry.readFailures ?? 0) + 1);
        entry.retryAt = Date.now() + Math.min(30000, 500 * 2 ** entry.readFailures);
        save(id, "pending", submissionId, entry);
        if (!(error instanceof PolicyReportPendingError))
          console.error("Registry status read failed", id, error?.constructor?.name);
      }
    } finally {
      busy.delete(submissionId);
      if (closed && !busy.size) db.close();
    }
  }

  // snippet:start resume
  function resume() {
    if (closed) return;
    try {
      const jobs = pending.all();
      workerHealthy = true;
      for (const row of jobs) void observe(row).catch(() => {
        workerHealthy = false;
        console.error("Cannot persist registry observation", row.id);
      });
    } catch {
      workerHealthy = false;
      console.error("Registry worker cannot read pending jobs");
    }
  }
  const timer = setInterval(resume, intervalMs);
  resume();
  // snippet:end resume

  async function readBytes(req, limit) {
    const parts = [];
    let size = 0;
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      size += chunk.length;
      if (size > limit) throw new RangeError("Request is too large");
      parts.push(chunk);
    }
    return Buffer.concat(parts);
  }
  function send(res, status, data) {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(data));
  }

  function readExamples() {
    try {
      const bytes = readFileSync(join(catalogDir, "node.json"));
      const catalog = JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(bytes));
      if (!Array.isArray(catalog?.examples)) throw new Error("Invalid catalog");
      const fields = ["key", "label", "jobId", "action", "status", "inputKind"];
      return catalog.examples.map(row => {
        if (!fields.every(key => typeof row?.[key] === "string" && row[key].trim()))
          throw new Error("Invalid example");
        return Object.fromEntries(fields.map(key => [key, row[key]]));
      });
    } catch (error) {
      if (error.code === "ENOENT") return [];
      throw error;
    }
  }

  function seedRequest(token) {
    if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token)) return false;
    try {
      const saved = readFileSync(join(catalogDir, "seed-token"), "utf8").trim();
      return /^[a-f0-9]{64}$/.test(saved) && timingSafeEqual(Buffer.from(token), Buffer.from(saved));
    } catch {
      return false;
    }
  }

  async function submitJob(artifact, seeded, contentSha256) {
    const id = randomUUID();
    const now = new Date().toISOString();
    const entry = {
      id,
      createdAt: now,
      updatedAt: now,
      purl: artifact.purl ?? null,
      filename: artifact.filename ?? null,
      contentSha256,
      digest: artifact.digest ?? null,
      inputKind: artifact.digest
        ? "digest"
        : artifact.purl
          ? "purl"
          : "content",
      monitor: identity.monitor,
      action: null,
      visible: false,
      reason: null,
      evidence: [],
      activity: [],
      snapshot: null,
      completionSource: null,
    };
    db.prepare(
      "INSERT INTO jobs(id,status,entry,seeded) VALUES(?, 'awaiting_submission', ?, ?)",
    ).run(id, JSON.stringify(entry), Number(seeded));
    // snippet:start submit
    let receipt;
    try {
      receipt = await client.submissions.create(artifact);
    } catch (error) {
      entry.reason = error.message;
      save(
        id,
        error instanceof AmbiguousSubmissionError ? "ambiguous" : "error",
        null,
        entry,
      );
      return job(read.get(id));
    }
    entry.snapshot = receipt.acceptedSnapshot ?? null;
    saveKnownId(id, receipt.id, entry);
    return job(read.get(id));
    // snippet:end submit
  }

  // Both plugins share the same scan records and SDK client.
  const scans = {
    // snippet:start npm_upload
    async submit({ name, version, filename, content }) {
      const job = await submitJob({ content, filename, mediaType: "application/octet-stream" }, false,
        createHash("sha256").update(content).digest("hex"));
      if (!job || job.status !== "pending" || !job.submissionId)
        throw new Error("No durable submission ID for the published version");
      const link = db.prepare(`UPDATE npm_versions SET jobId=?
        WHERE name=? AND version=? AND filename=? AND tarball=? AND jobId IS NULL`)
        .run(job.id, name, version, filename, content);
      if (link.changes !== 1) throw new Error("Cannot bind scan to reserved tarball");
      return job;
    },
    // snippet:end npm_upload
    allowedVersions(name) {
      return db.prepare(`SELECT v.version, v.tarball,
          json_extract(j.entry,'$.snapshot.artifact.contentMeta.sha256') AS sha
        FROM npm_versions v JOIN jobs j ON j.id=v.jobId
        WHERE v.name=? AND j.status='terminal' AND json_extract(j.entry,'$.action')='allow'
        AND json_extract(j.entry,'$.visible')=1
        AND json_extract(j.entry,'$.contentSha256')=json_extract(j.entry,'$.policyReport.artifact.contentMeta.sha256')`)
        .all(name)
        .filter(row => row.tarball && createHash("sha256").update(row.tarball).digest("hex") === row.sha)
        .map(row => row.version);
    },
  };
  const logger = {
    info: () => {},
    error: (fields, message) => console.error(message, JSON.stringify(fields)),
  };
  const pluginOptions = { config: {}, logger };
  const filters = [new ScintxManifestFilter({ scans }, pluginOptions)];
  const middlewares = [];
  new ScintxPublishMiddleware({ scans }, pluginOptions).register_middlewares(
    { use: handler => middlewares.push(handler) }, null, null);

  function npmName(path) {
    const name = decodeURIComponent(path);
    if (!/^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/.test(name)) throw new SyntaxError("Invalid package name");
    return name;
  }

  async function npmPublish(req, res, name) {
    const manifest = JSON.parse((await readBytes(req, 16 * 1024 * 1024)).toString("utf8"));
    if (manifest?.name !== name || !manifest.versions || !manifest._attachments)
      return send(res, 400, { error: "Expected an npm publish document" });
    const {version, filename, content} = parsePublication(manifest);
    const reserved = db.prepare("INSERT OR IGNORE INTO npm_versions(name,version,filename,manifest,tarball) VALUES(?,?,?,?,?)")
      .run(name, version, filename, JSON.stringify(manifest.versions[version]), content);
    if (reserved.changes !== 1) return send(res, 409, {error: "This version already exists"});
    const http = {
      status(code) { return { json: body => send(res, code, body) }; },
    };
    const run = index => index < middlewares.length
      ? middlewares[index]({ method: "PUT", body: manifest }, http, () => run(index + 1))
      : send(res, 201, { ok: "created new package", scan: "pending" });
    try {
      await run(0);
    } finally {
      if (!res.headersSent || res.statusCode >= 400)
        db.prepare("DELETE FROM npm_versions WHERE name=? AND version=? AND jobId IS NULL").run(name, version);
    }
  }

  async function npmPackument(req, res, name) {
    const rows = db.prepare("SELECT version, filename, manifest FROM npm_versions WHERE name=?").all(name);
    if (!rows.length) return send(res, 404, { error: "not found" });
    const origin = "http://" + (req.headers.host ?? "localhost");
    let manifest = { name, versions: {}, time: {}, "dist-tags": {} };
    for (const row of rows) {
      manifest.versions[row.version] = {
        ...JSON.parse(row.manifest),
        dist: { tarball: `${origin}/npm/${name}/-/${row.filename}` },
      };
      manifest["dist-tags"].latest = row.version;
    }
    for (const filter of filters) manifest = await filter.filter_metadata(manifest);
    if (!Object.keys(manifest.versions).length) return send(res, 404, { error: "not found" });
    return send(res, 200, manifest);
  }

  // snippet:start download
  async function npmTarball(res, name, filename) {
    const row = db.prepare("SELECT version, tarball FROM npm_versions WHERE name=? AND filename=?").get(name, filename);
    // Direct tarball downloads bypass the manifest filter, so check the decision here too.
    if (!row || !scans.allowedVersions(name).includes(row.version)) return send(res, 404, { error: "not found" });
    res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": row.tarball.length });
    return res.end(row.tarball);
  }
  // snippet:end download

  const server = createServer(async (req, res) => {
    try {
      res.setHeader("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; object-src 'none'");
      res.setHeader("X-Content-Type-Options", "nosniff");
      const host = req.headers.host?.toLowerCase();
      const origin = req.headers.origin;
      if (!/^(?:(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?|node:3000)$/.test(host ?? "") ||
          req.headersDistinct.host?.length !== 1 || (origin !== undefined && origin !== "http://" + host))
        return send(res, 403, {error: "Untrusted host or origin"});
      if (req.url.startsWith("/npm/")) {
        const path = req.url.slice(5).split("?")[0];
        const tarball = path.match(/^(.+)\/-\/([^/]+\.tgz)$/);
        if (req.method === "GET" && tarball) return await npmTarball(res, npmName(tarball[1]), tarball[2]);
        if (req.method === "GET") return await npmPackument(req, res, npmName(path));
        if (req.method === "PUT") {
          if (req.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/json")
            return send(res, 415, {error: "Use application/json"});
          return await npmPublish(req, res, npmName(path));
        }
        return send(res, 405, { error: "Unsupported npm request" });
      }
      if (req.method === "GET" && req.url === "/") {
        const page = readFileSync(uiFile, "utf8")
          .replaceAll("__REGISTRY_LANGUAGE__", identity.language)
          .replaceAll("__REGISTRY_NAME__", identity.name)
          .replaceAll("__REGISTRY_MONITOR__", identity.monitor)
          .replaceAll("__REGISTRY_BRAND__", "The Node Lode");
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        return res.end(page);
      }
      if (req.method === "GET" && req.url === "/api/registry")
        return send(res, 200, identity);
      if (req.method === "GET" && req.url === "/api/scans") {
        const rows = db.prepare(`
          SELECT id AS jobId, submissionId, status,
            coalesce(json_extract(entry,'$.inputKind'),'purl') AS inputKind,
            json_extract(entry,'$.purl') AS purl, json_extract(entry,'$.filename') AS filename,
            json_extract(entry,'$.digest') AS digest, json_extract(entry,'$.action') AS action,
            json_extract(entry,'$.visible') AS visible, json_extract(entry,'$.snapshot.status') AS gatewayStatus,
            coalesce(json_extract(entry,'$.createdAt'),json_extract(entry,'$.snapshot.acceptedAt'),
              (SELECT json_extract(value,'$.at') FROM json_each(entry,'$.activity')
               WHERE json_extract(value,'$.kind')='submitted' LIMIT 1)) AS createdAt,
            coalesce(json_extract(entry,'$.updatedAt'),json_extract(entry,'$.activity[#-1].at'),
                     json_extract(entry,'$.snapshot.completedAt'),json_extract(entry,'$.snapshot.acceptedAt'),
                     json_extract(entry,'$.createdAt')) AS updatedAt
          FROM jobs ORDER BY rowid DESC`).all();
        const scans = rows.map(row => {
          const digest = row.digest ? JSON.parse(row.digest) : null;
          const label = row.purl || row.filename || (digest ? digest.algorithm+":"+digest.value : row.jobId);
          return {...row, digest, label, visible: Boolean(row.visible)};
        });
        return send(res, 200, {scans});
      }
      if (req.method === "GET" && req.url === "/api/examples") {
        try {
          return send(res, 200, {examples: readExamples()});
        } catch {
          return send(res, 503, {error: "Example catalog unavailable"});
        }
      }
      if (req.method === "GET" && req.url.startsWith("/samples/")) {
        const name = req.url.slice("/samples/".length);
        if (!sampleFiles.has(name)) return send(res, 404, {error: "Unknown sample"});
        try {
          const bytes = await readFile(join(samplesDir, name));
          const headers = name === "outcomes.json" ? {"Content-Type": "application/json"} :
            {"Content-Type": "application/gzip", "Content-Disposition": `attachment; filename="${name}"`};
          res.writeHead(200, {...headers, "Content-Length": bytes.length});
          return res.end(bytes);
        } catch {
          return send(res, 404, {error: "Sample unavailable"});
        }
      }
      if (req.method === "POST" && req.url === "/api/reset-submissions") {
        if (req.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/json")
          return send(res, 415, {error: "Use application/json"});
        const confirmation = JSON.parse((await readBytes(req, 65536)).toString("utf8"));
        if (confirmation?.confirm !== true || Object.keys(confirmation).length !== 1)
          return send(res, 400, {error: "Expected explicit reset confirmation"});
        let examples;
        try {
          examples = readExamples();
        } catch {
          return send(res, 503, {error: "Example catalog unavailable"});
        }
        const protectedIds = JSON.stringify(examples.map(row => row.jobId));
        const removed = transaction(() => {
          const manual = "seeded=0 AND id NOT IN (SELECT value FROM json_each(?))";
          db.prepare(`DELETE FROM npm_versions WHERE jobId IN (SELECT id FROM jobs WHERE ${manual})`).run(protectedIds);
          return db.prepare(`DELETE FROM jobs WHERE ${manual}`).run(protectedIds).changes;
        });
        return send(res, 200, {removed});
      }
      if (req.method === "GET" && uiAssets.has(req.url)) {
        const template = uiFile instanceof URL ? uiFile : pathToFileURL(uiFile);
        const asset = readFileSync(new URL(req.url.slice(1), template));
        res.writeHead(200, { "Content-Type": uiAssets.get(req.url) });
        return res.end(asset);
      }
      if (req.method === "GET" && req.url === "/api/plugin-source") {
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end(readFileSync(new URL("./scintx-plugins.mjs", import.meta.url)));
      }
      if (req.method === "GET" && req.url === "/api/registry-source") {
        const sourceCode = readFileSync(new URL(import.meta.url));
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end(sourceCode);
      }
      if (req.method === "GET" && req.url === "/health")
        return send(res, workerHealthy ? 200 : 503, { status: workerHealthy ? "ok" : "unavailable" });
      // snippet:start visibility
      if (req.method === "GET" && req.url === "/packages") {
        const rows = db
          .prepare(
            "SELECT * FROM jobs WHERE status='terminal' AND json_extract(entry,'$.visible')=1 ORDER BY rowid",
          )
          .all();
        return send(res, 200, {
          packages: rows.map((row) => {
            const { purl, filename, digest, id, submissionId } = job(row);
            return {
              purl,
              jobId: id,
              submissionId,
              ...(filename ? { filename } : {}),
              ...(digest ? { digest } : {}),
            };
          }),
        });
      }
      // snippet:end visibility
      if (req.method === "GET" && req.url.startsWith("/jobs/")) {
        const result = job(read.get(req.url.slice(6)));
        return send(
          res,
          result ? 200 : 404,
          result ?? { error: "Unknown job" },
        );
      }
      if (req.method === "POST" && req.url === "/jobs") {
        const token = req.headers["x-scintx-seed"];
        const seeded = seedRequest(token);
        if (token !== undefined && !seeded) return send(res, 403, {error: "Invalid seed token"});
        const type = req.headers["content-type"]
          ?.split(";")[0]
          .trim()
          .toLowerCase();
        const respond = result => send(res, result ? 202 : 409, result ?? {error: "Submission was reset"});
        if (type === "multipart/form-data")
          return respond(await withUpload(req, (artifact, sha) => submitJob(artifact, seeded, sha)));
        if (type !== "application/json")
          return send(res, 415, {
            error: "Expected JSON or multipart/form-data",
          });
        const artifact = jsonArtifact((await readBytes(req, 65536)).toString("utf8"));
        if (!artifact)
          return send(res, 400, {
            error:
              "Expected a PURL or a valid SHA-256, SHA-384 or SHA-512 digest",
          });
        if (artifact.purl && referencePurls && !referencePurls.has(artifact.purl))
          return send(res, 422, { error: "Choose a package URL from the official M2 samples" });
        return respond(await submitJob(artifact, seeded));
      }
      send(res, 404, { error: "Unknown resource" });
    } catch (error) {
      const status = error instanceof SyntaxError ? 400 : error instanceof RangeError ? 413 : 500;
      if (!req.complete) {
        req.resume();
        res.setHeader("Connection", "close");
      }
      send(res, status, {
        error:
          status === 500
            ? "Registry storage or service failure"
            : "Invalid request",
      });
    }
  });
  // snippet:start shutdown
  server.on("close", () => {
    closed = true;
    clearInterval(timer);
    shutdown.abort();
    if (!busy.size) db.close();
  });
  // snippet:end shutdown
  return server;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  // snippet:start client
  const client = new ScintxClient({
    baseUrl: process.env.SCINTX_BASE_URL,
    token: process.env.SCINTX_TOKEN || undefined,
    allowInsecureHttp: process.env.SCINTX_ALLOW_INSECURE_HTTP === "true",
  });
  registry({
    client,
    dataDir: process.env.DATA_DIR || "/data",
    intervalMs: Number(process.env.POLL_INTERVAL_MS ?? 2500),
  }).listen(Number(process.env.PORT ?? 3000), "0.0.0.0");
  // snippet:end client
}
