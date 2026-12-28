# SPDX-License-Identifier: EPL-2.0
"""The Pip Stop checks uploaded distributions before publication.

``file_upload`` saves a private file record and queues a scan by file ID.
The worker reloads the receipt and waits for the SDK to call the completion
handler. The handler records the release decision and any observations.
"""
from __future__ import annotations

import json
import logging
import hmac
import os
import re
import sqlite3
import threading
import time
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from enum import Enum, StrEnum
from queue import Empty, SimpleQueue
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from upload import InputError, StagedUpload, read_upload

import httpx
from packaging.utils import InvalidSdistFilename, InvalidWheelFilename, parse_sdist_filename, parse_wheel_filename
# snippet:start imports
from scintx import (
    AmbiguousSubmissionError,
    CancelledError,
    ContentArtifact,
    DigestArtifact,
    EvidenceStatus,
    GatewayError,
    HttpStatusError,
    PolicyReport,
    PolicyReportPendingError,
    PolicyVerdict,
    PollTimeoutError,
    ProtocolError,
    PurlArtifact,
    RequestTimeoutError,
    ScintxClient,
    Submission,
    TransportError,
    UnsupportedStateError,
    UploadSourceError,
)
# snippet:end imports

IDENTITY = {"language": "python", "name": "Python", "monitor": "sdk-polling"}
UI_ASSETS = {
    "/activity.mjs": "text/javascript; charset=utf-8",
    "/catalog.mjs": "text/javascript; charset=utf-8",
    "/registry.css": "text/css; charset=utf-8",
}
POLICY_COLUMNS = ("rule", "gatewayPolicyVerdict", "gatewayEvidenceStatus", "lifecycleStatus", "policyReport")
# A failed or refused provider run is a policy violation upstream. This registry defers it.
INCOMPLETE_RUN = "provider-run-incomplete"
SAMPLE_FILES = {"outcomes.json", *(f"scintx-demo-{action}-1.0.0.tgz" for action in ("allow", "review", "deny", "defer"))}


def read_examples():
    path = Path(os.getenv("REGISTRY_CATALOG_DIR") or "/catalog") / "python.json"
    fields = ("key", "label", "jobId", "action", "status", "inputKind")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("examples"), list):
            raise ValueError
        examples = []
        for row in data["examples"]:
            if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k].strip() for k in fields):
                raise ValueError
            examples.append({key: row[key] for key in fields})
        return examples
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise InputError(503, "Example catalog unavailable") from exc


def seed_request(token):
    if token is None:
        return False
    path = Path(os.getenv("REGISTRY_CATALOG_DIR") or "/catalog") / "seed-token"
    try:
        if re.fullmatch(r"[a-f0-9]{64}", token) and hmac.compare_digest(token, path.read_text(encoding="ascii").strip()):
            return True
    except OSError:
        pass
    raise InputError(403, "Invalid seed token")


def distinct_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise InputError(400, "Duplicate JSON field")
    return obj


# snippet:start input
def json_artifact(raw: bytes) -> PurlArtifact | DigestArtifact:
    body = json.loads(raw, object_pairs_hook=distinct_keys)
    if isinstance(body, dict) and set(body) == {"purl"}:
        if isinstance(body["purl"], str) and body["purl"].strip():
            return PurlArtifact(purl=body["purl"])
        raise InputError(400, "Expected a nonblank PURL")
    if not isinstance(body, dict) or set(body) != {"digest"}:
        raise InputError(400, "Expected exactly one PURL or digest")
    digest = body["digest"]
    if not isinstance(digest, dict) or set(digest) != {"algorithm", "value"}:
        raise InputError(400, "Digest requires an algorithm and value")
    algorithm, value = digest["algorithm"], digest["value"]
    if algorithm not in ("sha256", "sha384", "sha512"):
        raise InputError(400, "Digest algorithm must be sha256, sha384 or sha512")
    if not isinstance(value, str) or value != value.strip():
        raise InputError(400, "Expected hexadecimal digest text")
    try:
        return DigestArtifact.from_hex(f"{algorithm}:{value}")
    except ValueError as exc:
        raise InputError(400, str(exc)) from exc
# snippet:end input


@dataclass(frozen=True)
class ReleaseFile:
    filename: str
    size: int
    sha256_digest: str
    project: str | None
    version: str | None

    @classmethod
    def from_upload(cls, upload: StagedUpload) -> ReleaseFile:
        # Distribution filenames supply a display identity. The gateway always scans the bytes.
        try:
            if upload.filename.endswith(".whl"):
                project, version, _, _ = parse_wheel_filename(upload.filename)
            else:
                project, version = parse_sdist_filename(upload.filename)
        except (InvalidWheelFilename, InvalidSdistFilename):
            return cls(upload.filename, upload.size, upload.sha256_digest, None, None)
        return cls(upload.filename, upload.size, upload.sha256_digest, project, str(version))


# Release state, observations and background tasks.


class LifecycleStatus(StrEnum):
    QuarantineEnter = "quarantine-enter"
    QuarantineExit = "quarantine-exit"


class ObservationKind(Enum):
    IsMalware = ("is_malware", "Is Malware")
    SomethingElse = ("something_else", "Something Else")


class tasks:  # noqa: N801 - namespace for the task decorator
    @staticmethod
    def task(**options):
        """Record Celery options on the function; ``Registry.run`` is the worker."""

        def register(fn):
            fn.options = options
            return fn

        return register


@dataclass(frozen=True)
class ReleaseDecision:
    action: str
    reason: str
    rule: str | None = None
    lifecycle_status: LifecycleStatus | None = None
    observation: ObservationKind | None = None

    # snippet:start decision
    @classmethod
    def from_policy_report(cls, report: PolicyReport) -> ReleaseDecision:
        """Apply the registry's publication rules to the gateway verdict and evidence."""
        blocking = [v for v in report.violations if v.id != INCOMPLETE_RUN]
        if report.policy_verdict == PolicyVerdict.VIOLATED and blocking:
            malware = any(e.capability == "threats" for v in blocking
                          for m in v.matches for e in m.evidence)
            kind = ObservationKind.IsMalware if malware else ObservationKind.SomethingElse
            return cls("deny", "; ".join(v.description or v.id for v in blocking), blocking[0].id,
                       LifecycleStatus.QuarantineEnter, kind)
        if report.policy_verdict != PolicyVerdict.SATISFIED or report.evidence_status != EvidenceStatus.COMPLETE:
            # Missing or incomplete evidence, or a verdict this registry does not know:
            # keep the file private and rescan.
            rule = INCOMPLETE_RUN if report.has_violation(INCOMPLETE_RUN) else next(iter(report.unresolved_rules), None)
            return cls("defer", f"Policy {report.policy_verdict} with {report.evidence_status} evidence", rule)
        if report.has_annotation("needs-review"):
            note = next(a for a in report.annotations if a.id == "needs-review")
            return cls("review", note.description or note.id, note.id,
                       observation=ObservationKind.SomethingElse)
        return cls("allow", "Policy satisfied with complete provider evidence")
    # snippet:end decision


def audit_evidence(submission: Submission):
    evidence = []
    for check in submission.checks():
        row = {
            "provider": check.provider, "providerRunId": check.provider_run_id,
            "capability": check.capability, "check": check.name, "status": check.status,
        }
        if check.error is not None:
            row["error"] = check.error
        if check.is_evaluated:
            row["findings"] = [{"id": finding.id, "severity": finding.severity} for finding in check.findings]
        evidence.append(row)
    return evidence


class Registry:
    def __init__(self, path: Path, client: ScintxClient):
        self.path = path
        self.client = client
        self.stop = threading.Event()
        self.work = threading.Event()
        self.worker = None
        self.queue = SimpleQueue()
        with self.database() as db:
            db.execute("BEGIN IMMEDIATE")
            columns = {r["name"] for r in db.execute("PRAGMA table_info(jobs)")}
            migrate = bool(columns) and "inputKind" not in columns
            if migrate:
                db.execute("ALTER TABLE jobs RENAME TO jobs_purl")
            db.execute(
                """CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, purl TEXT, inputKind TEXT NOT NULL DEFAULT 'purl', filename TEXT, digest TEXT,
                submissionId TEXT, status TEXT NOT NULL, createdAt TEXT, updatedAt TEXT,
                action TEXT, visible INTEGER NOT NULL DEFAULT 0, seeded INTEGER NOT NULL DEFAULT 0, reason TEXT,
                evidence TEXT NOT NULL DEFAULT '[]', snapshot TEXT)"""
            )
            current = {r["name"] for r in db.execute("PRAGMA table_info(jobs)")}
            for column in POLICY_COLUMNS:
                if column not in current:
                    db.execute(f"ALTER TABLE jobs ADD COLUMN {column} TEXT")
            if "retryAt" not in current:
                db.execute("ALTER TABLE jobs ADD COLUMN retryAt INTEGER")
            if "readFailures" not in current:
                db.execute("ALTER TABLE jobs ADD COLUMN readFailures INTEGER NOT NULL DEFAULT 0")
            db.execute("""CREATE TABLE IF NOT EXISTS observations (
                    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
                    kind TEXT NOT NULL, summary TEXT NOT NULL, payload TEXT NOT NULL,
                    created TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')))""")
            if migrate:
                db.execute(
                    """INSERT INTO jobs(id,purl,submissionId,status,action,visible,reason,evidence,snapshot)
                              SELECT id,purl,submissionId,status,action,visible,reason,evidence,snapshot
                              FROM jobs_purl ORDER BY rowid"""
                )
                db.execute("DROP TABLE jobs_purl")
            elif columns and "digest" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN digest TEXT")
            if columns and not migrate:
                if "seeded" not in columns:
                    db.execute("ALTER TABLE jobs ADD COLUMN seeded INTEGER NOT NULL DEFAULT 0")
                for column in ("createdAt", "updatedAt"):
                    if column not in columns:
                        db.execute(f"ALTER TABLE jobs ADD COLUMN {column} TEXT")
            db.execute("""CREATE TRIGGER IF NOT EXISTS jobs_status_timestamp
                          AFTER UPDATE OF status ON jobs WHEN NEW.status != OLD.status
                          BEGIN UPDATE jobs SET updatedAt=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                          WHERE id=NEW.id; END""")
            db.execute("""CREATE TABLE IF NOT EXISTS release_files (
                    id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
                    project TEXT, version TEXT, filename TEXT NOT NULL,
                    size INTEGER NOT NULL, sha256_digest TEXT NOT NULL)""")
            db.execute(
                """CREATE TABLE IF NOT EXISTS job_activity (
                    job_id TEXT NOT NULL, kind TEXT NOT NULL,
                    at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    count INTEGER, detail TEXT, PRIMARY KEY (job_id,kind))"""
            )
            # Prior process could have died between POST and saving its receipt.
            db.execute(
                """UPDATE jobs SET status='ambiguous', reason='Create receipt unavailable after restart'
                          WHERE status='awaiting_submission'"""
            )

    @contextmanager
    def database(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db

    def get(self, id):
        with self.database() as db:
            db.execute("BEGIN")
            row = db.execute("SELECT * FROM jobs WHERE id=?", (id,)).fetchone()
            if row is None:
                return None
            events = db.execute(
                "SELECT kind,at,count,detail FROM job_activity WHERE job_id=? ORDER BY rowid",
                (id,),
            ).fetchall()
            observations = db.execute(
                "SELECT kind, summary, payload, created FROM observations WHERE job_id=? ORDER BY rowid", (id,)
            ).fetchall()
            release_file = db.execute(
                """SELECT id, project, version, filename, size, sha256_digest AS sha256Digest
                   FROM release_files WHERE id=?""", (id,),
            ).fetchone() if row["inputKind"] == "content" else None
        job = dict(row)
        del job["seeded"]
        if job["retryAt"] is None:
            del job["retryAt"], job["readFailures"]
        if job["digest"]:
            job["digest"] = json.loads(job["digest"])
        job["activity"] = [
            {key: value for key, value in event.items() if value is not None}
            for event in map(dict, events)
        ]
        job["visible"] = bool(job["visible"])
        job["evidence"] = json.loads(job["evidence"])
        if job["snapshot"]:
            job["snapshot"] = json.loads(job["snapshot"])
        if job["policyReport"]:
            job["policyReport"] = json.loads(job["policyReport"])
        job["observations"] = [{**dict(o), "payload": json.loads(o["payload"])} for o in observations]
        job["monitor"] = IDENTITY["monitor"]
        if release_file is not None:
            job["releaseFile"] = dict(release_file)
        return job

    # snippet:start registration
    def create(self, artifact, seeded=False):
        if isinstance(artifact, str):
            artifact = PurlArtifact(purl=artifact)
        if "content" in artifact:
            kind = "content"
        else:
            kind = "digest" if "digest" in artifact else "purl"
        file_id = self.register_scan(kind, artifact, seeded)
        return self.submit_for_scan(file_id, artifact)
    # snippet:end registration

    # snippet:start release_file
    def file_upload(self, upload: StagedUpload, seeded=False):
        release_file = ReleaseFile.from_upload(upload)
        artifact = ContentArtifact(
            content=upload.content, filename=release_file.filename, media_type=upload.media_type
        )
        # Commit the private File row before making the external request, then submit and
        # queue the scan task by file ID.
        file_id = self.register_scan("content", artifact, seeded, release_file)
        return self.submit_for_scan(file_id, artifact)
    # snippet:end release_file

    def task(self, fn):
        """``request.task(fn).delay(*args)``: run ``fn(request, *args)`` on the worker thread."""
        registry = self

        class Delayed:
            @staticmethod
            def delay(*args):
                registry.queue.put((fn, args))
                registry.work.set()

        return Delayed

    def register_scan(self, kind, artifact, seeded, release_file=None):
        file_id = uuid.uuid4().hex
        with self.database() as db:
            db.execute(
                """INSERT INTO jobs(id,purl,inputKind,filename,digest,seeded,status,createdAt,updatedAt)
                   VALUES (?,?,?,?,?,?,'awaiting_submission',strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                           strftime('%Y-%m-%dT%H:%M:%fZ','now'))""",
                (
                    file_id,
                    artifact.get("purl"),
                    kind,
                    artifact.get("filename"),
                    json.dumps(artifact["digest"]) if kind == "digest" else None,
                    seeded,
                ),
            )
            if release_file is not None:
                db.execute(
                    """INSERT INTO release_files(id, project, version, filename, size, sha256_digest)
                       VALUES (?,?,?,?,?,?)""",
                    (file_id, release_file.project, release_file.version, release_file.filename,
                     release_file.size, release_file.sha256_digest),
                )
        return file_id

    # snippet:start submit
    def submit_for_scan(self, file_id, artifact):
        try:
            handle = self.client.submissions.create(artifact)
        except AmbiguousSubmissionError:
            self.record_error(
                file_id, "ambiguous", "Gateway may have accepted the submission"
            )
        except (PollTimeoutError, RequestTimeoutError) as exc:
            if exc.submission is not None:
                self.save_receipt(file_id, exc.submission_id, exc.submission)
            else:
                self.record_error(file_id, "error", str(exc))
        except (GatewayError, UploadSourceError, httpx.TransportError, ValueError, TimeoutError) as exc:
            self.record_error(file_id, "error", str(exc))
        else:
            self.save_receipt(file_id, handle.id, handle.accepted_snapshot)
            self.task(scan_file_with_scintx).delay(file_id)
        return self.get(file_id)
    # snippet:end submit

    def reset_submissions(self):
        with self.database() as db:
            db.execute("BEGIN IMMEDIATE")
            protected = json.dumps([row["jobId"] for row in read_examples()])
            manual = "seeded=0 AND id NOT IN (SELECT value FROM json_each(?))"
            db.execute(f"DELETE FROM job_activity WHERE job_id IN (SELECT id FROM jobs WHERE {manual})", (protected,))
            return db.execute(f"DELETE FROM jobs WHERE {manual}", (protected,)).rowcount

    def scans(self):
        with self.database() as db:
            rows = db.execute("""
                SELECT id AS jobId, submissionId, purl, filename, digest, inputKind, status, action, visible,
                    json_extract(snapshot,'$.status') AS gatewayStatus,
                    coalesce(createdAt,json_extract(snapshot,'$.acceptedAt'),
                        (SELECT at FROM job_activity WHERE job_id=id AND kind='submitted')) AS createdAt,
                    coalesce(updatedAt,(SELECT max(at) FROM job_activity WHERE job_id=id),
                        json_extract(snapshot,'$.completedAt'),json_extract(snapshot,'$.acceptedAt'),createdAt) AS updatedAt
                FROM jobs ORDER BY rowid DESC""")
            scans = []
            for row in rows:
                scan = dict(row)
                digest = json.loads(scan["digest"]) if scan["digest"] else None
                scan["digest"] = digest
                scan["visible"] = bool(scan["visible"])
                scan["label"] = (scan["purl"] or scan["filename"]
                                 or (f'{digest["algorithm"]}:{digest["value"]}' if digest else scan["jobId"]))
                scans.append(scan)
            return scans

    # snippet:start visibility
    def packages(self):
        with self.database() as db:
            rows = db.execute(
                """SELECT purl, id AS jobId, submissionId, inputKind, filename, digest FROM jobs
                   WHERE status='terminal' AND visible=1 ORDER BY rowid"""
            )
            packages = [dict(row) for row in rows]
            for package in packages:
                if package["digest"]:
                    package["digest"] = json.loads(package["digest"])
            return packages
    # snippet:end visibility

    # snippet:start receipt
    def save_receipt(self, id, submission_id, snapshot):
        with self.database() as db:
            changed = db.execute(
                """UPDATE jobs SET submissionId=?, snapshot=?, status='pending'
                   WHERE id=? AND status='awaiting_submission'""",
                (submission_id, json.dumps(snapshot), id),
            )
            if changed.rowcount:
                db.execute(
                    "INSERT INTO job_activity(job_id,kind) VALUES (?,'submitted')",
                    (id,),
                )
        self.work.set()
    # snippet:end receipt

    def record_error(self, id, status, reason, *, terminal=None):
        with self.database() as db:
            changed = db.execute(
                """UPDATE jobs SET status=?, reason=?, snapshot=coalesce(?,snapshot),
                          evidence=coalesce(?,evidence), retryAt=NULL, readFailures=0
                   WHERE id=? AND status IN ('awaiting_submission','pending')""",
                (status, reason, json.dumps(terminal) if terminal is not None else None,
                 json.dumps(audit_evidence(terminal)) if terminal is not None else None, id),
            )
            if changed.rowcount:
                db.execute(
                    "INSERT INTO job_activity(job_id,kind) VALUES (?,'error')", (id,)
                )

    @staticmethod
    def matches_artifact(job, artifact):
        if job.get("purl"):
            return job["purl"].strip() in (artifact.get("purl"), artifact.get("submittedPurl"))
        if job.get("digest"):
            return job["digest"] == artifact.get("digest")
        sha = job.get("releaseFile", {}).get("sha256Digest")
        return bool(sha) and sha == artifact.get("contentMeta", {}).get("sha256")

    # snippet:start sdk_callback
    def apply_release_decision(self, file_id, submission: Submission, report: PolicyReport):
        if not submission.is_terminal or report.submission_id != submission.id:
            raise ProtocolError("Policy report requires a matching terminal submission")
        if submission.policy_report is not None and submission.policy_report != report:
            raise ProtocolError("Fetched policy report differs from the terminal submission")
        # The terminal snapshot can include a summary without an embedded report.
        for field in ("policyVerdict", "evidenceStatus"):
            if field in submission and submission[field] != report[field]:
                raise ProtocolError(f"Fetched policy report differs from the terminal {field}")
        aggregate = submission.aggregate_report
        aggregate_id = report.aggregate_report_id
        if aggregate is not None and aggregate_id is not None and aggregate.id != aggregate_id:
            raise ProtocolError("Fetched policy report references a different aggregate report")
        decision = ReleaseDecision.from_policy_report(report)
        if decision.action == "allow":
            job = self.get(file_id)
            if job is None:
                return
            if not all(self.matches_artifact(job, item["artifact"]) for item in (submission, report)):
                raise ProtocolError("Cannot verify the scanned artifact")
        with self.database() as db:
            changed = db.execute(
                """UPDATE jobs SET status='terminal', action=?, visible=?, reason=?, evidence=?, snapshot=?,
                          rule=?, gatewayPolicyVerdict=?, gatewayEvidenceStatus=?, lifecycleStatus=?, policyReport=?,
                          retryAt=NULL, readFailures=0
                          WHERE id=? AND submissionId=? AND status='pending'""",
                (
                    decision.action,
                    decision.action == "allow",
                    decision.reason,
                    json.dumps(audit_evidence(submission)),
                    json.dumps(submission),
                    decision.rule,
                    str(report.policy_verdict),
                    str(report.evidence_status),
                    str(decision.lifecycle_status) if decision.lifecycle_status else None,
                    json.dumps(report),
                    file_id,
                    submission.id,
                ),
            )
            if changed.rowcount:
                if decision.observation is not None:
                    db.execute(
                        "INSERT INTO observations(job_id,kind,summary,payload) VALUES (?,?,?,?)",
                        (file_id, decision.observation.value[0], decision.reason,
                         json.dumps({"submissionId": submission.id, "rule": decision.rule,
                                     "violations": [v.id for v in report.violations],
                                     "annotations": [a.id for a in report.annotations]})),
                    )
                db.execute(
                    "INSERT INTO job_activity(job_id,kind) VALUES (?,'sdk_callback')",
                    (file_id,),
                )
                db.execute(
                    "INSERT INTO job_activity(job_id,kind,detail) VALUES (?,'decision',?)",
                    (file_id, decision.action),
                )
    # snippet:end sdk_callback

    def pending_submission(self, file_id):
        with self.database() as db:
            db.execute("BEGIN IMMEDIATE")
            job = db.execute(
                """SELECT submissionId FROM jobs WHERE id=? AND status='pending'
                   AND (retryAt IS NULL OR retryAt<=?)""", (file_id, time.time_ns() // 1_000_000)
            ).fetchone()
            if job is None:
                return None
            db.execute(
                """INSERT INTO job_activity(job_id,kind,count) VALUES (?,'sdk_wait',1)
                   ON CONFLICT(job_id,kind) DO UPDATE SET at=excluded.at, count=job_activity.count+1""",
                (file_id,),
            )
            return job["submissionId"]

    def scan_release_file(self, file_id):
        """The worker side of ``delay``: run the task and apply its retry policy."""
        try:
            scan_file_with_scintx(self, file_id)
        except scan_file_with_scintx.options["autoretry_for"]:
            return False
        except HttpStatusError as exc:
            if exc.status >= 500 or exc.status in (408, 429):
                return False
            self.record_error(file_id, "error", str(exc))
        except (
            ProtocolError,
            UnsupportedStateError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            self.record_error(file_id, "error", f"Cannot establish terminal evidence: {exc}")

    def process_job(self, file_id):
        try:
            if self.scan_release_file(file_id) is False:
                # Store a wall-clock deadline in milliseconds so restart and
                # queue redelivery respect the same 1, 2, 4, ... 30 second backoff.
                with self.database() as db:
                    db.execute(
                        """UPDATE jobs SET retryAt=? + min(30000, 1000 << readFailures),
                                  readFailures=min(6, readFailures + 1)
                           WHERE id=? AND status='pending'""",
                        (time.time_ns() // 1_000_000, file_id),
                    )
        except Exception as exc:
            logging.error("Worker failed for %s (%s)", file_id, type(exc).__name__)
            try:
                self.record_error(file_id, "error", "Unexpected worker failure")
            except sqlite3.Error:
                logging.error("Cannot persist worker failure")

    def run(self):
        while not self.stop.is_set():
            self.work.clear()
            while not self.stop.is_set():
                try:
                    _task, (file_id,) = self.queue.get_nowait()
                except Empty:
                    break
                self.process_job(file_id)
            # Sweep: redeliver tasks for files still pending after a timeout or a restart.
            with self.database() as db:
                pending = db.execute(
                    """SELECT id FROM jobs WHERE status='pending'
                       AND (retryAt IS NULL OR retryAt<=?) ORDER BY rowid""",
                    (time.time_ns() // 1_000_000,),
                ).fetchall()
            for job in pending:
                if self.stop.is_set():
                    return
                self.process_job(job["id"])
            self.work.wait(0.5)


# snippet:start worker
SCAN_BUDGET_SECONDS = 2


@tasks.task(
    ignore_result=True,
    acks_late=True,
    autoretry_for=(
        PollTimeoutError, RequestTimeoutError, CancelledError,
        PolicyReportPendingError, TransportError, httpx.TransportError,
    ),
)
def scan_file_with_scintx(request, file_id):
    # snippet:start bind
    # Reload committed state using the file ID supplied by the queue.
    submission_id = request.pending_submission(file_id)
    if submission_id is None:
        return
    handle = request.client.submissions.get(submission_id)
    budget = SCAN_BUDGET_SECONDS
    deadline = time.monotonic() + budget
    # snippet:end bind

    # snippet:start report_read
    def on_complete(submission):
        try:
            # Direct report reads use the client timeout. Do not apply a late result.
            if time.monotonic() >= deadline:
                raise PollTimeoutError(submission)
            report = handle.fetch_policy_report(cancel=request.stop)
            if time.monotonic() >= deadline:
                raise PollTimeoutError(submission)
            request.apply_release_decision(file_id, submission, report)
        except ProtocolError as exc:
            # Keep the gateway's terminal evidence private if the policy read is inconsistent.
            request.record_error(file_id, "error", str(exc), terminal=submission)
    # snippet:end report_read

    # snippet:start sdk_wait
    handle.wait_for_completion(
        deadline_seconds=budget,
        cancel=request.stop,
        on_complete=on_complete,
    )
    # snippet:end sdk_wait
# snippet:end worker


def handler(registry, samples_dir=Path("/app/samples")):
    # The reference fixture server treats unmatched PURLs as clean.
    reference_purls = None
    if os.getenv("SCINTX_REFERENCE_MODE") == "official":
        catalog = json.loads((samples_dir / "outcomes.json").read_bytes())
        if catalog.get("referenceMode") != "official":
            raise ValueError("Expected the official M2 samples")
        reference_purls = {s["purl"] for s in catalog["samples"] if isinstance(s.get("purl"), str)}
        if not reference_purls:
            raise ValueError("Missing official M2 package URLs")

    class Handler(BaseHTTPRequestHandler):
        def local_request(self):
            host = self.headers.get("Host", "").lower()
            origins = self.headers.get_all("Origin", [])
            return (len(self.headers.get_all("Host", [])) == 1
                    and re.fullmatch(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?|python:3000", host)
                    and (not origins or origins == ["http://" + host]))

        def reply(self, code, data):
            self.send_bytes(code, "application/json", json.dumps(data).encode())

        def send_bytes(self, code, media_type, raw):
            self.send_response(code)
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            if not self.local_request():
                return self.reply(403, {"error": "Untrusted host or origin"})
            if self.path not in ("/jobs", "/api/reset-submissions"):
                return self.reply(404, {"error": "unknown route"})
            try:
                reset = self.path == "/api/reset-submissions"
                media = self.headers.get_content_type()
                if reset and media != "application/json":
                    raise InputError(415, "Use application/json")
                lengths = self.headers.get_all("Content-Length", [])
                if self.headers.get("Transfer-Encoding") or not lengths:
                    raise InputError(411, "A content length is required")
                if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,19}", lengths[0]):
                    raise InputError(400, "Invalid content length")
                size = int(lengths[0])
                if not size:
                    raise InputError(400, "Empty request")
                seeded = seed_request(self.headers.get("X-Scintx-Seed"))
                if media == "multipart/form-data":
                    with read_upload(
                        self.rfile, size, self.headers.get_boundary()
                    ) as upload:
                        result = registry.file_upload(upload, seeded=seeded)
                elif media == "application/json":
                    if size > 1024 * 1024:
                        raise InputError(413, "JSON request exceeds the size limit")
                    raw = self.rfile.read(size)
                    if len(raw) != size:
                        raise InputError(400, "Incomplete JSON request")
                    if reset:
                        confirmation = json.loads(raw, object_pairs_hook=distinct_keys)
                        if not isinstance(confirmation, dict) or set(confirmation) != {"confirm"} or confirmation["confirm"] is not True:
                            raise InputError(400, "Expected explicit reset confirmation")
                        return self.reply(200, {"removed": registry.reset_submissions()})
                    artifact = json_artifact(raw)
                    if reference_purls is not None and "purl" in artifact and artifact["purl"] not in reference_purls:
                        raise InputError(422, "Choose a package URL from the official M2 samples")
                    result = registry.create(artifact, seeded=seeded)
                else:
                    raise InputError(415, "Use application/json or multipart/form-data")
            except InputError as exc:
                return self.reply(exc.status, {"error": str(exc)})
            except (ValueError, TypeError):
                return self.reply(400, {"error": "Invalid JSON submission"})
            if result is None:
                return self.reply(409, {"error": "Submission was reset"})
            self.reply(202, result)

        def do_GET(self):
            if not self.local_request():
                return self.reply(403, {"error": "Untrusted host or origin"})
            name = self.path.removeprefix("/samples/")
            if self.path.startswith("/samples/") and name in SAMPLE_FILES:
                try:
                    content = (samples_dir / name).read_bytes()
                except OSError:
                    return self.reply(404, {"error": "Sample unavailable"})
                if name == "outcomes.json":
                    return self.send_bytes(200, "application/json", content)
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                return
            if self.path == "/api/scans":
                return self.reply(200, {"scans": registry.scans()})
            if self.path == "/api/examples":
                try:
                    return self.reply(200, {"examples": read_examples()})
                except InputError as exc:
                    return self.reply(exc.status, {"error": str(exc)})
            if self.path == "/api/registry-source":
                try:
                    source = Path(__file__).read_bytes()
                except OSError:
                    return self.reply(503, {"error": "Registry source unavailable"})
                return self.send_bytes(200, "text/plain; charset=utf-8", source)
            if self.path == "/api/registry":
                return self.reply(200, IDENTITY)
            if self.path == "/packages":
                return self.reply(200, {"packages": registry.packages()})
            if (self.path == "/" or self.path in UI_ASSETS) and (
                form := os.getenv("REGISTRY_UI")
            ):
                try:
                    if self.path in UI_ASSETS:
                        asset = Path(form).with_name(self.path[1:]).read_bytes()
                        return self.send_bytes(200, UI_ASSETS[self.path], asset)
                    page = Path(form).read_bytes()
                except OSError:
                    return self.reply(503, {"error": "Registry UI unavailable"})
                page = (
                    page.replace(
                        b"__REGISTRY_LANGUAGE__", IDENTITY["language"].encode()
                    )
                    .replace(b"__REGISTRY_NAME__", IDENTITY["name"].encode())
                    .replace(b"__REGISTRY_BRAND__", b"The Pip Stop")
                    .replace(b"__REGISTRY_MONITOR__", IDENTITY["monitor"].encode())
                )
                return self.send_bytes(200, "text/html; charset=utf-8", page)
            if self.path in ("/healthz", "/health"):
                if registry.worker is not None and not registry.worker.is_alive():
                    return self.reply(503, {"status": "worker stopped"})
                return self.reply(200, {"status": "ok"})
            job = (
                registry.get(self.path[6:]) if self.path.startswith("/jobs/") else None
            )
            self.reply(200 if job else 404, job or {"error": "job not found"})

    return Handler


if __name__ == "__main__":
    directory = Path(os.getenv("DATA_DIR", "/data"))
    directory.mkdir(parents=True, exist_ok=True)
    # snippet:start lifecycle
    # snippet:start client
    with ScintxClient(
        os.environ["SCINTX_BASE_URL"], token=os.getenv("SCINTX_TOKEN") or None,
        allow_insecure_http=os.getenv("SCINTX_ALLOW_INSECURE_HTTP") == "true",
    ) as client:
        registry = Registry(directory / "jobs.sqlite3", client)
    # snippet:end client
        worker = threading.Thread(target=registry.run, daemon=True)
        registry.worker = worker
        worker.start()
        try:
            with ThreadingHTTPServer(
                ("0.0.0.0", int(os.getenv("PORT", "3000"))), handler(registry)
            ) as server:
                server.serve_forever()
        finally:
            registry.stop.set()
            registry.work.set()
            worker.join()
    # snippet:end lifecycle
