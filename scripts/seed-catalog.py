# SPDX-License-Identifier: EPL-2.0
"""Build the local example indexes from actual registry jobs."""
import argparse
from contextlib import contextmanager
from functools import partial
import hashlib
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import sys
import tempfile
import time
from urllib.parse import quote
import uuid


REGISTRIES = {"java": "java:3000"}
ACTIONS = ("allow", "review", "deny", "defer")
STATUSES = ("completed", "partial", "failed")
DIGEST_SIZES = {"sha256": 64, "sha384": 96, "sha512": 128}
READY = Path("/tmp/catalog-ready")
MAX_FILE = 64 * 1024 * 1024
DEADLINE = 120


def load(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def atomic_json(path, data):
    atomic_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def atomic_text(path, content):
    """Readers see either complete version. Sync the rename before continuing."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            out.write(content)
            out.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        os.replace(name, path)
        if hasattr(os, "O_DIRECTORY"):
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


@contextmanager
def catalog_lock(directory):
    # SQLite's exclusive writer lock is released by the OS if the seeder exits.
    # The separate JSON checkpoints remain durable while this lock is held.
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = sqlite3.connect(directory / "writer.sqlite", timeout=30)
    try:
        lock.execute("BEGIN IMMEDIATE")
        yield
    finally:
        lock.close()


def request(host, method, path, body=None, media=None, *, seed_token=None):
    conn = HTTPConnection(host, timeout=6)
    try:
        headers = {"Content-Type": media} if media else {}
        if seed_token and method == "POST" and path == "/jobs":
            headers["X-Scintx-Seed"] = seed_token
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        if response.status not in (200, 202):
            return response.status, {}
        return response.status, json.loads(raw)
    finally:
        conn.close()


def artifact(sample, samples):
    variants = [kind for kind in ("purl", "digest", "file") if kind in sample]
    if len(variants) != 1:
        raise ValueError(f"{sample['key']} needs exactly one artifact")
    kind = variants[0]
    value = sample[kind]
    if kind == "file":
        if not isinstance(value, str) or not value or Path(value).name != value or value in (".", ".."):
            raise ValueError("Expected a filename in samples/")
        path = samples / value
        if path.is_symlink() or not 0 < path.stat().st_size <= MAX_FILE:
            raise ValueError(f"Invalid sample file: {value}")
        data = path.read_bytes()
        media = {".whl": "application/zip", ".tgz": "application/gzip"}.get(path.suffix, "application/octet-stream")
        if any(ord(char) < 32 or char in '"\\/' for char in value):
            raise ValueError(f"Invalid multipart filename: {value}")
        info = {"filename": value, "sha256": hashlib.sha256(data).hexdigest(), "sizeBytes": len(data)}
        boundary = "scintx-sample-" + uuid.uuid4().hex
        head = (f'--{boundary}\r\nContent-Disposition: form-data; name="content"; filename="{value}"\r\n'
                f'Content-Type: {media}\r\n\r\n').encode("utf-8")
        return "content", info, head + data + f"\r\n--{boundary}--\r\n".encode(), "multipart/form-data; boundary=" + boundary
    if kind == "purl":
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Expected a nonempty PURL")
    else:
        if not isinstance(value, dict) or set(value) != {"algorithm", "value"}:
            raise ValueError("Expected digest algorithm and value")
        size = DIGEST_SIZES.get(value["algorithm"])
        if not size or not isinstance(value["value"], str) or not re.fullmatch(rf"[0-9a-fA-F]{{{size}}}", value["value"]):
            raise ValueError("Invalid sample digest")
        value = {"algorithm": value["algorithm"], "value": value["value"].lower()}
    return kind, value, json.dumps({kind: value}).encode(), "application/json"


def read_job(http, host, job_id, end):
    """Retry safe status reads during a restart. Only GET 404 permits replacement."""
    path = "/jobs/" + quote(job_id, safe="")
    while time.monotonic() < end:
        try:
            status, job = http(host, "GET", path)
        except (OSError, HTTPException):
            status = 503
        if status == 404:
            return None
        if status == 200:
            if not isinstance(job, dict) or job.get("id") != job_id:
                raise ValueError(f"Unexpected job identity for {job_id}")
            return job
        if status not in (408, 429, 500, 502, 503, 504):
            raise RuntimeError(f"GET {path} returned HTTP {status}")
        time.sleep(0.35)
    raise TimeoutError(f"No status response for {job_id}")


def observed(sample, kind, identity, job):
    snapshot = job.get("snapshot") or {}
    # Live advisories change, so those samples accept any finished result.
    action = sample.get("action", job.get("action"))
    scan = sample.get("status", snapshot.get("status"))
    if (job.get("status") != "terminal" or not job.get("submissionId") or job["submissionId"] != snapshot.get("id")
            or action not in ACTIONS or scan not in STATUSES
            or job.get("action") != action or snapshot.get("status") != scan
            or job.get("inputKind") != kind or job.get("visible") is not (action == "allow")):
        raise ValueError(f"{sample['key']}: job {job['id']} has unexpected state, snapshot or decision")
    if kind == "content":
        metadata = snapshot.get("artifact", {}).get("contentMeta", {})
        valid = job.get("filename") == identity["filename"] and all(metadata.get(k) == v for k, v in identity.items())
    elif kind == "digest":
        valid = job.get(kind) == snapshot.get("artifact", {}).get(kind) == identity
    else:
        artifact = snapshot.get("artifact", {})
        valid = job.get("purl") == identity and identity in (artifact.get("purl"), artifact.get("submittedPurl"))
    if not valid:
        raise ValueError(f"{sample['key']}: saved job does not match its configured artifact")
    return {"key": sample["key"], "label": sample["label"], "jobId": job["id"],
            "action": job["action"], "status": snapshot["status"], "inputKind": job["inputKind"]}


def seed_registry(name, items, samples, catalog, http, live=False):
    host = REGISTRIES[name]
    public_path = catalog / f"{name}.json"
    state_path = catalog / ".seed" / f"{name}.json"
    checkpoint = load(state_path, {})
    prior = load(public_path, {"examples": []})
    keys = [item["key"] for item in items]
    if len(set(keys)) != len(keys) or not all(isinstance(key, str) and key for key in keys):
        raise ValueError(f"{name}: invalid or duplicate sample key")
    entries = {row["key"]: row for row in prior["examples"] if row["key"] in keys}

    def publish():
        nonlocal prior
        page = {"examples": [entries[key] for key in keys if key in entries]}
        if prior != page or not public_path.exists():
            atomic_json(public_path, page)
            prior = page

    publish()
    for sample in items:
        key = sample["key"]
        if not isinstance(sample.get("label"), str) or not sample["label"].strip():
            raise ValueError(f"{name}/{key}: missing label")
        if not live and (sample.get("action") not in ACTIONS or sample.get("status") not in STATUSES):
            raise ValueError(f"{name}/{key}: invalid expected outcome")
        kind, identity, body, media = artifact(sample, samples)
        fingerprint = hashlib.sha256(json.dumps([kind, identity], sort_keys=True).encode()).hexdigest()
        saved = checkpoint.get(key, {})
        end = time.monotonic() + DEADLINE
        job = None
        if saved.get("input") == fingerprint:
            job_id = saved.get("jobId")
            if not job_id:
                raise RuntimeError(f"{name}/{key}: previous POST has no saved receipt ({saved.get('phase')}); inspect the registry before resubmitting")
            job = read_job(http, host, job_id, end)
        elif not saved and key in entries:
            # A retained public index also carries a real receipt if private state was lost.
            job_id = entries[key]["jobId"]
            job = read_job(http, host, job_id, end)
            if job is not None:
                observed(sample, kind, identity, job)
                checkpoint[key] = {"input": fingerprint, "phase": "known", "jobId": job_id}
                atomic_json(state_path, checkpoint)
        if job is None:
            if key in entries:
                del entries[key]
                publish()
            # Never replay a POST on a lost response. Persist intent before connecting.
            checkpoint[key] = {"input": fingerprint, "phase": "posting"}
            atomic_json(state_path, checkpoint)
            try:
                status, receipt = http(host, "POST", "/jobs", body, media)
                if status != 202 or not isinstance(receipt, dict) or not isinstance(receipt.get("id"), str) or not receipt["id"]:
                    raise ValueError(f"POST /jobs did not return a usable receipt (HTTP {status})")
                job_id = receipt["id"]
            except (OSError, HTTPException, ValueError) as error:
                checkpoint[key]["phase"] = "ambiguous"
                atomic_json(state_path, checkpoint)
                raise RuntimeError(f"{name}/{key}: submission outcome uncertain; the seeder will not replay it") from error
            checkpoint[key] = {"input": fingerprint, "phase": "known", "jobId": job_id}
            atomic_json(state_path, checkpoint)
            job = receipt

        while job.get("status") in ("awaiting_submission", "pending") and time.monotonic() < end:
            time.sleep(0.2)
            job = read_job(http, host, job_id, end)
            if job is None:
                raise RuntimeError(f"{name}/{key}: registry removed job {job_id} during seeding; rerun to recover")
        if job.get("status") in ("awaiting_submission", "pending"):
            raise TimeoutError(f"{name}/{key}: job {job_id} still pending; rerun to resume")
        try:
            entries[key] = observed(sample, kind, identity, job)
        except ValueError:
            entries.pop(key, None)
            publish()
            raise
        publish()
        print(f"{name}/{key}: {job_id} {entries[key]['status']} {entries[key]['action']}", flush=True)


def sample_manifest(samples, mode):
    if mode in ("live", "official"):
        # The registry serves this same file to the sample picker.
        manifest = load(samples / f"{mode}.json", None)
        if (not isinstance(manifest, dict) or manifest.get("referenceMode") != mode
                or not isinstance(manifest.get("samples"), list) or not manifest["samples"]):
            raise ValueError(f"Expected {mode} samples in samples/{mode}.json")
        # OpenJavaesque has no defer action. It reviews those packages.
        return {"java": [{**row, "action": "review"} if row.get("action") == "defer" else row
                         for row in manifest["samples"]]}
    if mode != "demo":
        raise ValueError("SCINTX_REFERENCE_MODE must be live, demo or official")
    manifest = load(samples / "catalog.json", None)
    if not isinstance(manifest, dict) or set(manifest) != set(REGISTRIES):
        raise ValueError("samples/catalog.json must list java")
    return manifest


def seed(samples, catalog, http=None):
    mode = os.environ.get("SCINTX_REFERENCE_MODE", "demo")
    manifest = sample_manifest(samples, mode)
    with catalog_lock(catalog / ".seed"):
        # A registry can identify a seed job before its receipt reaches the index.
        token_path = catalog / "seed-token"
        try:
            token = token_path.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            token = secrets.token_hex(32)
            atomic_text(token_path, token + "\n")
        if not re.fullmatch(r"[0-9a-f]{64}", token):
            raise ValueError("Invalid local sample-catalog seed token")
        if http is None:
            http = partial(request, seed_token=token)
        for name in REGISTRIES:
            seed_registry(name, manifest[name], samples, catalog, http, mode == "live")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, default=Path("/samples"))
    parser.add_argument("--catalog", type=Path, default=Path("/catalog"))
    parser.add_argument("--service", action="store_true", help="Remain available for the Compose readiness check after seeding")
    args = parser.parse_args()
    if args.service:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        READY.unlink(missing_ok=True)
    if os.environ.get("SCINTX_SEED_SAMPLES", "1") != "0":
        seed(args.samples, args.catalog)
    if args.service:
        READY.touch()
        while True:
            signal.pause()


if __name__ == "__main__":
    main()
