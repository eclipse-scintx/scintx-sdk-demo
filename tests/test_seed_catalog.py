# SPDX-License-Identifier: EPL-2.0
import contextlib
from email.parser import BytesParser
from email.policy import default
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


DEMOS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("seed_catalog", DEMOS / "scripts" / "seed-catalog.py")
seeder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seeder)


class Registries:
    def __init__(self):
        self.jobs = {}
        self.posts = []

    def request(self, host, method, path, body=None, media=None):
        if method == "GET":
            job = self.jobs.get((host, path))
            return (200, job) if job else (404, {})
        if path != "/jobs" or method != "POST":
            raise AssertionError(f"Unexpected request {method} {path}")
        self.posts.append(host)
        job_id = str(len(self.posts))
        submission_id = "submission-" + job_id
        if media.startswith("multipart/form-data"):
            message = BytesParser(policy=default).parsebytes(b"Content-Type: " + media.encode() + b"\r\n\r\n" + body)
            part, = message.iter_parts()
            if part.get_param("name", header="Content-Disposition") != "content":
                raise AssertionError("Wrong upload field")
            kind = "content"
            filename = part.get_filename()
            data = part.get_payload(decode=True)
            identity = {"filename": filename}
            artifact = {"contentMeta": {"sha256": hashlib.sha256(data).hexdigest(), "sizeBytes": len(data), **identity}}
        else:
            artifact = json.loads(body)
            kind, = artifact
            identity = artifact
        allowed = kind == "purl"
        job = {
            "id": job_id, "submissionId": submission_id, "inputKind": kind,
            "status": "terminal", "action": "allow" if allowed else "defer", "visible": allowed,
            "snapshot": {"id": submission_id, "status": "completed" if allowed else "failed", "artifact": artifact},
            **identity,
        }
        self.jobs[(host, "/jobs/" + job_id)] = job
        return 202, {"id": job_id, "status": "pending"}


class SeederTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.samples = Path(temp.name) / "samples"
        self.catalog = Path(temp.name) / "catalog"
        self.samples.mkdir()
        self.manifest = {
            "java": [{"key": "one", "label": "One", "purl": "pkg:maven/org.example/test@1",
                      "action": "allow", "status": "completed"}],
            "node": [{"key": "two", "label": "Two", "file": "a.tgz", "action": "defer", "status": "failed"}],
            "python": [{"key": "three", "label": "Three", "digest": {"algorithm": "sha512", "value": "A7" * 64},
                        "action": "defer", "status": "failed"}],
        }
        (self.samples / "a.tgz").write_bytes(b"\x00\xff\r\nZIP")
        (self.samples / "catalog.json").write_text(json.dumps(self.manifest), encoding="utf-8")
        self.registries = Registries()

    def run_seeder(self, request=None):
        with patch.object(seeder.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            seeder.seed(self.samples, self.catalog, request or self.registries.request)

    def rows(self, name):
        return seeder.load(self.catalog / (name + ".json"), None)["examples"]

    def test_real_inputs_resume_and_stale_receipt(self):
        self.run_seeder()
        for name, kind in [("java", "purl"), ("node", "content"), ("python", "digest")]:
            row, = self.rows(name)
            sample, = self.manifest[name]
            self.assertEqual(set(row), {"key", "label", "jobId", "action", "status", "inputKind"})
            self.assertEqual(row, {"key": sample["key"], "label": sample["label"], "jobId": row["jobId"],
                                   "action": sample["action"], "status": sample["status"], "inputKind": kind})
        java, node, python = [self.rows(name) for name in self.manifest]
        (self.catalog / ".seed" / "java.json").unlink()
        self.run_seeder()
        self.assertEqual(self.registries.posts, ["java:3000", "node:3000", "python:3000"])
        self.assertEqual(self.rows("java"), java)
        del self.registries.jobs["node:3000", "/jobs/" + node[0]["jobId"]]
        self.run_seeder()
        self.assertEqual(self.registries.posts[-1:], ["node:3000"])
        self.assertEqual(len(self.registries.posts), 4)
        self.assertNotEqual(self.rows("node")[0]["jobId"], node[0]["jobId"])
        self.assertEqual(self.rows("python"), python)

    def test_uncertain_post_stays_ambiguous_across_restart(self):
        def lost_response(*args):
            state = seeder.load(self.catalog / ".seed" / "java.json", {})
            self.assertEqual(state["one"]["phase"], "posting")
            self.registries.request(*args)
            raise ConnectionResetError("connection closed after POST")

        with self.assertRaisesRegex(RuntimeError, "uncertain"):
            self.run_seeder(lost_response)
        with self.assertRaisesRegex(RuntimeError, "ambiguous"):
            self.run_seeder()
        self.assertEqual(self.registries.posts, ["java:3000"])
        self.assertEqual(self.rows("java"), [])

    def test_wrong_decision_excluded_then_resume_from_persisted_receipt(self):
        def wrong_decision(host, method, path, *args):
            status, job = self.registries.request(host, method, path, *args)
            if method == "GET" and host == "java:3000":
                self.assertEqual(seeder.load(self.catalog / ".seed" / "java.json", {})["one"]["jobId"], job["id"])
                return status, {**job, "action": "deny"}
            return status, job

        with self.assertRaisesRegex(ValueError, "unexpected state"):
            self.run_seeder(wrong_decision)
        self.assertEqual(self.rows("java"), [])
        self.run_seeder()
        self.assertEqual(len(self.registries.posts), 3)
        self.assertEqual(self.rows("java")[0]["jobId"], "1")

    def test_ship_all_configured_inputs_and_matching_archive_digests(self):
        samples = DEMOS / "samples"
        manifest = seeder.load(samples / "catalog.json", None)
        self.assertEqual(set(manifest), {"java", "node", "python"})
        for name, items in manifest.items():
            self.assertEqual(len(items), 8)
            self.assertEqual(len({item["key"] for item in items}), 8)
            actions = {"allow", "deny", "review"} | (set() if name == "java" else {"defer"})
            self.assertEqual({item["action"] for item in items}, actions)
            prepared = [seeder.artifact(item, samples) for item in items]
            file_info, = [identity for kind, identity, *_ in prepared if kind == "content"]
            digests = [identity for kind, identity, *_ in prepared if kind == "digest"]
            self.assertEqual(len(digests), 0 if name == "java" else 1)
            data = (samples / file_info["filename"]).read_bytes()
            for digest in digests:
                self.assertEqual(digest["value"], hashlib.new(digest["algorithm"], data).hexdigest(), name)

    def test_official_inputs_and_starter_jobs_survive_restart(self):
        self.samples = DEMOS / "samples"
        expected = [
            ("pkg:npm/lodash@4.18.0", "allow", "completed"),
            ("pkg:npm/lodash@4.17.20", "review", "completed"),
            ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "deny", "completed"),
            ({"algorithm": "sha256", "value": hashlib.sha256(b"").hexdigest()}, "defer", "failed"),
        ]
        manifest = seeder.sample_manifest(self.samples, "official")
        for name in ("java", "node", "python"):
            inputs = [(seeder.artifact(sample, self.samples)[1], sample["action"], sample["status"])
                      for sample in manifest[name]]
            wanted = [(identity, "review" if name == "java" and action == "defer" else action, status)
                      for identity, action, status in expected]
            self.assertEqual(inputs, wanted)

        def gateway(host, method, path, *args):
            status, job = self.registries.request(host, method, path, *args)
            if method == "GET" and job.get("purl"):
                action = next(a for purl, a, _ in expected if purl == job["purl"])
                job = {**job, "action": action, "visible": action == "allow"}
            elif method == "GET" and host == "java:3000":
                job = {**job, "action": "review"}
            return status, job

        with patch.dict(seeder.os.environ, SCINTX_REFERENCE_MODE="official"):
            self.run_seeder(gateway)
            self.run_seeder(gateway)
        self.assertEqual(len(self.registries.posts), 12)
        for name in ("java", "node", "python"):
            last = "review" if name == "java" else "defer"
            self.assertEqual([row["action"] for row in self.rows(name)], ["allow", "review", "deny", last])

    def test_official_mode_never_falls_back_to_demo_inputs(self):
        for mode in ("official", "typo"):
            with patch.dict(seeder.os.environ, SCINTX_REFERENCE_MODE=mode), self.assertRaises(ValueError):
                self.run_seeder()
        self.assertEqual(self.registries.posts, [])


if __name__ == "__main__":
    unittest.main()
