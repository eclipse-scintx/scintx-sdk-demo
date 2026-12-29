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
                      "action": "allow", "status": "completed"},
                     {"key": "two", "label": "Two", "file": "a.tgz", "action": "defer", "status": "failed"},
                     {"key": "three", "label": "Three", "digest": {"algorithm": "sha512", "value": "A7" * 64},
                      "action": "defer", "status": "failed"}],
        }
        (self.samples / "a.tgz").write_bytes(b"\x00\xff\r\nZIP")
        (self.samples / "catalog.json").write_text(json.dumps(self.manifest), encoding="utf-8")
        self.registries = Registries()

    def run_seeder(self, request=None):
        with patch.object(seeder.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            seeder.seed(self.samples, self.catalog, request or self.registries.request)

    def rows(self, name="java"):
        return seeder.load(self.catalog / (name + ".json"), None)["examples"]

    def test_real_inputs_resume_and_stale_receipt(self):
        self.run_seeder()
        for sample, row, kind in zip(self.manifest["java"], self.rows(), ("purl", "content", "digest"), strict=True):
            self.assertEqual(row, {"key": sample["key"], "label": sample["label"], "jobId": row["jobId"],
                                   "action": sample["action"], "status": sample["status"], "inputKind": kind})
        before = self.rows()
        (self.catalog / ".seed" / "java.json").unlink()
        self.run_seeder()
        self.assertEqual(self.registries.posts, ["java:3000"] * 3)
        self.assertEqual(self.rows(), before)
        del self.registries.jobs["java:3000", "/jobs/" + before[1]["jobId"]]
        self.run_seeder()
        self.assertEqual(len(self.registries.posts), 4)
        after = self.rows()
        self.assertNotEqual(after[1]["jobId"], before[1]["jobId"])
        self.assertEqual([after[0], after[2]], [before[0], before[2]])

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
                saved = seeder.load(self.catalog / ".seed" / "java.json", {})
                self.assertIn(job["id"], [row.get("jobId") for row in saved.values()])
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
        self.assertEqual(set(manifest), {"java"})
        items = manifest["java"]
        self.assertEqual(len({item["key"] for item in items}), 8)
        self.assertEqual({item["action"] for item in items}, {"allow", "deny", "review"})
        kinds = [seeder.artifact(item, samples)[0] for item in items]
        self.assertEqual(kinds, ["purl"] * 7 + ["content"])

    def test_live_samples_accept_whatever_the_providers_report(self):
        self.samples = DEMOS / "samples"
        samples = seeder.sample_manifest(self.samples, "live")["java"]
        # Advisories change, so the manifest must not promise a result.
        self.assertFalse([row["key"] for row in samples if "action" in row or "status" in row])
        actions = ["review", "allow", "deny"]

        def gateway(host, method, path, *args):
            status, job = self.registries.request(host, method, path, *args)
            if method == "GET" and job.get("purl"):
                action = actions[int(job["id"]) % 3]
                job = {**job, "action": action, "visible": action == "allow"}
            return status, job

        with patch.dict(seeder.os.environ, SCINTX_REFERENCE_MODE="live"):
            self.run_seeder(gateway)
            self.assertEqual([row["key"] for row in self.rows()], [row["key"] for row in samples])
            self.assertEqual({row["action"] for row in self.rows()[:-1]}, set(actions))

    def test_live_samples_still_need_a_finished_and_consistent_job(self):
        self.samples = DEMOS / "samples"

        def broken(change):
            def gateway(host, method, path, *args):
                status, job = self.registries.request(host, method, path, *args)
                return status, {**job, **change} if method == "GET" else job
            return gateway

        with patch.dict(seeder.os.environ, SCINTX_REFERENCE_MODE="live"):
            for change in ({"status": "error"}, {"action": None}, {"visible": False}):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "unexpected state"):
                    self.run_seeder(broken(change))
        self.assertEqual(self.rows(), [])

    def test_replay_samples_must_state_their_result(self):
        del self.manifest["java"][0]["action"]
        (self.samples / "catalog.json").write_text(json.dumps(self.manifest), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "invalid expected outcome"):
            self.run_seeder()
        self.assertEqual(self.registries.posts, [])

    def test_official_inputs_and_starter_jobs_survive_restart(self):
        self.samples = DEMOS / "samples"
        expected = [
            ("pkg:npm/lodash@4.18.0", "allow", "completed"),
            ("pkg:npm/lodash@4.17.20", "review", "completed"),
            ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "deny", "completed"),
            ({"algorithm": "sha256", "value": hashlib.sha256(b"").hexdigest()}, "defer", "failed"),
        ]
        manifest = seeder.sample_manifest(self.samples, "official")
        inputs = [(seeder.artifact(sample, self.samples)[1], sample["action"], sample["status"])
                  for sample in manifest["java"]]
        self.assertEqual(inputs, [(identity, "review" if action == "defer" else action, status)
                                  for identity, action, status in expected])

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
        self.assertEqual(len(self.registries.posts), 4)
        self.assertEqual([row["action"] for row in self.rows()], ["allow", "review", "deny", "review"])

    def test_official_mode_never_falls_back_to_demo_inputs(self):
        for mode in ("live", "official", "typo"):
            with patch.dict(seeder.os.environ, SCINTX_REFERENCE_MODE=mode), self.assertRaises(ValueError):
                self.run_seeder()
        self.assertEqual(self.registries.posts, [])


if __name__ == "__main__":
    unittest.main()
