# SPDX-License-Identifier: EPL-2.0
"""Offline controls for rejected inputs and the public registry listing."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("official_reference", Path(__file__).with_name("official_reference.py"))
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)


class OfficialReferenceTests(unittest.TestCase):
    def test_rejection_must_not_allocate_any_job(self):
        for leaked in (None, {"jobId": "orphan", "purl": None}, {"jobId": "renamed", "purl": "other"}):
            scans = [{"jobId": "existing"}]

            def request(port, path, method="GET", body=None, *, status=200):
                if method == "GET":
                    return {"scans": list(scans)}
                self.assertEqual((method, path, status), ("POST", "/jobs", 422))
                if leaked and body["purl"] == reference.UNLISTED[-1]:
                    scans.append(leaked)
                return reference.GUARD_ERROR

            with self.subTest(leaked=leaked), patch.object(reference, "request", request):
                if leaked:
                    with self.assertRaisesRegex(AssertionError, "rejected input"):
                        reference.check_guard(1, None)
                else:
                    self.assertEqual(reference.check_guard(1, None)["httpStatus"], 422)

    def test_listing_accepts_prior_publications_and_rejects_extra_entries(self):
        def job(key, action):
            return {"jobId": key, "submissionId": "sid-" + key, "status": "terminal",
                    "purl": reference.INPUTS.get(action, {}).get("purl"), "action": action,
                    "visible": action == "allow"}

        starters = [{**job("starter-" + case, case), "action": reference.registry_action("java", case)}
                    for case in reference.INPUTS]
        prior = [job("previous", "allow"), job("private", "deny")]
        allowed = [prior[0], starters[0], job("allow", "allow")]
        listing = {"packages": allowed}
        responses = {"/api/registry": {"monitor": reference.MONITORS["java"]},
                     "/api/examples": {"examples": starters}, "/api/scans": {"scans": starters + prior},
                     "/packages": listing}
        with (patch.object(reference, "request", lambda port, path: responses[path]),
              patch.object(reference, "check_guard", return_value={}),
              patch.object(reference, "submit", lambda port, case: job(case, case)),
              patch.object(reference, "check_job", lambda service, port, gateway, case, ref: job(ref["jobId"], case))):
            reference.check_registry("java", 1, 2, None)
            for extra in (job("unknown", "allow"), prior[1]):
                with self.subTest(extra=extra), self.assertRaisesRegex(AssertionError, "public"):
                    listing["packages"] = allowed + [extra]
                    reference.check_registry("java", 1, 2, None)


if __name__ == "__main__":
    unittest.main()
