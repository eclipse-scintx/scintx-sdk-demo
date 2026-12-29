# SPDX-License-Identifier: EPL-2.0
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


SAMPLES = Path(__file__).resolve().parents[1] / "samples"
OUTCOMES = json.loads((SAMPLES / "outcomes.json").read_text(encoding="utf-8"))["samples"]


class OutcomeSamplesTests(unittest.TestCase):
    def test_catalog_archives_reproduce_the_uploaded_bytes_and_digests(self):
        script = SAMPLES / "build_catalog.py"
        catalog = json.loads((SAMPLES / "catalog.json").read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "rebuilt"
            subprocess.run(
                [sys.executable, "-I", "-B", str(script), "--output-dir", str(output)],
                check=True,
                stdout=subprocess.PIPE,
            )
            self.assertCountEqual(catalog, ("java", "node", "python"))
            for registry, entries in catalog.items():
                with self.subTest(registry=registry):
                    (name,) = [row["file"] for row in entries if "file" in row]
                    data = (output / name).read_bytes()
                    self.assertEqual(data, (SAMPLES / name).read_bytes())
                    for digest in (row["digest"] for row in entries if "digest" in row):
                        self.assertEqual(hashlib.new(digest["algorithm"], data).hexdigest(), digest["value"])

    def test_manifest_identifies_four_reproducible_packages(self):
        spec = importlib.util.spec_from_file_location("build_outcomes", SAMPLES / "build_outcomes.py")
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        self.assertCountEqual([row["action"] for row in OUTCOMES], ["allow", "review", "deny", "defer"])
        for row in OUTCOMES:
            with self.subTest(action=row["action"]):
                name = "scintx-demo-" + row["action"]
                self.assertEqual(row["purl"], f"pkg:npm/{name}@1.0.0")
                self.assertEqual(row["file"], f"{name}-1.0.0.tgz")
                archive = SAMPLES / row["file"]
                data = archive.read_bytes()
                self.assertEqual(data, generator.build_archive(name))
                for algorithm in ("sha256", "sha384", "sha512"):
                    self.assertEqual(row[algorithm], hashlib.new(algorithm, data).hexdigest())
                with tarfile.open(archive, mode="r:gz") as package:
                    self.assertEqual(package.getnames(), ["package/package.json"])
                    manifest = json.load(package.extractfile("package/package.json"))
                    self.assertEqual((manifest["name"], manifest["version"]), (name, "1.0.0"))
                    self.assertIs(manifest["private"], True)

    def test_each_outcome_has_two_matching_upstream_http_exchanges(self):
        exchanges = json.loads((SAMPLES / "provider-exchanges.json").read_text(encoding="utf-8"))
        for row in OUTCOMES:
            with self.subTest(action=row["action"]):
                purl = row["purl"]
                osv, = [exchange for exchange in exchanges if exchange["provider"] == "osv"
                        and exchange["body"] == {"package": {"purl": purl}}]
                oss, = [exchange for exchange in exchanges if exchange["provider"] == "ossindex"
                        and exchange["body"] == {"coordinates": [purl]}]
                self.assertEqual((osv["method"], osv["path"], osv["status"]), ("POST", "/v1/query", 200))
                self.assertEqual((oss["method"], oss["path"]), ("POST", "/api/v3/component-report"))
                severities = [v["database_specific"]["severity"] for v in osv["response"].get("vulns", [])]
                self.assertEqual(severities, ["CRITICAL"] if row["action"] == "deny" else [])
                if row["action"] == "defer":
                    self.assertEqual(oss["status"], 401)
                else:
                    self.assertEqual(oss["status"], 200)
                    component, = oss["response"]
                    self.assertEqual(component["coordinates"], purl)
                    scores = [v["cvssScore"] for v in component["vulnerabilities"]]
                    self.assertEqual(scores, [7.5] if row["action"] == "review" else [])


if __name__ == "__main__":
    unittest.main()
