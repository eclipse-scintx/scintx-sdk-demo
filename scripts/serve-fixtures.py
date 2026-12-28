# SPDX-License-Identifier: EPL-2.0
"""Replay the Eclipse M2 examples and the registries' extra sample packages."""
import argparse
import json
import runpy
from http.server import ThreadingHTTPServer
from pathlib import Path


def reference_exchanges(directory):
    """Read the same provider payloads as Eclipse's test/e2e/fixtures.go."""
    def pair(component, osv):
        purl = component["coordinates"]
        return [
            dict(provider="osv", method="POST", path="/v1/query", query="",
                 body={"package": {"purl": purl}}, status=200, response=osv),
            dict(provider="ossindex", method="POST", path="/api/v3/component-report", query="",
                 body={"coordinates": [purl]}, status=200, response=[component]),
        ]

    for name in ("npm_lodash_4.17.20", "maven_log4j_core_2.14.1"):
        component = json.loads((directory / f"ossindex_{name}.json").read_bytes())
        osv = json.loads((directory / f"osv_{name}.json").read_bytes())
        yield from pair(component, osv)

    # Only the explicit no-match control gets empty reports. Unknowns still fail.
    yield from pair({"coordinates": "pkg:npm/lodash@4.18.0", "vulnerabilities": []}, {"vulns": []})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sdk-conformance", action="store_true")
    args = parser.parse_args()
    sdk = runpy.run_path("/reference/tests/reference/provider_fixtures.py")
    exchanges = sdk["exchanges"]
    if not args.sdk_conformance:
        # Import only the extra SDK examples documented in samples/README.md.
        # The isolated SDK tests use a synthetic, paginated malware case for lodash.
        extra = {
            "pkg:npm/left-pad@1.3.0", "pkg:pypi/ruamel-yaml@0.16.0",
            "pkg:pypi/ruamel.yaml@0.16.0", "pkg:npm/oss-http401@1.0.0",
            "pkg:npm/osv-http500-oss-http500@1.0.0",
        }
        exchanges[:] = [
            row for row in exchanges if row["body"] and (
                row["body"].get("package", {}).get("purl") in extra
                or any(purl in extra for purl in row["body"].get("coordinates", []))
            )
        ]
        exchanges.extend(reference_exchanges(Path("/m2")))
    exchanges.extend(json.loads(Path("/app/exchanges.json").read_bytes()))
    keys = {json.dumps([row[k] for k in ("method", "path", "query", "body")], sort_keys=True)
            for row in exchanges}
    if len(keys) != len(exchanges):
        raise ValueError("Duplicate provider fixture request")
    ThreadingHTTPServer(("0.0.0.0", 8081), sdk["Provider"]).serve_forever()


if __name__ == "__main__":
    main()
