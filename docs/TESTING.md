# Test the sample registries

## Check a running demo

After [starting the default demo](M2-REFERENCE.md#start-the-apps), run `docker compose ps`. The gateway, provider service, three registries and sample catalog should all be healthy. Compare the starter scans with the [expected output](EXPECTED-OUTPUT.md).

In [OpenJavaesque](RUNBOOK.md#check-a-package-in-openjavaesque), choose **Run check** for `folio-preview@1.4.0`. Without opening any details, verify the SDK call, two provider findings, the `satisfied` verdict and the registry's shift from Publish to Review for `needs-review`.

Only **Submit for publication** should add a job to **Submissions**. Confirm the release appears under **In review** and stays out of **Published**. Then [compare one release across all three apps](RUNBOOK.md#compare-one-release-across-all-three-apps).

## Test a registry

Run any of these Docker Compose commands from the demo repository root. Each builds a test image, runs the suite and removes the test container. The suites use local test servers and leave saved jobs alone. The demo can be stopped.

```sh
docker compose run --build --rm test-java
docker compose run --build --rm test-node
docker compose run --build --rm test-python
```

| Suite | What it checks |
| --- | --- |
| [Java](../backends/java/m2/RegistryTest.java) | SDK helper values, verdict mapping, annotations, policy rule marks, timeouts, restarts and uploads |
| [Node](../backends/typescript/m2/server.test.mjs) | npm metadata, tarball access, polling and fragmented uploads |
| [Python](../backends/python/m2/test_registry.py) | Upload records, SDK callbacks, sample files and catalog seeding |

Use the default source build. The suites read each SDK's test fixtures and share the same [expected registry actions](../samples/conformance-actions.json). The SDK's synthetic malware case for `lodash@4.17.20` belongs to the isolated tests. Both interactive setups use the [Eclipse recording](OFFICIAL.md#follow-a-decision) for that package.

## Check all three integrations

- The [default integration suite](../CONTRIBUTING.md#integration-suite) checks the shared Eclipse examples first. A [separate Compose project](../tests/compose.sdk.yaml) runs the SDK cases and checks submission and provider request counts, saved evidence, restart recovery, downloads and resets.
- The [Eclipse reference checks](../CONTRIBUTING.md#eclipse-reference-checks) exercise the recorded inputs against PostgreSQL and verify that job IDs and results survive a restart.

Compare provider attribution, checks, findings, errors, policy verdict, evidence status and visibility. IDs and timestamps vary between submissions. Compare each saved snapshot with its own gateway record, including partial and failed scans.
