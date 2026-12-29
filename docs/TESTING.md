# Test the sample registry

## Check a running demo

[Start the demo in replay mode](../README.md#choose-where-lookups-go) and run `docker compose ps`. The gateway, provider service, registry and sample catalog should all be healthy. Compare the starter scans with the [expected output](EXPECTED-OUTPUT.md).

In [OpenJavaesque](RUNBOOK.md#check-a-package-in-openjavaesque), choose **Run check** for `folio-preview@1.4.0`. Without opening any details, verify the SDK call, two provider findings, the `satisfied` verdict and the registry's shift from Publish to Review for `needs-review`.

Only **Submit for publication** should add a job to **Submissions**. Confirm the release appears under **In review** and stays out of **Published**.

In live mode, check that the footer says **Live lookups** and that a check of `log4j-core@2.14.1` returns real OSV advisory IDs. Don't compare live results with fixed values, because advisories change.

## Run the test suites

Run these commands from the demo repository root. The Docker suites have no network access and leave saved jobs alone. The demo can be stopped.

```sh
docker compose run --build --rm test-java
docker compose run --build --rm test-samples
node --test tests/*.test.mjs
```

| Suite | What it checks |
| --- | --- |
| [Java](../backends/java/m2/RegistryTest.java) | SDK helper values, verdict mapping, annotations, policy rule marks, timeouts, restarts and uploads |
| [Samples](../tests/test_seed_catalog.py) | Catalog seeding in each mode, sample files and hashes |
| [Browser code](../tests/openjavaesque.test.mjs) | Result pages, code examples and live provider messages |

The Java suite reads the SDK's test fixtures and the [expected registry actions](../samples/conformance-actions.json). Use the default source build.

## Check the whole integration

- The [integration suite](../CONTRIBUTING.md#integration-suite) checks the shared Eclipse examples in replay mode first. A [separate Compose project](../tests/compose.sdk.yaml) runs the SDK cases and checks submission and provider request counts, saved evidence and resets.
- The [Eclipse reference checks](../CONTRIBUTING.md#eclipse-reference-checks) exercise the recorded inputs against PostgreSQL and verify that job IDs and results survive a restart.

Compare provider attribution, checks, findings, errors, policy verdict, evidence status and visibility. IDs and timestamps vary between submissions. Compare each saved snapshot with its own gateway record, including partial and failed scans.
