# Run the registry with the Eclipse M2 reference environment

Use this setup to test the registry with Eclipse's own gateway, PostgreSQL, policies and recorded provider service. It uses separate ports and volumes from the [main demo](M2-REFERENCE.md#start-the-apps). It always replays recorded responses, so it needs no provider credentials.

## Start from a clean shell

1. Extract the [Eclipse M2 source](https://github.com/eclipse-scintx/scintx/tree/e3398d1c2e1c63c383c04cc4ae1d3cf8ebcf0a3c) into its own directory. Use this exact revision to reproduce the results below.
2. Set `SCINTX_CORE_DIR` to the absolute path containing Eclipse's `compose.yaml`. Use `export SCINTX_CORE_DIR=/work/scintx` in a POSIX shell or `$env:SCINTX_CORE_DIR='C:/work/scintx'` in PowerShell. Leave other overrides unset. Shell variables take precedence over `official.env`.
3. Start Docker and run the following Docker Compose command from the demo repository root. The first build needs internet access for the [SDK source](M2-REFERENCE.md#matching-source-revisions), images and dependencies.

```sh
docker compose --env-file official.env -f compose.official.yaml up --build -d --wait
```

Check [gateway readiness on localhost:19090](http://localhost:19090/readyz). Open [OpenJavaesque on localhost:19091](http://localhost:19091/). Keep the services on loopback because the registry has no login.

## Follow a decision

The registry starts with four scans. Select `lodash@4.17.20` and choose **Run check**. The gateway reports `satisfied`. OpenJavaesque would choose Review because of `needs-review`. Choose **Submit for publication** to save a new job.

| Input | Gateway verdict and evidence | Registry action |
| --- | --- | --- |
| `pkg:npm/lodash@4.18.0` | `satisfied`. No recording matches, so both providers return empty results. | Publish |
| `pkg:npm/lodash@4.17.20` | `satisfied`. A high-severity finding triggers the `needs-review` annotation. | Hold for review |
| `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` | `violated`. A critical finding blocks publication. | Deny |
| [SHA-256 of empty input](../samples/official.json) under **Digest** | `undetermined`. Neither provider supports digest submissions. | Hold for review |

You can submit the same inputs in [replay mode](M2-REFERENCE.md#live-and-replay-modes). The Eclipse setup accepts only the three package URLs above. Other package URLs return HTTP 422 before the registry creates a job.

## Preserve and recheck jobs

Use the same shell and directory. These commands keep the submission IDs, policy reports and registry history in named volumes.

```sh
docker compose --env-file official.env -f compose.official.yaml stop
docker compose --env-file official.env -f compose.official.yaml up -d --wait
```

Use [the integration checks](../CONTRIBUTING.md#eclipse-reference-checks) to compare each saved job with the gateway before and after the restart. See [production considerations](M2-REFERENCE.md#before-a-production-rollout) before adapting the samples.
