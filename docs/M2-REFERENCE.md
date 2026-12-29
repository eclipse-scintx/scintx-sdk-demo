# Registry and gateway reference

## Start the apps

Use Docker or [Podman](../README.md#start-the-demo). Run this command from the demo repository root. With Podman, type `podman compose` instead.

```sh
docker compose up --build -d --wait
```

The first build downloads the [pinned sources](#matching-source-revisions), images and dependencies. Check progress with `docker compose ps`. Once every service is healthy, open the registry on the same machine.

| Service | Default address | Purpose |
| --- | --- | --- |
| OpenJavaesque | [localhost:8081](http://localhost:8081/) | Java SDK assessments and a publication worker |
| Gateway | [localhost:8080/readyz](http://localhost:8080/readyz) | Readiness check |

Keep the demo on localhost. Anyone with access can submit packages without signing in. [Check a package in OpenJavaesque](RUNBOOK.md#check-a-package-in-openjavaesque) or [submit a job with curl](#registry-http-api).

Run `docker compose down` to stop the demo and keep its saved jobs.

### Live and replay modes

`SCINTX_PROVIDERS` selects one of two Compose files. Any other value stops Compose with a missing file error.

| Value | Compose file | Where the gateway looks up packages |
| --- | --- | --- |
| `live` (default) | [compose.live.yaml](../compose.live.yaml) | The public OSV API, plus OSS Index if you set a token |
| `replay` | [compose.replay.yaml](../compose.replay.yaml) | The local [replay service](../scripts/serve-fixtures.py) |

The modes use separate projects, `openjavaesque-live` and `openjavaesque-replay`, with their own volumes. Use the same value for every Compose command. The [starter samples](../samples/README.md) differ too. Live samples are real packages and accept whatever the providers report. Replay samples must match their [expected output](EXPECTED-OUTPUT.md).

### Settings

The defaults work without an environment file. To change them, copy [.env.example](../.env.example) to `.env`, edit the values and rerun the startup command.

| Variable | Purpose |
| --- | --- |
| `SCINTX_PROVIDERS` | Choose `live` or `replay` [provider lookups](#live-and-replay-modes). |
| `SCINTX_OSSINDEX_TOKEN`, `SCINTX_OSSINDEX_USERNAME` | Credentials for OSS Index in live mode. The gateway skips OSS Index without a token. |
| `JAVA_PORT`, `GATEWAY_PORT` | Change the localhost ports. |
| `SCINTX_SEED_SAMPLES` | Set to `0` before the first run for empty catalogs. Existing volumes retain saved jobs. |
| `SCINTX_TOKEN` | Optional test token for gateway calls. Use only disposable credentials on the demo's HTTP network. |

## Registry HTTP API

The browser sends requests to the registry. Gateway credentials stay on the server.

```sh
registry=http://localhost:8081
curl -sS -H 'Content-Type: application/json' \
  -d '{"purl":"pkg:maven/com.google.code.gson/gson@2.8.5"}' "$registry/jobs"
curl -sS -H 'Content-Type: application/json' \
  -d '{"digest":{"algorithm":"sha256","value":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}}' "$registry/jobs"
curl -sS -F 'content=@samples/scintx-demo-review-1.0.0.tgz' "$registry/jobs"
```

The form accepts SHA-256, SHA-384 and SHA-512 with or without the algorithm prefix. Upload one nonempty file up to 64 MiB. The gateway records the supplied digest or the uploaded file's SHA-256 and size.

| Route | Result |
| --- | --- |
| `POST /jobs` | Create a private job. Check for a gateway receipt before assuming the scan started. |
| `GET /jobs/{id}` | Read the job, activity, snapshot, evidence, policy report and publication action when available. Use the registry's `id` here. |
| `GET /api/scans` | List public, private and pending scans for the operator. |
| `GET /api/examples` | Look up starter job IDs. |
| `GET /packages` | List published releases. |
| `GET /api/registry` | Read the language, name and monitoring mode. |
| `GET /api/registry-source` | Read the source behind the code excerpts. See also `/api/gateway-source`, `/api/decision-source` and `/api/policy-source`. |
| `POST /api/reset-submissions` | Send `{"confirm":true}` to clear manual jobs. Starter jobs and gateway records remain. |

These routes support the Java SDK demo.

| Route | Result |
| --- | --- |
| `GET /api/gateway` | Check gateway health and readiness through the Java client. |
| `POST /api/check` | [Evaluate a package URL or digest](../backends/java/m2/README.md#check-a-package-in-one-call) or resume by gateway submission ID. The registry previews the decision without saving a job. |
| `GET /api/policy` | Read the mounted policy file and its rule descriptions. |

## Gateway operations

The registry calls the gateway through its [SDK](RUNBOOK.md#java-sdk-calls). The registry job's `submissionId` identifies the corresponding gateway submission.

| Gateway route | Purpose |
| --- | --- |
| `GET /healthz` and `GET /readyz` | Check process health and readiness. |
| `POST /v1/submissions` | Submit a package URL or digest as JSON, or a file as multipart data. HTTP 202 includes a receipt. |
| `GET /v1/submissions/{id}` | Read the state, submitted artifact, timestamps and available evidence. |
| `GET /v1/submissions/{id}/policy-report` | Retrieve the policy verdict, evidence status, violations, annotations and unresolved rules. |
| `GET /v1/submissions/{id}/aggregate-report` | Retrieve provider results. The [integration test](../tests/m2_reference.py) compares these with the registry's saved evidence. |

The registry saves the ID from the receipt before polling. A `Location` header cannot replace a missing receipt. If acceptance is uncertain and the ID is unknown, the job stays private. Repeating the upload could start a second scan.

- `accepted` and `running` indicate work in progress. A pending report can return HTTP 409. The worker can retry the read.
- Timeouts and cancellation can end a wait while the gateway continues. Resume with the saved ID. Several reads may observe completion, so the registry records the result only while the job is pending.
- `completed`, `partial` and `failed` end the scan. A completed scan can still contain a blocking finding. Check provider status even if the findings list is empty.
- A malformed PURL can return HTTP 422 before the gateway assigns an ID. A valid file or digest can receive an ID and later fail with `unsupported_artifact`. Both adapters require a PURL and report `unsupported_artifact_input` for those inputs.

## Gateway policy report

The demo uses one policy, [`package-publication`](../policies/package-publication.yaml). The gateway reads the file for evaluation and OpenJavaesque reads it for display. Change the `version` with each edit and run `docker compose restart gateway java`. Saved jobs keep their original reports. OpenJavaesque cannot detect edits made without a version change.

| Rule | Type | Matches when | Replay example |
| --- | --- | --- | --- |
| `known-malware` | Violation | The malware check has any finding | `brass-indent@1.2.0` |
| `critical-vulnerability` | Violation | A vulnerability is critical and has no accepted exception | `atlas-export@3.2.0` |
| `needs-review` | Annotation | A vulnerability is high severity | `folio-preview@1.4.0` |
| `accepted-risk` | Annotation | The accepted finding appears in the exact release it was accepted for | `atlas-export@3.1.0` |
| `provider-run-incomplete` | Annotation | OSV or OSS Index did not finish its checks | `glyph-bridge@0.6.3` |
| `vulnerabilities-not-covered` | Annotation | No provider completed a vulnerability check | Any file or digest |

A matching violation makes the verdict `violated`. If none match but one cannot be evaluated, the verdict is `undetermined`. Otherwise it is `satisfied`. Annotations never change the verdict. The [Eclipse M2 setup](OFFICIAL.md) uses the gateway's `baseline-security` policy, where an incomplete provider run is a violation.

Conflicting reports produce an error and keep the release private. A `satisfied` report that also lists a violation or an unresolved rule, or whose evaluation failed, contradicts itself, so it goes to review. OpenJavaesque [maps the verdict](../backends/java/m2/README.md#from-verdict-to-decision) to Publish, Review or Deny. It also reviews a `satisfied` package when the evidence is incomplete or the report includes `needs-review` or `provider-run-incomplete`.

Replay mode and the Eclipse setup use the [same Eclipse examples](OFFICIAL.md#follow-a-decision). The [replay service](../scripts/serve-fixtures.py) also supports [additional sample inputs](../samples/README.md).

## Before a production rollout

OpenJavaesque is a sample. It shows how to call SCINTX and act on its verdict, and it leaves out the following work.

| Area | In the demo | Before production |
| --- | --- | --- |
| Access | Anyone who can reach a registry can submit, read every job and reset manual submissions. | Add sign-in and roles for publishers, reviewers and operators. A gateway token protects gateway calls only. Use HTTPS for them. |
| Storage and workers | One process keeps jobs on a local volume and runs one worker. | Use durable shared storage with backups. Let several workers claim jobs safely, and test restarts and storage failures. |
| Lost receipts | The job stays private and nobody is notified. | Alert an operator and decide who may submit again, because the gateway may already have accepted the package. |
| Providers | OSV runs without an account. OSS Index credentials come from `.env`. A package that OSV doesn't know looks the same as a clean one. | Supply credentials through a secret store. Confirm that each package exists. Plan for quotas, rate limits and outages, and check coverage for each ecosystem. |
| Files and digests | Neither provider can check them, so they never become public. | Add a provider that can assess file contents, or require a package URL and verify that it matches the uploaded file. |
| Review and appeal | Review keeps a package private. No one can approve it or appeal a denial. | Add a review queue, record who decided and why, and give publishers a way to appeal. |
| New findings | A package is checked once, before publication. | Check published packages again on a schedule and when advisories change. Decide when to warn, quarantine or remove. |
| Policy changes | The gateway reads the policy at startup. Saved jobs keep their original report. | Review policy edits like code and change the version each time. Decide whether existing packages need another check. |
| Accepted risks | An exception is a line in the policy file and never expires. | Record an owner, a reason and an expiry date for each exception. |
| Audit | A job records its report, decision and time. A reset deletes manual jobs. | Keep an append-only history of verdicts, decisions, overrides and policy versions. |

Apply the same visibility rules to uploads, metadata, downloads and administrator actions in your registry.

## Matching source revisions

The [Compose file](../compose.m2.yaml) pins the gateway. The [Dockerfile](../Dockerfile) pins the other sources. Only replay mode uses the reference recordings and the Python SDK, which supplies test fixtures.

| Project | Branch | Commit |
| --- | --- | --- |
| `scintx` gateway | `milestone-2` | [`85295b530595ea0a29cadc881dedf07c87cadb13`](https://github.com/eclipse-scintx/scintx/tree/85295b530595ea0a29cadc881dedf07c87cadb13) |
| `scintx` reference recordings | `milestone-2` | [`e3398d1c2e1c63c383c04cc4ae1d3cf8ebcf0a3c`](https://github.com/eclipse-scintx/scintx/tree/e3398d1c2e1c63c383c04cc4ae1d3cf8ebcf0a3c) |
| `scintx-sdk-java` | `main` | [`25bc31d98a389127d2558e27cd1ae684167f1f24`](https://github.com/eclipse-scintx/scintx-sdk-java/tree/25bc31d98a389127d2558e27cd1ae684167f1f24) |
| `scintx-sdk-python` | `main` | [`a71ecdcec1eb59a183b2b15d8abaae038af14206`](https://github.com/eclipse-scintx/scintx-sdk-python/tree/a71ecdcec1eb59a183b2b15d8abaae038af14206) |

The `0.0.1` Java SDK and the default gateway share the same `scintx.openapi.json` SHA-256 of `7148dc526480f114d10d01e1edd6a6c540beff80b2796f1135f50abb9010219a`.

### Use local sources for development

`SCINTX_GATEWAY_DIR` works with the usual commands. For the Java SDK, add [compose.sources.yaml](../compose.sources.yaml), which needs Docker with BuildKit. Rebuild after editing files.

```sh
docker compose -f compose.yaml -f compose.sources.yaml up --build -d --wait
```

Restarting a container keeps the installed SDK.

| Variable | Local directory |
| --- | --- |
| `SCINTX_GATEWAY_DIR` | Gateway checkout for the default demo |
| `SCINTX_CORE_DIR` | Eclipse M2 checkout for the [Eclipse stack](OFFICIAL.md) |
| `SCINTX_JAVA_SDK_DIR` | Java SDK checkout |
| `SCINTX_FIXTURES_DIR` | Python SDK `tests` directory for the [integration suite](../CONTRIBUTING.md#integration-suite) |

To run a prebuilt package, set `SDK_INPUT=package` and point `SCINTX_JAVA_SDK_DIR` at a folder containing one `*-all.jar`. Use source checkouts for the [test images](TESTING.md).
