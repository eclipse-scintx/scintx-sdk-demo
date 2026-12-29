# OpenJavaesque and the SCINTX Java SDK

OpenJavaesque is a sample registry that checks each package with SCINTX before publishing it. SCINTX returns a **policy verdict**. The registry then makes its own **decision**.

[Start the demo with Docker Compose](../../../docs/M2-REFERENCE.md#start-the-apps) and open [localhost:8081](http://localhost:8081/). [Run a check](../../../docs/RUNBOOK.md#check-a-package-in-openjavaesque) to see the SDK call and helper results. Select **See Java SDK code** in the first step for code from these files.

| Part | Source | What it does |
| --- | --- | --- |
| SDK calls | [`GatewayReview`](GatewayReview.java) | Submits artifacts, reads results and fetches the policy report. |
| Decision | [`DecisionMapping`](DecisionMapping.java) | Turns the verdict into Publish, Review or Deny. |
| Policy page | [`PolicyFile`](PolicyFile.java) | Marks which policy rules matched. It never evaluates the policy. |
| Registry | [`Registry`](Registry.java) | Saves jobs, runs the worker, accepts uploads and serves HTTP. |
| Activity | [`GatewayTrace`](GatewayTrace.java) | Observes the Java SDK’s HTTP calls for a quick check. |

Choose a **Submission method** below the package before running a check. Start with **Synchronous assessment**. Try **Completion callback** to see the finish time, or **Async with a Java executor** to run the blocking call on a worker thread. **Wait for the scan** and **SDK polling** retrieve the policy separately. **Registry polling** saves a publication request. **Single status check** and **Resume by ID** reuse a saved sample’s submission without another upload.

On the result page, **Submission method** lets you compare code without issuing requests. The option marked **used here** identifies the path that actually ran.

Open **Activity** for the observed order of calls. Quick checks record request types, start times and HTTP statuses through an injected Java HTTP client. The trace omits headers, request bodies and response bodies. The separate aggregate read supplies provider details for the UI. Saved submissions show the registry’s durable milestones and poll counts.

## From verdict to decision

The gateway evaluates OSV and OSS Index results against its [policy](../../../policies/package-publication.yaml). OpenJavaesque starts with a rule for each verdict.

| Gateway verdict | Meaning | Decision by verdict alone |
| --- | --- | --- |
| `satisfied` | The gateway evaluated every violation rule and none matched. | Publish (`allow`) |
| `violated` | At least one violation rule matched. | Deny (`deny`) |
| `undetermined` | No violation matched and at least one could not be evaluated. | Review (`review`) |

The registry also sends to review any verdict it doesn't recognize, and any `satisfied` report that contradicts itself by listing a violation or an unresolved rule or by recording a failed evaluation. It also reviews a `satisfied` package if the `evidenceStatus` is not `complete`, because a provider that did not finish may know about a problem.

### Optional annotation rules

Annotations are notes in the policy report. They never change the verdict, and a registry can ignore them. OpenJavaesque chooses to review a `satisfied` package if it has a `needs-review` or `provider-run-incomplete` annotation. Others, such as `accepted-risk`, don't affect the decision.

The [Eclipse setup](../../../docs/OFFICIAL.md) uses the gateway's `baseline-security` policy, which reports an incomplete provider run as a violation. If that is the only violation, OpenJavaesque reviews the package instead of denying it.

### What each job records

- The gateway supplies `gatewayPolicyVerdict`, `gatewayEvidenceStatus`, `policyReport` and `snapshot`.
- The registry records its `action` and `decision`. The decision includes the action by verdict alone (`byVerdict`), the final `action`, the `basis`, the deciding `rule`, a `reason` and the time.
- The registry uses the report to mark each entry in `policyRules` as `matched`, `not_matched`, `not_evaluated` or `not_reported`. The gateway doesn't say when an annotation could not be evaluated, so an annotation is only ever `matched` or `not_reported`. If the report came from a different policy or version, `available` is `false`.

## Read typed results

[`GatewayReview.summary`](GatewayReview.java) builds the `summary` for both checks and publication jobs. It reads the SDK’s `Submission` and `PolicyReport` without another request. Try `folio-preview@1.4.0` to see these values.

| Java expression | Result | What it tells you |
| --- | --- | --- |
| `scan.findings().size()` | `2` | The SDK gathers findings from evaluated checks across both providers. Use `scan.checks()` for individual checks and errors. |
| `scan.highestSeverity()` | `Optional[HIGH]` | The highest recognized severity. An empty optional means no recognized severity was available. |
| `scan.hasFindingAtLeast(Severity.HIGH)` | `true` | At least one finding meets the chosen threshold. This alone says nothing about the policy verdict. |
| `scan.hasCompleteCoverage()` | `true` | All reported work has complete coverage. |
| `report.policyVerdict()` | `SATISFIED` | The typed enum corresponds to `satisfied` in the gateway report. |
| `report.evidenceStatus()` | `COMPLETE` | The gateway evaluated complete evidence. |
| `report.violations().size()` | `0` | No violation matched. |
| `report.annotations().size()` | `1` | The report includes the `needs-review` note. |
| `report.unresolvedRules().size()` | `0` | The gateway could evaluate both violation rules. |

## How a package moves through the registry

1. `gateway.submit(artifact)` calls `client.submissions().create(artifact)` once. The registry saves the ID from `acceptedSnapshot()` with a private job.
2. A worker calls `gateway.read(id)` while the scan is `accepted` or `running`. The SDK binds a handle to the ID with `client.submissions().get(id)`. Calling `fetch()` on that handle reads the latest snapshot.
3. Once the scan finishes, the same call fetches the policy report. If it conflicts with the snapshot, the job stays private with status `error`.
4. `DecisionMapping.decide(report)` returns the decision. The registry checks that SCINTX scanned the same artifact before publishing it.

Pending jobs resume by ID after a restart. If the registry loses a receipt, it keeps the job private and doesn't submit again, because the gateway may already have accepted it.

## Check a package in one call

Given a configured `ScintxClient` named `client`, the Java SDK can submit an artifact, wait for completion and read the policy report in one call. In [replay mode](../../../docs/M2-REFERENCE.md#live-and-replay-modes), `assessment.verdict()` returns `SATISFIED` and `assessment.policyReport().annotations()` includes `needs-review`.

```java
var artifact = new org.eclipse.scintx.sdk.Artifact.PurlArtifact(
    "pkg:maven/org.example.inkwell/folio-preview@1.4.0");
var assessment = client.assessments().evaluate(artifact);
var scan = assessment.submission();
var report = assessment.policyReport();
```

For `POST /api/check`, send a PURL or digest and a `strategy` of `evaluate_sync`, `evaluate`, `background`, `run_scan` or `handle_wait`. Omitting the strategy preserves the callback path (`evaluate`). With a saved `submissionId`, choose `poll_once` or `resume` (default). A completed check reads the aggregate report for provider selection. The registry previews the decision without saving a job or public listing.

```sh
curl -sS -H 'Content-Type: application/json' -d '{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}' http://localhost:8081/api/check
```

The synchronous assessment uses the SDK defaults (30 seconds). The other wait strategies use 10 seconds unless the caller sets `deadlineMs` between 1 and 30,000. Individual HTTP requests have their own timeout. Calls to fetch reports after a separate wait have their own request budgets too.

After a `PollTimeoutException` or `RequestTimeoutException` with a known ID, the registry returns HTTP 202 with `timeout` set to `poll` or `request` and the original `submissionId`. Send `{"submissionId":"..."}` to resume without a second submission. Set `strategy` to `poll_once` to check once. HTTP 202 with `pending: true` means that read returned a nonterminal scan.

Timeouts without an ID return HTTP 504. A lost receipt can mean the gateway accepted the request. The registry returns HTTP 502 with `kind: "ambiguous"` and skips the retry.

`GET /api/policy` returns the policy file and its rules. `GET /api/gateway` reports the gateway's health and readiness.

[Expected output](../../../docs/EXPECTED-OUTPUT.md) lists the result for every starter sample, with one saved job in full.

## Submit a file

Start the demo with Docker Compose. From the demo repository root, send the sample JAR to the Java registry on `localhost:8081`.

```sh
curl -sS -F 'content=@samples/openjavaesque-demo-0.0.1.jar;type=application/java-archive' http://localhost:8081/jobs
```

Use the returned `id` with `GET /jobs/{id}`. The job has `inputKind: "content"`, the original filename and a null `purl`. Check `snapshot.artifact.contentMeta` for the digest and size. Both providers require a package URL, so the verdict is `undetermined` and the registry holds the upload for review.

The registry stages one file, streams it through the SDK and removes the temporary bytes. It also clears interrupted uploads at startup. The limits are 64 MiB for the file, 64 KiB for multipart overhead and 16 KiB for part headers. Empty or malformed forms return HTTP 400, oversized requests return 413 and unsupported media types return 415.

## Run the tests

Run this from the demo repository root. Docker builds the SDK, then runs the [decision tests](DecisionTest.java) and the [registry tests](RegistryTest.java) against a local test server.

```sh
docker compose run --build --rm test-java
```
