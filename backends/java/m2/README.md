# OpenJavaesque and the SCINTX Java SDK

OpenJavaesque checks an extension before making it public. Its [`ScintxScanner`](Registry.java) implements the registry’s `Scanner` interface using the Java SDK.

## How the scanner fits into publication

The registry keeps the extension private while a worker checks the scan. The worker can resume a scan after a restart using the saved submission ID.

Open **SDK snippets** and choose **Connect the registry** to inspect the scanner interface. Under **Read the policy report**, choose **Map threats** to see how the scanner interprets the findings.

1. `startScan` calls `gateway.submissions().create(file)`. The registry saves the ID from the receipt with the private job.
2. A worker calls `pollStatus`. The scanner gets a handle with `gateway.submissions().get(id)` and calls `handle.fetch()`. An accepted scan maps to `SUBMITTED` and a running scan to `PROCESSING`.
3. When the scan ends, `handle.fetchPolicyReport()` reads the report. If it conflicts with the report in the snapshot, the job stays private with status `error`.
4. `fetchResults` turns findings cited by blocking violations or `needs-review` into threats. `completeScan` saves the snapshot, evidence and publication decision together.

The worker waits 250 ms between passes. The SDK retries short-lived read failures. The registry resumes pending jobs by ID after a restart. If it loses the receipt, it keeps the job private because another submission could duplicate the scan.

## Publication rules

The registry checks these rules in order. Only `PASSED` jobs appear in `GET /packages`.

| Gateway result | Registry action | Scan status |
| --- | --- | --- |
| Violated with any violation other than `provider-run-incomplete` | `deny` | `REJECTED` |
| Any remaining verdict other than satisfied, or evidence other than complete | `defer` | `ERRORED` |
| Satisfied with complete evidence and a `needs-review` annotation | `review` | `QUARANTINED` |
| Satisfied with complete evidence and no review flag | `allow` | `PASSED` |

Each job records `gatewayPolicyVerdict`, `gatewayEvidenceStatus`, `rule`, `action` and `policyReport`. The activity list keeps up to 32 events, including the receipt. Repeated polls share a counter and the time of the latest check.

## Submit a file

Start the demos with Docker Compose. From the demo repository root, send the sample extension to the Java registry on `localhost:8081`.

```sh
curl -sS -F 'content=@samples/openjavaesque-theme-0.0.1.vsix;type=application/octet-stream' http://localhost:8081/jobs
```

Use the returned `id` with `GET /jobs/{id}`. The job has `inputKind: "content"`, the original filename and a null `purl`. Check `snapshot.artifact.contentMeta` for the digest and size. Both providers require a package URL, so the registry defers this upload.

The registry stages one file, streams it through the SDK and removes the temporary bytes. It also clears interrupted uploads at startup. The limits are 64 MiB for the file, 64 KiB for multipart overhead and 16 KiB for part headers. Empty or malformed forms return HTTP 400, oversized requests return 413 and unsupported media types return 415.

## Test the scanner

Run this from the demo repository root. Docker builds the SDK and runs the [regression tests](RegistryTest.java) against a local test server.

```sh
docker compose run --build --rm test-java
```
