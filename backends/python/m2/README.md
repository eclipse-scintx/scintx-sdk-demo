# The Pip Stop and the SCINTX Python SDK

The Pip Stop saves each upload as a private file, then uses the Python SDK to submit it to SCINTX. A background worker waits for the scan and applies the registry's publication rules. Only an `allow` decision makes the job public.

## Follow a file through the worker

Open **SDK snippets** in the registry or follow the calls in [server.py](server.py).

1. `Registry.file_upload` assigns a file ID, measures the size and computes SHA-256. For a wheel or source distribution, PyPA's filename parser also supplies the project name and version.
2. `Registry.submit_for_scan` calls `self.client.submissions.create(artifact)` with the original stream and media type. The registry saves the receipt in SQLite before waking the worker. If the receipt is lost, the job stays private.
3. The worker calls `request.client.submissions.get(submission_id)` and `handle.wait_for_completion()`. The SDK polls the gateway and calls the completion handler when the scan ends.
4. The handler calls `handle.fetch_policy_report()`. A conflict with the report in the snapshot leaves the job private and records an error. Otherwise `Registry.apply_release_decision` saves the decision, observations, policy report, snapshot and visibility in one transaction.

The worker checks its two-second deadline before and after reading the policy report. The read itself uses the SDK's request timeout. If it finishes late, the next attempt uses the saved submission ID. Restarting the worker also resumes pending jobs by ID.

The activity list shows the receipt, SDK wait, callback and decision. A single wait can make several requests. Repeated waits share a count and the latest timestamp.

## What happens to the release

| Policy result | Registry action |
| --- | --- |
| Blocking violation | Deny publication, enter `LifecycleStatus.QuarantineEnter` and record `IsMalware` or `SomethingElse`. |
| Incomplete evidence, an inconclusive verdict or only `provider-run-incomplete` | Defer publication. |
| Satisfied with complete evidence and `needs-review` | Keep the release private and record `ObservationKind.SomethingElse` for an administrator. |
| Satisfied with complete evidence and no review annotation | Publish the release. |

## Submit a wheel

Start the demos with Docker Compose. From the demo repository root, upload the sample wheel to the Python registry on `localhost:8083`.

```sh
curl -sS -F 'content=@samples/pip_stop_demo-0.0.1-py3-none-any.whl;type=application/zip' http://localhost:8083/jobs
```

Use the returned `id` with `GET /jobs/{id}`. Check `releaseFile` for project `pip-stop-demo`, version `0.0.1`, size and SHA-256. If a filename doesn't follow Python distribution conventions, the project and version are null.

The registry accepts one nonempty file up to 64 MiB plus 1 MiB for multipart framing. Invalid requests return HTTP 400, oversized uploads return 413 and unsupported media types return 415. A digest takes 64, 96 or 128 hexadecimal digits for SHA-256, SHA-384 or SHA-512. Both providers need a package URL, so files and digests stay private.

## Test the worker

Run this from the demo repository root. Docker builds the SDK and runs the [worker tests](test_registry.py) along with the sample and catalog checks.

```sh
docker compose run --build --rm test-python
```
