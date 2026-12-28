# Follow a scan through the three registries

[Start the default demo with Docker Compose](M2-REFERENCE.md#start-the-apps). Each registry starts with eight scans under **Admin**. Only three appear in **Packages**. Use the default ports below or check your [port settings](M2-REFERENCE.md#settings).

## Follow a package through review

1. Open The Node Lode on [localhost:8082](http://localhost:8082/). Search for `lode-stream-kit` and open its details to see a published version.
2. Select **Try the demo** to open **Admin**. Choose **Try** for **Review**, check the prefilled package URL (`pkg:npm/scintx-demo-review@1.0.0`) and select **Submit package**.
3. Under **Publication status**, confirm the release is **In review**.
4. In **Provider results**, find the high-severity OSS Index finding. Open **Provider Report** and expand individual branches or select **Expand all**. **Copy JSON** copies the entire report, including collapsed branches.
5. Choose **Check public catalog**. Search for `scintx-demo-review` and confirm the release is absent. Choose **Return to submission** to reopen the job.
6. Select **Try next scenario** and **Submit package** to see a critical finding block publication. Continue to the digest example to see what happens when neither provider can assess the input.

For a partial result, use **New submission** to submit `pkg:npm/scintx-demo-defer@1.0.0`. OSV succeeds and OSS Index fails. The registry keeps the release private. You can also submit the [review archive](../samples/scintx-demo-review-1.0.0.tgz) and its [SHA-256](../samples/README.md) separately. Both providers require a package URL, so the file and digest yield unavailable evidence.

## Follow the SDK walkthrough

Open **Submission activity** and select an event to jump to the matching code in **SDK snippets**. Use **Next** and **Previous** or choose a numbered step. Each excerpt identifies its source file and lines. **Copy code** copies the excerpt alone. The registry supplies the surrounding helpers and storage.

| Steps | What to inspect |
| --- | --- |
| 1–2 | Import the SDK and configure the client. Check the defaults under **Client options**. |
| 3–4 | Find the registry entry point. Compare how it submits a package URL, digest or file and saves the gateway ID. |
| 5–6 | See who polls for completion and when the registry fetches the policy report. |
| 7–8 | Trace the [publication rules](M2-REFERENCE.md#gateway-policy-report) through to the catalog and download controls. |

Select **Back to submission** to return to the job. The activity list counts calls the registry makes to its SDK. Repeated calls can share a count and timestamp. A single SDK call can send several HTTP requests.

## Compare one release across all three apps

Submit the same review PURL in [OpenJavaesque on localhost:8081](http://localhost:8081/) and [The Pip Stop on localhost:8083](http://localhost:8083/). Compare the findings, policy verdict, annotation and visibility with The Node Lode. Each scan has its own IDs and timestamps.

| Registry | How it checks progress | What to inspect |
| --- | --- | --- |
| [OpenJavaesque · Java](../backends/java/m2/README.md) | The scanner worker polls by ID. Look for **Registry checked gateway status**. | Under **Connect the registry**, follow the scanner interface. Compare `REJECTED` for `pkg:npm/scintx-demo-deny@1.0.0` with `ERRORED` for `pkg:npm/scintx-demo-defer@1.0.0`. |
| [The Node Lode · TypeScript](../backends/typescript/m2/server.mjs) | The host saves the ID in SQLite and polls with `fetch`. Look for **Worker checked gateway status**. | Under **Track the submission**, follow the saved ID. The [plugins](../backends/typescript/m2/scintx-plugins.mjs) filter npm metadata and the host checks downloads. |
| [The Pip Stop · Python](../backends/python/m2/README.md) | The SDK polls and invokes a callback. Look for **SDK called the completion handler**. | Upload the [sample wheel](../samples/pip_stop_demo-0.0.1-py3-none-any.whl). Check the project, version, size and SHA-256 under `releaseFile` in `GET /jobs/{id}`. Compare the observations with a denied package URL. |

### Check npm downloads

Run the sample publisher inside the Node container, where the registry listens on port 3000.

```sh
docker compose exec node node npm-publish-sample.mjs samples/scintx-demo-review-1.0.0.tgz http://127.0.0.1:3000/npm/
```

Find the tarball job in **Admin**. The upload stays private, so [localhost:8082/npm/scintx-demo-review](http://localhost:8082/npm/scintx-demo-review) returns HTTP 404. Reusing a version can return HTTP 409. Publishing a package URL in the catalog never publishes a tarball.

## SDK calls by language

Here `client` is a configured SDK client and `job` is a submission handle. Use `await` for asynchronous TypeScript operations. The demos fetch policy separately. The SDKs also offer one-call assessments.

| Task | Java | TypeScript | Python |
| --- | --- | --- | --- |
| Submit | `client.submissions().create(artifact)` | `client.submissions.create(artifact)` | `client.submissions.create(artifact)` |
| Bind a saved ID locally | `client.submissions().get(id)` | `client.submissions.get(id)` | `client.submissions.get(id)` |
| Read a snapshot | `job.fetch()` | `job.fetch()` | `job.fetch()` |
| Wait with a deadline | `job.waitForCompletion()` | `job.waitForCompletion()` | `job.wait_for_completion()` |
| Read provider evidence | `job.fetchAggregateReport()` | `job.fetchAggregateReport()` | `job.fetch_aggregate_report()` |
| Read the policy report | `job.fetchPolicyReport()` | `job.fetchPolicyReport()` | `job.fetch_policy_report()` |
| Submit and wait | `client.assessments().run(artifact)` | `client.assessments.run(artifact)` | `client.assessments.run(artifact)` |
| Submit, wait and read policy | `client.assessments().evaluate(artifact)` | `client.assessments.evaluate(artifact)` | `client.assessments.evaluate(artifact)` |

## Check persistence and stop

Bookmark a job at `/#<job-id>`. Note its registry `id` and gateway `submissionId`. Restart the corresponding service with `docker compose restart java`, `docker compose restart node` or `docker compose restart python`. Reopen the bookmark and check that both IDs are unchanged. Pending scans resume by [saved ID](M2-REFERENCE.md#gateway-operations).

**Reset submissions** clears manual scans in the current registry. Starter scans and gateway records remain. Run `docker compose down` to stop the demo and keep its data volumes.

If startup fails, run `docker compose ps -a` and `docker compose logs --tail=80 providers gateway sample-catalog`. Check the [source directories](M2-REFERENCE.md#use-local-sources-for-development) and look for port conflicts or missing recordings. Keep the volumes while troubleshooting.
