# Follow a scan through the three registries

[Start the default demo with Docker Compose](M2-REFERENCE.md#start-the-apps). Each registry starts with eight scans, listed under **Submissions** in OpenJavaesque and **Admin** in the others. Three releases are public in each registry. Use the default ports below or check your [port settings](M2-REFERENCE.md#settings).

## Check a package in OpenJavaesque

Open [localhost:8081](http://localhost:8081/) and choose **Run check** for `folio-preview@1.4.0`. All four stages appear on the result page. This check previews the decision without saving a registry job.

Choose a **Submission method** below the package to try another [way to run the check](../backends/java/m2/README.md). **Registry polling** saves a publication request. **Resume by ID** and **Single status check** read the selected sample’s existing submission. On the result page, changing **Submission method** only switches the code example.

The demo replays each completed check in four steps. The arrow follows the Java example in execution order. Use **Pause replay** or **Next step** to inspect a call, or **Skip replay** to see everything immediately. The timing is illustrative. **Activity** shows the actual events. Opening a record from **Submissions** or enabling reduced motion skips the animation.

On **Policy**, choose **Try** beside a rule to replay the saved example that matches it. This reads the original job without submitting the artifact again.

| Stage | What happens |
| --- | --- |
| **Java SDK** | `assessments().evaluate()` submits the package, polls for completion and reads the gateway's policy report. |
| **Provider results** | OSV reports a high-severity finding and OSS Index a low-severity one. The SDK counts two findings and reports complete coverage. |
| **Policy verdict** | The gateway evaluates the policy and finds no violations. It returns `satisfied` and annotates the high-severity finding with `needs-review`. Annotations never change the verdict. |
| **Registry decision** | The verdict alone would lead to Publish. OpenJavaesque chooses Review because it acts on `needs-review`. |

Open **Provider reports**. A capability groups related checks. Both adapters run the `known-vulnerabilities` check under `vulnerabilities`. OSV also runs `malware` under `threats`. These adapters return findings and leave the optional `providerVerdict` empty. An evaluated check can have zero findings.

Open **Policy rules** to see why `needs-review` matched. Select any rule name to jump to its highlighted YAML, or choose **See policy YAML** to see all matches. The **Policy** page shows a read-only copy for reference. Gateway maintainers manage policies on the server. The Java SDK uses the default policy and cannot select or edit it.

Choose **Submit for publication**. This starts a new scan with `submissions().create()`. The registry saves the ID, polls for completion and records Review. Inspect **Activity**, reopen the job in **Submissions** and confirm the release is absent from the **Published** filter.

### Explore the Java SDK

Choose **Custom input** to try the recorded Log4j and lodash advisories. A provider finding is one report of an issue. Multiple providers can describe the same vulnerability. Try changing `pkg:npm/lodash@4.17.20` to `4.17.21` in the default demo to see how missing replay data differs from a completed check with no findings.

**File** accepts a disposable archive through **Submit for publication**. Quick checks accept only a package URL or digest. To compare the same sample two ways, first check `pkg:npm/scintx-demo-deny@1.0.0`, then upload its [archive](../samples/scintx-demo-deny-1.0.0.tgz). Only the package URL yields vulnerability evidence.

In step 1, choose a **Submission method**. The option marked **used here** shows how the registry obtained this result. Switching examples changes the explanation and source without sending another request or changing the decision.

- Compare **Synchronous assessment** with **Completion callback**. Both wait for the scan and policy report. The SDK calls the completion handler on the calling thread before returning.
- Choose **Async with a Java executor** to see how an application can run the blocking SDK call on a worker and retrieve the assessment from a Java `Future`.
- Compare **Wait for the scan**, **SDK polling** and **Registry polling**. The first two use SDK polling. The registry worker schedules its own `fetch()` calls so it can save progress between reads.
- **Single status check**, **Resume by ID** and **Read both reports** use an existing submission ID. None creates a new submission.

Purple highlights identify SDK types and members. In `scan.findings().size()`, the SDK provides `findings()` and Java’s `List` provides `size()`. Hover over, focus or tap a highlighted name to see its source. For example, `highestSeverity()` shows both the public call and the comparison in `Evidence.java`. An ellipsis marks omitted code. Press Escape to dismiss the preview. The default source build includes these previews. A standalone SDK JAR has no matching source, so the package build shows only the highlights.

- The [SDK helpers](../backends/java/m2/README.md#read-typed-results) read findings and policy details locally. Compare their values with **JSON** or select **See Java SDK code** in the first step.
- In the code dialog, choose **Try a timeout**. After one second, use **Check status once** for one snapshot or **Resume by ID** to wait again. Check the ID in **Activity**. The same submission eventually returns `undetermined` because the simulated providers are unavailable.
- Under **Handle a timeout**, compare an overall polling deadline with a single request timeout. Neither tells you whether the gateway has finished. **Rejected or missing receipt** shows why an uncertain submission cannot safely be repeated. To exercise an explicit rejection, use **Custom input** with a malformed package URL such as `not-a-purl`.
- On **Demo**, **Custom input** accepts a package URL, digest or file. The JAR in the picker opens its saved job. To scan it again, upload the [sample JAR](../samples/README.md#other-uploads-and-digests). The registry discards the bytes after submission.

## Follow a package through review

1. Open The Node Lode on [localhost:8082](http://localhost:8082/). Search for `lode-stream-kit` and open its details to see a published version.
2. Select **Try the demo** to open **Admin**. Choose **Try** for **Review**, check the prefilled package URL (`pkg:npm/scintx-demo-review@1.0.0`) and select **Submit package**.
3. Under **Publication status**, confirm the release is **In review**.
4. In **Provider results**, find the high-severity OSS Index finding. Open **Provider Report** and expand individual branches or select **Expand all**. **Copy JSON** copies the entire report, including collapsed branches.
5. Choose **Check public catalog**. Search for `scintx-demo-review` and confirm the release is absent. Choose **Return to submission** to reopen the job.
6. Select **Try next scenario** and **Submit package** to see a critical finding block publication. Continue to the digest example to see what happens when neither provider can assess the input.

For a partial result, use **New submission** to submit `pkg:npm/scintx-demo-defer@1.0.0`. OSV succeeds and OSS Index fails. The registry keeps the release private. You can also submit the [review archive](../samples/scintx-demo-review-1.0.0.tgz) and its [SHA-256](../samples/README.md) separately. Both providers require a package URL, so the file and digest yield unavailable evidence.

## Follow the SDK walkthrough

In The Node Lode or The Pip Stop, open **Submission activity** and select an event to jump to the matching code in **SDK snippets**. Use **Next** and **Previous** or choose a numbered step. Each excerpt identifies its source file and lines. **Copy code** copies the excerpt alone. The registry supplies the surrounding helpers and storage.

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
| [OpenJavaesque · Java](../backends/java/m2/README.md) | A worker polls by ID. Check **Activity** for the reads. | Use **Custom input** to enter `pkg:npm/scintx-demo-review@1.0.0` and choose **Submit for publication**. The verdict is `satisfied`. The registry chooses Review. |
| [The Node Lode · TypeScript](../backends/typescript/m2/server.mjs) | The host saves the ID in SQLite and polls with `fetch`. Look for **Worker checked gateway status**. | Under **Track the submission**, follow the saved ID. The [plugins](../backends/typescript/m2/scintx-plugins.mjs) filter npm metadata and the host checks downloads. |
| [The Pip Stop · Python](../backends/python/m2/README.md) | The SDK polls and invokes a callback. Look for **SDK called the completion handler**. | Upload the [sample wheel](../samples/pip_stop_demo-0.0.1-py3-none-any.whl). Check the project, version, size and SHA-256 under `releaseFile` in `GET /jobs/{id}`. Compare the observations with a denied package URL. |

### Check npm downloads

Run the sample publisher inside the Node container, where the registry listens on port 3000.

```sh
docker compose exec node node npm-publish-sample.mjs samples/scintx-demo-review-1.0.0.tgz http://127.0.0.1:3000/npm/
```

Find the tarball job in **Admin**. The upload stays private, so [localhost:8082/npm/scintx-demo-review](http://localhost:8082/npm/scintx-demo-review) returns HTTP 404. Reusing a version can return HTTP 409. Publishing a package URL in the catalog never publishes a tarball.

## SDK calls by language

Here `client` is a configured SDK client and `job` is a submission handle. Use `await` for asynchronous TypeScript operations. The registry workers fetch policy separately. OpenJavaesque uses a [one-call assessment](../backends/java/m2/README.md#check-a-package-in-one-call) for **Run check**.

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

**Remove manual submissions** in OpenJavaesque or **Reset submissions** in the other two apps clears manual scans in the current registry. Starter scans and gateway records remain. Run `docker compose down` to stop the demo and keep its data volumes.

If startup fails, run `docker compose ps -a` and `docker compose logs --tail=80 providers gateway sample-catalog`. Check the [source directories](M2-REFERENCE.md#use-local-sources-for-development) and look for port conflicts or missing recordings. Keep the volumes while troubleshooting.
