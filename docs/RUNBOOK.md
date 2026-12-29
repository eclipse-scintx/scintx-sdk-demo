# Follow a scan through OpenJavaesque

This walkthrough uses replay mode, where every result is fixed. [Start the demo](../README.md#choose-where-lookups-go) with `SCINTX_PROVIDERS=replay`. The registry starts with eight scans, listed under **Submissions**. Three releases are public. Use the default port below or check your [port settings](M2-REFERENCE.md#settings).

The same steps work with live providers, but the samples are real packages and their findings can change.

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

Choose **Custom input** to try the recorded Log4j and lodash advisories. A provider finding is one report of an issue. Multiple providers can describe the same vulnerability. Try changing `pkg:npm/lodash@4.17.20` to `4.17.21` to see how missing replay data differs from a completed check with no findings.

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
- On **Demo**, **Custom input** accepts a package URL, digest or file. The JAR in the picker opens its saved job. To scan it again, upload the [sample JAR](../samples/README.md#upload-a-file). The registry discards the bytes after submission.

## Java SDK calls

Here `client` is a configured `ScintxClient` and `job` is a submission handle. The registry worker fetches policy separately. OpenJavaesque uses a [one-call assessment](../backends/java/m2/README.md#check-a-package-in-one-call) for **Run check**.

| Task | Java |
| --- | --- |
| Submit | `client.submissions().create(artifact)` |
| Bind a saved ID locally | `client.submissions().get(id)` |
| Read a snapshot | `job.fetch()` |
| Wait with a deadline | `job.waitForCompletion()` |
| Read provider evidence | `job.fetchAggregateReport()` |
| Read the policy report | `job.fetchPolicyReport()` |
| Submit and wait | `client.assessments().run(artifact)` |
| Submit, wait and read policy | `client.assessments().evaluate(artifact)` |

## Check persistence and stop

Bookmark a job at `/#<job-id>`. Note its registry `id` and gateway `submissionId`. Restart the registry with `docker compose restart java`. Reopen the bookmark and check that both IDs are unchanged. Pending scans resume by [saved ID](M2-REFERENCE.md#gateway-operations).

**Remove manual submissions** clears the scans you added. Starter scans and gateway records remain. Run `docker compose down` with the same `SCINTX_PROVIDERS` value to stop the demo and keep its data volumes.

If startup fails, run `docker compose ps -a` and `docker compose logs --tail=80 providers gateway sample-catalog`. Check the [source directories](M2-REFERENCE.md#use-local-sources-for-development) and look for port conflicts or missing recordings. Keep the volumes while troubleshooting.
