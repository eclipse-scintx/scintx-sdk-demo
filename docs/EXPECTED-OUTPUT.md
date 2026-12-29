# Expected output

Use this page to compare your run of the [default demo](M2-REFERENCE.md#start-the-apps) with a known result. The verdicts, evidence, rules and decisions should match exactly. IDs, times and durations will differ.

## Check that the demo started

`docker compose ps` lists six healthy services (`gateway`, `java`, `node`, `providers`, `python` and `sample-catalog`). Each registry starts with eight scans and lists three packages.

## OpenJavaesque results

Open [Submissions on localhost:8081](http://localhost:8081/#submissions) or call `GET /api/scans`. Each sample belongs to the `org.example.inkwell` group.

| Sample | Policy verdict | Evidence | Rules in the report | By verdict alone | OpenJavaesque's decision |
| --- | --- | --- | --- | --- | --- |
| `inkwell-syntax@2.3.1` | `satisfied` | `complete` | None | Publish | Publish |
| `canopy-outline@1.7.2` | `satisfied` | `complete` | None. OSV reports a low-severity finding. | Publish | Publish |
| `atlas-export@3.1.0` | `satisfied` | `complete` | Annotation `accepted-risk` | Publish | Publish |
| `folio-preview@1.4.0` | `satisfied` | `complete` | Annotation `needs-review` | Publish | **Review** |
| `glyph-bridge@0.6.3` | `satisfied` | `partial` | Annotation `provider-run-incomplete` | Publish | **Review** |
| `atlas-export@3.2.0` | `violated` | `complete` | Violation `critical-vulnerability` | Deny | Deny |
| `brass-indent@1.2.0` | `violated` | `complete` | Violation `known-malware` | Deny | Deny |
| `openjavaesque-demo-0.0.1.jar` | `undetermined` | `unavailable` | Annotation `vulnerabilities-not-covered`. Neither violation could be evaluated. | Review | Review |

The two decisions in bold differ from the verdict alone. OpenJavaesque [chooses to act on those annotations](../backends/java/m2/README.md#optional-annotation-rules). The verdict stays `satisfied`.

`pkg:npm/osv-http500-oss-http500@1.0.0` shows what happens when both providers fail. After several seconds of retries, the verdict is `undetermined`, the evidence is `unavailable` and the decision is Review.

## One saved job in full

[expected-job.json](expected-job.json) is the complete `GET /jobs/{id}` response for `folio-preview@1.4.0`. Compare the [typed SDK results](../backends/java/m2/README.md#read-typed-results) with the policy report and decision in this job.

| Field | Value | Set by |
| --- | --- | --- |
| `gatewayPolicyVerdict` | `satisfied` | Gateway |
| `gatewayEvidenceStatus` | `complete` | Gateway |
| `policyReport.policy` | `package-publication` version `1.0.0` | Gateway |
| `policyReport.annotations` | `needs-review`, citing OSV finding `DEMO-OSV-J03` | Gateway |
| `summary.findings` and `summary.highestSeverity` | `2` and `high` | Registry using the Java SDK |
| `summary.highOrWorse` and `summary.completeCoverage` | Both `true` | Registry using the Java SDK |
| `decision.byVerdict` | `allow` | Registry |
| `decision.action` | `review` | Registry |
| `decision.basis` and `decision.rule` | `annotation`, `needs-review` | Registry |
| `decision.at` | When the registry recorded the decision | Registry |
| `visible` | `false` | Registry |

The job survives a restart. The [integration suite](../CONTRIBUTING.md#integration-suite) compares this file with a new scan.

## The other registries

The Node Lode and The Pip Stop also start with eight scans each. The [sample catalog](../samples/catalog.json) lists the expected `status` and `action` for all 24. Those two registries [defer](M2-REFERENCE.md#gateway-policy-report) what OpenJavaesque reviews for missing evidence.
