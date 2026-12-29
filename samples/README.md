# Sample packages and digests

## Try a publication outcome

The packages below are synthetic, so they only work in [replay mode](../docs/M2-REFERENCE.md#live-and-replay-modes). Choose **Custom input**, enter a PURL from the table under **Package URL** and submit it for publication.

OpenJavaesque has no `defer` action. It reviews every package that these tables mark as deferred.

| PURL publication status | Package URL | Archive for the deferred upload test |
| --- | --- | --- |
| Published (`allow`) | `pkg:npm/scintx-demo-allow@1.0.0` | [scintx-demo-allow-1.0.0.tgz](scintx-demo-allow-1.0.0.tgz) |
| In review (`review`) | `pkg:npm/scintx-demo-review@1.0.0` | [scintx-demo-review-1.0.0.tgz](scintx-demo-review-1.0.0.tgz) |
| Denied (`deny`) | `pkg:npm/scintx-demo-deny@1.0.0` | [scintx-demo-deny-1.0.0.tgz](scintx-demo-deny-1.0.0.tgz) |
| Deferred (`defer`) | `pkg:npm/scintx-demo-defer@1.0.0` | [scintx-demo-defer-1.0.0.tgz](scintx-demo-defer-1.0.0.tgz) |

Open the new scan to compare the provider results. Both providers return no findings in the allow example. The review example has a high-severity OSS Index finding. The deny example has a critical OSV finding. In the defer example, OSV finishes but OSS Index returns an authentication error.

You can also upload the matching archive or submit its SHA-256 as a digest. OpenJavaesque reviews all of them. The providers need a package URL, and the gateway doesn't look one up from a filename or hash.

| Archive | SHA-256 |
| --- | --- |
| Allow | `34bbb38f2287429d184d7defe88ecab2a81a7eca80e486768c602c447bf218c0` |
| Review | `a24e19ac5cb402f1dc4a4720488dc026c1db9b2b5ddde4d035b4755a07565cf2` |
| Deny | `f45ed45129ba79581f0f7165c41fb38961698cf8b1981410cd7b7df3e467e6d2` |
| Defer | `1651dfb6efbd4e9a9e694064f85e40893b5a563527bcd50073dc7d35e957426b` |

The [sample manifest](outcomes.json) also lists SHA-384 and SHA-512 values. The [archive builder](build_outcomes.py) contains the source for all four npm packages.

## Starter scans

**Submissions** shows all eight starter scans, including private ones. Your own submissions appear in the same list.

In live mode, the [starter list](live.json) holds seven real packages and one archive. The registry records whatever the providers report. The list covers clean, moderate, high and critical versions, plus a package reported as malware.

In replay mode, the [seed manifest](catalog.json) lists synthetic packages with fixed results.

| Example scan | What to inspect |
| --- | --- |
| Canopy Outline | The registry publishes despite a low-severity OSV finding. |
| Folio Preview | The verdict is `satisfied`. The registry holds the package for review because of `needs-review`. |
| Glyph Bridge | OSS Index fails authentication. The registry acts on `provider-run-incomplete` even though the policy is satisfied. |
| Atlas Export 3.1.0 and 3.2.0 | OSS Index reports the same critical finding for both. The [policy](../policies/package-publication.yaml) accepts it for 3.1.0 only, so the registry publishes 3.1.0 and denies 3.2.0. |
| Brass Indent | OSV reports a critical malware finding in the package. The registry denies publication. |

Open **JSON** to see the normalized checks, errors and findings. The current adapters return `null` for `providerVerdict`. The gateway evaluates the findings and reports a separate `policyVerdict`.

## Other package URLs

Replay mode also has responses for the following PURLs and the [Eclipse M2 examples](../docs/OFFICIAL.md#follow-a-decision).

| Package URL | Gateway status | Registry action | What to show |
| --- | --- | --- | --- |
| `pkg:npm/left-pad@1.3.0` | completed | allow | Both providers return no findings. The package appears in the catalog. |
| `pkg:pypi/ruamel.yaml@0.16.0` | completed | allow | OSS Index reports a medium-severity finding. |
| `pkg:npm/oss-http401@1.0.0` | partial | defer | OSV returns a result, while OSS Index returns an authentication error. |
| `pkg:npm/osv-http500-oss-http500@1.0.0` | failed | defer | Both providers return errors. |

## Upload a file

Upload the [OpenJavaesque package](openjavaesque-demo-0.0.1.jar), a 669-byte JAR with Maven coordinates and a properties file, or paste its digest below. This works in both modes. Neither provider scans files, so the registry saves the evidence and keeps the job private.

```text
sha256:c9b95c9bb48fdf9e8215edf01180bb0db34f35b12c17ba4b62d01a1770e71df6
```

Run `docker compose run --build --rm test-samples` from the demo root to verify the sample files. The test [rebuilds the archive](build_catalog.py) in a temporary directory and compares the bytes.
