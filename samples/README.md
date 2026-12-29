# Sample packages and digests

## Try a publication outcome

[Start the registries](../docs/M2-REFERENCE.md#start-the-apps). Choose **Custom input** in OpenJavaesque or **Admin** and **New submission** in The Node Lode and The Pip Stop. Enter a PURL from the table under **Package URL** and submit it for publication.

The default demo uses synthetic packages and recorded findings. You can download all the sample archives here, including those the registries keep private.

OpenJavaesque has no `defer` action. It reviews every package that these tables mark as deferred.

| PURL publication status | Package URL | Archive for the deferred upload test |
| --- | --- | --- |
| Published (`allow`) | `pkg:npm/scintx-demo-allow@1.0.0` | [scintx-demo-allow-1.0.0.tgz](scintx-demo-allow-1.0.0.tgz) |
| In review (`review`) | `pkg:npm/scintx-demo-review@1.0.0` | [scintx-demo-review-1.0.0.tgz](scintx-demo-review-1.0.0.tgz) |
| Denied (`deny`) | `pkg:npm/scintx-demo-deny@1.0.0` | [scintx-demo-deny-1.0.0.tgz](scintx-demo-deny-1.0.0.tgz) |
| Deferred (`defer`) | `pkg:npm/scintx-demo-defer@1.0.0` | [scintx-demo-defer-1.0.0.tgz](scintx-demo-defer-1.0.0.tgz) |

Open the new scan to compare the provider results. Both providers return no findings in the allow example. The review example has a high-severity OSS Index finding. The deny example has a critical OSV finding. In the defer example, OSV finishes but OSS Index returns an authentication error.

You can also upload the matching archive or submit its SHA-256 as a digest. The Node Lode and The Pip Stop defer all of them, and OpenJavaesque reviews them. The providers need a package URL, and the gateway doesn't look one up from a filename or hash.

| Archive | SHA-256 |
| --- | --- |
| Allow | `34bbb38f2287429d184d7defe88ecab2a81a7eca80e486768c602c447bf218c0` |
| Review | `a24e19ac5cb402f1dc4a4720488dc026c1db9b2b5ddde4d035b4755a07565cf2` |
| Deny | `f45ed45129ba79581f0f7165c41fb38961698cf8b1981410cd7b7df3e467e6d2` |
| Defer | `1651dfb6efbd4e9a9e694064f85e40893b5a563527bcd50073dc7d35e957426b` |

The [sample manifest](outcomes.json) also lists SHA-384 and SHA-512 values. The [archive builder](build_outcomes.py) contains the source for all four npm packages.

## Scans included with each registry

**Packages** shows the three published starter packages. **Admin**, or **Submissions** in OpenJavaesque, shows all eight starter scans, including private ones. Manual submissions appear in the same list.

| Registry | Example scan | What to inspect |
| --- | --- | --- |
| OpenJavaesque | Canopy Outline | The registry publishes despite a low-severity OSV finding. |
| OpenJavaesque | Folio Preview | The verdict is `satisfied`. The registry holds the package for review because of `needs-review`. |
| OpenJavaesque | Glyph Bridge | OSS Index fails authentication. The registry acts on `provider-run-incomplete` even though the policy is satisfied. |
| OpenJavaesque | Atlas Export 3.1.0 and 3.2.0 | OSS Index reports the same critical finding for both. The [policy](../policies/package-publication.yaml) accepts it for 3.1.0 only, so the registry publishes 3.1.0 and denies 3.2.0. |
| OpenJavaesque | Brass Indent | OSV reports a critical malware finding in the package. The registry denies publication. |
| The Node Lode | Lode Route Table | OSS Index reports high- and medium-severity findings. The package goes into review. |
| The Node Lode | Lode Schema Lens | Both provider calls fail. The registry defers publication. |
| The Pip Stop | Tallyfinch Schema | A medium OSS Index finding and a failed OSV check produce partial evidence and a deferral. |
| The Pip Stop | Pip Stop wheel SHA-512 | The report retains the supplied hash and records unsupported input. |

Open **JSON** in OpenJavaesque or **Provider Report** in the other registries to see the normalized checks, errors and findings. The current adapters return `null` for `providerVerdict`. The gateway evaluates the findings and reports a separate `policyVerdict`. All 24 inputs are listed in the [seed manifest](catalog.json).

## Other package URLs

All three registries accept the following PURLs in the default demo. They also accept the [three Eclipse M2 examples](../docs/OFFICIAL.md#follow-a-decision) and use the same provider responses for them in both setups.

| Package URL | Gateway status | Registry action | What to show |
| --- | --- | --- | --- |
| `pkg:npm/left-pad@1.3.0` | completed | allow | Both providers return no findings. The package appears in the catalog. |
| `pkg:pypi/ruamel.yaml@0.16.0` | completed | allow | OSS Index reports a medium-severity finding. |
| `pkg:npm/oss-http401@1.0.0` | partial | defer | OSV returns a result, while OSS Index returns an authentication error. |
| `pkg:npm/osv-http500-oss-http500@1.0.0` | failed | defer | Both providers return errors. |

## Other uploads and digests

Upload any of these files or paste its digest below. The registry saves the evidence and keeps the job private.

| File | Contents | Size |
| --- | --- | ---: |
| [OpenJavaesque package](openjavaesque-demo-0.0.1.jar) | JAR with Maven coordinates and a properties file | 669 bytes |
| [Node Lode package](node-lode-demo-0.0.1.tgz) | Private npm package with a JSON data file | 224 bytes |
| [Pip Stop wheel](pip_stop_demo-0.0.1-py3-none-any.whl) | Pure-Python wheel with no dependencies | 1,271 bytes |

### Verify the sample files

Run `docker compose run --build --rm test-python` from the demo root. The test [rebuilds the archives](build_catalog.py) in a temporary directory and compares the bytes and [catalog](catalog.json) digests. It never installs the sample packages.

**OpenJavaesque JAR · SHA-256**

```text
sha256:c9b95c9bb48fdf9e8215edf01180bb0db34f35b12c17ba4b62d01a1770e71df6
```

**Node Lode package · SHA-384**

```text
sha384:a8be1cef4020975600fc2a0cfddc22c966a0e66101f5f5e6a141370c4e0e2d5504f7865344c69b88c879f0648ed33b77
```

**Pip Stop wheel · SHA-512**

```text
sha512:81a4e5b75bbbc293e31ff2e0b4b176f5324e830bcdb1829c6d90a648511ddcf01772dd4e0e5c98a629ae7f305552f3e0992c94e3beef7f77421b7f01b76bf18a
```
