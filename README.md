# SCINTX SDK demos

Three sample registries check packages with SCINTX before publishing them. SCINTX returns a policy verdict, and each registry decides what to do with it.

The default demo and the [Eclipse M2 setup with PostgreSQL](docs/OFFICIAL.md) use the same recorded provider responses for the shared examples.

## Start the demos with Docker Compose

Start Docker Desktop or Docker Engine with the current Compose plugin. From the repository root, run

```sh
docker compose up --build -d --wait
```

The first build needs internet access to download [source code](docs/M2-REFERENCE.md#matching-source-revisions), images and dependencies. Compose loads eight sample scans per registry. No provider accounts are required.

## Open a registry on localhost

Once Compose finishes, open one of these links on the computer running Docker. The links use the [default ports](docs/M2-REFERENCE.md#settings).

| Registry | Local address | How it uses the SDK |
| --- | --- | --- |
| OpenJavaesque | [localhost:8081](http://localhost:8081/) | Compare a [one-call Java assessment](backends/java/m2/README.md#check-a-package-in-one-call) with a worker that saves the submission ID and polls for a report. |
| The Node Lode | [localhost:8082](http://localhost:8082/) | A [Node worker](backends/typescript/m2/server.mjs) uses the TypeScript SDK to resume scans by ID. Only approved versions appear in npm metadata. |
| The Pip Stop | [localhost:8083](http://localhost:8083/) | A [Python worker](backends/python/m2/README.md) asks the SDK to wait for a result and call the registry when the scan finishes. |

## Try a package

### Start with OpenJavaesque

1. Open [localhost:8081](http://localhost:8081/) and choose **Run check** for `folio-preview@1.4.0`.
2. Follow the Java SDK call and both providers' findings on the result page. The gateway reports `satisfied`. OpenJavaesque would choose Review because of the `needs-review` annotation.
3. Choose **Submit for publication**. This starts a new scan, records the decision in **Submissions** and keeps the release private.

Follow the [walkthrough](docs/RUNBOOK.md#check-a-package-in-openjavaesque) or select **See Java SDK code** in the first step for the full code excerpts.

Open **About this demo** for its limits. Publication affects only the local catalog. The registry has no sign-in, approval queue or periodic rescanning. Use disposable inputs. See [production considerations](docs/M2-REFERENCE.md) for details.

### Use The Node Lode or The Pip Stop

For a code walkthrough, open **SDK snippets**. Both registries follow the [same eight steps](docs/RUNBOOK.md#follow-the-sdk-walkthrough), from importing the SDK and configuring the client to deciding which versions become public.

1. In **Packages**, open a package to see its published versions. Select **Try the demo** to open **Admin**.
2. Under **Try a submission**, start with **Publish**. Its **Try** button fills in the sample package URL (PURL) and shows the expected registry action. Select **Submit package** to start the scan.
3. Compare the gateway policy and evidence with the registry’s **Publication status**. Select **View public package** to see the published version. For a private result, use **Check public catalog** to verify that the version is absent.
4. Back in **Admin**, open the scan in **Submission history** and select **Try next scenario**. Choose **Submit package** each time to work through **Review**, **Deny** and **Defer**.

**Published** means the registry lists the package URL in its catalog. A PURL scan does not make an archive available for download.

Keep the demos on localhost. Anyone who can open a registry can submit packages without signing in. **Reset submissions**, or **Remove manual submissions** in OpenJavaesque, removes all manual scans in that registry. Starter scans and gateway records remain.

Run `docker compose down` to stop the demos and keep the saved jobs.

## Guides

- [Compare your run with the expected output](docs/EXPECTED-OUTPUT.md) and read the [production limitations](docs/M2-REFERENCE.md#before-a-production-rollout).
- [Check a package in OpenJavaesque](docs/RUNBOOK.md#check-a-package-in-openjavaesque).
- [Follow a package through review](docs/RUNBOOK.md#follow-a-package-through-review) and [compare SDK calls](docs/RUNBOOK.md#sdk-calls-by-language).
- [Submit jobs with curl](docs/M2-REFERENCE.md#registry-http-api) and [check the sample files and hashes](samples/README.md).
- [Run the optional Docker tests](docs/TESTING.md) and [review the limits of the demos](docs/M2-REFERENCE.md#before-a-production-rollout).
