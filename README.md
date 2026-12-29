# SCINTX SDK demo

OpenJavaesque is a sample registry that checks packages with SCINTX before publishing them. SCINTX looks up each package with OSV and OSS Index and returns a policy verdict. The registry decides what to do with it.

## Start the demo

Use Docker or Podman. From the repository root, run the command for your tool.

```sh
docker compose up --build -d --wait
```

```sh
podman compose up --build -d --wait
```

Both need a current version of Docker Compose. Podman uses it as a [compose provider](https://docs.podman.io/en/latest/markdown/podman-compose.1.html), so check that `podman compose version` prints `Docker Compose`. The other guides use `docker compose`. With Podman, type `podman compose` instead.

The first build needs internet access to download [source code](docs/M2-REFERENCE.md#matching-source-revisions), images and dependencies. Once Compose finishes, open [localhost:8081](http://localhost:8081/) on the same computer. Compose loads eight sample scans.

## Choose where lookups go

By default the gateway queries the real [OSV](https://osv.dev/) service, which needs no account. It sends the name and version of each package you check, so use public packages only.

OSS Index needs a token. Copy [.env.example](.env.example) to `.env`, set `SCINTX_OSSINDEX_TOKEN` (and `SCINTX_OSSINDEX_USERNAME` if your account uses one), then rerun the startup command. Without a token the gateway leaves OSS Index out, and the results page shows it as **Not configured**.

For tests, offline work or repeatable results, set `SCINTX_PROVIDERS=replay`. The gateway then reads saved responses from a local service and sends nothing to either provider.

```sh
export SCINTX_PROVIDERS=replay
```

In PowerShell, use `$env:SCINTX_PROVIDERS='replay'`. You can also set it in `.env`. Then run the startup command. Use the same value for later commands such as `docker compose down`. Each mode keeps its own saved jobs. Both use the same ports, so stop one before starting the other or [change the ports](docs/M2-REFERENCE.md#settings).

## Try a package

1. Open [localhost:8081](http://localhost:8081/) and choose **Run check** for `gson@2.8.5`.
2. Follow the Java SDK call, provider findings, policy verdict and registry decision on the result page. OSV lists a high-severity advisory for this version, so the gateway adds a `needs-review` annotation and OpenJavaesque chooses Review.
3. Choose **Submit for publication**. This starts a new scan, records the decision in **Submissions** and keeps the release private.
4. Choose **Custom input** to check any public package URL with an exact version.

Live advisories change, so your results may differ. OSV also reports no findings for a package it doesn't know. Check the name and version before you trust a clean result.

The [walkthrough](docs/RUNBOOK.md) uses replay mode, where every result is fixed. Select **See Java SDK code** in the first step for the full code excerpts.

Open **About this demo** for its limits. Publication affects only the local catalog. The registry has no sign-in, approval queue or periodic rescanning. Keep it on localhost and use disposable inputs. See [production considerations](docs/M2-REFERENCE.md#before-a-production-rollout) for details.

Run `docker compose down` to stop the demo and keep the saved jobs. Add `--volumes` to delete them and start fresh next time.

## Guides

- [Follow a check in OpenJavaesque](docs/RUNBOOK.md) and [compare SDK calls](docs/RUNBOOK.md#java-sdk-calls).
- [Compare a replay run with the expected output](docs/EXPECTED-OUTPUT.md).
- [Submit jobs with curl](docs/M2-REFERENCE.md#registry-http-api) and [check the sample files and hashes](samples/README.md).
- [Run the tests](docs/TESTING.md) or the [Eclipse M2 setup with PostgreSQL](docs/OFFICIAL.md).
