# Contributing

Run the [registry tests](docs/TESTING.md) before submitting changes. Use replay mode for tests so results don't depend on live advisories.

Use Conventional Commits. Sign each commit and add your own sign-off with `git commit -s -S`. Keep credentials, local settings, private notes and customer files out of Git.

## Integration suite

The [integration runner](tests/m2_reference.py) checks the four shared Eclipse inputs on a fresh stack in replay mode. A second, isolated Compose project runs the SDK conformance cases, including synthetic malware, and tests resets. The SDK cases use the gateway's `baseline-security` policy. The sample catalog uses the demo's [publication policy](docs/M2-REFERENCE.md#gateway-policy-report).

The runner uses Python on the host to control Docker, or Podman if Docker is missing. Export `SCINTX_GATEWAY_DIR` pointing to a local gateway checkout and `SCINTX_FIXTURES_DIR` pointing to the Python SDK's `tests` directory. Choose the [matching revisions](docs/M2-REFERENCE.md#matching-source-revisions). Run `python tests/m2_reference.py` from the demo root. Export any [local source overrides](docs/M2-REFERENCE.md#use-local-sources-for-development) in the same shell.

The registry uses the Java SDK. The runner queries the gateway separately to check the saved snapshots, aggregate reports and policy reports. It removes its own containers, volumes and local images when it finishes.

## Eclipse reference checks

Use a separate instance of the [Eclipse M2 reference setup](docs/OFFICIAL.md) for testing. From the demo root, run the first command with a new output path outside the repository. It exercises four starter jobs, adds five submissions and checks two rejections, policy reports and package visibility. Stop and restart the same project with its volumes intact, then run the second command. The recheck uses only GET requests and compares the saved IDs and snapshot hashes.

```sh
python -B tests/official_reference.py --output ../official-jobs.json
python -B tests/official_reference.py --recheck ../official-jobs.json
```

Use `--gateway-port` and `--java-port` for alternate loopback ports. The defaults are 19090 and 19091.

## Check dependencies

Record the [gateway and SDK revisions](docs/M2-REFERENCE.md#matching-source-revisions) you tested. Check the Java SDK JAR you installed, including Jackson. Check the base image digests and build tools separately.

## Before an Eclipse contribution

Read the [contribution process](https://www.eclipse.org/projects/handbook/#contributing) and the [Eclipse Contributor Agreement](https://www.eclipse.org/legal/eca/). Confirm your account email and disclose AI assistance.

Record dependency versions, licenses and Eclipse Dash results. Resolve open findings with the receiving project. Check licenses, notices, sample origins and disclosures in the exact revision you plan to submit. Arrange human review and the required intellectual property review with the project.
