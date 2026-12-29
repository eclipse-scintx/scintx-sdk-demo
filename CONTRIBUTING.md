# Contributing

Run the [registry tests](docs/TESTING.md) before submitting changes. Use the same sample inputs, recorded provider responses and expected results for all three SDKs.

Use Conventional Commits. Sign each commit and add your own sign-off with `git commit -s -S`. Keep credentials, local settings, private notes and customer files out of Git.

## Integration suite

The [integration runner](tests/m2_reference.py) checks the four shared Eclipse inputs in each registry on a fresh default stack. A second, isolated Compose project runs the SDK conformance cases, including synthetic malware, and tests restart recovery, npm downloads and resets. The SDK cases use the gateway's `baseline-security` policy. The sample catalogs use the demo's [publication policy](docs/M2-REFERENCE.md#gateway-policy-report).

The runner uses Python on the host to control Docker. Export `SCINTX_GATEWAY_DIR` pointing to a local gateway checkout and `SCINTX_FIXTURES_DIR` pointing to the Python SDK's `tests` directory. Choose the [matching revisions](docs/M2-REFERENCE.md#matching-source-revisions). Run `python tests/m2_reference.py` from the demo root. Export any [local source overrides](docs/M2-REFERENCE.md#use-local-sources-for-development) in the same shell.

The registries use their SDKs. The runner queries the gateway separately to check the saved snapshots, aggregate reports and policy reports. It removes its own containers, volumes and local images when it finishes.

## Eclipse reference checks

Use a separate instance of the [Eclipse M2 reference setup](docs/OFFICIAL.md) for testing. From the demo root, run the first command with a new output path outside the repository. It exercises 12 starter jobs, adds 16 submissions and checks six rejections, policy reports, package visibility and blocked npm downloads. Stop and restart the same project with its volumes intact, then run the second command. The recheck uses only GET requests and compares the saved IDs and snapshot hashes.

```sh
python -B tests/official_reference.py --output ../official-jobs.json
python -B tests/official_reference.py --recheck ../official-jobs.json
```

Use `--gateway-port`, `--java-port`, `--node-port` and `--python-port` for alternate loopback ports. The defaults are 19090 through 19093 in that order.

## Check dependencies

Record the [gateway and SDK revisions](docs/M2-REFERENCE.md#matching-source-revisions) you tested. Check the SDK packages you installed, including Jackson in the Java JAR. The Python registry uses [packaging](backends/python/m2/requirements.txt) to parse distribution filenames. The Node registry uses the TypeScript SDK and Node built-ins. Check the base image digests and build tools separately.

## Before an Eclipse contribution

Read the [contribution process](https://www.eclipse.org/projects/handbook/#contributing) and the [Eclipse Contributor Agreement](https://www.eclipse.org/legal/eca/). Confirm your account email and disclose AI assistance.

Record dependency versions, licenses and Eclipse Dash results. Resolve open findings with the receiving project. Check licenses, notices, sample origins and disclosures in the exact revision you plan to submit. Arrange human review and the required intellectual property review with the project.
