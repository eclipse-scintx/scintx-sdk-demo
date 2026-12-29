# Provenance

The registry, browser interface and reference tests use the [Eclipse Public License 2.0](LICENSE). Preserve the copyright and SPDX notices in the source.

The Docker build installs the Java SDK from a [pinned Eclipse commit](docs/M2-REFERENCE.md#matching-source-revisions). Replay mode uses the [Eclipse M2 provider recordings](https://github.com/eclipse-scintx/scintx/tree/e3398d1c2e1c63c383c04cc4ae1d3cf8ebcf0a3c/test/e2e/testdata). Its other OSV and OSS Index responses come from the Python SDK tests and [the demo packages](samples/provider-exchanges.json).

OpenJavaesque’s source build extracts short Java SDK examples from the SDK it compiles. The pinned SDK source is copyright (c) 2026 Contributors to the Eclipse Foundation, licensed under the Eclipse Public License 2.0.

OpenAI Codex assisted with the source code, tests, documentation and browser interface. Eclipse submission requires human and intellectual property review.
