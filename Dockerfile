# SPDX-License-Identifier: EPL-2.0
# Compose supplies pinned SDK sources unless a developer selects local inputs.
ARG SDK_INPUT=source

FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS providers
COPY --from=fixtures reference/provider_fixtures.py /reference/tests/reference/
COPY --from=fixtures fixtures/m2/provider-exchanges.json /reference/tests/fixtures/m2/
COPY --from=m2 test/e2e/testdata/*_npm_lodash_4.17.20.json test/e2e/testdata/*_maven_log4j_core_2.14.1.json /m2/

FROM maven:3.9.11-eclipse-temurin-17@sha256:e4a7ace3dc0d645ed97f8d9ad0b0d3f0b14fa8d150138f27f116d7105a639b82 AS java-tools
FROM java-tools AS java-source
WORKDIR /sdk
COPY --from=sdk pom.xml LICENSE ./
COPY --from=sdk src/main ./src/main
RUN --mount=type=cache,target=/root/.m2 mvn -q -DskipTests package && cp target/*-all.jar /sdk.jar
COPY backends/java/SdkExcerpts.java ./
RUN java -cp /sdk.jar SdkExcerpts.java src/main/java /sdk-symbols.json
FROM java-tools AS java-package
COPY --from=sdk /*-all.jar /sdk.jar
# A standalone package has no matching source tree to quote.
RUN echo '{}' > /sdk-symbols.json
FROM java-${SDK_INPUT} AS java-sdk
FROM java-tools AS java
WORKDIR /app
COPY --from=java-sdk /sdk.jar /sdk-symbols.json ./
COPY backends/java/m2/Registry.java backends/java/m2/GatewayReview.java backends/java/m2/GatewayTrace.java backends/java/m2/DecisionMapping.java backends/java/m2/PolicyFile.java ./
RUN javac -encoding UTF-8 -cp sdk.jar *.java && mkdir /data && chown 10001 /data
COPY samples/outcomes.json samples/scintx-demo-*.tgz ./samples/
COPY ui/openjavaesque/ ./
USER 10001
ENTRYPOINT ["java","-cp","/app/sdk.jar:/app","Registry"]

FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS node-source
WORKDIR /sdk
COPY --from=sdk package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY --from=sdk tsconfig.json README.md LICENSE NOTICE.md ./
COPY --from=sdk src ./src
RUN mkdir /packages && npm pack --pack-destination /packages
FROM scratch AS node-package
COPY --from=sdk /*.tgz /packages/
FROM node-${SDK_INPUT} AS node-sdk
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS node
WORKDIR /app
COPY --from=node-sdk /packages/ /tmp/
RUN npm install --offline --no-audit --no-fund /tmp/*.tgz && mkdir /data && chown node /data
COPY backends/typescript/m2/*.mjs ./
COPY scripts/npm-publish-sample.mjs ./
COPY samples/outcomes.json samples/scintx-demo-*.tgz ./samples/
COPY ui/m2/registry.html ui/m2/activity.mjs ui/m2/catalog.mjs ui/m2/registry.css ./
USER node
CMD ["node","server.mjs"]

FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS python-source
WORKDIR /sdk
COPY --from=sdk pyproject.toml README.md LICENSE NOTICE.md ./
COPY --from=sdk src ./src
RUN pip wheel --no-deps --wheel-dir /packages .
FROM scratch AS python-package
COPY --from=sdk /*.whl /packages/
FROM python-${SDK_INPUT} AS python-sdk
FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS python
WORKDIR /app
COPY --from=python-sdk /packages/ /packages/
COPY backends/python/m2/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt /packages/*.whl && mkdir /data && chown 10001 /data
COPY backends/python/m2/*.py ./
COPY samples/outcomes.json samples/scintx-demo-*.tgz ./samples/
COPY ui/m2/registry.html ui/m2/activity.mjs ui/m2/catalog.mjs ui/m2/registry.css ./
USER 10001
CMD ["python","server.py"]

# These targets only run in the optional tests profile.
FROM java AS test-java
COPY --from=sdk tests/fixtures/m2 /fixtures
COPY samples/conformance-actions.json samples/
COPY policies/package-publication.yaml policies/
COPY backends/java/m2/RegistryTest.java backends/java/m2/DecisionTest.java ./
RUN javac -encoding UTF-8 -cp sdk.jar:. -d /tmp RegistryTest.java DecisionTest.java
ENTRYPOINT ["java","-cp","sdk.jar:.:/tmp","RegistryTest","/fixtures","/tmp/jobs","samples/conformance-actions.json","policies/package-publication.yaml"]

FROM node AS test-node
COPY --from=sdk tests/fixtures/m2 fixtures/m2/
COPY samples/conformance-actions.json .
COPY backends/typescript/m2/upload.mjs backends/typescript/m2/
COPY tests/upload.test.mjs tests/
CMD ["node","--test","server.test.mjs","tests/upload.test.mjs"]

FROM python AS test-python
USER root
RUN pip install --no-cache-dir pytest==9.2.0
COPY --from=sdk tests/fixtures/m2 /fixtures
ENV SCINTX_CONFORMANCE_DIR=/fixtures
COPY samples/ samples/
COPY scripts/seed-catalog.py scripts/
COPY tests/test_*.py tests/official_reference.py tests/
COPY backends/python/m2/ backends/python/m2/
USER 10001
CMD ["python","-B","-m","pytest","-p","no:cacheprovider","-q","tests","backends/python/m2/test_registry.py"]
