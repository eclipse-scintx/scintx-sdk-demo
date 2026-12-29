# SPDX-License-Identifier: EPL-2.0
ARG SDK_INPUT=source

# Fetch pinned sources here so the same build works with Docker and Podman.
# compose.sources.yaml can replace these stages with local directories.
FROM scratch AS sdk
ADD https://github.com/eclipse-scintx/scintx-sdk-java.git#25bc31d98a389127d2558e27cd1ae684167f1f24 /
FROM scratch AS m2
ADD https://github.com/eclipse-scintx/scintx.git#e3398d1c2e1c63c383c04cc4ae1d3cf8ebcf0a3c /
FROM scratch AS python-sdk
ADD https://github.com/eclipse-scintx/scintx-sdk-python.git#a71ecdcec1eb59a183b2b15d8abaae038af14206 /
FROM scratch AS fixtures
COPY --from=python-sdk /tests /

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

# These targets only run in the optional tests profile.
FROM java AS test-java
COPY --from=sdk tests/fixtures/m2 /fixtures
COPY samples/conformance-actions.json samples/
COPY policies/package-publication.yaml policies/
COPY backends/java/m2/RegistryTest.java backends/java/m2/DecisionTest.java ./
RUN javac -encoding UTF-8 -cp sdk.jar:. -d /tmp RegistryTest.java DecisionTest.java
ENTRYPOINT ["java","-cp","sdk.jar:.:/tmp","RegistryTest","/fixtures","/tmp/jobs","samples/conformance-actions.json","policies/package-publication.yaml"]

FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS test-samples
WORKDIR /app
RUN pip install --no-cache-dir pytest==9.2.0
COPY samples/ samples/
COPY scripts/seed-catalog.py scripts/
COPY tests/test_*.py tests/official_reference.py tests/
USER 10001
CMD ["python","-B","-m","pytest","-p","no:cacheprovider","-q","tests"]
