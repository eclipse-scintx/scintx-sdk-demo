// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import com.sun.net.httpserver.HttpServer;
import org.eclipse.scintx.sdk.Artifact.PurlArtifact;
import org.eclipse.scintx.sdk.Config;
import org.eclipse.scintx.sdk.ScintxClient;
import org.eclipse.scintx.sdk.Submission;
import org.eclipse.scintx.sdk.WaitOptions;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Standalone regression with SDK fixtures, an empty scratch directory and expected registry actions.
 */
public final class RegistryTest {
  private static final com.fasterxml.jackson.databind.ObjectMapper JSON = ScintxClient.jsonMapper();
  static void check(boolean ok, String label) {
    if (!ok) throw new AssertionError(label);
  }

  static ObjectNode read(Path base, String name) throws Exception {
    return (ObjectNode) JSON.readTree(base.resolve(name).toFile());
  }

  static void reply(com.sun.net.httpserver.HttpExchange x, int status, Object body)
      throws IOException {
    byte[] b = JSON.writeValueAsBytes(body);
    x.getRequestBody().readAllBytes();
    x.sendResponseHeaders(status, b.length);
    x.getResponseBody().write(b);
    x.close();
  }

  /** The conformance list is shared. OpenJavaesque reviews what the other registries defer. */
  static String expectedAction(JsonNode actions, String name) {
    String shared = actions.required(name).asText();
    return shared.equals("defer") ? "review" : shared;
  }

  private static void checkEvidence(String name, JsonNode terminal, JsonNode job) {
    var rows = job.required("evidence");
    var remaining = new ArrayList<JsonNode>();
    rows.forEach(remaining::add);
    for (var report : terminal.required("reports")) {
      for (var capability : report.required("capabilities").properties()) {
        for (var entry : capability.getValue().required("checks").properties()) {
          var value = entry.getValue();
          var row = remaining.stream()
              .filter(r -> r.required("reportId").equals(report.required("id"))
                  && r.required("capability").asText().equals(capability.getKey())
                  && r.required("check").asText().equals(entry.getKey()))
              .findFirst().orElseThrow();
          remaining.remove(row);
          check(row.required("provider").equals(report.required("provider"))
                  && row.required("providerRunId").equals(report.required("providerRunId"))
                  && row.required("capabilityStatus").equals(capability.getValue().required("status"))
                  && row.required("status").equals(value.required("status"))
                  && row.path("error").equals(value.path("error")),
              name + " provider attribution, status and error");
          var expected = JSON.createArrayNode();
          if (value.required("status").asText().equals("evaluated")) {
            for (var finding : value.required("findings")) {
              expected.addObject().put("id", finding.required("id").asText())
                  .put("severity", finding.required("severity").asText());
            }
          }
          check(row.required("findings").equals(expected), name + " evaluated findings");
        }
      }
    }
    check(rows.isArray() && remaining.isEmpty(),
        name + " each provider check appears exactly once");
  }

  /** Compare the SDK's local helpers with the recorded outcomes and the original policy report. */
  private static void checkSummary(JsonNode input, JsonNode report, JsonNode job) {
    record Findings(int count, String highest, boolean highOrWorse, boolean complete) {}
    String artifact = input.at("/artifact/purl").asText(input.has("artifact") ? "digest" : "content");
    var expected = switch (artifact) {
      case "pkg:npm/lodash@4.17.20" -> new Findings(3, "critical", true, true);
      case "pkg:npm/left-pad@1.3.0" -> new Findings(0, null, false, true);
      case "pkg:pypi/ruamel.yaml@0.16.0" -> new Findings(1, "medium", false, true);
      case "pkg:npm/oss-http401@1.0.0", "pkg:npm/osv-http500-oss-http500@1.0.0", "digest", "content" ->
          new Findings(0, null, false, false);
      default -> throw new AssertionError("Missing helper expectations for " + artifact);
    };
    var summary = JSON.createObjectNode()
        .put("findings", expected.count())
        .put("highestSeverity", expected.highest())
        .put("highOrWorse", expected.highOrWorse())
        .put("completeCoverage", expected.complete())
        .put("policyVerdict", report.required("policyVerdict").asText().toUpperCase(Locale.ROOT))
        .put("evidenceStatus", report.required("evidenceStatus").asText().toUpperCase(Locale.ROOT));
    for (String field : List.of("violations", "annotations", "unresolvedRules"))
      summary.put(field, report.path(field).size());
    check(job.required("summary").equals(summary), artifact + " SDK helpers: " + job.get("summary"));
  }

  private static HttpRequest fixtureRequest(String url, JsonNode input) throws IOException {
    if (input.has("artifact")) return jsonPost(url, input.required("artifact").toString()).build();
    String boundary = "registry-fixture";
    byte[] body =
        multipart(
            boundary,
            "content",
            input.required("filename").asText(),
            input.required("mediaType").asText(),
            Base64.getDecoder().decode(input.required("contentBase64").asText()));
    return HttpRequest.newBuilder(URI.create(url))
        .timeout(Duration.ofSeconds(15))
        .header("Content-Type", "multipart/form-data; boundary=" + boundary)
        .POST(HttpRequest.BodyPublishers.ofByteArray(body))
        .build();
  }

  /** Every captured input goes through the registry and SDK, including the rejected PURL. */
  static void policyCases(Path base, Path data, JsonNode actions) throws Exception {
    var current = new AtomicReference<JsonNode>();
    var requests = Collections.synchronizedList(new ArrayList<String>());
    var submitted = new AtomicReference<byte[]>();
    var mediaType = new AtomicReference<String>();
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/v1/submissions",
        x -> {
          var c = current.get();
          String path = x.getRequestURI().getPath();
          requests.add(x.getRequestMethod() + " " + path);
          boolean creating = x.getRequestMethod().equals("POST");
          if (creating) {
            submitted.set(x.getRequestBody().readAllBytes());
            mediaType.set(x.getRequestHeaders().getFirst("Content-Type"));
          }
          String file =
              creating
                  ? c.path("receipt").asText()
                  : path.endsWith("/policy-report")
                      ? c.path("policyReport").asText()
                      : c.path("terminal").asText();
          reply(x, creating ? c.required("httpStatus").asInt() : 200,
              JSON.readTree(base.resolve(file).toFile()));
        });
    server.start();
    var registry = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    try (var gateway =
        new ScintxClient(
            Config.local("http://127.0.0.1:" + server.getAddress().getPort()))) {
      var app = new Registry(gateway, null, Files.createDirectories(data), null);
      registry.createContext("/", app::route);
      registry.start();
      String url = "http://127.0.0.1:" + registry.getAddress().getPort() + "/jobs";
      var http = HttpClient.newHttpClient();
      var manifest = read(base, "manifest.json");
      int checked = 0, rejected = 0;
      for (var c : manifest.required("cases")) {
        current.set(c);
        requests.clear();
        var input = c.required("input");
        String name = c.required("name").asText();
        var response =
            http.send(fixtureRequest(url, input), HttpResponse.BodyHandlers.ofByteArray());
        var job = JSON.readTree(response.body());
        check(response.statusCode() == 202
                && response.headers().firstValue("Location").orElseThrow()
                    .equals("/jobs/" + job.required("id").asText()),
            name + " durable registry receipt");
        if (input.has("artifact")) {
          check(input.equals(JSON.readTree(submitted.get())),
              name + " SDK sends the original artifact without a policy override");
        } else {
          String boundary = mediaType.get().substring("multipart/form-data; boundary=".length());
          check(Arrays.equals(submitted.get(), multipart(boundary, "content",
                  input.required("filename").asText(), input.required("mediaType").asText(),
                  Base64.getDecoder().decode(input.required("contentBase64").asText()))),
              name + " SDK sends only the original file and metadata");
        }
        app.tick();
        var done = read(data, job.path("id").asText() + ".json");
        if (!c.hasNonNull("terminal")) {
          check(requests.equals(List.of("POST /v1/submissions"))
                  && done.required("status").asText().equals("error")
                  && !done.required("visible").asBoolean() && done.required("action").isNull()
                  && done.required("reason").asText().contains("HTTP 422"),
              name + " rejected input remains private without a retry");
          rejected++;
          continue;
        }
        var terminal = read(base, c.required("terminal").asText());
        String resource = "GET /v1/submissions/" + terminal.required("id").asText();
        check(requests.equals(List.of("POST /v1/submissions", resource, resource + "/policy-report")),
            name + " one submission, poll and policy read");
        var report = read(base, c.path("policyReport").asText());
        String expected = expectedAction(actions, name);
        check(done.required("snapshot").equals(terminal)
                && done.required("gatewayStatus").equals(terminal.required("status"))
                && report.equals(terminal.required("policyReport"))
                && report.required("policy").equals(manifest.at("/policy/default")),
            name + " complete authoritative snapshot and gateway default policy");
        check(done.path("action").asText().equals(expected), name + ": " + done.path("action"));
        check(done.path("visible").booleanValue() == expected.equals("allow"), name + " visibility");
        String verdict = c.path("expectedPolicyVerdict").asText();
        check(
            done.path("gatewayPolicyVerdict").asText().equals(verdict)
                && done.path("gatewayEvidenceStatus").asText().equals(c.path("expectedEvidenceStatus").asText())
                && done.path("policyReport").equals(report)
                && !done.path("reason").asText().isBlank(),
            name + " gateway policy report");
        var decision = done.required("decision");
        check(
            decision.path("byVerdict").asText().equals(
                    Map.of("satisfied", "allow", "violated", "deny", "undetermined", "review").get(verdict))
                && decision.path("action").asText().equals(expected)
                && decision.path("rule").equals(done.path("rule"))
                && decision.path("reason").equals(done.path("reason"))
                && decision.path("at").asText().endsWith("Z"),
            name + " keeps the verdict apart from the registry decision: " + decision);
        check(!done.at("/policyRules/available").asBoolean(true), name + " has no policy file to explain");
        checkEvidence(name, terminal, done);
        checkSummary(input, report, done);
        checked++;
      }
      check(checked == 7 && checked == actions.size() && rejected == 1, "every manifest case");
    } finally {
      registry.stop(0);
      server.stop(0);
    }
  }

  private static byte[] multipart(String boundary, String name, String filename, byte[] data)
      throws IOException {
    return multipart(boundary, name, filename, "application/octet-stream", data);
  }

  private static byte[] multipart(
      String boundary, String name, String filename, String mediaType, byte[] data)
      throws IOException {
    var body = new ByteArrayOutputStream();
    body.write(
        ("--"
                + boundary
                + "\r\nContent-Disposition: form-data; name=\""
                + name
                + "\"; filename=\""
                + filename
                + "\"\r\nContent-Type: " + mediaType + "\r\n\r\n")
            .getBytes(StandardCharsets.UTF_8));
    body.write(data);
    body.write(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.US_ASCII));
    return body.toByteArray();
  }

  private static ObjectNode contentMeta(byte[] file) throws Exception {
    var digest = java.security.MessageDigest.getInstance("SHA-256").digest(file);
    var artifact = JSON.createObjectNode();
    artifact.putObject("contentMeta").put("sha256", HexFormat.of().formatHex(digest))
        .put("sizeBytes", file.length).put("filename", "package.jar").put("mediaType", "application/java-archive");
    return artifact;
  }

  private static ObjectNode sha256(String value) {
    var artifact = JSON.createObjectNode();
    artifact.putObject("digest").put("algorithm", "sha256").put("value", value);
    return artifact;
  }

  /** One submission with the artifacts named by the gateway's snapshot and policy report. */
  private record Guard(String name, JsonNode submitted, JsonNode scanned, JsonNode reported,
      JsonNode reportChange, String status, String action) {}

  /** Submit over HTTP, let the worker finish and check every public view of the job. */
  private static void publicationGuards(Path base, Path data) throws Exception {
    byte[] file = "uploaded package".getBytes(StandardCharsets.UTF_8);
    var none = JSON.createObjectNode();
    var guards = new ArrayList<Guard>();
    var purl = JSON.createObjectNode().put("purl", "pkg:npm/left-pad@1.3.0");
    var others = new LinkedHashMap<JsonNode, JsonNode>();
    others.put(purl, JSON.createObjectNode().put("purl", "pkg:npm/other@1.0.0"));
    others.put(sha256("ab".repeat(32)), sha256("cd".repeat(32)));
    others.put(contentMeta(file), contentMeta("another package".getBytes(StandardCharsets.UTF_8)));
    others.forEach((artifact, other) -> {
      String kind = artifact.fieldNames().next();
      guards.add(new Guard("same-" + kind, artifact, artifact, artifact, none, "terminal", "allow"));
      guards.add(new Guard("other-" + kind, artifact, other, other, none, "error", null));
      guards.add(new Guard("snapshot-of-other-" + kind, artifact, other, artifact, none, "error", null));
      guards.add(new Guard("report-on-other-" + kind, artifact, artifact, other, none, "error", null));
    });
    var rule = JSON.createObjectNode().put("id", "known-malware").put("description", "Known malware");
    rule.putArray("matches");
    var outage = rule.deepCopy().put("id", "provider-run-incomplete");
    var changes = new LinkedHashMap<String, ObjectNode>();
    changes.put("satisfied-with-violation", none.deepCopy().set("violations", JSON.createArrayNode().add(rule)));
    changes.put("satisfied-with-incomplete-run", none.deepCopy().set("violations", JSON.createArrayNode().add(outage)));
    changes.put("satisfied-with-unresolved-rule",
        none.deepCopy().set("unresolvedRules", JSON.createArrayNode().add("known-malware")));
    changes.put("satisfied-after-failed-evaluation", none.deepCopy().put("evaluationStatus", "failed"));
    // The publication policy reports an outage as an annotation, so its verdict stays satisfied.
    changes.put("satisfied-with-partial-evidence", none.deepCopy().put("evidenceStatus", "partial")
        .set("annotations", JSON.createArrayNode().add(outage)));
    // A policy without that annotation still must not publish on incomplete evidence.
    for (String evidence : List.of("partial", "unavailable", "future"))
      changes.put("satisfied-with-only-" + evidence + "-evidence", none.deepCopy().put("evidenceStatus", evidence));
    changes.forEach((name, change) ->
        guards.add(new Guard(name, purl, purl, purl, change, "terminal", "review")));
    guards.add(new Guard("violated-without-violation", purl, purl, purl,
        none.deepCopy().put("policyVerdict", "violated"), "terminal", "deny"));

    var receipt = read(base, "cases/02-clean-package.receipt.json");
    var clean = read(base, "cases/02-clean-package.terminal.json");
    var current = new AtomicReference<Guard>();
    var app = new AtomicReference<Registry>();
    var upstream = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    upstream.createContext("/v1/submissions", x -> {
      var guard = current.get();
      var report = clean.required("policyReport").<ObjectNode>deepCopy();
      report.set("artifact", guard.reported());
      report.setAll((ObjectNode) guard.reportChange());
      if (x.getRequestMethod().equals("POST")) {
        reply(x, 202, receipt.deepCopy().set("artifact", guard.submitted()));
      } else if (x.getRequestURI().getPath().endsWith("/policy-report")) {
        reply(x, 200, report);
      } else {
        var snapshot = clean.deepCopy();
        snapshot.remove("policyReport");
        snapshot.set("artifact", guard.scanned());
        ((ObjectNode) snapshot.required("aggregateReport")).set("artifact", guard.scanned());
        for (String field : List.of("policyVerdict", "evidenceStatus")) snapshot.set(field, report.get(field));
        reply(x, 200, snapshot);
      }
    });
    upstream.start();
    var http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    http.createContext("/", x -> app.get().route(x));
    http.start();
    try (var gateway =
        new ScintxClient(Config.local("http://127.0.0.1:" + upstream.getAddress().getPort()))) {
      String origin = "http://127.0.0.1:" + http.getAddress().getPort();
      var client = HttpClient.newHttpClient();
      for (var guard : guards) {
        current.set(guard);
        app.set(new Registry(gateway, null, data.resolve(guard.name()), null));
        var input = JSON.createObjectNode();
        if (guard.submitted().has("contentMeta"))
          input.put("filename", "package.jar").put("mediaType", "application/java-archive")
              .put("contentBase64", Base64.getEncoder().encodeToString(file));
        else input.set("artifact", guard.submitted());
        var response = client.send(fixtureRequest(origin + "/jobs", input), HttpResponse.BodyHandlers.ofString());
        check(response.statusCode() == 202, guard.name() + " accepted: " + response.body());
        String id = JSON.readTree(response.body()).required("id").asText();
        app.get().tick();
        boolean published = "allow".equals(guard.action());
        var listed = new ArrayList<String>();
        send(client, origin, "/packages", null, 200).required("packages")
            .forEach(row -> listed.add(row.required("jobId").asText()));
        check(listed.equals(published ? List.of(id) : List.of()), guard.name() + " public catalog: " + listed);
        var job = send(client, origin, "/jobs/" + id, null, 200);
        check(job.required("visible").asBoolean() == published
                && send(client, origin, "/api/scans", null, 200).at("/scans/0/visible").asBoolean() == published,
            guard.name() + " job and scan visibility");
        check(job.required("status").asText().equals(guard.status())
                && Objects.equals(job.required("action").textValue(), guard.action()),
            guard.name() + " outcome: " + job.path("status") + " " + job.path("action"));
        if (guard.action() == null)
          check(job.required("reason").asText().equals("Cannot verify the scanned artifact"),
              guard.name() + " reason: " + job.path("reason"));
      }
    } finally {
      http.stop(0);
      upstream.stop(0);
    }
  }

  /** The registry reads its mode from the environment, so this check needs its own process. */
  private static void officialMode(Path data) throws Exception {
    var command = new ProcessBuilder(
        Path.of(System.getProperty("java.home"), "bin", "java").toString(),
        "-cp", System.getProperty("java.class.path"), OfficialMode.class.getName(), data.toString());
    command.environment().put("SCINTX_REFERENCE_MODE", "official");
    var process = command.inheritIO().start();
    try {
      check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0, "official reference mode");
    } finally {
      process.destroyForcibly();
    }
  }

  /** The reference fixture server reports any other package as clean, so it would be published. */
  static final class OfficialMode {
    public static void main(String[] args) throws Exception {
      Path data = Files.createDirectories(Path.of(args[0]));
      Files.writeString(data.resolve("outcomes.json"),
          "{\"referenceMode\":\"official\",\"samples\":[{\"purl\":\"pkg:npm/lodash@4.18.0\"}]}");
      var requests = new AtomicInteger();
      var upstream = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      upstream.createContext("/", x -> {
        requests.incrementAndGet();
        reply(x, 500, JSON.createObjectNode());
      });
      upstream.start();
      var http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      try (var gateway =
          new ScintxClient(Config.local("http://127.0.0.1:" + upstream.getAddress().getPort()))) {
        var app = new Registry(gateway, null, data.resolve("jobs"), null, data, data);
        http.createContext("/", app::route);
        http.start();
        String origin = "http://127.0.0.1:" + http.getAddress().getPort();
        var client = HttpClient.newHttpClient();
        for (String purl : List.of("pkg:npm/lodash@4.18.1", "pkg:npm/lodash", " pkg:npm/lodash@4.18.0")) {
          var input = JSON.createObjectNode().put("purl", purl);
          for (String route : List.of("/jobs", "/api/check"))
            check(send(client, origin, route, input.toString(), 422).path("error").asText()
                .equals("Choose a package URL from the official M2 samples"), route + " refuses " + purl);
        }
        check(requests.get() == 0, "refused package URLs never reach the gateway");
        check(send(client, origin, "/api/scans", null, 200).required("scans").isEmpty()
            && send(client, origin, "/packages", null, 200).required("packages").isEmpty(),
            "refused package URLs create no job or public release");
        var reference = JSON.createObjectNode().put("purl", "pkg:npm/lodash@4.18.0");
        send(client, origin, "/jobs", reference.toString(), 202);
        check(requests.get() > 0, "a reference package URL reaches the gateway");
      } finally {
        http.stop(0);
        upstream.stop(0);
      }
    }
  }

  private static void uploads(Path base, Path data) throws Exception {
    var wire = new AtomicReference<byte[]>();
    var wireType = new AtomicReference<String>();
    var post = new AtomicInteger();
    String boundary = "Demo-boundary", filename = "release café;v1.jar";
    byte[] payload = new byte[65536 + 100];
    new Random(7).nextBytes(payload);
    byte[] lookalike =
        ("\r\n--" + boundary + "X\r\n--" + boundary + "--X\r\n")
            .getBytes(StandardCharsets.US_ASCII);
    System.arraycopy(lookalike, 0, payload, 65530, lookalike.length);
    var receipt = read(base, "cases/11-content-upload.receipt.json");
    var terminal = read(base, "cases/11-content-upload.terminal.json");
    var digestReceipt = read(base, "cases/09-digest-sha256.receipt.json");
    var digestTerminal = read(base, "cases/09-digest-sha256.terminal.json");
    var policy = read(base, "cases/11-content-upload.policy-report.json");
    var digestPolicy = read(base, "cases/09-digest-sha256.policy-report.json");
    var upstream = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    upstream.createContext(
        "/v1/submissions",
        x -> {
          boolean create = x.getRequestMethod().equals("POST");
          if (create) {
            post.incrementAndGet();
            wire.set(x.getRequestBody().readAllBytes());
            wireType.set(x.getRequestHeaders().getFirst("Content-Type"));
          }
          String path = x.getRequestURI().getPath();
          boolean report = !create && path.endsWith("/policy-report");
          boolean digest =
              create
                  ? wireType.get().startsWith("application/json")
                  : path.contains(digestReceipt.path("id").textValue());
          byte[] b =
              JSON.writeValueAsBytes(
                  create
                      ? (digest ? digestReceipt : receipt)
                      : report
                          ? (digest ? digestPolicy : policy)
                          : (digest ? digestTerminal : terminal));
          x.sendResponseHeaders(create ? 202 : 200, b.length);
          x.getResponseBody().write(b);
          x.close();
        });
    upstream.start();
    try (var gateway =
        new ScintxClient(
            Config.local("http://127.0.0.1:" + upstream.getAddress().getPort()))) {
      Files.createDirectories(data);
      Path ui = Files.createDirectory(data.resolve("ui")).resolve("registry.html");
      Files.writeString(
          ui,
          "<html data-lang='__REGISTRY_LANGUAGE__'"
              + " data-mode='__REGISTRY_MONITOR__'><title>__REGISTRY_BRAND__</title><h1>__REGISTRY_NAME__"
              + " at __REGISTRY_BRAND__</h1></html>");
      Path catalog = Files.createDirectory(data.resolve("catalog"));
      var app = new Registry(gateway, null, data, ui, catalog, data.resolve("samples"));
      http.createContext("/", app::route);
      http.start();
      String origin = "http://127.0.0.1:" + http.getAddress().getPort();
      var client = HttpClient.newHttpClient();
      checkCuratedExamples(client, origin, catalog);
      var identity =
          client.send(
              HttpRequest.newBuilder(URI.create(origin + "/api/registry")).build(),
              HttpResponse.BodyHandlers.ofString());
      var expected =
          JSON
              .createObjectNode()
              .put("language", "java")
              .put("name", "Java")
              .put("monitor", "registry-polling");
      check(expected.equals(JSON.readTree(identity.body())), "registry identity");
      checkUiAssets(client, origin, ui);
      var source =
          client.send(
              HttpRequest.newBuilder(URI.create(origin + "/api/registry-source?path=secrets"))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      check(
          source.statusCode() == 200
              && source
                  .headers()
                  .firstValue("Content-Type")
                  .orElse("")
                  .equals("text/plain; charset=utf-8")
              && source.body().contains("public final class Registry {"),
          "fixed Java source");
      for (var file : Map.of(
          "registry", List.of("client", "shutdown", "input", "upload", "receipt", "quick_check",
              "timeout_catches", "timeout", "scan_job", "verify", "visibility"),
          "gateway", List.of("imports", "submit", "evaluate_sync", "evaluate", "run_scan", "handle_wait",
              "background", "resume", "aggregate", "registry_poll", "poll_once", "policy_read",
              "summary", "policy", "evidence", "status"),
          "decision", List.of("decision", "annotations"),
          "policy", List.of("rule_marks")).entrySet()) {
        var request = HttpRequest.newBuilder(URI.create(origin + "/api/" + file.getKey() + "-source")).build();
        String snippets = client.send(request, HttpResponse.BodyHandlers.ofString()).body().replace("\r\n", "\n");
        for (String id : file.getValue()) {
          int begin = snippets.indexOf("// snippet:start " + id + "\n");
          int end = snippets.indexOf("// snippet:end " + id + "\n");
          check(begin >= 0 && end > begin
              && begin == snippets.lastIndexOf("// snippet:start " + id + "\n")
              && end == snippets.lastIndexOf("// snippet:end " + id + "\n"),
              "paired snippet markers for " + id);
        }
      }
      check(
          client
              .send(
                  HttpRequest.newBuilder(URI.create(origin + "/")).build(),
                  HttpResponse.BodyHandlers.ofString())
              .body()
              .equals(
                  "<html data-lang='java' data-mode='registry-polling'><title>OpenJavaesque</title>"
                      + "<h1>Java at OpenJavaesque</h1></html>"),
          "first response renders the Java theme and OpenJavaesque brand");
      var jobs =
          HttpRequest.newBuilder(URI.create(origin + "/jobs"))
              .header("Content-Type", "multipart/form-data; boundary=\"" + boundary + "\"");
      var valid = multipart(boundary, "content", filename, payload);
      var response =
          client.send(
              jobs.POST(HttpRequest.BodyPublishers.ofByteArray(valid)).build(),
              HttpResponse.BodyHandlers.ofString());
      check(response.statusCode() == 202, response.body());
      var job = JSON.readTree(response.body());
      var scansRequest = HttpRequest.newBuilder(URI.create(origin + "/api/scans")).build();
      var scan = JSON.readTree(client.send(scansRequest, HttpResponse.BodyHandlers.ofString()).body()).at("/scans/0");
      check(scan.path("jobId").equals(job.path("id")) && scan.path("label").asText().equals(filename)
          && scan.path("status").asText().equals("pending") && scan.path("gatewayStatus").asText().equals("accepted")
          && scan.path("action").isNull() && !scan.path("visible").asBoolean() && !scan.has("snapshot")
          && scan.path("createdAt").asText().endsWith("Z"), "accepted private file listed in scan index");
      check(
          job.path("inputKind").asText().equals("content")
              && job.path("filename").asText().equals(filename)
              && job.path("purl").isNull(),
          "file job identity");
      String outgoingBoundary = wireType.get().substring("multipart/form-data; boundary=".length());
      check(
          Arrays.equals(multipart(outgoingBoundary, "content", filename, payload), wire.get()),
          "unaltered SDK file bytes, filename and media type");
      app.tick();
      var persisted = read(data, job.path("id").asText() + ".json");
      for (int i = 0; i < 3; i++) {
        var view =
            client.send(
                HttpRequest.newBuilder(URI.create(origin + "/jobs/" + job.path("id").asText()))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
        check(
            persisted
                .path("activity")
                .equals(JSON.readTree(view.body()).path("activity")),
            "browser reads leave activity unchanged");
      }
      check(
          persisted.path("action").asText().equals("review")
              && !persisted.path("visible").asBoolean()
              && persisted.path("filename").asText().equals(filename),
          "unsupported upload terminal decision");
      byte[] multiple =
          multipart(
              boundary,
              "content",
              filename,
              ("file1\r\n--"
                      + boundary
                      + " \t\r\nContent-Disposition: form-data; name=\"extra\"\r\n\r\nfile2")
                  .getBytes(StandardCharsets.UTF_8));
      for (byte[] bad :
          List.of(
              multipart(boundary, "other", filename, payload),
              multipart(boundary, "content", "", payload),
              multipart(boundary, "content", filename, new byte[0]),
              Arrays.copyOf(valid, valid.length - 5),
              multiple)) {
        check(
            client
                    .send(
                        jobs.POST(HttpRequest.BodyPublishers.ofByteArray(bad)).build(),
                        HttpResponse.BodyHandlers.ofString())
                    .statusCode()
                == 400,
            "malformed upload");
      }
      try (var raw = new Socket("127.0.0.1", http.getAddress().getPort())) {
        raw.setSoTimeout(5000);
        raw.getOutputStream()
            .write(
                ("POST /jobs HTTP/1.1\r\n"
                        + "Host: localhost\r\n"
                        + "Content-Type: multipart/form-data; boundary="
                        + boundary
                        + "\r\nContent-Length: "
                        + (Registry.MAX_CONTENT + 65537)
                        + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
        raw.shutdownOutput();
        check(
            new BufferedReader(
                    new InputStreamReader(raw.getInputStream(), StandardCharsets.US_ASCII))
                .readLine()
                .contains("413"),
            "oversized multipart rejection");
      }
      Path oversized = Files.createTempFile(data, "size-limit-", ".body");
      try {
        try (var envelope = new RandomAccessFile(oversized.toFile(), "rw")) {
          envelope.write(
              ("--"
                      + boundary
                      + "\r\n"
                      + "Content-Disposition: form-data; name=\"content\";"
                      + " filename=\"large.bin\"\r\n\r\n")
                  .getBytes(StandardCharsets.US_ASCII));
          envelope.seek(envelope.getFilePointer() + Registry.MAX_CONTENT + 1);
          envelope.write(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.US_ASCII));
        }
        var error =
            client.send(
                jobs.POST(HttpRequest.BodyPublishers.ofFile(oversized)).build(),
                HttpResponse.BodyHandlers.ofString());
        check(error.statusCode() == 413, "content over 64 MiB inside permitted envelope");
      } finally {
        Files.deleteIfExists(oversized);
      }
      check(post.get() == 1, "malformed uploads must not reach gateway");
      var jsonJobs =
          HttpRequest.newBuilder(URI.create(origin + "/jobs"))
              .header("Content-Type", "application/json");
      for (var input : Map.of("sha256", 64, "sha384", 96, "sha512", 128).entrySet()) {
        String value = "A".repeat(input.getValue());
        var request = JSON.createObjectNode();
        var expectedDigest =
            request.putObject("digest").put("algorithm", input.getKey()).put("value", value);
        var responseDigest =
            client.send(
                jsonJobs.POST(HttpRequest.BodyPublishers.ofString(request.toString())).build(),
                HttpResponse.BodyHandlers.ofString());
        check(responseDigest.statusCode() == 202, responseDigest.body());
        var created = JSON.readTree(responseDigest.body());
        expectedDigest.put("value", value.toLowerCase(Locale.ROOT));
        check(
            created.path("digest").equals(expectedDigest)
                && created.path("inputKind").asText().equals("digest")
                && created.path("purl").isNull()
                && created.path("filename").isNull(),
            "digest job shape");
        check(
            JSON.readTree(wire.get()).at("/artifact/digest").equals(expectedDigest),
            "SDK forwards canonical digest");
        app.tick();
        var done = read(data, created.path("id").asText() + ".json");
        var newest = app.listedScans().at("/scans/0");
        check(newest.path("jobId").equals(created.path("id")) && newest.path("digest").equals(expectedDigest)
            && newest.path("label").asText().equals(input.getKey() + ":" + value.toLowerCase(Locale.ROOT))
            && newest.path("gatewayStatus").asText().equals("failed") && newest.path("gatewayPolicyVerdict").asText().equals("undetermined") && newest.path("action").asText().equals("review")
            && !newest.path("visible").asBoolean() && newest.path("updatedAt").asText().endsWith("Z")
            && app.listedPackages().path("packages").isEmpty(), "newest terminal private digest remains in scan index only");
        check(
            done.path("digest").equals(expectedDigest)
                && done.path("action").asText().equals("review"),
            "digest survives terminal decision");
        for (String invalid :
            List.of(
                request.deepCopy().put("purl", "pkg:npm/a@1").toString(),
                "{\"unknown\":true}",
                "{\"digest\":{\"algorithm\":\"md5\",\"value\":\"" + value + "\"}}",
                "{\"digest\":{\"algorithm\":\"sha256\",\"value\":\"AA\"}}",
                "{\"digest\":{\"algorithm\":\"sha256\",\"value\":\"" + "x".repeat(64) + "\"}}",
                "{\"digest\":{\"algorithm\":\"sha256\",\"value\":\""
                    + value
                    + "\",\"extra\":0}}")) {
          check(
              client
                      .send(
                          jsonJobs.POST(HttpRequest.BodyPublishers.ofString(invalid)).build(),
                          HttpResponse.BodyHandlers.ofString())
                      .statusCode()
                  == 400,
              "invalid digest");
        }
      }
      check(post.get() == 4, "invalid digests were rejected before gateway POST");
      try (var files = Files.newDirectoryStream(data, "upload-*.multipart")) {
        check(!files.iterator().hasNext(), "finished spools removed");
      }
      Files.createFile(data.resolve("upload-orphan.multipart"));
      new Registry(gateway, null, data, ui);
      check(!Files.exists(data.resolve("upload-orphan.multipart")), "interrupted spool removed");
    } finally {
      http.stop(0);
      upstream.stop(0);
    }
  }

  private static void checkUiAssets(HttpClient client, String origin, Path ui) throws Exception {
    record Asset(String name, String type, String body) {}
    var text = HttpResponse.BodyHandlers.ofString();
    for (var asset :
        List.of(
            new Asset("workbench.mjs", "text/javascript", "export const workbench = true;"),
            new Asset("source.mjs", "text/javascript", "export const source = true;"),
            new Asset("sdk-preview.mjs", "text/javascript", "export const preview = true;"),
            new Asset("sdk-symbols.json", "application/json", "{}"),
            new Asset("views.mjs", "text/javascript", "export const views = true;"),
            new Asset("icons.mjs", "text/javascript", "export const icons = true;"),
            new Asset("workbench.css", "text/css", "body { margin: 0; }"))) {
      Files.writeString(ui.resolveSibling(asset.name()), asset.body());
      var request = HttpRequest.newBuilder(URI.create(origin + "/" + asset.name())).build();
      var response = client.send(request, text);
      check(response.statusCode() == 200 && response.body().equals(asset.body()), asset.name());
      check(
          response.headers().firstValue("Content-Type").orElse("").equals(asset.type() + "; charset=utf-8"),
          "content type for " + asset.name());
    }
    Files.writeString(ui.resolveSibling("other.mjs"), "unlisted");
    for (String path : List.of("/other.mjs", "/catalog.mjs", "/activity.mjs", "/workbench.mjs?path=other.mjs")) {
      var request = HttpRequest.newBuilder(URI.create(origin + path)).build();
      check(client.send(request, text).statusCode() == 404, "unknown asset " + path);
    }
  }

  private static void checkCuratedExamples(HttpClient client, String origin, Path catalog) throws Exception {
    var request = HttpRequest.newBuilder(URI.create(origin + "/api/examples")).build();
    var text = HttpResponse.BodyHandlers.ofString();
    var wanted = JSON.createObjectNode();
    wanted.putArray("examples").addObject().put("key", "sample").put("label", "Published sample")
        .put("jobId", "job-1").put("action", "allow").put("status", "completed").put("inputKind", "purl");
    Files.writeString(catalog.resolve("node.json"), wanted.toString());
    var empty = client.send(request, text);
    check(empty.statusCode() == 200 && empty.body().equals("{\"examples\":[]}"), "missing Java index");
    var stored = wanted.deepCopy();
    ((ObjectNode) stored.at("/examples/0")).put("internal", "hidden");
    Path file = catalog.resolve("java.json");
    Files.writeString(file, stored.toString());
    for (int i = 0; i < 2; i++) {
      var response = client.send(request, text);
      check(response.statusCode() == 200 && JSON.readTree(response.body()).equals(wanted),
          "read-only curated Java index");
    }
    var publicList = client.send(HttpRequest.newBuilder(URI.create(origin + "/packages")).build(), text);
    check(JSON.readTree(publicList.body()).path("packages").isEmpty(), "examples do not publish jobs");
    for (String invalid : List.of("{\"examples\":", "{\"examples\":[{\"key\":\"sample\"}]}")) {
      Files.writeString(file, invalid);
      var response = client.send(request, text);
      check(response.statusCode() == 503 && JSON.readTree(response.body()).path("error")
          .asText().equals("Example catalog unavailable"), "invalid catalog");
    }
  }

  private static HttpRequest.Builder jsonPost(String url, String body) {
    return HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(15))
        .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
  }

  private static void checkDownloads(HttpClient client, String origin, Path samples) throws Exception {
    var json = "{\"samples\":[]}";
    Files.writeString(samples.resolve("outcomes.json"), json);
    var manifest = client.send(HttpRequest.newBuilder(URI.create(origin + "/samples/outcomes.json")).build(),
        HttpResponse.BodyHandlers.ofString());
    check(manifest.statusCode() == 200 && manifest.body().equals(json)
        && manifest.headers().firstValue("Content-Type").orElse("").startsWith("application/json"),
        "downloadable outcome manifest");
    for (String action : List.of("allow", "review", "deny", "defer")) {
      String name = "scintx-demo-" + action + "-1.0.0.tgz";
      byte[] bytes = {0, 127, -1, (byte) action.length()};
      Files.write(samples.resolve(name), bytes);
      var archive = client.send(HttpRequest.newBuilder(URI.create(origin + "/samples/" + name)).build(),
          HttpResponse.BodyHandlers.ofByteArray());
      check(archive.statusCode() == 200 && Arrays.equals(bytes, archive.body())
          && archive.headers().firstValue("Content-Type").orElse("").equals("application/gzip")
          && archive.headers().firstValue("Content-Disposition").orElse("").contains(name), "sample " + name);
    }
    Files.writeString(samples.resolve("unlisted.txt"), "outside the download list");
    for (String name : List.of("unlisted.txt", "%2E%2E%2Fseed-token", "outcomes.json?path=other")) {
      var response = client.send(HttpRequest.newBuilder(URI.create(origin + "/samples/" + name)).build(),
          HttpResponse.BodyHandlers.discarding());
      check(response.statusCode() == 404, "unknown download " + name);
    }
  }

  private static void resetAndDownloads(Path base, Path data) throws Exception {
    Files.createDirectories(data);
    var samples = Files.createDirectory(data.resolve("samples"));
    var catalog = Files.createDirectory(data.resolve("catalog"));
    var started = new CountDownLatch(3); // Two receipt requests and one status read.
    var releasePoll = new CountDownLatch(1);
    var releaseReceipts = new CountDownLatch(1);
    var heldPoll = new AtomicReference<String>();
    var receipt = read(base, "cases/02-clean-package.receipt.json");
    var clean = read(base, "cases/02-clean-package.terminal.json");
    String recorded = receipt.path("id").asText();
    var purls = new ConcurrentHashMap<String, String>();
    var upstream = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var upstreamThreads = Executors.newCachedThreadPool();
    upstream.setExecutor(upstreamThreads);
    upstream.createContext("/v1/submissions", x -> {
      try {
        boolean create = x.getRequestMethod().equals("POST");
        String path = x.getRequestURI().getPath();
        String id = create ? "submission-" + UUID.randomUUID().toString().replace("-", "") : path.split("/")[3];
        if (create) purls.put(id, JSON.readTree(x.getRequestBody().readAllBytes()).at("/artifact/purl").asText());
        boolean hold = create ? purls.get(id).contains("held-") : id.equals(heldPoll.get());
        if (hold) {
          started.countDown();
          check((create ? releaseReceipts : releasePoll).await(15, TimeUnit.SECONDS), "timed out waiting for reset");
        }
        JsonNode body = create ? receipt : path.endsWith("/policy-report") ? clean.get("policyReport") : clean;
        reply(x, create ? 202 : 200, JSON.readTree(body.toString().replace(recorded, id)
            .replace(receipt.at("/artifact/purl").asText(), purls.get(id))));
      } catch (InterruptedException stopped) {
        x.close();
      }
    });
    upstream.start();
    var gateway = new ScintxClient(Config.local("http://127.0.0.1:" + upstream.getAddress().getPort()));
    var app = new Registry(gateway, null, data, null, catalog, samples);
    var threads = Executors.newCachedThreadPool();
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.setExecutor(threads);
    server.createContext("/", app::route);
    server.start();
    try {
      String origin = "http://127.0.0.1:" + server.getAddress().getPort();
      var client = HttpClient.newHttpClient();
      var text = HttpResponse.BodyHandlers.ofString();
      checkDownloads(client, origin, samples);
      String resetUrl = origin + "/api/reset-submissions";
      var reset = jsonPost(resetUrl, "{\"confirm\":true}").build();
      String purl = "pkg:npm/demo@1.0.0";
      var legacy = app.submit(purl);
      var user = app.submit(purl); // Same artifact as the seed, separate publication.
      app.tick();
      var pending = app.submit(purl);
      check(app.listedPackages().path("packages").size() == 2, "two published jobs before reset");
      check(client.send(jsonPost(resetUrl, "{\"confirm\":false}").build(), text).statusCode() == 400,
          "reset requires explicit confirmation");
      var form = HttpRequest.newBuilder(URI.create(resetUrl)).header("Content-Type", "text/plain")
          .POST(HttpRequest.BodyPublishers.ofString("{\"confirm\":true}")).build();
      check(client.send(form, text).statusCode() == 415, "reset requires JSON");
      Path index = catalog.resolve("java.json");
      Files.writeString(index, "{");
      check(client.send(reset, text).statusCode() == 503 && app.listedScans().path("scans").size() == 3,
          "unreadable seed index preserves all jobs");
      var saved = JSON.createObjectNode();
      saved.putArray("examples").addObject().put("key", "legacy").put("label", "Legacy seed")
          .put("jobId", legacy.path("id").textValue()).put("action", "allow")
          .put("status", "completed").put("inputKind", "purl");
      Files.writeString(index, saved.toString());
      String token = "a".repeat(64);
      Files.writeString(catalog.resolve("seed-token"), token + "\n");
      String jobsUrl = origin + "/jobs";
      var heldUser = jsonPost(jobsUrl, "{\"purl\":\"pkg:npm/held-user@1\"}");
      var heldSeed = jsonPost(jobsUrl, "{\"purl\":\"pkg:npm/held-seed@1\"}");
      check(client.send(heldSeed.copy().header("X-Scintx-Seed", "b".repeat(64)).build(), text).statusCode() == 403,
          "untrusted seed token cannot create a protected job");
      heldPoll.set(pending.path("submissionId").textValue());
      var polling = threads.submit(app::tick);
      var userPost = client.sendAsync(heldUser.build(), text);
      var seedPost = client.sendAsync(heldSeed.header("X-Scintx-Seed", token).build(), text);
      check(started.await(10, TimeUnit.SECONDS), "both creates and poll reached the gateway");
      var response = client.send(reset, text);
      check(response.statusCode() == 200 && JSON.readTree(response.body()).path("removed").asInt() == 3,
          "reset removes the completed, polling and unacknowledged user submissions");
      // Finish the old tick before the new seed becomes eligible for polling.
      // Otherwise the same tick can publish it as it iterates the live jobs map.
      releasePoll.countDown();
      polling.get(10, TimeUnit.SECONDS);
      releaseReceipts.countDown();
      check(userPost.get(10, TimeUnit.SECONDS).statusCode() == 409, "late create receipt stays deleted");
      var newSeed = seedPost.get(10, TimeUnit.SECONDS);
      check(newSeed.statusCode() == 202, "seed in flight before indexing survives reset");
      String newSeedId = JSON.readTree(newSeed.body()).path("id").textValue();
      var again = client.send(reset, text);
      check(JSON.readTree(again.body()).path("removed").asInt(-1) == 0, "idempotent reset");
      for (var erased : List.of(user, pending)) {
        var old = HttpRequest.newBuilder(URI.create(origin + "/jobs/" + erased.path("id").textValue())).build();
        check(client.send(old, text).statusCode() == 404, "removed jobs are no longer addressable");
      }
      var reopened = new Registry(gateway, null, data, null, catalog, samples);
      Set<String> remaining = new HashSet<>();
      reopened.listedScans().path("scans").forEach(scan -> remaining.add(scan.path("jobId").textValue()));
      check(remaining.equals(Set.of(legacy.path("id").textValue(), newSeedId)),
          "late poll and create responses cannot resurrect deleted jobs after reopening");
      var published = reopened.listedPackages().path("packages");
      check(published.size() == 1 && published.get(0).path("jobId").equals(legacy.path("id")),
          "public catalog retains only the published seed");
      reopened.tick();
      check(reopened.listedPackages().path("packages").size() == 2,
          "the new seed can be published on the next tick");
    } finally {
      releasePoll.countDown();
      releaseReceipts.countDown();
      server.stop(0);
      threads.shutdownNow();
      upstream.stop(0);
      upstreamThreads.shutdownNow();
      gateway.close();
    }
  }

  private static void activityErrors(Path base, Path data) throws Exception {
    var receipt = read(base, "cases/02-clean-package.receipt.json");
    var mode = new AtomicReference<>("read-error");
    var reads = new AtomicInteger();
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/v1/submissions",
        x -> {
          boolean create = x.getRequestMethod().equals("POST");
          int status = create ? 202 : mode.get().equals("transient") ? 500 : 401;
          var body = JSON.createObjectNode().put("detail", "arbitrary-gateway-text");
          if (create) {
            x.getRequestBody().readAllBytes();
            switch (mode.get()) {
              case "reject" -> status = 422;
              case "unknown-receipt" -> {}
              case "conflicting-header" -> {
                body = receipt;
                x.getResponseHeaders().set("Location", "/v1/submissions/submission-" + "a".repeat(32));
              }
              case "header-only" ->
                  x.getResponseHeaders()
                      .set("Location", "/v1/submissions/" + receipt.path("id").asText());
              default -> body = receipt;
            }
          } else {
            reads.incrementAndGet();
            if (mode.get().equals("future")) {
              status = 200;
              body = receipt.deepCopy().put("status", "future-life-cycle");
            }
          }
          byte[] bytes = JSON.writeValueAsBytes(body);
          x.sendResponseHeaders(status, bytes.length);
          x.getResponseBody().write(bytes);
          x.close();
        });
    server.start();
    try (var gateway =
        new ScintxClient(
            Config.builder("http://127.0.0.1:" + server.getAddress().getPort())
                .timeout(Duration.ofSeconds(3))
                .maxRetries(0)
                .build())) {
      var registry = new Registry(gateway, null, data, null);
      var job = registry.submit("pkg:npm/test@1");
      String file = job.path("id").asText() + ".json";
      registry.tick();
      new Registry(gateway, null, data, null).tick();
      check(reads.get() == 1 && read(data, file).path("status").asText().equals("error"),
          "401 stops polling permanently");
      mode.set("transient");
      job = registry.submit("pkg:npm/test@1");
      file = job.path("id").asText() + ".json";
      registry.tick();
      for (int i = 0; i < 36; i++) registry.tick();
      check(reads.get() == 2 && read(data, file).path("status").asText().equals("pending")
          && read(data, file).path("retryAt").asLong() > 0, "500 backs off");
      mode.set("future");
      // Advance the saved retry clock without waiting for a wall-clock timer.
      var retry = read(data, file);
      retry.put("retryAt", 0);
      Files.write(data.resolve(file), JSON.writeValueAsBytes(retry));
      new Registry(gateway, null, data, null).tick();
      var saved = read(data, file);
      var history = saved.path("activity");
      check(
          history.size() <= 32 && history.get(0).path("kind").asText().equals("submitted"),
          "bounded history preserves receipt");
      check(
          history.get(history.size() - 2).path("kind").asText().equals("registry_poll")
              && history.get(history.size() - 2).path("count").asInt() == 2
              && reads.get() == 3,
          "count survives error churn and restart");
      check(
          saved.path("status").asText().equals("error")
              && history
                  .get(history.size() - 1)
                  .path("detail")
                  .asText()
                  .equals("Unrecognized gateway lifecycle state")
              && !history.toString().contains("arbitrary-gateway-text"),
          "sanitized error history");
      for (String path : List.of("reject", "unknown-receipt", "header-only")) {
        mode.set(path);
        var attempt = registry.submit("pkg:npm/test@1");
        var events = attempt.path("activity");
        check(
            attempt.path("status").asText().equals(path.equals("reject") ? "error" : "ambiguous")
                && attempt.path("submissionId").isNull() && !attempt.path("visible").asBoolean()
                && events.size() == 1 && events.get(0).path("kind").asText().equals("error")
                && !events.toString().contains("arbitrary-gateway-text"),
            "truthful create error: " + path);
      }
      var restarted = new Registry(gateway, null, data, null);
      restarted.tick();
      check(reads.get() == 3, "an unusable body never causes a poll after restart");
      mode.set("conflicting-header");
      var accepted = restarted.submit(receipt.path("artifact").path("purl").asText());
      check(accepted.path("status").asText().equals("pending")
              && accepted.path("submissionId").equals(receipt.path("id")),
          "the saved submission ID comes from the 202 body");
    } finally {
      server.stop(0);
    }
  }

  private static JsonNode send(HttpClient client, String origin, String path, String body, int status)
      throws Exception {
    var request = body == null
        ? HttpRequest.newBuilder(URI.create(origin + path)).build() : jsonPost(origin + path, body).build();
    var response = client.send(request, HttpResponse.BodyHandlers.ofString());
    check(response.statusCode() == status, path + " returned " + response.statusCode() + ": " + response.body());
    return JSON.readTree(response.body());
  }

  /** Run each alternative SDK example against the same receipt, scan and reports. */
  private static void sdkExamples(Path base) throws Exception {
    var receipt = read(base, "cases/02-clean-package.receipt.json");
    var clean = read(base, "cases/02-clean-package.terminal.json");
    var current = new AtomicReference<>(clean);
    String id = receipt.required("id").asText();
    String create = "POST /v1/submissions";
    String fetch = "GET /v1/submissions/" + id;
    String policy = fetch + "/policy-report";
    String aggregate = fetch + "/aggregate-report";
    var steps = Collections.synchronizedList(new ArrayList<String>());
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/v1/submissions", x -> {
      String request = x.getRequestMethod() + " " + x.getRequestURI().getPath();
      steps.add(request);
      if (request.equals(create)) reply(x, 202, receipt);
      else if (request.equals(fetch)) reply(x, 200, current.get());
      else if (request.equals(policy)) reply(x, 200, clean.required("policyReport"));
      else if (request.equals(aggregate)) reply(x, 200, clean.required("aggregateReport"));
      else reply(x, 404, Map.of());
    });
    server.start();
    try (var client = new ScintxClient(Config.local("http://127.0.0.1:" + server.getAddress().getPort()))) {
      var gateway = new GatewayReview(client);
      var artifact = new PurlArtifact(receipt.at("/artifact/purl").asText());
      var wait = new WaitOptions(Duration.ofSeconds(5), Duration.ofMillis(10));
      var expected = gateway.evaluateSync(artifact);
      check(expected.result().submission().wire().equals(clean)
          && expected.result().policyReport().wire().equals(clean.required("policyReport"))
          && expected.aggregate().wire().equals(clean.required("aggregateReport"))
          && steps.equals(List.of(create, fetch, policy, aggregate)), "default evaluation: " + steps);

      steps.clear();
      check(gateway.runScan(artifact, wait).equals(expected)
          && steps.equals(List.of(create, fetch, policy, aggregate)), "separate report read: " + steps);

      Consumer<Submission> completed = scan -> {
        check(scan.wire().equals(clean), "callback receives the terminal submission");
        steps.add("callback");
      };
      steps.clear();
      check(gateway.handleWait(artifact, wait, completed).equals(expected)
          && steps.equals(List.of(create, fetch, "callback", policy, aggregate)), "handle callback: " + steps);

      steps.clear();
      var worker = Executors.newSingleThreadExecutor(task -> {
        steps.add("worker");
        return new Thread(task);
      });
      try {
        var assessment = gateway.background(artifact, wait, worker).get(10, TimeUnit.SECONDS);
        check(assessment.equals(expected.result())
            && steps.equals(List.of("worker", create, fetch, policy)) && !worker.isShutdown(),
            "assessment on caller-owned worker: " + steps);
      } finally {
        worker.shutdownNow();
      }

      steps.clear();
      current.set(receipt.deepCopy().put("status", "running"));
      var pending = gateway.pollOnce(id, completed);
      check(pending.snapshot().statusText().equals("running") && pending.policy() == null
          && steps.equals(List.of(fetch)), "one pending read without callback or policy: " + steps);
      current.set(clean);
      var done = gateway.pollOnce(id, completed);
      check(done.snapshot().equals(expected.result().submission())
          && done.policy().equals(expected.result().policyReport())
          && steps.equals(List.of(fetch, fetch, "callback", policy)), "completion without resubmission: " + steps);
    } finally {
      server.stop(0);
    }
  }

  private static void checkTrace(JsonNode page, String... events) {
    var seen = new ArrayList<String>();
    for (var row : page.required("activity")) {
      String type = row.required("type").asText();
      seen.add(type);
      if (type.startsWith("http_")) {
        int status = type.equals("http_create") ? 202 : 200;
        check(row.size() == 3 && row.required("status").asInt() == status, "HTTP metadata only");
      } else {
        check(row.size() == 2, "only the event and its time are recorded");
      }
      var at = row.required("at");
      check(at.asText().endsWith("Z"), "UTC activity time");
      if (type.equals("callback")) check(at.equals(page.required("callbackAt")), "callback time");
    }
    check(seen.equals(List.of(events)), "quick check activity: " + seen);
  }

  /** Every selected strategy reaches the matching SDK method and preserves the original verdict. */
  private static void selectedChecks(HttpClient client, String origin, String id, String purl,
      JsonNode expected, AtomicInteger posts, AtomicBoolean finished)
      throws Exception {
    int before = posts.get();
    for (String mode : List.of("evaluate_sync", "evaluate", "background", "run_scan", "handle_wait")) {
      var body = purl + ",\"strategy\":\"" + mode + "\"}";
      var page = send(client, origin, "/api/check", body, 200);
      boolean callback = mode.equals("evaluate") || mode.equals("handle_wait");
      before++;
      check(page.required("strategy").asText().equals(mode) && page.has("callbackAt") == callback
          && page.required("summary").equals(expected.required("summary"))
          && page.required("decision").equals(expected.required("decision"))
          && posts.get() == before, "one submission via " + mode);
      switch (mode) {
        case "evaluate" -> checkTrace(page, mode, "http_create", "http_status",
            "http_policy", "callback", "http_aggregate", "decision");
        case "handle_wait" -> checkTrace(page, mode, "http_create", "http_status",
            "callback", "http_policy", "http_aggregate", "decision");
        default -> checkTrace(page, mode, "http_create", "http_status",
            "http_policy", "http_aggregate", "decision");
      }
    }

    String saved = "{\"submissionId\":\"" + id + "\"";
    String once = saved + ",\"strategy\":\"poll_once\"}";
    finished.set(false);
    var pending = send(client, origin, "/api/check", once, 202);
    checkTrace(pending, "poll_once", "http_status", "pending");
    check(pending.required("pending").asBoolean() && !pending.required("completed").asBoolean()
        && pending.required("gatewayStatus").asText().equals("running")
        && !pending.has("callbackAt") && !pending.has("decision"), "one pending read");
    finished.set(true);
    var read = send(client, origin, "/api/check", once, 200);
    checkTrace(read, "poll_once", "http_status", "callback", "http_policy", "http_aggregate", "decision");
    check(read.has("callbackAt") && read.required("strategy").asText().equals("poll_once")
        && read.required("summary").equals(expected.required("summary")), "terminal read");
    var resumed = send(client, origin, "/api/check", saved + ",\"strategy\":\"resume\"}", 200);
    checkTrace(resumed, "resume", "http_status", "http_policy", "http_aggregate", "decision");
    check(!resumed.has("callbackAt") && resumed.required("strategy").asText().equals("resume")
        && resumed.required("summary").equals(expected.required("summary")), "resume by ID");
    for (String bad : List.of(purl + ",\"strategy\":\"resume\"}", purl + ",\"strategy\":null}",
        purl + ",\"strategy\":\"submit\"}", saved + ",\"strategy\":\"evaluate\"}"))
      send(client, origin, "/api/check", bad, 400);
    check(posts.get() == before, "resumes, status reads and invalid requests never submit");
  }

  /** The one-call check saves nothing. A timeout keeps the ID so the check can resume. */
  private static void quickChecks(Path base, Path data, Path policyFile) throws Exception {
    var receipt = read(base, "cases/02-clean-package.receipt.json");
    var clean = read(base, "cases/02-clean-package.terminal.json");
    // The recorded report with this demo's policy, a violation and an annotation it matched.
    var report = (ObjectNode) clean.get("policyReport");
    report.put("policyVerdict", "violated");
    ((ObjectNode) report.required("policy")).put("id", "package-publication");
    report.putArray("violations").addObject().put("id", "critical-vulnerability")
        .put("description", "Critical").putArray("matches");
    report.putArray("annotations").addObject().put("id", "needs-review")
        .put("description", "High").putArray("matches");
    clean.put("policyVerdict", "violated");
    if (clean.has("policy")) clean.set("policy", report.get("policy"));
    var finished = new AtomicBoolean(true);
    var lost = new AtomicBoolean();
    var reject = new AtomicBoolean();
    var stall = new AtomicBoolean();
    var releaseRead = new CountDownLatch(1);
    var posts = new AtomicInteger();
    var upstream = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    upstream.createContext("/v1/submissions", x -> {
      String path = x.getRequestURI().getPath();
      if (x.getRequestMethod().equals("POST")) {
        posts.incrementAndGet();
        if (reject.get()) {
          reply(x, 422, Map.of("detail", "untrusted upstream details"));
        } else if (lost.get()) {
          x.getRequestBody().readAllBytes();
          x.close();
        } else reply(x, 202, receipt);
      } else if (path.endsWith("/policy-report")) reply(x, 200, report);
      else if (path.endsWith("/aggregate-report")) reply(x, 200, clean.get("aggregateReport"));
      else if (stall.get()) {
        try {
          releaseRead.await(12, TimeUnit.SECONDS);
        } catch (InterruptedException stopped) {
          Thread.currentThread().interrupt();
        } finally {
          x.close();
        }
      } else reply(x, 200, finished.get() ? clean : receipt.deepCopy().put("status", "running"));
    });
    upstream.createContext("/healthz", x -> reply(x, 200, Map.of("status", "ok", "instanceId", "demo", "version", "1")));
    upstream.createContext("/readyz", x -> reply(x, 200, Map.of("status", "ready", "instanceId", "demo")));
    upstream.start();
    var http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var config = Config.builder("http://127.0.0.1:" + upstream.getAddress().getPort())
        .timeout(Duration.ofSeconds(3)).maxRetries(0).build();
    try (var trace = new GatewayTrace(config); var gateway = new ScintxClient(config, trace)) {
      var app = new Registry(gateway, PolicyFile.read(policyFile), Files.createDirectories(data), null);
      http.createContext("/", app::route);
      http.start();
      var client = HttpClient.newHttpClient();
      String origin = "http://127.0.0.1:" + http.getAddress().getPort();
      String purl = "{\"purl\":\"pkg:npm/left-pad@1.3.0\"";
      String id = receipt.path("id").asText();
      var done = send(client, origin, "/api/check", purl + "}", 200);
      check(done.path("completed").asBoolean() && done.path("submissionId").asText().equals(id)
          && done.path("callbackAt").asText().endsWith("Z") && done.path("snapshot").equals(clean)
          && done.path("policyReport").equals(report) && done.path("gatewayPolicyVerdict").asText().equals("violated")
          && done.at("/decision/action").asText().equals("deny") && done.at("/summary/findings").asInt(-1) == 0
          && done.path("providers").size() == clean.at("/aggregateReport/providers").size(), "one-call check: " + done);
      checkSummary(clean, report, done);
      check(done.at("/policyRules/available").asBoolean()
          && done.at("/policyRules/rules/1/mark").asText().equals("matched"), "the matched rule is marked");
      finished.set(false);
      var late = send(client, origin, "/api/check", purl + ",\"deadlineMs\":400}", 202);
      check(!late.path("completed").asBoolean(true) && late.path("submissionId").asText().equals(id)
          && late.required("timeout").asText().equals("poll")
          && !late.has("decision") && !late.has("summary") && !late.has("callbackAt")
          && posts.get() == 2, "a timeout keeps the submission ID: " + late);
      String resume = "{\"submissionId\":\"" + id + "\",\"deadlineMs\":400}";
      send(client, origin, "/api/check", resume, 202);
      finished.set(true);
      var resumed = send(client, origin, "/api/check", resume, 200);
      check(resumed.required("summary").equals(done.required("summary"))
          && resumed.path("decision").equals(done.path("decision")) && !resumed.has("callbackAt")
          && posts.get() == 2, "resuming never submits again");
      lost.set(true);
      var ambiguous = send(client, origin, "/api/check", purl + "}", 502);
      check(posts.get() == 3 && ambiguous.required("kind").asText().equals("ambiguous")
          && ambiguous.has("reason"), "a lost receipt is never resubmitted");
      for (String bad : List.of("[]", "{}", purl + ",\"deadlineMs\":0}", purl + ",\"deadlineMs\":30001}",
          purl + ",\"deadlineMs\":\"5\"}", purl + ",\"submissionId\":\"" + id + "\"}",
          "{\"submissionId\":\"../healthz\"}"))
        send(client, origin, "/api/check", bad, 400);
      check(posts.get() == 3, "invalid checks never reach the gateway");
      lost.set(false);
      reject.set(true);
      var rejected = send(client, origin, "/api/check", purl + ",\"strategy\":\"background\"}", 422);
      check(rejected.required("kind").asText().equals("rejected") && rejected.has("error")
          && !rejected.toString().contains("untrusted") && posts.get() == 4,
          "worker preserves a definite rejection without exposing upstream details");
      reject.set(false);
      selectedChecks(client, origin, id, purl, done, posts, finished);
      // Hold one status GET beyond the client's 3 s request timeout, within the 10 s workflow.
      int before = posts.get();
      stall.set(true);
      try {
        var expired = send(client, origin, "/api/check", "{\"submissionId\":\"" + id + "\"}", 202);
        check(!expired.required("completed").asBoolean() && expired.required("submissionId").asText().equals(id)
            && expired.required("timeout").asText().equals("request") && !expired.has("decision")
            && !expired.has("callbackAt"), "request timeout keeps the known ID: " + expired);
      } finally {
        stall.set(false);
        releaseRead.countDown();
      }
      var recovered = send(client, origin, "/api/check", resume, 200);
      check(recovered.required("submissionId").asText().equals(id) && posts.get() == before,
          "request timeout recovery reuses the same ID");
      check(app.listedScans().path("scans").isEmpty() && app.listedPackages().path("packages").isEmpty(),
          "a quick check saves and publishes nothing");
      check(send(client, origin, "/api/policy", null, 200).equals(PolicyFile.read(policyFile).json()),
          "the policy page shows the mounted file");
      var up = send(client, origin, "/api/gateway", null, 200);
      check(up.path("reachable").asBoolean() && up.at("/ready/status").asText().equals("ready"), "gateway status");
      var job = app.submit("pkg:npm/left-pad@1.3.0");
      app.tick();
      var saved = read(data, job.path("id").asText() + ".json");
      check(saved.path("policyRules").equals(done.path("policyRules"))
          && saved.required("summary").equals(done.required("summary"))
          && saved.at("/decision/action").asText().equals("deny"), "saved jobs carry the same explanation");
      upstream.stop(0);
      check(!send(client, origin, "/api/gateway", null, 200).path("reachable").asBoolean(true), "gateway is down");
    } finally {
      http.stop(0);
      upstream.stop(0);
    }
  }

  private static Path demoRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("backends/java/m2/RegistryTest.java"))) return dir;
    }
    throw new IllegalArgumentException("Run RegistryTest from the demo checkout or pass FIXTURES SCRATCH ACTIONS");
  }

  private record PolicyCase(String name, ObjectNode snapshot, ObjectNode report, boolean allowed) {}

  // policy-summary-consistency: the fetched report would publish this release on its own.
  private static void checkPolicySummaries(
      ScintxClient client, Path scratch, AtomicReference<PolicyCase> current,
      ObjectNode clean, ObjectNode reviewPolicy) throws Exception {
    var summary = clean.deepCopy();
    var report = (ObjectNode) summary.remove("policyReport");
    var otherAggregate = summary.deepCopy();
    ((ObjectNode) otherAggregate.required("aggregateReport")).put("id", "aggregate-other");
    var noReference = report.deepCopy();
    noReference.remove("aggregateReportId");
    for (var sample : List.of(
        new PolicyCase("embedded", clean.deepCopy().set("policyReport", reviewPolicy), report, false),
        new PolicyCase("matching", summary, report, true),
        new PolicyCase("policyVerdict", summary.deepCopy().put("policyVerdict", "violated"), report, false),
        new PolicyCase("evidenceStatus", summary.deepCopy().put("evidenceStatus", "partial"), report, false),
        new PolicyCase("aggregateReportId", otherAggregate, report, false),
        new PolicyCase("no-reference", summary, noReference, true))) {
      current.set(sample);
      Path data = scratch.resolve(sample.name());
      var registry = new Registry(client, null, data, null);
      var job = registry.submit("pkg:npm/left-pad@1.3.0");
      registry.tick();
      var saved = read(data, job.required("id").asText() + ".json");
      check(saved.required("snapshot").equals(sample.snapshot())
              && !saved.required("evidence").isEmpty(),
          "preserve terminal evidence for " + sample.name());
      var listings = registry.listedPackages().required("packages");
      if (sample.allowed()) {
        check(saved.required("status").asText().equals("terminal")
                && saved.required("visible").asBoolean()
                && saved.required("action").asText().equals("allow")
                && saved.required("policyReport").equals(sample.report())
                && listings.size() == 1,
            "a consistent summary permits publication for " + sample.name());
      } else {
        check(saved.required("status").asText().equals("error")
                && !saved.required("visible").asBoolean() && saved.required("action").isNull()
                && saved.required("policyReport").isNull() && !saved.has("summary")
                && saved.required("reason").asText().contains("disagrees with the terminal submission")
                && saved.at("/activity/2/kind").asText().equals("error") && listings.isEmpty(),
            "a conflicting " + sample.name() + " cannot publish an artifact");
      }
    }
    current.set(null);
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 1 && args.length != 4)
      throw new IllegalArgumentException(
          "Usage: RegistryTest SCRATCH or RegistryTest FIXTURES SCRATCH ACTIONS POLICY");
    Path base, scratch, expectedActions, policyFile;
    if (args.length == 4) {
      base = Path.of(args[0]);
      scratch = Path.of(args[1]);
      expectedActions = Path.of(args[2]);
      policyFile = Path.of(args[3]);
    } else {
      Path root = demoRoot();
      Path sdk = Path.of(System.getenv().getOrDefault(
          "SCINTX_JAVA_SDK_DIR", root.resolveSibling("scintx-sdk-java").toString()));
      base = Path.of(System.getenv().getOrDefault(
          "SCINTX_CONFORMANCE_DIR", sdk.resolve("tests/fixtures/m2").toString()));
      scratch = Path.of(args[0]);
      expectedActions = root.resolve("samples/conformance-actions.json");
      policyFile = root.resolve("policies/package-publication.yaml");
    }
    Files.createDirectories(scratch);
    var actions = JSON.readTree(expectedActions.toFile()).path("cases");
    DecisionTest.run(read(base, "cases/02-clean-package.policy-report.json"), policyFile);
    policyCases(base, scratch.resolve("policy-cases"), actions);
    sdkExamples(base);
    quickChecks(base, scratch.resolve("quick-checks"), policyFile);
    var clean = read(base, "cases/02-clean-package.terminal.json");
    var cleanPolicy = read(base, "cases/02-clean-package.policy-report.json");
    var malware = read(base, "cases/01-readme-lodash.policy-report.json");
    var reviewPolicy = cleanPolicy.deepCopy();
    reviewPolicy.set("annotations", malware.path("annotations"));
    var futurePolicy = cleanPolicy.deepCopy().put("policyVerdict", "waived");
    var submissionId = clean.required("id").asText();
    var aggregateId = clean.at("/aggregateReport/id").asText();
    // One gateway report for each way this registry reaches a decision.
    var policies =
        Map.<String, JsonNode>of(
            "allow", cleanPolicy,
            "review", reviewPolicy,
            "deny", malware.deepCopy().put("submissionId", submissionId).put("aggregateReportId", aggregateId),
            "outage",
            read(base, "cases/63-both-500-failed.policy-report.json")
                .put("submissionId", submissionId).put("aggregateReportId", aggregateId),
            "future-verdict", futurePolicy);
    var post = new AtomicInteger();
    var get = new AtomicInteger();
    var policyReads = new AtomicInteger();
    var state = new AtomicReference<String>();
    var policyCase = new AtomicReference<PolicyCase>();
    var decision = new AtomicReference<>("allow");
    var receipt = read(base, "cases/02-clean-package.receipt.json");
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/v1/submissions",
        x -> {
          boolean isPost = x.getRequestMethod().equals("POST");
          var sample = policyCase.get();
          if (isPost) {
            post.incrementAndGet();
            reply(x, 202, receipt);
          } else if (x.getRequestURI().getPath().endsWith("/policy-report")) {
            policyReads.incrementAndGet();
            reply(x, 200, sample == null ? policies.get(decision.get()) : sample.report());
          } else if (sample != null) {
            reply(x, 200, sample.snapshot());
          } else if ("accepted".equals(state.get()) || "running".equals(state.get())) {
            reply(x, 200, receipt.deepCopy().put("status", state.get()));
          } else if (state.get() != null) {
            var snapshot = clean.deepCopy().put("status", state.get());
            if ("partial".equals(state.get())) snapshot.put("reason", "partial_provider_failure");
            if ("failed".equals(state.get()))
              snapshot.put("reason", "all_providers_failed").put("error", "Provider failure");
            var policy = policies.get(decision.get());
            snapshot.set("policyReport", policy);
            snapshot.set("policyVerdict", policy.required("policyVerdict"));
            snapshot.set("evidenceStatus", policy.required("evidenceStatus"));
            reply(x, 200, snapshot);
          } else {
            get.incrementAndGet();
            reply(x, 200, get.get() == 1 ? receipt.deepCopy().put("status", "running") : clean);
          }
        });
    server.start();
    try (var client =
        new ScintxClient(
            Config.builder("http://127.0.0.1:" + server.getAddress().getPort())
                .timeout(Duration.ofSeconds(3))
                .maxRetries(0)
                .build())) {
      var review = new GatewayReview(client);
      String saved = clean.path("id").asText();
      for (String waiting : List.of("accepted", "running", "future")) {
        state.set(waiting);
        var seen = review.read(saved);
        check(seen.policy() == null && seen.snapshot().statusText().equals(waiting),
            "no policy report while " + waiting);
      }
      check(policyReads.get() == 0, "a report is only read once the submission finishes");
      for (var expected :
          List.of(
              List.of("completed", "allow", "PUBLISH", "PUBLISH", "VERDICT"),
              List.of("partial", "review", "PUBLISH", "REVIEW", "ANNOTATION"),
              List.of("completed", "deny", "DENY", "DENY", "VERDICT"),
              List.of("failed", "outage", "DENY", "REVIEW", "BASELINE_EXCEPTION"),
              List.of("completed", "future-verdict", "REVIEW", "REVIEW", "VERDICT"))) {
        state.set(expected.get(0));
        decision.set(expected.get(1));
        var seen = review.read(saved);
        check(seen.policy().wire().equals(policies.get(expected.get(1))), "authoritative report: " + expected);
        var result = DecisionMapping.decide(seen.policy());
        check(List.of(result.byVerdict().name(), result.decision().name(), result.basis().name())
            .equals(expected.subList(2, 5)), "registry decision: " + expected + " " + result);
      }
      state.set("completed");
      decision.set("future-verdict");
      var unknown = new Registry(client, null, scratch.resolve("unknown-verdict"), null);
      var submitted = unknown.submit("pkg:npm/left-pad@1.3.0");
      unknown.tick();
      var future = read(scratch.resolve("unknown-verdict"), submitted.required("id").asText() + ".json");
      check(future.required("gatewayPolicyVerdict").asText().equals("waived")
          && future.at("/summary/policyVerdict").asText().equals("UNKNOWN")
          && future.at("/decision/action").asText().equals("review") && !future.required("visible").asBoolean(),
          "a future wire verdict stays visible alongside the typed UNKNOWN result and a private review");
      decision.set("allow");
      checkPolicySummaries(client, scratch.resolve("policy-summary"), policyCase, clean, reviewPolicy);
      state.set(null);
      post.set(0);
      get.set(0);
      policyReads.set(0);
      var first = new Registry(client, null, scratch, null);
      var pending = first.submit("pkg:npm/left-pad@1.3.0");
      check(
          pending.at("/activity/0/kind").asText().equals("submitted")
              && pending.path("activity").size() == 1,
          "receipt records submission");
      check(pending.path("inputKind").asText().equals("purl"), "PURL job identity");
      String file = pending.path("id").asText() + ".json";
      check(read(scratch, file).path("status").asText().equals("pending"), "pending checkpoint");
      check(pending.path("gatewayStatus").asText().equals("accepted") && pending.path("decision").isNull(),
          "a receipt is not a decision");
      var resumed = new Registry(client, null, scratch, null);
      check(resumed.listedPackages().path("packages").isEmpty(), "pending job is private");
      resumed.tick();
      check(
          read(scratch, file).path("gatewayStatus").asText().equals("running")
              && read(scratch, file).path("decision").isNull() && policyReads.get() == 0,
          "a running check has no result");
      resumed = new Registry(client, null, scratch, null);
      resumed.tick();
      resumed.tick();
      var finished = read(scratch, file);
      check(
          finished.at("/decision/action").asText().equals("allow")
              && finished.at("/decision/byVerdict").asText().equals("allow")
              && finished.at("/decision/basis").asText().equals("verdict")
              && finished.at("/decision/rule").isNull(),
          "persisted decision");
      check(
          post.get() == 1
              && get.get() == 2
              && policyReads.get() == 1
              && finished.path("visible").asBoolean()
              && finished.path("gatewayPolicyVerdict").asText().equals("satisfied"),
          "idempotent terminal action after restart");
      check(finished.path("snapshot").equals(clean), "durable provider evidence");
      check(
          finished.path("activity").size() == 3
              && finished.at("/activity/1/kind").asText().equals("registry_poll")
              && finished.at("/activity/1/count").asInt() == 2
              && finished.at("/activity/2/kind").asText().equals("decision")
              && finished.at("/activity/2/detail").asText().equals("allow"),
          "terminal decision keeps both actual polls across restart");
      var prev = java.time.Instant.MIN;
      for (var entry : finished.path("activity")) {
        var stamp = java.time.Instant.parse(entry.path("at").asText());
        check(!stamp.isBefore(prev), "chronological UTC activity");
        prev = stamp;
      }
      var listing = new Registry(client, null, scratch, null).listedPackages().path("packages");
      check(
          listing.size() == 1 && listing.get(0).path("submissionId").equals(clean.path("id")),
          "only an allowed terminal job is listed after restart");
      var orphan = pending.deepCopy();
      orphan.remove("activity");
      orphan.put("id", "orphan").put("status", "awaiting_submission").putNull("submissionId");
      JSON.writeValue(scratch.resolve("orphan.json").toFile(), orphan);
      new Registry(client, null, scratch, null).tick();
      check(
          read(scratch, "orphan.json").path("status").asText().equals("ambiguous")
              && post.get() == 1,
          "lost receipt must never resubmit");
      check(
          read(scratch, "orphan.json").at("/activity/0/kind").asText().equals("error"),
          "unknown receipt never invents submission history");
      ObjectNode old = finished.deepCopy();
      old.remove("activity");
      old.put("id", "legacy-terminal");
      JSON.writeValue(scratch.resolve("legacy-terminal.json").toFile(), old);
      old = pending.deepCopy();
      old.remove("activity");
      old.put("id", "legacy-pending");
      JSON.writeValue(scratch.resolve("legacy-pending.json").toFile(), old);
      // Saved by a version that still had a separate defer action.
      var held = finished.deepCopy();
      held.put("id", "old-defer").put("action", "defer").put("visible", false);
      JSON.writeValue(scratch.resolve("old-defer.json").toFile(), held);
      old.put("id", "missing-id").putNull("submissionId");
      JSON.writeValue(scratch.resolve("missing-id.json").toFile(), old);
      new Registry(client, null, scratch, null).tick();
      var reviewed = read(scratch, "old-defer.json");
      check(reviewed.path("action").asText().equals("review") && !reviewed.path("visible").asBoolean()
          && reviewed.path("activity").equals(finished.path("activity")), "an old deferral becomes a review");
      var missingId = read(scratch, "missing-id.json");
      check(
          missingId.path("status").asText().equals("ambiguous")
              && missingId.path("activity").size() == 1
              && missingId.at("/activity/0/kind").asText().equals("error"),
          "missing gateway ID never counts a poll");
      check(
          read(scratch, "legacy-terminal.json").path("activity").isArray()
              && read(scratch, "legacy-terminal.json").path("activity").isEmpty(),
          "historical terminal activity stays empty");
      check(
          read(scratch, "legacy-pending.json")
                  .at("/activity/0/kind")
                  .asText()
                  .equals("registry_poll")
              && read(scratch, "legacy-pending.json")
                  .at("/activity/1/kind")
                  .asText()
                  .equals("decision"),
          "legacy pending only records fresh activity");
    } finally {
      server.stop(0);
    }
    var expected = JSON.createObjectNode().put("purl", "pkg:npm/left-pad@1.3.0");
    check(Registry.matchesArtifact(expected, expected), "same package");
    check(!Registry.matchesArtifact(expected, JSON.createObjectNode()
        .put("purl", "pkg:npm/other@1")), "reject a different package");
    check(!Registry.matchesArtifact(JSON.createObjectNode(), expected),
        "missing local identity must not match");
    check(Registry.localRequest("127.0.0.1:8081", "http://127.0.0.1:8081"), "local form");
    check(!Registry.localRequest("other.invalid", null)
        && !Registry.localRequest("localhost", "http://other.invalid"), "host and origin");
    publicationGuards(base, scratch.resolve("publication-guards"));
    officialMode(scratch.resolve("official-mode"));
    uploads(base, scratch.resolve("upload-test"));
    resetAndDownloads(base, scratch.resolve("reset-test"));
    activityErrors(base, scratch.resolve("error-test"));
    System.out.println(
        "Registry workflow, decisions, policy marks, quick checks, durable activity, uploads and digests"
            + " passed.");
  }
}
