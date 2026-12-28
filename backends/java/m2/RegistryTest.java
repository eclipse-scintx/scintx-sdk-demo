// Copyright (c) 2026 Alejandro N Rivera
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import com.sun.net.httpserver.HttpServer;
import org.eclipse.scintx.sdk.Artifact.PurlArtifact;
import org.eclipse.scintx.sdk.Config;
import org.eclipse.scintx.sdk.ScintxClient;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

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

  /** The rule this registry records: its first blocking violation, or why it deferred. */
  static String expectedRule(JsonNode report, String action) {
    for (var v : report.path("violations"))
      if (action.equals("deny") && !v.path("id").asText().equals("provider-run-incomplete"))
        return v.path("id").asText();
      else if (action.equals("defer") && v.path("id").asText().equals("provider-run-incomplete"))
        return v.path("id").asText();
    if (action.equals("defer") && report.path("unresolvedRules").size() > 0)
      return report.path("unresolvedRules").get(0).asText();
    return null;
  }

  /** One threat per cited finding of a blocking violation, or one for the rule itself. */
  static int expectedThreats(JsonNode report, String action) {
    if (action.equals("defer")) return 1;
    if (!action.equals("deny")) return 0;
    int threats = 0;
    for (var v : report.path("violations")) {
      if (v.path("id").asText().equals("provider-run-incomplete")) continue;
      int cited = 0;
      for (var m : v.path("matches"))
        for (var e : m.path("evidence")) if (e.hasNonNull("findingId")) cited++;
      threats += Math.max(cited, 1);
    }
    return threats;
  }

  private static void checkEvidence(String name, JsonNode terminal, JsonNode job) {
    var rows = job.required("evidence");
    var remaining = new ArrayList<JsonNode>();
    rows.forEach(remaining::add);
    int findings = 0;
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
          findings += expected.size();
        }
      }
    }
    check(rows.isArray() && remaining.isEmpty()
            && job.at("/scannerResult/findingCount").asInt(-1) == findings,
        name + " each provider check appears exactly once");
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
      var app = new Registry(gateway, Files.createDirectories(data), null);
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
        String expected = actions.required(name).asText();
        check(done.required("snapshot").equals(terminal)
                && done.required("gatewayStatus").equals(terminal.required("status"))
                && report.equals(terminal.required("policyReport"))
                && report.required("policy").equals(manifest.at("/policy/default")),
            name + " complete authoritative snapshot and gateway default policy");
        check(done.path("action").asText().equals(expected), name + ": " + done.path("action"));
        check(done.path("visible").booleanValue() == expected.equals("allow"), name + " visibility");
        check(
            done.path("scanStatus").asText().equals(
                Map.of("allow", "PASSED", "review", "QUARANTINED", "deny", "REJECTED", "defer", "ERRORED")
                    .get(expected)),
            name + " registry scan status");
        check(
            done.path("scannerStatus").asText().equals(expected.equals("defer") ? "FAILED" : "COMPLETED"),
            name + " poll status");
        check(
            done.path("gatewayPolicyVerdict").asText().equals(c.path("expectedPolicyVerdict").asText())
                && done.path("gatewayEvidenceStatus").asText().equals(c.path("expectedEvidenceStatus").asText())
                && done.path("policyReport").equals(report)
                && Objects.equals(done.path("rule").textValue(), expectedRule(report, expected))
                && !done.path("reason").asText().isBlank(),
            name + " gateway policy report");
        var result = done.path("scannerResult");
        check(
            result.path("type").asText().equals("SCINTX")
                && result.path("threats").size() == expectedThreats(report, expected)
                && result.path("malicious").booleanValue() == expected.equals("deny")
                && result.path("reportCount").asInt()
                    == terminal.path("reports").size(),
            name + " scanner threats");
        checkEvidence(name, terminal, done);
        checked++;
      }
      check(checked == 7 && checked == actions.size() && rejected == 1, "every manifest case");
    } finally {
      registry.stop(0);
      server.stop(0);
    }
    record Fake(boolean required, boolean enforces) implements Registry.Scanner {
      public String getScannerType() { return "FAKE"; }
      public boolean isRequired() { return required; }
      public boolean enforcesThreats() { return enforces; }
      public boolean isAsync() { return true; }
      public Invocation startScan(Command c) { throw new UnsupportedOperationException(); }
      public PollStatus pollStatus(Submission s) { throw new UnsupportedOperationException(); }
      public Result fetchResults(Submission s) { throw new UnsupportedOperationException(); }
    }
    var threat = List.of(new Registry.Scanner.Threat("t", "d", "HIGH"));
    var required = new Fake(true, true);
    check(Registry.completeScan(required, Registry.Scanner.PollStatus.FAILED, null) == Registry.ScanStatus.ERRORED, "required failure errors");
    check(Registry.completeScan(new Fake(false, true), Registry.Scanner.PollStatus.FAILED, null) == Registry.ScanStatus.PASSED, "optional failure passes");
    check(Registry.completeScan(required, Registry.Scanner.PollStatus.COMPLETED, Registry.Scanner.Result.clean()) == Registry.ScanStatus.PASSED, "clean passes");
    check(Registry.completeScan(required, Registry.Scanner.PollStatus.COMPLETED, Registry.Scanner.Result.withThreats(threat)) == Registry.ScanStatus.QUARANTINED, "threats quarantine");
    check(Registry.completeScan(required, Registry.Scanner.PollStatus.COMPLETED, Registry.Scanner.Result.of(threat, "s", true)) == Registry.ScanStatus.REJECTED, "malicious rejects");
    check(Registry.completeScan(new Fake(true, false), Registry.Scanner.PollStatus.COMPLETED, Registry.Scanner.Result.withThreats(threat)) == Registry.ScanStatus.PASSED, "warning-only threats pass");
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

  private static void uploads(Path base, Path data) throws Exception {
    var wire = new AtomicReference<byte[]>();
    var wireType = new AtomicReference<String>();
    var post = new AtomicInteger();
    String boundary = "Demo-boundary", filename = "release café;v1.vsix";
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
      Path ui = data.resolve("registry.html");
      Files.writeString(
          ui,
          "<html data-lang='__REGISTRY_LANGUAGE__'"
              + " data-mode='__REGISTRY_MONITOR__'><title>__REGISTRY_BRAND__</title><h1>__REGISTRY_NAME__"
              + " at __REGISTRY_BRAND__</h1></html>");
      Path catalog = Files.createDirectory(data.resolve("catalog"));
      var app = new Registry(files -> new Registry.ScintxScanner(gateway, files), data, ui, catalog);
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
      String snippetSource = source.body().replace("\r\n", "\n");
      for (String id : List.of(
          "imports", "client", "shutdown", "scanner_contract", "input", "upload", "scanner",
          "submit", "receipt", "registry_poll", "scan_job", "policy_read", "fetch_results",
          "decision", "verify", "visibility")) {
        int begin = snippetSource.indexOf("// snippet:start " + id + "\n");
        int end = snippetSource.indexOf("// snippet:end " + id + "\n");
        check(begin >= 0 && end > begin
            && begin == snippetSource.lastIndexOf("// snippet:start " + id + "\n")
            && end == snippetSource.lastIndexOf("// snippet:end " + id + "\n"),
            "paired snippet markers for " + id);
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
          persisted.path("action").asText().equals("defer")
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
            && newest.path("gatewayStatus").asText().equals("failed") && newest.path("action").asText().equals("defer")
            && !newest.path("visible").asBoolean() && newest.path("updatedAt").asText().endsWith("Z")
            && app.listedPackages().path("packages").isEmpty(), "newest terminal private digest remains in scan index only");
        check(
            done.path("digest").equals(expectedDigest)
                && done.path("action").asText().equals("defer"),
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
      new Registry(gateway, data, ui);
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
            new Asset("activity.mjs", "text/javascript", "export const activity = true;"),
            new Asset("catalog.mjs", "text/javascript", "export const catalog = [];"),
            new Asset("registry.css", "text/css", "body { margin: 0; }"))) {
      Files.writeString(ui.resolveSibling(asset.name()), asset.body());
      var request = HttpRequest.newBuilder(URI.create(origin + "/" + asset.name())).build();
      var response = client.send(request, text);
      check(response.statusCode() == 200 && response.body().equals(asset.body()), asset.name());
      check(
          response.headers().firstValue("Content-Type").orElse("").equals(asset.type() + "; charset=utf-8"),
          "content type for " + asset.name());
    }
    Files.writeString(ui.resolveSibling("other.mjs"), "unlisted");
    for (String path : List.of("/other.mjs", "/activity.mjs?path=other.mjs")) {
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
    java.util.function.Function<Registry.ScannerFileProvider, Registry.Scanner> scanner =
        files -> new Registry.Scanner() {
      private void hold(CountDownLatch release) throws InterruptedException {
        started.countDown();
        check(release.await(15, TimeUnit.SECONDS), "timed out waiting for reset");
      }
      public String getScannerType() { return "HELD"; }
      public boolean isRequired() { return true; }
      public boolean enforcesThreats() { return true; }
      public boolean isAsync() { return true; }
      public Invocation startScan(Command command) throws Registry.ScannerException {
        String purl = ((PurlArtifact) files.getExtensionFile(command.extensionVersionId())).purl();
        try {
          if (purl.contains("held-")) hold(releaseReceipts);
        } catch (InterruptedException ex) {
          throw new Registry.ScannerException("interrupted", ex);
        }
        return new Invocation.Submitted(new Submission(UUID.randomUUID().toString(), Map.of()));
      }
      public PollStatus pollStatus(Submission submission) throws Registry.ScannerException {
        try {
          if (submission.externalJobId().equals(heldPoll.get())) hold(releasePoll);
        } catch (InterruptedException ex) {
          throw new Registry.ScannerException("interrupted", ex);
        }
        return PollStatus.COMPLETED;
      }
      public Result fetchResults(Submission submission) {
        return Result.of(List.of(), "clean", false);
      }
    };
    var app = new Registry(scanner, data, null, catalog, samples);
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
      check(started.await(10, TimeUnit.SECONDS), "both creates and poll reached the scanner");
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
      var reopened = new Registry(scanner, data, null, catalog, samples);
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
      var registry = new Registry(gateway, data, null);
      var job = registry.submit("pkg:npm/test@1");
      String file = job.path("id").asText() + ".json";
      registry.tick();
      new Registry(gateway, data, null).tick();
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
      new Registry(gateway, data, null).tick();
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
      var restarted = new Registry(gateway, data, null);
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
      var registry = new Registry(client, data, null);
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
                && saved.required("policyReport").isNull()
                && saved.required("reason").asText().contains("disagrees with the terminal submission")
                && saved.at("/activity/2/kind").asText().equals("error") && listings.isEmpty(),
            "a conflicting " + sample.name() + " cannot publish an artifact");
      }
    }
    current.set(null);
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 1 && args.length != 3)
      throw new IllegalArgumentException(
          "Usage: RegistryTest SCRATCH or RegistryTest FIXTURES SCRATCH ACTIONS");
    Path base, scratch, expectedActions;
    if (args.length == 3) {
      base = Path.of(args[0]);
      scratch = Path.of(args[1]);
      expectedActions = Path.of(args[2]);
    } else {
      Path root = demoRoot();
      Path sdk = Path.of(System.getenv().getOrDefault(
          "SCINTX_JAVA_SDK_DIR", root.resolveSibling("scintx-sdk-java").toString()));
      base = Path.of(System.getenv().getOrDefault(
          "SCINTX_CONFORMANCE_DIR", sdk.resolve("tests/fixtures/m2").toString()));
      scratch = Path.of(args[0]);
      expectedActions = root.resolve("samples/conformance-actions.json");
    }
    Files.createDirectories(scratch);
    var actions = JSON.readTree(expectedActions.toFile()).path("cases");
    policyCases(base, scratch.resolve("policy-cases"), actions);
    var clean = read(base, "cases/02-clean-package.terminal.json");
    var cleanPolicy = read(base, "cases/02-clean-package.policy-report.json");
    var malware = read(base, "cases/01-readme-lodash.policy-report.json");
    var reviewPolicy = cleanPolicy.deepCopy();
    reviewPolicy.set("annotations", malware.path("annotations"));
    var futurePolicy = cleanPolicy.deepCopy().put("policyVerdict", "waived");
    var submissionId = clean.required("id").asText();
    var aggregateId = clean.at("/aggregateReport/id").asText();
    // Policy reports this registry maps to each of its own actions.
    var policies =
        Map.<String, JsonNode>of(
            "allow", cleanPolicy,
            "review", reviewPolicy,
            "deny", malware.deepCopy().put("submissionId", submissionId).put("aggregateReportId", aggregateId),
            "defer",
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
      var files = new Registry.ScannerFileProvider();
      var sdkScanner = new Registry.ScintxScanner(client, files);
      var pollFor = new Registry.Scanner.Submission(clean.path("id").asText(), Map.of());
      for (var expected :
          List.of(
              List.of("accepted", "allow", "SUBMITTED"),
              List.of("running", "allow", "PROCESSING"),
              List.of("completed", "allow", "COMPLETED"),
              List.of("partial", "review", "COMPLETED"),
              List.of("completed", "deny", "COMPLETED"),
              List.of("completed", "defer", "FAILED"),
              List.of("failed", "defer", "FAILED"),
              List.of("completed", "future-verdict", "FAILED"))) {
        state.set(expected.get(0));
        decision.set(expected.get(1));
        check(
            sdkScanner.pollStatus(pollFor).name().equals(expected.get(2)),
            "scanner status: " + expected);
      }
      state.set("future");
      try {
        sdkScanner.pollStatus(pollFor);
        throw new AssertionError("unknown lifecycle state");
      } catch (Registry.UnrecognizedStateException expected) {
      }
      state.set("completed");
      decision.set("defer");
      sdkScanner.pollStatus(pollFor);
      var deferred = sdkScanner.fetchResults(pollFor);
      check(
          !deferred.isClean()
              && deferred.getThreats().get(0).getName().equals("scintx:provider-run-incomplete")
              && deferred.getThreats().get(0).getDescription().equals("Policy violated with unavailable evidence"),
          "deferred result explains the failure in its first threat");
      decision.set("review");
      sdkScanner.pollStatus(pollFor);
      var review = sdkScanner.fetchResults(pollFor);
      check(
          !review.isClean() && !review.isMalicious()
              && review.getThreats().stream().allMatch(t -> t.getName().startsWith("needs-review")),
          "a needs-review annotation quarantines without rejecting");
      decision.set("deny");
      sdkScanner.pollStatus(pollFor);
      var denied = sdkScanner.fetchResults(pollFor);
      check(
          denied.isMalicious()
              && denied.getThreats().stream().allMatch(t -> t.getName().startsWith("known-malware:")),
          "a known-malware violation rejects with cited findings");
      decision.set("allow");
      checkPolicySummaries(client, scratch.resolve("policy-summary"), policyCase, clean, reviewPolicy);
      state.set(null);
      post.set(0);
      get.set(0);
      policyReads.set(0);
      var stages = new ArrayList<String>();
      java.util.function.Function<Registry.ScannerFileProvider, Registry.Scanner> tracked =
          provider -> {
            var inner = new Registry.ScintxScanner(client, provider);
            class Tracked implements Registry.Scanner, Registry.GatewayEvidence {
              public String getScannerType() { return inner.getScannerType(); }
              public boolean isRequired() { return inner.isRequired(); }
              public boolean enforcesThreats() { return inner.enforcesThreats(); }
              public boolean isAsync() { return inner.isAsync(); }
              public Invocation startScan(Command command) throws Registry.ScannerException {
                stages.add("start");
                return inner.startScan(command);
              }
              public PollStatus pollStatus(Submission submission) throws Registry.ScannerException {
                stages.add("poll:" + submission.externalJobId());
                return inner.pollStatus(submission);
              }
              public Result fetchResults(Submission submission) throws Registry.ScannerException {
                stages.add("result");
                return inner.fetchResults(submission);
              }
              public Optional<Registry.GatewayObservation> observation(String id) {
                return inner.observation(id);
              }
              public void forget(String id) {
                inner.forget(id);
              }
            }
            return new Tracked();
          };
      var first = new Registry(tracked, scratch, null);
      var pending = first.submit("pkg:npm/left-pad@1.3.0");
      check(
          pending.at("/activity/0/kind").asText().equals("submitted")
              && pending.path("activity").size() == 1,
          "receipt records submission");
      check(pending.path("inputKind").asText().equals("purl"), "PURL job identity");
      String file = pending.path("id").asText() + ".json";
      check(read(scratch, file).path("status").asText().equals("pending"), "pending checkpoint");
      check(
          pending.path("scannerStatus").asText().equals("SUBMITTED")
              && pending.path("scannerResult").isNull(),
          "asynchronous invocation receipt");
      var resumed = new Registry(tracked, scratch, null);
      check(resumed.listedPackages().path("packages").isEmpty(), "pending job is private");
      resumed.tick();
      check(
          read(scratch, file).path("scannerStatus").asText().equals("PROCESSING")
              && read(scratch, file).path("scannerResult").isNull(),
          "pending poll has no result");
      resumed = new Registry(tracked, scratch, null);
      resumed.tick();
      resumed.tick();
      var finished = read(scratch, file);
      String external = pending.path("submissionId").asText();
      check(
          stages.equals(List.of("start", "poll:" + external, "poll:" + external, "result")),
          "scanner invocation and result stage order");
      check(
          finished.path("scannerStatus").asText().equals("COMPLETED")
              && finished.at("/scannerResult/reportCount").asInt() == 2
              && finished.at("/scannerResult/findingCount").asInt() == 0,
          "persisted scanner summary");
      check(
          post.get() == 1
              && get.get() == 2
              && policyReads.get() == 1
              && finished.path("visible").asBoolean()
              && finished.path("scanStatus").asText().equals("PASSED")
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
      var listing = new Registry(client, scratch, null).listedPackages().path("packages");
      check(
          listing.size() == 1 && listing.get(0).path("submissionId").equals(clean.path("id")),
          "only an allowed terminal job is listed after restart");
      var orphan = pending.deepCopy();
      orphan.remove("activity");
      orphan.put("id", "orphan").put("status", "awaiting_submission").putNull("submissionId");
      JSON.writeValue(scratch.resolve("orphan.json").toFile(), orphan);
      new Registry(client, scratch, null).tick();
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
      old.put("id", "missing-id").putNull("submissionId");
      JSON.writeValue(scratch.resolve("missing-id.json").toFile(), old);
      new Registry(client, scratch, null).tick();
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
    uploads(base, scratch.resolve("upload-test"));
    resetAndDownloads(base, scratch.resolve("reset-test"));
    activityErrors(base, scratch.resolve("error-test"));
    System.out.println(
        "Registry workflow, durable activity, source snippets, binary uploads and digest inputs"
            + " passed.");
  }
}
