// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.*;
import org.eclipse.scintx.sdk.AmbiguousSubmissionException;
import org.eclipse.scintx.sdk.Artifact.ArtifactInput;
import org.eclipse.scintx.sdk.Artifact.ContentArtifact;
import org.eclipse.scintx.sdk.Artifact.DigestArtifact;
import org.eclipse.scintx.sdk.Artifact.PurlArtifact;
import org.eclipse.scintx.sdk.Assessments.Assessment;
import org.eclipse.scintx.sdk.Config;
import org.eclipse.scintx.sdk.HttpStatusException;
import org.eclipse.scintx.sdk.Policy.PolicyReport;
import org.eclipse.scintx.sdk.PollTimeoutException;
import org.eclipse.scintx.sdk.ProtocolException;
import org.eclipse.scintx.sdk.RequestTimeoutException;
import org.eclipse.scintx.sdk.ScintxClient;
import org.eclipse.scintx.sdk.Submission;
import org.eclipse.scintx.sdk.WaitOptions;
import java.io.*;
import java.net.*;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Pattern;

/**
 * A sample registry that publishes a package only after SCINTX has checked it. This class keeps the
 * saved jobs, worker, uploads and HTTP routes. {@link GatewayReview} talks to the gateway and
 * {@link DecisionMapping} turns the policy verdict into a decision.
 */
public final class Registry {
  private static final com.fasterxml.jackson.databind.ObjectMapper JSON = ScintxClient.jsonMapper();
  private static final String LANGUAGE = "java";
  private static final String NAME = "Java";
  private static final String BRAND = "OpenJavaesque";
  private static final String MONITOR = "registry-polling";
  private static final Map<String, String> UI_ASSETS =
      Map.of(
          "/workbench.mjs", "text/javascript; charset=utf-8",
          "/source.mjs", "text/javascript; charset=utf-8",
          "/sdk-preview.mjs", "text/javascript; charset=utf-8",
          "/sdk-symbols.json", "application/json; charset=utf-8",
          "/views.mjs", "text/javascript; charset=utf-8",
          "/icons.mjs", "text/javascript; charset=utf-8",
          "/workbench.css", "text/css; charset=utf-8");
  static final long MAX_CONTENT = 64L * 1024 * 1024;
  private static final long MAX_MULTIPART = MAX_CONTENT + 64 * 1024;
  private static final int MAX_HEADERS = 16 * 1024;
  private static final int MAX_ACTIVITY = 32;
  private static final Duration DEFAULT_CHECK = Duration.ofSeconds(10);
  private static final Duration LONGEST_CHECK = Duration.ofSeconds(30);
  /** Backend sources shown alongside the running example. */
  private static final Map<String, String> SOURCES =
      Map.of(
          "/api/registry-source", "Registry.java",
          "/api/gateway-source", "GatewayReview.java",
          "/api/decision-source", "DecisionMapping.java",
          "/api/policy-source", "PolicyFile.java");
  private final GatewayReview gateway;
  private final PolicyFile policy;
  // Quick checks hold an HTTP thread while they wait. Leave threads free for the other pages.
  private final Semaphore checks = new Semaphore(2);
  private final Path data;
  private final Path ui;
  private final Path examplesFile;
  private final Path samplesDir;
  private final Set<String> referencePurls;
  private final Map<String, ObjectNode> jobs = new ConcurrentHashMap<>();
  private volatile ScheduledFuture<?> workerTask;
  private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor();

  Registry(ScintxClient client, PolicyFile policy, Path data, Path ui) throws IOException {
    this(client, policy, data, ui,
        Path.of(System.getenv().getOrDefault("REGISTRY_CATALOG_DIR", "/catalog")),
        Path.of("/app/samples"));
  }

  /** The policy file only explains verdicts. Without one, the registry still makes decisions. */
  Registry(ScintxClient client, PolicyFile policy, Path data, Path ui, Path catalogDir, Path samplesDir)
      throws IOException {
    this.gateway = new GatewayReview(client);
    this.policy = policy;
    this.examplesFile = catalogDir.resolve("java.json");
    this.samplesDir = samplesDir;
    // The reference fixture server treats unmatched PURLs as clean.
    if ("official".equals(System.getenv("SCINTX_REFERENCE_MODE"))) {
      var catalog = JSON.readTree(samplesDir.resolve("outcomes.json").toFile());
      if (!"official".equals(catalog.path("referenceMode").textValue()))
        throw new IOException("Expected the official M2 samples");
      Set<String> purls = new HashSet<>();
      for (var sample : catalog.required("samples"))
        if (sample.path("purl").isTextual()) purls.add(sample.get("purl").textValue());
      if (purls.isEmpty()) throw new IOException("Missing official M2 package URLs");
      referencePurls = Set.copyOf(purls);
    } else {
      referencePurls = null;
    }
    this.ui = ui;
    this.data = Files.createDirectories(data);
    completeReset();
    // A normal request unlinks its spool in finally. Recover files from an interrupted process.
    try (var spools = Files.newDirectoryStream(data, "upload-*.multipart")) {
      for (Path spool : spools) Files.deleteIfExists(spool);
    }
    try (var existing = Files.newDirectoryStream(data, "*.json")) {
      for (Path file : existing) {
        JsonNode node = JSON.readTree(file.toFile());
        if (!(node instanceof ObjectNode job)
            || !file.getFileName().toString().equals(job.path("id").asText() + ".json"))
          throw new IOException("Invalid job record " + file.getFileName());
        if (!job.has("inputKind") && job.hasNonNull("purl")) job.put("inputKind", "purl");
        // Earlier versions held some packages as "defer". This registry now calls that a review.
        boolean renamed = job.path("action").asText().equals("defer");
        if (renamed) job.put("action", "review");
        boolean legacy = !job.has("activity");
        if (legacy) job.putArray("activity");
        if (job.path("status").asText().equals("awaiting_submission")) {
          job.put("status", "ambiguous")
              .put("reason", "Restart before a usable gateway receipt was saved");
          event(job, "error", "No usable receipt after restart");
          store(job);
        } else if (legacy || renamed) store(job);
        else jobs.put(job.path("id").asText(), job);
      }
    }
  }

  private static ObjectNode event(ObjectNode job, String kind, String detail) {
    ArrayNode history = job.withArray("activity");
    while (history.size() >= MAX_ACTIVITY) {
      // Keep the original receipt and the most recent events.
      history.remove(history.get(0).path("kind").asText().equals("submitted") ? 1 : 0);
    }
    var entry = history.addObject().put("kind", kind).put("at", Instant.now().toString());
    if (detail != null) entry.put("detail", detail);
    return entry;
  }

  private static void recordPoll(ObjectNode job) {
    ArrayNode history = job.withArray("activity");
    long count = 0;
    // The poll entry summarizes all initiated SDK reads. Move it to its latest observation time.
    for (int i = history.size() - 1; i >= 0; i--) {
      if (history.get(i).path("kind").asText().equals("registry_poll")) {
        count = history.remove(i).path("count").asLong();
        break;
      }
    }
    event(job, "registry_poll", null).put("count", count == Long.MAX_VALUE ? count : count + 1);
  }

  private void writeAtomic(Path target, JsonNode value) throws IOException {
    Path temp = Files.createTempFile(data, "write-", ".tmp");
    try {
      try (var out = FileChannel.open(temp, StandardOpenOption.WRITE)) {
        var encoded = java.nio.ByteBuffer.wrap(JSON.writeValueAsBytes(value));
        while (encoded.hasRemaining()) out.write(encoded);
        out.force(true);
      }
      replaceAtomic(temp, target);
    } finally {
      Files.deleteIfExists(temp);
    }
  }

  private static void replaceAtomic(Path temp, Path target) throws IOException {
    for (int attempt = 0; ; attempt++) {
      try {
        Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        return;
      } catch (AccessDeniedException busy) {
        // A Windows reader can briefly block replacement. Retry only this local rename.
        if (File.separatorChar != '\\' || attempt >= 4) throw busy;
        try {
          Thread.sleep(5L << attempt);
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          throw new InterruptedIOException("Interrupted while saving registry job");
        }
      }
    }
  }

  private synchronized void store(ObjectNode job) throws IOException {
    String id = job.path("id").asText();
    writeAtomic(data.resolve(id + ".json"), job);
    jobs.put(id, job);
  }

  private synchronized boolean save(ObjectNode job) throws IOException {
    if (!jobs.containsKey(job.path("id").asText())) return false;
    store(job);
    return true;
  }

  private void completeReset() throws IOException {
    Path journal = data.resolve("reset-pending");
    if (!Files.exists(journal)) return;
    JsonNode ids = JSON.readTree(journal.toFile());
    if (ids == null || !ids.isArray()) throw new IOException("Invalid pending reset");
    for (JsonNode node : ids) {
      String id = node.textValue();
      if (id == null
          || id.isBlank()
          || id.contains("/")
          || id.contains("\\")
          || Path.of(id + ".json").getNameCount() != 1)
        throw new IOException("Invalid reset job ID");
      Files.deleteIfExists(data.resolve(id + ".json"));
      jobs.remove(id);
    }
    Files.delete(journal);
  }

  private synchronized int resetSubmissions() throws IOException {
    completeReset();
    Set<String> protectedIds = new HashSet<>();
    for (JsonNode sample : readExamples()) protectedIds.add(sample.path("jobId").asText());
    ArrayNode ids = JSON.createArrayNode();
    for (var job : jobs.values()) {
      String id = job.path("id").asText();
      if (!job.path("seeded").asBoolean() && !protectedIds.contains(id)) ids.add(id);
    }
    if (!ids.isEmpty()) {
      writeAtomic(data.resolve("reset-pending"), ids);
      completeReset();
    }
    return ids.size();
  }

  ObjectNode submit(String purl) throws IOException {
    return submit(new PurlArtifact(purl), null, false);
  }

  private ObjectNode submit(ArtifactInput artifact, String filename, boolean seeded) throws IOException {
    return submit(artifact, filename, seeded, null);
  }

  private ObjectNode submit(ArtifactInput artifact, String filename, boolean seeded, String sha256)
      throws IOException {
    var job =
        JSON
            .createObjectNode()
            .put("id", UUID.randomUUID().toString())
            .put("createdAt", Instant.now().toString())
            .put("purl", artifact instanceof PurlArtifact purl ? purl.purl() : null)
            .put("filename", filename)
            .put(
                "inputKind",
                artifact instanceof DigestArtifact ? "digest" : filename == null ? "purl" : "content")
            .put("monitor", MONITOR)
            .put("status", "awaiting_submission")
            .put("visible", false)
            .putNull("submissionId")
            .putNull("action")
            .putNull("reason")
            .putNull("snapshot")
            .putNull("gatewayStatus")
            .putNull("gatewayPolicyVerdict")
            .putNull("gatewayEvidenceStatus")
            .putNull("policyReport")
            .putNull("policyRules")
            .putNull("decision")
            .putNull("rule");
    job.putArray("evidence");
    if (sha256 != null) job.put("contentSha256", sha256);
    if (artifact instanceof DigestArtifact input) {
      var digest = input.digest();
      job.putObject("digest").put("algorithm", digest.algorithm()).put("value", digest.value());
    }
    job.putArray("activity");
    if (seeded) job.put("seeded", true);
    store(job);
    ObjectNode next = job.deepCopy();
    // snippet:start receipt
    try {
      var receipt = gateway.submit(artifact);
      next.put("submissionId", receipt.id()).put("status", "pending")
          .put("gatewayStatus", receipt.statusText())
          .set("snapshot", receipt.wire());
      event(next, "submitted", null);
    } catch (AmbiguousSubmissionException lost) {
      // The gateway may have accepted it. Sending it again could start a second scan.
      next.put("status", "ambiguous")
          .put("reason", "Gateway receipt unavailable; submission will not be repeated");
      event(next, "error", "Gateway receipt unavailable");
    } catch (HttpStatusException rejected) {
      String reason = "Gateway rejected submission (HTTP " + rejected.status + ")";
      next.put("status", "error").put("reason", reason);
      event(next, "error", reason);
    } catch (InterruptedException stopped) {
      Thread.currentThread().interrupt();
      next.put("status", "ambiguous").put("reason", "Submission interrupted before a receipt was saved");
      event(next, "error", "Submission interrupted");
    } catch (IOException unavailable) {
      next.put("status", "error").put("reason", "Submission could not start");
      event(next, "error", "Submission could not start");
    }
    if (!save(next)) throw new RequestError(409, "Submission was reset");
    return next;
    // snippet:end receipt
  }

  static boolean matchesArtifact(JsonNode job, JsonNode artifact) {
    if (job.hasNonNull("purl")) {
      String purl = job.path("purl").asText().strip();
      return !purl.isEmpty() && (purl.equals(artifact.path("purl").textValue())
          || purl.equals(artifact.path("submittedPurl").textValue()));
    }
    if (job.hasNonNull("digest")) return job.path("digest").equals(artifact.path("digest"));
    return job.hasNonNull("contentSha256")
        && job.path("contentSha256").asText().equals(artifact.at("/contentMeta/sha256").textValue());
  }

  /** Save the gateway's result first, then this registry's decision about it. */
  private void complete(ObjectNode next, Submission snapshot, PolicyReport report) {
    recordGateway(next, new Assessment(snapshot, report));
    // snippet:start verify
    var result = DecisionMapping.decide(report);
    // Publish only the package that SCINTX checked.
    if (result.decision() == DecisionMapping.Decision.PUBLISH
        && (!matchesArtifact(next, snapshot.wire().path("artifact"))
            || !matchesArtifact(next, report.wire().path("artifact")))) {
      next.put("status", "error").put("visible", false).putNull("action")
          .put("reason", "Cannot verify the scanned artifact");
      event(next, "error", "Artifact identity mismatch");
      return;
    }
    // snippet:end verify
    next.put("status", "terminal")
        .put("action", result.decision().action)
        .put("visible", result.decision() == DecisionMapping.Decision.PUBLISH)
        .put("reason", result.reason())
        .put("rule", result.rule())
        .set("decision", decision(result).put("at", Instant.now().toString()));
    event(next, "decision", result.decision().action);
  }

  private void recordGateway(ObjectNode target, Assessment result) {
    var snapshot = result.submission();
    var report = result.policyReport();
    target.put("gatewayStatus", snapshot.statusText())
        .put("gatewayPolicyVerdict", report.wire().path("policyVerdict").asText())
        .put("gatewayEvidenceStatus", report.wire().path("evidenceStatus").asText());
    target.set("snapshot", snapshot.wire());
    target.set("summary", GatewayReview.summary(result));
    target.set("evidence", GatewayReview.evidence(snapshot));
    target.set("policyReport", report.wire());
    target.set("policyRules", policy == null
        ? JSON.createObjectNode().put("available", false) : policy.marks(report));
  }

  private static ObjectNode decision(DecisionMapping.Result result) {
    return JSON.createObjectNode()
        .put("byVerdict", result.byVerdict().action)
        .put("action", result.decision().action)
        .put("basis", result.basis().name().toLowerCase(Locale.ROOT))
        .put("rule", result.rule())
        .put("reason", result.reason());
  }

  /** Keep the evidence but stop: nobody should act on a state or report this registry can't trust. */
  private void stop(ObjectNode next, Submission snapshot, String reason) throws IOException {
    next.put("status", "error").put("reason", reason).put("visible", false).putNull("action")
        .put("gatewayStatus", snapshot.statusText())
        .set("snapshot", snapshot.wire());
    next.set("evidence", GatewayReview.evidence(snapshot));
    event(next, "error", reason);
    save(next);
  }

  /** Repeating these reads would fail the same way. */
  private static boolean permanent(IOException failure) {
    return failure instanceof ProtocolException
        || failure instanceof HttpStatusException http
            && http.status < 500 && http.status != 408 && http.status != 429;
  }

  private void poll(ObjectNode job) throws IOException, InterruptedException {
    var pending = job.deepCopy();
    String submissionId = job.path("submissionId").textValue();
    if (submissionId == null || submissionId.isBlank()) {
      pending
          .put("status", "ambiguous")
          .put("reason", "Pending job has no saved gateway submission ID");
      event(pending, "error", "Missing saved submission ID");
      save(pending);
      return;
    }
    if (job.path("retryAt").asLong() > System.currentTimeMillis()) return;
    recordPoll(pending);
    if (!save(pending)) return;
    var next = pending.deepCopy();
    // snippet:start scan_job
    GatewayReview.Observation seen;
    try {
      seen = gateway.read(submissionId);
    } catch (GatewayReview.ReportConflictException conflict) {
      stop(next, conflict.snapshot, conflict.getMessage());
      return;
    } catch (IOException unavailable) {
      if (permanent(unavailable)) {
        next.put("status", "error").put("visible", false).putNull("action")
            .put("reason", "Gateway rejected status read or returned invalid evidence");
      } else {
        int failures = Math.min(6, pending.path("readFailures").asInt() + 1);
        next.put("readFailures", failures)
            .put("retryAt", System.currentTimeMillis() + Math.min(30000L, 500L << failures));
      }
      event(next, "error", "Gateway status read unavailable");
      save(next);
      return;
    }
    next.remove(List.of("retryAt", "readFailures"));
    var snapshot = seen.snapshot();
    if (seen.policy() != null) {
      complete(next, snapshot, seen.policy());
      save(next);
      return;
    }
    // snippet:end scan_job
    switch (snapshot.status()) {
      case ACCEPTED, RUNNING -> {}
      default -> {
        stop(next, snapshot, "Unrecognized gateway lifecycle state");
        return;
      }
    }
    if (!pending.has("retryAt")
        && snapshot.statusText().equals(job.path("gatewayStatus").textValue())) return;
    next.put("gatewayStatus", snapshot.statusText()).set("snapshot", snapshot.wire());
    save(next);
  }

  void tick() {
    for (var job : jobs.values()) {
      if (Thread.currentThread().isInterrupted()) return;
      if (!job.path("status").asText().equals("pending")) continue;
      try {
        poll(job);
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
        return;
      } catch (IOException | RuntimeException ex) {
        System.err.println("Pending lookup failed for job " + job.path("id").asText()
            + " (" + ex.getClass().getSimpleName() + ")");
        try {
          var failed = job.deepCopy().put("status", "error").put("visible", false).putNull("action")
              .put("reason", "Unexpected worker failure");
          event(failed, "error", "Unexpected worker failure");
          save(failed);
        } catch (IOException | RuntimeException unavailable) {
          System.err.println("Unable to persist worker failure");
        }
      }
    }
  }

  private static void json(HttpExchange ex, int status, JsonNode value) throws IOException {
    byte[] body = JSON.writeValueAsBytes(value);
    ex.getResponseHeaders().set("Content-Type", "application/json");
    ex.sendResponseHeaders(status, body.length);
    ex.getResponseBody().write(body);
  }

  private static ObjectNode message(String reason) {
    return JSON.createObjectNode().put("reason", reason);
  }

  private static void sendFile(HttpExchange ex, Path file, String contentType) throws IOException {
    byte[] bytes = Files.readAllBytes(file);
    ex.getResponseHeaders().set("Content-Type", contentType);
    ex.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
    ex.sendResponseHeaders(200, bytes.length);
    ex.getResponseBody().write(bytes);
  }

  // snippet:start visibility
  synchronized ObjectNode listedPackages() {
    var page = JSON.createObjectNode();
    var packages = page.putArray("packages");
    for (var job : jobs.values()) {
      if (job.path("status").asText().equals("terminal") && job.path("visible").asBoolean()) {
        packages
            .addObject()
            .put("purl", job.path("purl").textValue())
            .put("filename", job.path("filename").textValue())
            .put("inputKind", job.path("inputKind").asText("purl"))
            .put("jobId", job.path("id").asText())
            .put("submissionId", job.path("submissionId").asText())
            .set("digest", job.get("digest"));
      }
    }
    return page;
  }
  // snippet:end visibility

  private static Instant scanTime(JsonNode value) {
    try {
      return value.isTextual() ? Instant.parse(value.textValue()) : null;
    } catch (java.time.format.DateTimeParseException invalid) {
      return null;
    }
  }

  synchronized ObjectNode listedScans() {
    var rows = new ArrayList<ObjectNode>();
    for (var job : jobs.values()) {
      var row = JSON.createObjectNode();
      row.put("jobId", job.path("id").asText());
      for (String name : List.of("submissionId", "purl", "filename", "digest", "status", "action"))
        row.set(name, job.get(name));
      row.put("inputKind", job.path("inputKind").asText("purl"));
      row.put("visible", job.path("visible").asBoolean());
      var snapshot = job.path("snapshot");
      row.set("gatewayStatus", snapshot.get("status"));
      row.set("gatewayPolicyVerdict", job.get("gatewayPolicyVerdict"));
      String label = job.path("purl").textValue();
      if (label == null) label = job.path("filename").textValue();
      var digest = job.path("digest");
      if (label == null && digest.isObject())
        label = digest.path("algorithm").asText() + ":" + digest.path("value").asText();
      row.put("label", label != null ? label : row.path("jobId").asText());
      Instant created = scanTime(job.path("createdAt"));
      if (created == null) created = scanTime(snapshot.path("acceptedAt"));
      Instant latest = scanTime(snapshot.path("completedAt"));
      for (var event : job.path("activity")) {
        Instant at = scanTime(event.path("at"));
        if (created == null && event.path("kind").asText().equals("submitted")) created = at;
        if (at != null && (latest == null || at.isAfter(latest))) latest = at;
      }
      if (latest == null || (created != null && latest.isBefore(created))) latest = created;
      row.put("createdAt", created == null ? null : created.toString());
      row.put("updatedAt", latest == null ? null : latest.toString());
      rows.add(row);
    }
    rows.sort(
        Comparator.comparing(
                (ObjectNode r) -> scanTime(r.path("createdAt")),
                Comparator.nullsLast(Comparator.reverseOrder()))
            .thenComparing(r -> r.path("jobId").asText()));
    var page = JSON.createObjectNode();
    page.putArray("scans").addAll(rows);
    return page;
  }

  private static Path defaultUi(String configured) {
    if (configured != null && !configured.isBlank()) return Path.of(configured);
    for (Path candidate :
        List.of(
            Path.of("registry.html"),
            Path.of("ui/openjavaesque/registry.html"),
            Path.of("../../../ui/openjavaesque/registry.html")))
      if (Files.isRegularFile(candidate)) return candidate;
    return Path.of("/app/registry.html");
  }

  private static final class RequestError extends IOException {
    final int status;

    RequestError(int status, String message) {
      super(message);
      this.status = status;
    }
  }

  private JsonNode readJson(InputStream body) throws IOException {
    byte[] bytes = body.readNBytes(65537);
    if (bytes.length > 65536) throw new RequestError(413, "JSON request is too large");
    JsonNode input;
    try {
      input =
          JSON
              .reader()
              .with(
                  com.fasterxml.jackson.databind.DeserializationFeature
                      .FAIL_ON_READING_DUP_TREE_KEY)
              .with(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
              .readTree(bytes);
    } catch (IOException invalid) {
      throw new RequestError(400, "Expected a JSON object");
    }
    return input;
  }

  // snippet:start input
  /** Build the SDK artifact for one package URL or digest. */
  private ArtifactInput artifact(JsonNode input) throws RequestError {
    if (input == null || !input.isObject() || input.size() != 1)
      throw new RequestError(400, "Expected exactly one purl or digest");
    if (input.path("purl").isTextual() && !input.path("purl").textValue().isBlank()) {
      String purl = input.get("purl").textValue();
      if (referencePurls != null && !referencePurls.contains(purl))
        throw new RequestError(422, "Choose a package URL from the official M2 samples");
      return new PurlArtifact(purl);
    }
    var value = input.path("digest");
    if (!value.isObject()
        || value.size() != 2
        || !value.path("algorithm").isTextual()
        || !value.path("value").isTextual())
      throw new RequestError(400, "Expected a nonblank purl or a digest with algorithm and value");
    try {
      return new DigestArtifact(
          value.get("algorithm").textValue(), value.get("value").textValue().toLowerCase(Locale.ROOT));
    } catch (IllegalArgumentException invalid) {
      throw new RequestError(400, "Invalid digest algorithm, length or hexadecimal value");
    }
  }
  // snippet:end input

  /**
   * Check a package without publishing it. Nothing is saved. If the deadline passes, the response
   * carries the submission ID so the same check can be resumed.
   */
  private void quickCheck(HttpExchange ex) throws IOException {
    if (!(readJson(ex.getRequestBody()) instanceof ObjectNode input))
      throw new RequestError(400, "Expected a JSON object");
    var limit = input.remove("deadlineMs");
    if (limit != null && (!limit.canConvertToExactIntegral() || !limit.canConvertToLong()
        || limit.longValue() < 1 || limit.longValue() > LONGEST_CHECK.toMillis()))
      throw new RequestError(400, "Choose a deadline from 1 to " + LONGEST_CHECK.toMillis() + " ms");
    var deadline = limit == null ? DEFAULT_CHECK : Duration.ofMillis(limit.longValue());
    boolean resuming = input.has("submissionId");
    var requested = input.remove("strategy");
    String strategy = requested == null ? (resuming ? "resume" : "evaluate") : requested.asText();
    if (resuming != (strategy.equals("resume") || strategy.equals("poll_once")))
      throw new RequestError(400, "Choose a strategy for this input");
    String id = input.path("submissionId").textValue();
    if (resuming && (input.size() != 1 || id == null || !id.matches("submission-[0-9a-f]{32}")))
      throw new RequestError(400, "Expected one submission ID to resume");
    var artifact = resuming ? null : artifact(input);
    if (!checks.tryAcquire()) throw new RequestError(429, "Two checks are already running");
    var page = JSON.createObjectNode().put("strategy", strategy);
    var activity = new GatewayTrace.Activity(strategy);
    try (activity) {
      var wait = new WaitOptions(deadline, GatewayReview.POLL);
      GatewayReview.Check done;
      switch (strategy) {
        case "evaluate_sync" -> done = limit == null
            ? gateway.evaluateSync(artifact) : gateway.evaluate(artifact, deadline, null);
        case "evaluate" -> {
          // snippet:start quick_check
          done = gateway.evaluate(artifact, deadline,
              assessment -> page.put("callbackAt", activity.callback()));
          // snippet:end quick_check
        }
        case "background" -> done = gateway.backgroundCheck(artifact, wait);
        case "run_scan" -> done = gateway.runScan(artifact, wait);
        case "handle_wait" ->
            done = gateway.handleWait(artifact, wait, scan -> page.put("callbackAt", activity.callback()));
        case "resume" -> done = gateway.resume(id, deadline);
        case "poll_once" -> {
          var read = gateway.pollOnce(id, scan -> page.put("callbackAt", activity.callback()));
          if (read.policy() == null) {
            page.put("completed", false).put("pending", true)
                .put("submissionId", id).put("gatewayStatus", read.snapshot().statusText())
                .put("reason", "The scan is not terminal. Check again or resume by ID.");
            json(ex, 202, activity.finish(page, "pending"));
            return;
          }
          done = gateway.withProviders(new Assessment(read.snapshot(), read.policy()));
        }
        default -> throw new RequestError(400, "Unknown check strategy");
      }
      var result = done.result();
      page.put("completed", true).put("submissionId", result.submission().id());
      recordGateway(page, result);
      var providers = page.putArray("providers");
      done.aggregate().providers().forEach(providers::add);
      page.set("decision", decision(DecisionMapping.decide(result.policyReport())));
      json(ex, 200, activity.finish(page, "decision"));
    }
    // snippet:start timeout_catches
    catch (PollTimeoutException waitTimeout) {
      page.setAll(timedOut("poll", waitTimeout.submissionId, waitTimeout.submission));
      json(ex, 202, activity.finish(page, "timeout"));
    } catch (RequestTimeoutException requestTimeout) {
      page.setAll(timedOut("request", requestTimeout.submissionId, requestTimeout.submission));
      json(ex, 202, activity.finish(page, "timeout"));
    }
    // snippet:end timeout_catches
    // snippet:start submission_errors
    catch (HttpStatusException rejected) {
      int status = rejected.status == 422 || rejected.status == 404 ? rejected.status : 502;
      String reason = "Gateway rejected the request (HTTP " + rejected.status + ")";
      var error = JSON.createObjectNode().put(status == 422 ? "error" : "reason", reason);
      json(ex, status, error.put("kind", rejected.status < 500 ? "rejected" : "unavailable"));
    } catch (AmbiguousSubmissionException lost) {
      json(ex, 502, message("Gateway receipt unavailable. Submission will not be repeated.")
          .put("kind", "ambiguous"));
    }
    // snippet:end submission_errors
    catch (GatewayReview.ReportConflictException conflict) {
      throw new RequestError(502, conflict.getMessage());
    } catch (org.eclipse.scintx.sdk.GatewayException unavailable) {
      throw new RequestError(502, "Gateway unavailable or returned invalid evidence");
    } catch (InterruptedException stopped) {
      Thread.currentThread().interrupt();
      throw new RequestError(503, "The registry is stopping");
    } finally {
      checks.release();
    }
  }

  // snippet:start timeout
  /** Either the polling budget or one request can expire. Resume only when we have an ID. */
  private static ObjectNode timedOut(String kind, String submissionId, Submission last) throws RequestError {
    String reason = kind.equals("request") ? "A gateway request timed out." : "The wait timed out.";
    if (submissionId == null) throw new RequestError(504, reason + " No receipt was received.");
    return JSON.createObjectNode()
        .put("completed", false)
        .put("timeout", kind)
        .put("submissionId", submissionId)
        .put("gatewayStatus", last == null ? null : last.statusText())
        .put("reason", reason + " Resume by ID to check the result.");
  }
  // snippet:end timeout

  private ObjectNode gatewayStatus() {
    try {
      return gateway.status().put("reachable", true);
    } catch (IOException unavailable) {
      return JSON.createObjectNode().put("reachable", false);
    } catch (InterruptedException stopped) {
      Thread.currentThread().interrupt();
      return JSON.createObjectNode().put("reachable", false);
    }
  }

  private static final Pattern PARAM =
      Pattern.compile(
          "\\s*;\\s*([A-Za-z0-9_*.!-]+)\\s*=\\s*(?:\"((?:[^\"\\\\\\r"
              + "\\n"
              + "]|\\\\.)*)\"|([^\\s;]+))\\s*");

  /** Parse MIME parameters without splitting quoted filenames at semicolons. */
  private static Map<String, String> parameters(String header) throws RequestError {
    var result = new HashMap<String, String>();
    var pos = header.indexOf(';');
    if (pos < 0) return result;
    var match = PARAM.matcher(header);
    while (pos < header.length()) {
      if (!match.region(pos, header.length()).lookingAt())
        throw new RequestError(400, "Invalid multipart header parameter");
      String key = match.group(1).toLowerCase(Locale.ROOT);
      String value =
          match.group(2) == null ? match.group(3) : match.group(2).replaceAll("\\\\(.)", "$1");
      if (result.putIfAbsent(key, value) != null)
        throw new RequestError(400, "Duplicate multipart header parameter");
      pos = match.end();
    }
    return result;
  }

  private record Part(String filename, String mediaType, long start, long length) {}

  /** Inspect bounded header and tail windows. The content stays byte-for-byte on disk. */
  private static Part parsePart(RandomAccessFile file, String boundary) throws IOException {
    long size = file.length();
    byte[] head = new byte[(int) Math.min(MAX_HEADERS, size)];
    file.seek(0);
    file.readFully(head);
    String headerBytes = new String(head, StandardCharsets.ISO_8859_1);
    int split = headerBytes.indexOf("\r\n\r\n");
    if (split < 0) throw new RequestError(400, "Missing or oversized multipart headers");
    String header;
    try {
      header =
          StandardCharsets.UTF_8
              .newDecoder()
              .decode(java.nio.ByteBuffer.wrap(head, 0, split))
              .toString();
    } catch (java.nio.charset.CharacterCodingException invalid) {
      throw new RequestError(400, "Invalid multipart header encoding");
    }
    String[] lines = header.split("\r\n", -1);
    if (!lines[0].equals("--" + boundary))
      throw new RequestError(400, "Invalid opening multipart boundary");
    var fields = new HashMap<String, String>();
    for (int i = 1; i < lines.length; i++) {
      int colon = lines[i].indexOf(':');
      if (colon < 1 || !lines[i].substring(0, colon).matches("[A-Za-z0-9-]+"))
        throw new RequestError(400, "Invalid multipart header");
      String value = lines[i].substring(colon + 1).trim();
      if (value.chars().anyMatch(Character::isISOControl)
          || fields.putIfAbsent(lines[i].substring(0, colon).toLowerCase(Locale.ROOT), value)
              != null) throw new RequestError(400, "Invalid or duplicate multipart header");
    }
    String disposition = fields.getOrDefault("content-disposition", "");
    var params = parameters(disposition);
    String filename = params.get("filename");
    if (!disposition.split(";", 2)[0].trim().equalsIgnoreCase("form-data")
        || !"content".equals(params.get("name"))
        || filename == null
        || filename.isBlank())
      throw new RequestError(400, "Expected one file named content with a filename");
    if (fields.containsKey("content-transfer-encoding"))
      throw new RequestError(400, "Use raw file bytes");

    String delimiter = "\r\n--" + boundary;
    String closing = delimiter + "--";
    byte[] tail = new byte[(int) Math.min(closing.length() + 2, size)];
    file.seek(size - tail.length);
    file.readFully(tail);
    var end = new String(tail, StandardCharsets.ISO_8859_1);
    long contentEnd;
    if (end.endsWith(closing + "\r\n")) contentEnd = size - closing.length() - 2;
    else if (end.endsWith(closing)) contentEnd = size - closing.length();
    else throw new RequestError(400, "Missing closing multipart boundary");
    long start = split + 4L, length = contentEnd - start;
    if (length <= 0) throw new RequestError(400, "The file is empty or malformed");
    if (length > MAX_CONTENT) throw new RequestError(413, "File exceeds 64 MiB");

    rejectAdditionalParts(
        file, start, contentEnd + 2, delimiter.getBytes(StandardCharsets.US_ASCII));
    return new Part(
        filename, fields.getOrDefault("content-type", "application/octet-stream"), start, length);
  }

  // Recognize complete delimiter lines, including optional MIME transport padding. A prefix inside
  // binary content is ordinary data unless its suffix makes the entire line a delimiter.
  private static void rejectAdditionalParts(
      RandomAccessFile file, long start, long end, byte[] delimiter) throws IOException {
    file.seek(start);
    byte[] block = new byte[64 * 1024];
    int matched = 0;
    enum Suffix {
      INITIAL,
      ONE_DASH,
      PADDING,
      EXPECT_LF
    }
    Suffix suffix = Suffix.INITIAL;
    while (file.getFilePointer() < end) {
      int count = (int) Math.min(block.length, end - file.getFilePointer());
      file.readFully(block, 0, count);
      for (int i = 0; i < count; i++) {
        byte b = block[i];
        if (matched < delimiter.length) {
          if (b == delimiter[matched]) matched++;
          else matched = b == '\r' ? 1 : 0;
          continue;
        }
        if (suffix == Suffix.INITIAL && b == '-') {
          suffix = Suffix.ONE_DASH;
          continue;
        }
        if (suffix == Suffix.ONE_DASH && b == '-') {
          suffix = Suffix.PADDING;
          continue;
        }
        if (suffix == Suffix.INITIAL || suffix == Suffix.PADDING) {
          if (b == ' ' || b == '\t') {
            suffix = Suffix.PADDING;
            continue;
          }
          if (b == '\r') {
            suffix = Suffix.EXPECT_LF;
            continue;
          }
        }
        if (suffix == Suffix.EXPECT_LF && b == '\n')
          throw new RequestError(400, "Expected exactly one multipart file");
        matched = b == '\r' ? 1 : 0;
        suffix = Suffix.INITIAL;
      }
    }
  }

  private ObjectNode submitMultipart(HttpExchange ex, String header, boolean seeded) throws IOException {
    String boundary = parameters(header).get("boundary");
    if (boundary == null
        || !boundary.matches("[0-9A-Za-z'()+_,./:=? -]{1,70}")
        || boundary.endsWith(" ")) throw new RequestError(400, "Invalid multipart boundary");
    String declared = ex.getRequestHeaders().getFirst("Content-Length");
    if (declared != null) {
      try {
        if (Long.parseLong(declared) > MAX_MULTIPART)
          throw new RequestError(413, "Upload is too large");
      } catch (NumberFormatException invalid) {
        throw new RequestError(400, "Invalid content length");
      }
    }
    Path upload = Files.createTempFile(data, "upload-", ".multipart");
    try (var file = new RandomAccessFile(upload.toFile(), "rw")) {
      InputStream input = ex.getRequestBody();
      byte[] block = new byte[64 * 1024];
      long received = 0;
      for (int n; (n = input.read(block)) != -1; ) {
        received += n;
        if (received > MAX_MULTIPART) throw new RequestError(413, "Upload is too large");
        file.write(block, 0, n);
      }
      Part part = parsePart(file, boundary);
      file.setLength(part.start() + part.length());
      file.seek(part.start());
      java.security.MessageDigest hash;
      try {
        hash = java.security.MessageDigest.getInstance("SHA-256");
      } catch (java.security.NoSuchAlgorithmException impossible) {
        throw new IllegalStateException(impossible);
      }
      for (int n; (n = file.read(block)) != -1; ) hash.update(block, 0, n);
      file.seek(part.start());
      // snippet:start upload
      ContentArtifact content;
      try {
        content =
            ContentArtifact.of(
                Channels.newInputStream(file.getChannel()), part.filename(), part.mediaType());
      } catch (IllegalArgumentException invalid) {
        throw new RequestError(400, "Invalid filename or file media type");
      }
      return submit(content, part.filename(), seeded, HexFormat.of().formatHex(hash.digest()));
      // snippet:end upload
    } finally {
      Files.deleteIfExists(upload);
    }
  }

  private ArrayNode readExamples() throws RequestError {
    var rows = JSON.createArrayNode();
    try {
      JsonNode data = JSON.reader()
          .with(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
          .readTree(Files.readString(examplesFile, StandardCharsets.UTF_8));
      if (data == null || !data.path("examples").isArray())
        throw new IOException("Invalid catalog");
      for (JsonNode source : data.path("examples")) {
        var row = rows.addObject();
        for (String field : List.of("key", "label", "jobId", "action", "status", "inputKind")) {
          JsonNode value = source.path(field);
          if (!value.isTextual() || value.textValue().isBlank())
            throw new IOException("Invalid example");
          row.put(field, value.textValue());
        }
      }
    } catch (NoSuchFileException missing) {
      // Seeding is optional.
    } catch (IOException invalid) {
      throw new RequestError(503, "Example catalog unavailable");
    }
    return rows;
  }

  private boolean seedRequest(String token) throws RequestError {
    if (token == null) return false;
    if (token.matches("[a-f0-9]{64}")) {
      try {
        String saved =
            Files.readString(examplesFile.resolveSibling("seed-token"), StandardCharsets.US_ASCII)
                .trim();
        if (java.security.MessageDigest.isEqual(token.getBytes(StandardCharsets.US_ASCII), saved.getBytes(StandardCharsets.US_ASCII)))
          return true;
      } catch (IOException ignored) {
        // A supplied token requires a readable seeder token file.
      }
    }
    throw new RequestError(403, "Invalid seed token");
  }

  static boolean localRequest(String host, String origin) {
    return host != null && host.matches("(?i)(?:(?:127\\.0\\.0\\.1|localhost|\\[::1\\])(?::[0-9]{1,5})?|java:3000)")
        && (origin == null || origin.equalsIgnoreCase("http://" + host));
  }

  void route(HttpExchange ex) throws IOException {
    try {
      ex.getResponseHeaders().set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; object-src 'none'");
      ex.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
      var headers = ex.getRequestHeaders();
      if (headers.getOrDefault("Host", List.of()).size() != 1
          || headers.getOrDefault("Origin", List.of()).size() > 1
          || !localRequest(headers.getFirst("Host"), headers.getFirst("Origin")))
        throw new RequestError(403, "Untrusted host or origin");
      String path = ex.getRequestURI().getRawPath();
      if (ex.getRequestMethod().equals("GET") && path.startsWith("/samples/")) {
        String name = path.substring("/samples/".length());
        boolean manifest = name.equals("outcomes.json");
        if (ex.getRequestURI().getRawQuery() != null
            || (!manifest
                && !name.matches("scintx-demo-(allow|review|deny|defer)-1\\.0\\.0\\.tgz")))
          throw new RequestError(404, "Unknown sample");
        Path file = samplesDir.resolve(name);
        if (!Files.isRegularFile(file)) throw new RequestError(404, "Sample unavailable");
        if (!manifest)
          ex.getResponseHeaders()
              .set("Content-Disposition", "attachment; filename=\"" + name + "\"");
        sendFile(ex, file, manifest ? "application/json" : "application/gzip");
        return;
      }
      if (ex.getRequestMethod().equals("POST") && path.equals("/api/reset-submissions")) {
        String type =
            Objects.toString(ex.getRequestHeaders().getFirst("Content-Type"), "")
                .split(";", 2)[0]
                .trim();
        if (!type.equalsIgnoreCase("application/json"))
          throw new RequestError(415, "Use application/json");
        JsonNode input = readJson(ex.getRequestBody());
        if (input == null
            || !input.isObject()
            || input.size() != 1
            || !input.path("confirm").isBoolean()
            || !input.get("confirm").booleanValue())
          throw new RequestError(400, "Expected explicit reset confirmation");
        json(ex, 200, JSON.createObjectNode().put("removed", resetSubmissions()));
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.equals("/api/scans")) {
        json(ex, 200, listedScans());
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.equals("/api/examples")) {
        var envelope = JSON.createObjectNode();
        try {
          envelope.set("examples", readExamples());
        } catch (RequestError error) {
          json(
              ex,
              error.status,
              JSON.createObjectNode().put("error", error.getMessage()));
          return;
        }
        json(ex, 200, envelope);
        return;
      }
      if (ex.getRequestMethod().equals("GET") && SOURCES.containsKey(path)) {
        String name = SOURCES.get(path);
        for (Path source : List.of(Path.of("/app", name), Path.of(name), Path.of("backends/java/m2", name))) {
          if (!Files.isRegularFile(source)) continue;
          sendFile(ex, source, "text/plain; charset=utf-8");
          return;
        }
        json(ex, 404, message("Registry source unavailable"));
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.equals("/api/policy")) {
        json(ex, policy == null ? 404 : 200, policy == null ? message("Policy file unavailable") : policy.json());
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.equals("/api/gateway")) {
        json(ex, 200, gatewayStatus());
        return;
      }
      if (ex.getRequestMethod().equals("POST") && path.equals("/api/check")) {
        String type = Objects.toString(headers.getFirst("Content-Type"), "").split(";", 2)[0].trim();
        if (!type.equalsIgnoreCase("application/json")) throw new RequestError(415, "Use application/json");
        quickCheck(ex);
        return;
      }
      if (ex.getRequestMethod().equals("GET") && ui != null && UI_ASSETS.containsKey(path)) {
        Path asset = ui.resolveSibling(path.substring(1));
        if (ex.getRequestURI().getRawQuery() != null || !Files.isRegularFile(asset))
          throw new RequestError(404, "Registry asset unavailable");
        sendFile(ex, asset, UI_ASSETS.get(path));
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.equals("/api/registry")) {
        json(
            ex,
            200,
            JSON
                .createObjectNode()
                .put("language", LANGUAGE)
                .put("name", NAME)
                .put("monitor", MONITOR));
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.equals("/packages")) {
        json(ex, 200, listedPackages());
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.equals("/") && ui != null) {
        byte[] body =
            Files.readString(ui, StandardCharsets.UTF_8)
                .replace("__REGISTRY_LANGUAGE__", LANGUAGE)
                .replace("__REGISTRY_NAME__", NAME)
                .replace("__REGISTRY_MONITOR__", MONITOR)
                .replace("__REGISTRY_BRAND__", BRAND)
                .getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(200, body.length);
        ex.getResponseBody().write(body);
        return;
      }
      if (ex.getRequestMethod().equals("GET")
          && (path.equals("/healthz") || path.equals("/readyz"))) {
        boolean healthy = workerTask == null || !workerTask.isDone();
        json(ex, healthy ? 200 : 503,
            JSON.createObjectNode().put("status", healthy ? "ok" : "worker stopped"));
        return;
      }
      if (ex.getRequestMethod().equals("GET") && path.startsWith("/jobs/")) {
        var job = jobs.get(path.substring("/jobs/".length()));
        json(ex, job == null ? 404 : 200, job == null ? message("Unknown job") : job);
        return;
      }
      if (!path.equals("/jobs")) {
        json(ex, 404, message("Unknown path"));
        return;
      }
      if (!ex.getRequestMethod().equals("POST")) {
        ex.getResponseHeaders().set("Allow", "POST");
        json(ex, 405, message("Use POST"));
        return;
      }
      String header =
          Objects.requireNonNullElse(
              ex.getRequestHeaders().getFirst("Content-Type"), "");
      String type = header.split(";", 2)[0].trim();
      ObjectNode job;
      boolean seeded = seedRequest(ex.getRequestHeaders().getFirst("X-Scintx-Seed"));
      if (type.equalsIgnoreCase("application/json")) job = submit(artifact(readJson(ex.getRequestBody())), null, seeded);
      else if (type.equalsIgnoreCase("multipart/form-data"))
        job = submitMultipart(ex, header, seeded);
      else throw new RequestError(415, "Use application/json or multipart/form-data");
      ex.getResponseHeaders().set("Location", "/jobs/" + job.path("id").asText());
      json(ex, 202, job);
    } catch (RequestError invalid) {
      var response =
          invalid.status == 422
              ? JSON.createObjectNode().put("error", invalid.getMessage())
              : message(invalid.getMessage());
      json(ex, invalid.status, response);
    } catch (IOException exn) {
      if (ex.getResponseCode() < 0) json(ex, 500, message("Could not store or read job"));
    } finally {
      ex.close();
    }
  }

  public static void main(String[] args) throws Exception {
    // snippet:start client
    var env = System.getenv();
    String token = env.getOrDefault("SCINTX_TOKEN", "");
    var config = Config.builder(env.getOrDefault("SCINTX_BASE_URL", "http://gateway:8080"))
        .token(token.isEmpty() ? null : token)
        .timeout(Duration.ofSeconds(10))
        .uploadTimeout(Duration.ofSeconds(60))
        .maxRetries(2)
        .allowInsecureHttp(Boolean.parseBoolean(env.get("SCINTX_ALLOW_INSECURE_HTTP")))
        .build();
    // Pass our own HTTP client so the demo can show the SDK's calls in Activity.
    var trace = new GatewayTrace(config);
    var gateway = new ScintxClient(config, trace);
    Path policy = Path.of(env.getOrDefault("SCINTX_POLICY_FILE", "/app/policy.yaml"));
    var registry =
        new Registry(
            gateway,
            Files.isRegularFile(policy) ? PolicyFile.read(policy) : null,
            Path.of(env.getOrDefault("DATA_DIR", "/data")),
            defaultUi(env.get("REGISTRY_UI")));
    // snippet:end client
    var server =
        HttpServer.create(
            new InetSocketAddress(Integer.parseInt(env.getOrDefault("PORT", "3000"))), 32);
    var http = Executors.newFixedThreadPool(4);
    server.setExecutor(http);
    server.createContext("/", registry::route);
    // snippet:start shutdown
    Runtime.getRuntime()
        .addShutdownHook(
            new Thread(
                () -> {
                  server.stop(0);
                  registry.worker.shutdownNow();
                  http.shutdownNow();
                  gateway.close();
                  trace.close();
                }));
    registry.workerTask = registry.worker.scheduleWithFixedDelay(registry::tick, 0, 250, TimeUnit.MILLISECONDS);
    // snippet:end shutdown
    server.start();
  }
}
