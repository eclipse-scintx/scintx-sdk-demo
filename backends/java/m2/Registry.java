// Copyright (c) 2026 Alejandro N Rivera
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.*;
// snippet:start imports
import org.eclipse.scintx.sdk.AmbiguousSubmissionException;
import org.eclipse.scintx.sdk.Artifact.ArtifactInput;
import org.eclipse.scintx.sdk.Artifact.ContentArtifact;
import org.eclipse.scintx.sdk.Artifact.DigestArtifact;
import org.eclipse.scintx.sdk.Artifact.PurlArtifact;
import org.eclipse.scintx.sdk.Config;
import org.eclipse.scintx.sdk.HttpStatusException;
import org.eclipse.scintx.sdk.Policy.EvidenceStatus;
import org.eclipse.scintx.sdk.Policy.PolicyReport;
import org.eclipse.scintx.sdk.Policy.PolicyVerdict;
import org.eclipse.scintx.sdk.Policy.TriggeredRule;
import org.eclipse.scintx.sdk.ProtocolException;
import org.eclipse.scintx.sdk.Submission;
import org.eclipse.scintx.sdk.ScintxClient;
// snippet:end imports
import java.io.*;
import java.net.*;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * OpenJavaesque saves each scan job in an atomically replaced file. A worker polls the
 * scanner and uses the result to decide whether to publish the extension.
 */
public final class Registry {
  private static final com.fasterxml.jackson.databind.ObjectMapper JSON = ScintxClient.jsonMapper();
  private static final String LANGUAGE = "java";
  private static final String NAME = "Java";
  private static final String BRAND = "OpenJavaesque";
  private static final String MONITOR = "registry-polling";
  private static final Map<String, String> UI_ASSETS =
      Map.of(
          "/activity.mjs", "text/javascript; charset=utf-8",
          "/catalog.mjs", "text/javascript; charset=utf-8",
          "/registry.css", "text/css; charset=utf-8");
  static final long MAX_CONTENT = 64L * 1024 * 1024;
  private static final long MAX_MULTIPART = MAX_CONTENT + 64 * 1024;
  private static final int MAX_HEADERS = 16 * 1024;
  private static final int MAX_ACTIVITY = 32;
  private final Scanner scanner;
  private final ScannerFileProvider files = new ScannerFileProvider();
  private final java.util.concurrent.atomic.AtomicLong nextExtensionVersion =
      new java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis());
  private final Path data;
  private final Path ui;
  private final Path examplesFile;
  private final Path samplesDir;
  private final Set<String> referencePurls;
  private final Map<String, ObjectNode> jobs = new ConcurrentHashMap<>();
  private volatile ScheduledFuture<?> workerTask;
  private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor();

  Registry(ScintxClient gateway, Path data, Path ui) throws IOException {
    this(files -> new ScintxScanner(gateway, files), data, ui);
  }

  Registry(Function<ScannerFileProvider, Scanner> scanners, Path data, Path ui)
      throws IOException {
    this(
        scanners,
        data,
        ui,
        Path.of(System.getenv().getOrDefault("REGISTRY_CATALOG_DIR", "/catalog")));
  }

  Registry(Function<ScannerFileProvider, Scanner> scanners, Path data, Path ui, Path catalogDir)
      throws IOException {
    this(scanners, data, ui, catalogDir, Path.of("/app/samples"));
  }

  /** The scanner reads extension files through the registry's file provider. */
  Registry(
      Function<ScannerFileProvider, Scanner> scanners,
      Path data,
      Path ui,
      Path catalogDir,
      Path samplesDir)
      throws IOException {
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
    this.scanner = scanners.apply(files);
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
        boolean legacy = !job.has("activity");
        if (legacy) job.putArray("activity");
        if (job.path("status").asText().equals("awaiting_submission")) {
          job.put("status", "ambiguous")
              .put("reason", "Restart before a usable gateway receipt was saved");
          event(job, "error", "No usable receipt after restart");
          store(job);
        } else if (legacy) store(job);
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

  // snippet:start scanner
  /**
   * OpenJavaesque starts a scan, polls it by external job ID and fetches the result.
   * {@link ScintxScanner} implements these operations with the Java SDK.
   */
  // snippet:start scanner_contract
  interface Scanner {
    String getScannerType();

    /** A required scanner that fails keeps the extension inactive (ERRORED). */
    boolean isRequired();

    /** Whether reported threats block activation (QUARANTINED) rather than only warn. */
    boolean enforcesThreats();

    boolean isAsync();

    Invocation startScan(Command command) throws ScannerException;

    PollStatus pollStatus(Submission submission) throws ScannerException;

    Result fetchResults(Submission submission) throws ScannerException;
  // snippet:end scanner_contract

    record Command(long extensionVersionId, String scanId) {}

    record Submission(String externalJobId, Map<String, String> fileHashes) {
      public Submission {
        fileHashes = Map.copyOf(fileHashes);
      }
    }

    enum PollStatus {
      SUBMITTED,
      PROCESSING,
      COMPLETED,
      FAILED
    }

    sealed interface Invocation {
      record Completed(Result result) implements Invocation {}

      record Submitted(Submission submission) implements Invocation {}
    }

    final class Result {
      private final List<Threat> threats;
      private final String summary;
      private final boolean malicious;

      private Result(List<Threat> threats, String summary, boolean malicious) {
        this.threats = List.copyOf(threats);
        this.summary = summary;
        this.malicious = malicious;
      }

      public static Result clean() {
        return new Result(List.of(), null, false);
      }

      public static Result withThreats(List<Threat> threats) {
        return new Result(threats, null, false);
      }

      public static Result withThreats(List<Threat> threats, String summary) {
        return new Result(threats, summary, false);
      }

      public static Result of(List<Threat> threats, String summary, boolean malicious) {
        return new Result(threats, summary, malicious);
      }

      public boolean isClean() {
        return threats.isEmpty();
      }

      public List<Threat> getThreats() {
        return threats;
      }

      public String getSummary() {
        return summary;
      }

      public boolean isMalicious() {
        return malicious;
      }
    }

    final class Threat {
      private final String name, description, severity, filePath, fileHash;

      public Threat(String name, String description, String severity) {
        this(name, description, severity, null, null);
      }

      public Threat(
          String name, String description, String severity, String filePath, String fileHash) {
        this.name = name;
        this.description = description;
        this.severity = severity;
        this.filePath = filePath;
        this.fileHash = fileHash;
      }

      public String getName() {
        return name;
      }

      public String getDescription() {
        return description;
      }

      public String getSeverity() {
        return severity;
      }

      public String getFilePath() {
        return filePath;
      }

      public String getFileHash() {
        return fileHash;
      }
    }
  }

  /** Upstream treats this as transient: the poll handler keeps polling. */
  static class ScannerException extends Exception {
    ScannerException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  /** The gateway reported a lifecycle state this scanner does not know. Polling again won't help. */
  static final class UnrecognizedStateException extends ScannerException {
    UnrecognizedStateException(String state) {
      super("Unrecognized gateway lifecycle state: " + state, null);
    }
  }

  static final class PolicyConflictException extends ScannerException {
    PolicyConflictException() {
      super("Stored policy report disagrees with the terminal submission", null);
    }
  }

  /** Resolves an extension version to its file. */
  static final class ScannerFileProvider {
    private final Map<Long, ArtifactInput> files = new ConcurrentHashMap<>();

    ArtifactInput getExtensionFile(long extensionVersionId) throws ScannerException {
      var file = files.get(extensionVersionId);
      if (file == null)
        throw new ScannerException("No file for extension version " + extensionVersionId, null);
      return file;
    }

    void put(long extensionVersionId, ArtifactInput file) {
      files.put(extensionVersionId, file);
    }

    void remove(long extensionVersionId) {
      files.remove(extensionVersionId);
    }
  }

  /** Gateway records displayed alongside the registry's scan result. */
  record GatewayObservation(Submission snapshot, PolicyReport policyReport) {}

  /** Optional: a scanner that can show the registry the gateway evidence behind its result. */
  interface GatewayEvidence {
    Optional<GatewayObservation> observation(String externalJobId);

    void forget(String externalJobId);
  }

  /**
   * The Java SDK submits the extension and retrieves the snapshot and policy report.
   * The scanner maps the verdict, evidence status and rule IDs to poll statuses and threats.
   */
  static class ScintxScanner implements Scanner, GatewayEvidence {
    private final ScintxClient gateway;
    private final ScannerFileProvider files;
    private final Map<String, GatewayObservation> observations = new ConcurrentHashMap<>();

    ScintxScanner(ScintxClient gateway, ScannerFileProvider files) {
      this.gateway = gateway;
      this.files = files;
    }

    @Override
    public String getScannerType() {
      return "SCINTX";
    }

    @Override
    public boolean isRequired() {
      return true; // Fail closed: an inconclusive SCINTX scan keeps the extension inactive.
    }

    @Override
    public boolean enforcesThreats() {
      return true;
    }

    @Override
    public boolean isAsync() {
      return true;
    }

    // snippet:start submit
    @Override
    public Invocation startScan(Command command) throws ScannerException {
      ArtifactInput file = files.getExtensionFile(command.extensionVersionId());
      try {
        var handle = gateway.submissions().create(file);
        observations.put(handle.id(), new GatewayObservation(handle.acceptedSnapshot(), null));
        return new Invocation.Submitted(new Submission(handle.id(), fileHashes(file)));
      } catch (IOException ex) {
        throw new ScannerException("SCINTX did not accept the extension file", ex);
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
        throw new ScannerException("Interrupted while submitting to SCINTX", ex);
      }
    }

    // snippet:end submit

    // snippet:start registry_poll
    @Override
    public PollStatus pollStatus(Submission submission) throws ScannerException {
      String id = submission.externalJobId();
      try {
        var handle = gateway.submissions().get(id);
        var snapshot = handle.fetch();
        if (!snapshot.isTerminal()) {
          observations.put(id, new GatewayObservation(snapshot, null));
          return switch (snapshot.status()) {
            case ACCEPTED -> PollStatus.SUBMITTED;
            case RUNNING -> PollStatus.PROCESSING;
            default -> throw new UnrecognizedStateException(snapshot.statusText());
          };
        }
        var report = handle.fetchPolicyReport();
        if (!matchesPolicy(snapshot.wire(), report.wire())) {
          observations.put(id, new GatewayObservation(snapshot, null));
          throw new PolicyConflictException();
        }
        observations.put(id, new GatewayObservation(snapshot, report));
        // Without a conclusive verdict, reporting the job as FAILED makes a required scanner keep
        // the extension inactive (ERRORED) instead of passing it.
        return conclusive(report) ? PollStatus.COMPLETED : PollStatus.FAILED;
      } catch (IOException ex) {
        throw new ScannerException("SCINTX status unavailable", ex);
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
        throw new ScannerException("Interrupted while polling SCINTX", ex);
      }
    }

    // A terminal submission can summarize the policy without embedding its full report.
    private static boolean matchesPolicy(JsonNode snapshot, JsonNode report) {
      if (snapshot.has("policyReport") && !snapshot.get("policyReport").equals(report)) return false;
      for (String field : List.of("policyVerdict", "evidenceStatus")) {
        if (snapshot.has(field) && !snapshot.get(field).equals(report.get(field))) return false;
      }
      var aggregateId = snapshot.at("/aggregateReport/id");
      return aggregateId.isMissingNode() || !report.has("aggregateReportId")
          || aggregateId.equals(report.get("aggregateReportId"));
    }

    // snippet:end registry_poll

    // snippet:start fetch_results
    /** A failed or refused provider run is a violation upstream. This scanner defers it. */
    static final String INCOMPLETE_RUN = "provider-run-incomplete";

    static List<TriggeredRule> blocking(PolicyReport policy) {
      return policy.violations().stream().filter(rule -> !INCOMPLETE_RUN.equals(rule.id())).toList();
    }

    /** A violation backed by findings, or a satisfied verdict with complete evidence. */
    static boolean conclusive(PolicyReport policy) {
      return policy.policyVerdict() == PolicyVerdict.VIOLATED && !blocking(policy).isEmpty()
          || policy.policyVerdict() == PolicyVerdict.SATISFIED
              && policy.evidenceStatus() == EvidenceStatus.COMPLETE;
    }

    /** The rule behind this scanner's outcome, or null for a clean pass. */
    static String decidingRule(PolicyReport policy) {
      if (!conclusive(policy))
        return policy.hasViolation(INCOMPLETE_RUN)
            ? INCOMPLETE_RUN
            : policy.unresolvedRules().stream().findFirst().orElse(null);
      if (policy.policyVerdict() == PolicyVerdict.VIOLATED) return blocking(policy).get(0).id();
      return policy.hasAnnotation("needs-review") ? "needs-review" : null;
    }

    static String reason(PolicyReport policy) {
      String verdict = Objects.toString(policy.policyVerdict().wireValue(), policy.wire().path("policyVerdict").asText());
      String evidence =
          Objects.toString(
              policy.evidenceStatus().wireValue(), policy.wire().path("evidenceStatus").asText());
      if (!conclusive(policy)) return "Policy " + verdict + " with " + evidence + " evidence";
      var rules =
          policy.policyVerdict() == PolicyVerdict.VIOLATED
              ? blocking(policy)
              : policy.annotations().stream().filter(rule -> rule.id().equals("needs-review")).toList();
      if (rules.isEmpty()) return "Policy satisfied with complete provider evidence";
      var text = new StringJoiner("; ");
      rules.forEach(rule -> text.add(Objects.requireNonNullElse(rule.description(), rule.id())));
      return text.toString();
    }

    /** One threat per cited finding, named by rule, provider and finding ID. */
    private static void addThreats(List<Threat> threats, TriggeredRule rule, String severity, String hash) {
      int before = threats.size();
      for (var match : rule.matches())
        for (var ref : match.evidence())
          if (ref.findingId() != null)
            threats.add(
                new Threat(
                    rule.id() + ":" + ref.provider() + ":" + ref.findingId(),
                    rule.description(),
                    severity,
                    null,
                    hash));
      if (threats.size() == before)
        threats.add(new Threat(rule.id(), rule.description(), severity, null, hash));
    }

    // snippet:start policy_read
    @Override
    public Result fetchResults(Submission submission) throws ScannerException {
      var report = observation(submission.externalJobId()).map(GatewayObservation::policyReport);
      PolicyReport policy;
      try {
        policy =
            report.isPresent()
                ? report.get()
                : gateway.submissions().get(submission.externalJobId()).fetchPolicyReport();
      } catch (IOException ex) {
        throw new ScannerException("SCINTX policy report unavailable", ex);
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
        throw new ScannerException("Interrupted while reading the SCINTX policy report", ex);
      }
    // snippet:end policy_read
      String hash = submission.fileHashes().get("sha256");
      var threats = new ArrayList<Threat>();
      String summary =
          "SCINTX "
              + policy.policy().id()
              + " "
              + policy.policy().version()
              + ": "
              + reason(policy)
              + ".";
      if (!conclusive(policy)) {
        // The worker reads the first threat's description as the failure detail.
        threats.add(
            new Threat(
                "scintx:" + Objects.requireNonNullElse(decidingRule(policy), "undetermined"),
                reason(policy),
                "UNKNOWN"));
        return Result.withThreats(threats, summary);
      }
      // This registry rejects any blocking violation and quarantines a needs-review annotation.
      var blocking = blocking(policy);
      if (policy.policyVerdict() == PolicyVerdict.VIOLATED) {
        blocking.forEach(rule -> addThreats(threats, rule, "CRITICAL", hash));
        return Result.of(threats, summary, true);
      }
      for (var rule : policy.annotations())
        if (rule.id().equals("needs-review")) addThreats(threats, rule, "HIGH", hash);
      return threats.isEmpty() ? Result.of(List.of(), summary, false) : Result.withThreats(threats, summary);
    }

    // snippet:end fetch_results

    @Override
    public Optional<GatewayObservation> observation(String externalJobId) {
      return Optional.ofNullable(observations.get(externalJobId));
    }

    @Override
    public void forget(String externalJobId) {
      observations.remove(externalJobId);
    }

    private static Map<String, String> fileHashes(ArtifactInput file) {
      if (!(file instanceof DigestArtifact input)) return Map.of();
      var digest = input.digest();
      return Map.of(digest.algorithm(), digest.value().toLowerCase(Locale.ROOT));
    }
  }

  // snippet:end scanner

  private static Map<String, String> fileHashes(JsonNode job) {
    var digest = job.path("digest");
    return digest.isObject()
        ? Map.of(digest.path("algorithm").asText(), digest.path("value").asText())
        : Map.of();
  }

  private ObjectNode submit(ArtifactInput artifact, String filename, boolean seeded) throws IOException {
    return submit(artifact, filename, seeded, null);
  }

  private ObjectNode submit(ArtifactInput artifact, String filename, boolean seeded, String sha256)
      throws IOException {
    long extensionVersionId = nextExtensionVersion.incrementAndGet();
    var job =
        JSON
            .createObjectNode()
            .put("id", UUID.randomUUID().toString())
            .put("createdAt", Instant.now().toString())
            .put("extensionVersionId", extensionVersionId)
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
            .putNull("scannerStatus")
            .putNull("scannerResult")
            .putNull("scanStatus")
            .putNull("gatewayPolicyVerdict")
            .putNull("gatewayEvidenceStatus")
            .putNull("policyReport")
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
    files.put(extensionVersionId, artifact);
    try {
      var invocation =
          scanner.startScan(new Scanner.Command(extensionVersionId, job.path("id").asText()));
      if (invocation instanceof Scanner.Invocation.Submitted submitted) {
        String externalJobId = submitted.submission().externalJobId();
        next.put("submissionId", externalJobId)
            .put("status", "pending")
            .put("scannerStatus", Scanner.PollStatus.SUBMITTED.name());
        observation(externalJobId)
            .ifPresent(
                seen ->
                    next.put("gatewayStatus", seen.snapshot().statusText())
                        .set("snapshot", seen.snapshot().wire()));
        event(next, "submitted", null);
      } else if (invocation instanceof Scanner.Invocation.Completed completed) {
        event(next, "submitted", "Synchronous scanner");
        complete(next, Scanner.PollStatus.COMPLETED, completed.result(), null);
      }
    } catch (ScannerException ex) {
      if (ex.getCause() instanceof AmbiguousSubmissionException) {
        next.put("status", "ambiguous");
        next.put("reason", "Gateway receipt unavailable; submission will not be repeated");
        event(next, "error", "Gateway receipt unavailable");
      } else if (ex.getCause() instanceof HttpStatusException rejected) {
        next.put("status", "error")
            .put("reason", "Gateway rejected submission (HTTP " + rejected.status + ")");
        event(next, "error", "Gateway rejected submission (HTTP " + rejected.status + ")");
      } else if (ex.getCause() instanceof InterruptedException) {
        next.put("status", "ambiguous")
            .put("reason", "Submission interrupted before a receipt was saved");
        event(next, "error", "Submission interrupted");
      } else {
        next.put("status", "error").put("reason", "Scanner could not start");
        event(next, "error", "Scanner could not start");
      }
    } finally {
      files.remove(extensionVersionId);
    }
    if (!save(next)) throw new RequestError(409, "Submission was reset");
    return next;
    // snippet:end receipt
  }

  private Optional<GatewayObservation> observation(String externalJobId) {
    return scanner instanceof GatewayEvidence evidence
        ? evidence.observation(externalJobId)
        : Optional.empty();
  }

  // snippet:start decision
  /** Publication outcomes for a finished scan. */
  enum ScanStatus {
    PASSED,
    QUARANTINED,
    REJECTED,
    ERRORED
  }

  /**
   * A required scanner failure leaves the extension inactive. When enforcement is enabled,
   * the registry rejects malicious results and quarantines other threats for review.
   */
  static ScanStatus completeScan(Scanner scanner, Scanner.PollStatus status, Scanner.Result result) {
    if (status == Scanner.PollStatus.FAILED)
      return scanner.isRequired() ? ScanStatus.ERRORED : ScanStatus.PASSED;
    if (result.isClean() || !scanner.enforcesThreats()) return ScanStatus.PASSED;
    return result.isMalicious() ? ScanStatus.REJECTED : ScanStatus.QUARANTINED;
  }

  static String registryAction(ScanStatus status) {
    return switch (status) {
      case PASSED -> "allow";
      case QUARANTINED -> "review";
      case REJECTED -> "deny";
      case ERRORED -> "defer";
    };
  }

  // snippet:end decision

  static ArrayNode evidence(Submission scan) {
    var evidence = JSON.createArrayNode();
    for (var c : scan.checks()) {
      var report = c.report();
      var check = c.check();
      var ref =
          evidence
              .addObject()
              .put("provider", report.provider())
              .put("providerRunId", report.providerRunId())
              .put("reportId", report.id())
              .put("capability", c.capability())
              .put("capabilityStatus", c.coverage().statusText())
              .put("check", c.name())
              .put("status", check.statusText());
      if (check.error().isPresent()) ref.set("error", check.wire().get("error"));
      var findings = ref.putArray("findings");
      if (!check.isEvaluated()) continue;
      for (var finding : check.findings())
        findings.addObject().put("id", finding.id()).put("severity", finding.severity());
    }
    return evidence;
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

  private void complete(
      ObjectNode next, Scanner.PollStatus polled, Scanner.Result result, String errorDetail) {
    var scanStatus = completeScan(scanner, polled, result);
    String action = registryAction(scanStatus);
    String externalJobId = next.path("submissionId").textValue();
    var seen = externalJobId == null ? Optional.<GatewayObservation>empty() : observation(externalJobId);
    var snapshot = seen.map(GatewayObservation::snapshot);
    // snippet:start verify
    var policy = seen.map(GatewayObservation::policyReport);
    if (scanStatus == ScanStatus.PASSED && scanner instanceof GatewayEvidence
        && (snapshot.isEmpty() || policy.isEmpty()
            || !matchesArtifact(next, snapshot.get().wire().path("artifact"))
            || !matchesArtifact(next, policy.get().wire().path("artifact")))) {
      next.put("status", "error").put("visible", false).putNull("action")
          .put("reason", "Cannot verify the scanned artifact");
      event(next, "error", "Artifact identity mismatch");
      ((GatewayEvidence) scanner).forget(externalJobId);
      return;
    }
    next.put("status", "terminal")
        .put("action", action)
        .put("visible", scanStatus == ScanStatus.PASSED)
        .put("scanStatus", scanStatus.name())
        .put("scannerStatus", polled.name());
    // snippet:end verify
    next.put(
        "reason",
        policy.map(ScintxScanner::reason)
            .orElse(errorDetail != null ? errorDetail : "Scanner finished: " + scanStatus));
    next.put(
        "rule",
        policy.isPresent()
            ? ScintxScanner.decidingRule(policy.get())
            : scanStatus.name().toLowerCase(Locale.ROOT));
    next.put("gatewayPolicyVerdict", policy.map(p -> p.wire().path("policyVerdict").asText()).orElse(null));
    next.put(
        "gatewayEvidenceStatus", policy.map(p -> p.wire().path("evidenceStatus").asText()).orElse(null));
    next.set("policyReport", policy.map(PolicyReport::wire).orElse(null));
    snapshot.ifPresent(
        terminal ->
            next.put("gatewayStatus", terminal.statusText())
                .<ObjectNode>set("snapshot", terminal.wire())
                .set("evidence", evidence(terminal)));
    var summary =
        JSON
            .createObjectNode()
            .put("type", scanner.getScannerType())
            .put("reportCount", snapshot.map(s -> s.reports().size()).orElse(0))
            .put("findingCount", snapshot.map(s -> s.findings().size()).orElse(0))
            .put("scanStatus", scanStatus.name());
    if (result != null) {
      summary.put("malicious", result.isMalicious());
      summary.put("summary", result.getSummary() != null ? result.getSummary() : scanStatus.name());
      var threats = summary.putArray("threats");
      for (var threat : result.getThreats())
        threats
            .addObject()
            .put("name", threat.getName())
            .put("severity", threat.getSeverity())
            .put("description", threat.getDescription());
    } else summary.put("summary", "Scanner failed: " + Objects.toString(errorDetail, "no details"));
    next.set("scannerResult", summary);
    event(next, "decision", action);
    if (externalJobId != null && scanner instanceof GatewayEvidence evidence)
      evidence.forget(externalJobId);
  }

  /** Retrieve the first threat for the failure details. */
  private Scanner.Result failureResult(Scanner.Submission submission) {
    try {
      return scanner.fetchResults(submission);
    } catch (ScannerException ex) {
      return null;
    }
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
    var submission = new Scanner.Submission(submissionId, fileHashes(job));
    Scanner.PollStatus status;
    // snippet:start scan_job
    // Fetch the result once the scanner reports completion.
    try {
      status = scanner.pollStatus(submission);
      next.remove(List.of("retryAt", "readFailures"));
      switch (status) {
        case COMPLETED -> complete(next, status, scanner.fetchResults(submission), null);
        case FAILED -> {
          var detail = failureResult(submission);
          complete(
              next,
              status,
              detail,
              detail == null || detail.isClean() ? null : detail.getThreats().get(0).getDescription());
        }
        default -> {}
      }
    } catch (UnrecognizedStateException | PolicyConflictException ex) {
      String reason =
          ex instanceof PolicyConflictException
              ? ex.getMessage()
              : "Unrecognized gateway lifecycle state";
      next.put("status", "error").put("reason", reason).put("visible", false).putNull("action");
      event(next, "error", reason);
      observation(submissionId)
          .ifPresent(
              seen ->
                  next.put("gatewayStatus", seen.snapshot().statusText())
                      .<ObjectNode>set("snapshot", seen.snapshot().wire())
                      .set("evidence", evidence(seen.snapshot())));
      save(next);
      if (scanner instanceof GatewayEvidence evidence) evidence.forget(submissionId);
      return;
    } catch (ScannerException ex) {
      if (ex.getCause() instanceof InterruptedException interrupted) throw interrupted;
      var cause = ex.getCause();
      if (cause instanceof ProtocolException
          || (cause instanceof HttpStatusException api
              && api.status < 500 && api.status != 408 && api.status != 429)) {
        next.put("status", "error").put("visible", false).putNull("action")
            .put("reason", "Gateway rejected status read or returned invalid evidence");
        if (scanner instanceof GatewayEvidence evidence) evidence.forget(submissionId);
      } else {
        int failures = Math.min(6, pending.path("readFailures").asInt() + 1);
        next.put("readFailures", failures)
            .put("retryAt", System.currentTimeMillis() + Math.min(30000L, 500L << failures));
      }
      event(next, "error", "Gateway status read unavailable");
      save(next);
      return;
    }
    // snippet:end scan_job
    if (next.path("status").asText().equals("terminal")) {
      save(next);
      return;
    }
    var seen = observation(submissionId);
    String gatewayStatus = seen.map(o -> o.snapshot().statusText()).orElse(null);
    if (!pending.has("retryAt") && Objects.equals(gatewayStatus, job.path("gatewayStatus").textValue())
        && status.name().equals(job.path("scannerStatus").textValue())) return;
    next.put("scannerStatus", status.name()).put("gatewayStatus", gatewayStatus);
    seen.ifPresent(o -> next.set("snapshot", o.snapshot().wire()));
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
            Path.of("ui/m2/registry.html"),
            Path.of("../../../ui/m2/registry.html")))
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
  private ObjectNode submitJson(InputStream body, boolean seeded) throws IOException {
    JsonNode input = readJson(body);
    if (input == null || !input.isObject() || input.size() != 1)
      throw new RequestError(400, "Expected exactly one purl or digest");
    if (input.path("purl").isTextual() && !input.path("purl").textValue().isBlank()) {
      String purl = input.get("purl").textValue();
      if (referencePurls != null && !referencePurls.contains(purl))
        throw new RequestError(422, "Choose a package URL from the official M2 samples");
      return submit(new PurlArtifact(purl), null, seeded);
    }
    var value = input.path("digest");
    if (!value.isObject()
        || value.size() != 2
        || !value.path("algorithm").isTextual()
        || !value.path("value").isTextual())
      throw new RequestError(400, "Expected a nonblank purl or a digest with algorithm and value");
    DigestArtifact digest;
    try {
      digest =
          new DigestArtifact(
              value.get("algorithm").textValue(),
              value.get("value").textValue().toLowerCase(Locale.ROOT));
    } catch (IllegalArgumentException invalid) {
      throw new RequestError(400, "Invalid digest algorithm, length or hexadecimal value");
    }
    return submit(digest, null, seeded);
  }
  // snippet:end input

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
      if (ex.getRequestMethod().equals("GET") && path.equals("/api/registry-source")) {
        for (Path source :
            List.of(
                Path.of("/app/Registry.java"),
                Path.of("Registry.java"),
                Path.of("backends/java/m2/Registry.java"),
                Path.of("../scintx-sdk-demos/backends/java/m2/Registry.java"))) {
          if (!Files.isRegularFile(source)) continue;
          sendFile(ex, source, "text/plain; charset=utf-8");
          return;
        }
        json(ex, 404, message("Registry source unavailable"));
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
      if (type.equalsIgnoreCase("application/json")) job = submitJson(ex.getRequestBody(), seeded);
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
    var gateway =
        new ScintxClient(
            Config.builder(env.getOrDefault("SCINTX_BASE_URL", "http://gateway:8080"))
                .token(token.isEmpty() ? null : token)
                .timeout(Duration.ofSeconds(10))
                .maxRetries(2)
                .allowInsecureHttp(Boolean.parseBoolean(env.get("SCINTX_ALLOW_INSECURE_HTTP")))
                .build());
    var registry =
        new Registry(
            gateway,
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
                }));
    registry.workerTask = registry.worker.scheduleWithFixedDelay(registry::tick, 0, 250, TimeUnit.MILLISECONDS);
    // snippet:end shutdown
    server.start();
  }
}
