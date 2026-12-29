// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
// snippet:start imports
import org.eclipse.scintx.sdk.Artifact.ArtifactInput;
import org.eclipse.scintx.sdk.Assessments.Assessment;
import org.eclipse.scintx.sdk.Evidence.Severity;
import org.eclipse.scintx.sdk.Policy.PolicyReport;
import org.eclipse.scintx.sdk.Reports.AggregateReport;
import org.eclipse.scintx.sdk.ScintxClient;
import org.eclipse.scintx.sdk.Submission;
import org.eclipse.scintx.sdk.WaitOptions;
// snippet:end imports
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;

/**
 * Every request OpenJavaesque sends to SCINTX, made with the Java SDK. This class reports what the
 * gateway said. {@link DecisionMapping} decides what the registry does about it.
 */
final class GatewayReview {
  static final Duration POLL = Duration.ofMillis(100);
  private final ScintxClient client;

  GatewayReview(ScintxClient client) {
    this.client = client;
  }

  /** One read of a saved submission. The policy report is null until the gateway finishes. */
  record Observation(Submission snapshot, PolicyReport policy) {}

  /** A finished quick check, with each provider's selection and run details. */
  record Check(Assessment result, AggregateReport aggregate) {}

  static final class ReportConflictException extends IOException {
    final transient Submission snapshot;

    ReportConflictException(Submission snapshot) {
      super("Stored policy report disagrees with the terminal submission");
      this.snapshot = snapshot;
    }
  }

  // snippet:start evaluate_sync
  /** Wait for the submission and its policy report using the SDK defaults. */
  Check evaluateSync(ArtifactInput artifact) throws IOException, InterruptedException {
    var result = client.assessments().evaluate(artifact);
    return withProviders(result);
  }
  // snippet:end evaluate_sync

  // snippet:start evaluate
  /** The SDK submits and polls. It calls onComplete once the assessment is ready. */
  Check evaluate(ArtifactInput artifact, Duration deadline, Consumer<Assessment> onComplete)
      throws IOException, InterruptedException {
    var wait = new WaitOptions(deadline, POLL);
    var assessment = client.assessments().evaluate(artifact, wait, onComplete);
    return withProviders(assessment);
  }
  // snippet:end evaluate

  // snippet:start run_scan
  /** Get the terminal scan first, then request its policy report separately. */
  Check runScan(ArtifactInput artifact, WaitOptions wait) throws IOException, InterruptedException {
    var scan = client.assessments().run(artifact, wait);
    var handle = client.submissions().get(scan.id());
    return withProviders(new Assessment(scan, handle.fetchPolicyReport()));
  }
  // snippet:end run_scan

  // snippet:start handle_wait
  /** The callback receives the terminal submission before we fetch the policy. */
  Check handleWait(ArtifactInput artifact, WaitOptions wait, Consumer<Submission> onComplete)
      throws IOException, InterruptedException {
    var handle = client.submissions().create(artifact);
    var scan = handle.waitForCompletion(wait, onComplete);
    return withProviders(new Assessment(scan, handle.fetchPolicyReport()));
  }
  // snippet:end handle_wait

  // snippet:start background
  /** Run the blocking SDK call on a worker owned by the caller. */
  Future<Assessment> background(ArtifactInput artifact, WaitOptions wait, ExecutorService executor) {
    return executor.submit(() -> client.assessments().evaluate(artifact, wait));
  }
  // snippet:end background

  /** The demo owns its executor. The HTTP response still waits for the result. */
  Check backgroundCheck(ArtifactInput artifact, WaitOptions wait)
      throws IOException, InterruptedException {
    var worker = Executors.newSingleThreadExecutor(GatewayTrace::worker);
    try {
      var future = background(artifact, wait, worker);
      return withProviders(future.get());
    } catch (ExecutionException failed) {
      // Preserve the SDK error and any recovery ID across the Future boundary.
      if (failed.getCause() instanceof IOException error) throw error;
      if (failed.getCause() instanceof InterruptedException stopped) throw stopped;
      throw new IOException("Assessment worker failed", failed.getCause());
    } finally {
      worker.shutdownNow();
    }
  }

  // snippet:start resume
  /** The polling deadline only stops our wait. Reuse the original submission. */
  Check resume(String submissionId, Duration deadline) throws IOException, InterruptedException {
    var handle = client.submissions().get(submissionId);
    var submission = handle.waitForCompletion(new WaitOptions(deadline, POLL));
    return withProviders(new Assessment(submission, handle.fetchPolicyReport()));
  }
  // snippet:end resume

  // snippet:start aggregate
  /** Fetch the provider selection separately, once the policy report is available. */
  Check withProviders(Assessment result) throws IOException, InterruptedException {
    var submission = result.submission();
    if (!agree(submission.wire(), result.policyReport().wire()))
      throw new ReportConflictException(submission);
    var handle = client.submissions().get(submission.id());
    return new Check(result, handle.fetchAggregateReport());
  }
  // snippet:end aggregate

  // snippet:start submit
  /** Submit once and return the gateway's receipt. Save its ID before doing anything else. */
  Submission submit(ArtifactInput artifact) throws IOException, InterruptedException {
    return client.submissions().create(artifact).acceptedSnapshot();
  }
  // snippet:end submit

  // snippet:start registry_poll
  /** Read a saved submission by ID. This works after a restart because the gateway keeps the state. */
  Observation read(String submissionId) throws IOException, InterruptedException {
    var handle = client.submissions().get(submissionId);
    var snapshot = handle.fetch();
    if (!snapshot.isTerminal()) return new Observation(snapshot, null);
    // snippet:start policy_read
    var policy = handle.fetchPolicyReport();
    if (!agree(snapshot.wire(), policy.wire())) throw new ReportConflictException(snapshot);
    return new Observation(snapshot, policy);
    // snippet:end policy_read
  }
  // snippet:end registry_poll

  // snippet:start poll_once
  /** Read once. The SDK calls onComplete only if this snapshot is terminal. */
  Observation pollOnce(String submissionId, Consumer<Submission> onComplete)
      throws IOException, InterruptedException {
    var handle = client.submissions().get(submissionId);
    var snapshot = handle.fetch(onComplete);
    if (!snapshot.isTerminal()) return new Observation(snapshot, null);
    var policy = handle.fetchPolicyReport();
    if (!agree(snapshot.wire(), policy.wire())) throw new ReportConflictException(snapshot);
    return new Observation(snapshot, policy);
  }
  // snippet:end poll_once

  /** A finished submission can summarize the policy result without embedding the full report. */
  private static boolean agree(JsonNode snapshot, JsonNode report) {
    if (snapshot.has("policyReport") && !snapshot.get("policyReport").equals(report)) return false;
    for (String field : List.of("policyVerdict", "evidenceStatus"))
      if (snapshot.has(field) && !snapshot.get(field).equals(report.get(field))) return false;
    var aggregateId = snapshot.at("/aggregateReport/id");
    return aggregateId.isMissingNode() || !report.has("aggregateReportId")
        || aggregateId.equals(report.get("aggregateReportId"));
  }

  // snippet:start status
  /** Whether the gateway process is up and whether it can accept work. */
  ObjectNode status() throws IOException, InterruptedException {
    var status = ScintxClient.jsonMapper().createObjectNode();
    status.set("health", client.health());
    status.set("ready", client.ready());
    return status;
  }
  // snippet:end status

  /** SDK helpers read this snapshot locally. They do not query either provider again. */
  static ObjectNode summary(Assessment result) {
    // snippet:start summary
    var scan = result.submission();
    var findings = scan.findings();
    var highest = scan.highestSeverity();
    boolean highOrWorse = scan.hasFindingAtLeast(Severity.HIGH);
    boolean complete = scan.hasCompleteCoverage();
    // snippet:end summary

    // snippet:start policy
    var verdict = result.verdict();
    var report = result.policyReport();
    var status = report.evidenceStatus();
    var violations = report.violations();
    var annotations = report.annotations();
    var unresolved = report.unresolvedRules();
    // snippet:end policy
    return ScintxClient.jsonMapper().createObjectNode()
        .put("findings", findings.size())
        .put("highestSeverity", highest.map(Severity::wireValue).orElse(null))
        .put("highOrWorse", highOrWorse)
        .put("completeCoverage", complete)
        .put("policyVerdict", verdict.name())
        .put("evidenceStatus", status.name())
        .put("violations", violations.size())
        .put("annotations", annotations.size())
        .put("unresolvedRules", unresolved.size());
  }

  // snippet:start evidence
  /** One row per provider check, keeping the provider, run and findings together. */
  static ArrayNode evidence(Submission scan) {
    var evidence = ScintxClient.jsonMapper().createArrayNode();
    for (var c : scan.checks()) {
      var row =
          evidence.addObject()
              .put("provider", c.provider())
              .put("providerRunId", c.providerRunId())
              .put("reportId", c.report().id())
              .put("capability", c.capability())
              .put("capabilityStatus", c.coverage().statusText())
              .put("check", c.name())
              .put("status", c.check().statusText());
      if (c.error().isPresent()) row.set("error", c.check().wire().get("error"));
      var findings = row.putArray("findings");
      if (!c.isEvaluated()) continue;
      for (var finding : c.findings())
        findings.addObject().put("id", finding.id()).put("severity", finding.severity());
    }
    return evidence;
  }
  // snippet:end evidence
}
