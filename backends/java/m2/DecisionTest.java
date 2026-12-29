// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.eclipse.scintx.sdk.Policy.PolicyReport;
import org.eclipse.scintx.sdk.Policy.PolicyVerdict;
import org.eclipse.scintx.sdk.ScintxClient;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** The verdict mapping, the optional annotation rule and the policy explanation. No server needed. */
final class DecisionTest {
  private static final DecisionMapping.Decision PUBLISH = DecisionMapping.Decision.PUBLISH;
  private static final DecisionMapping.Decision REVIEW = DecisionMapping.Decision.REVIEW;
  private static final DecisionMapping.Decision DENY = DecisionMapping.Decision.DENY;

  private final ObjectNode template;

  private DecisionTest(ObjectNode template) {
    this.template = template;
  }

  private static void check(boolean ok, String label) {
    if (!ok) throw new AssertionError(label);
  }

  /** A gateway report with the given result. The template supplies everything else. */
  private PolicyReport report(String policy, String version, String verdict,
      List<String> violations, List<String> annotations, List<String> unresolved) throws IOException {
    var wire = template.deepCopy().put("policyVerdict", verdict);
    ((ObjectNode) wire.required("policy")).put("id", policy).put("version", version);
    for (var rules : Map.of("violations", violations, "annotations", annotations).entrySet()) {
      var list = wire.putArray(rules.getKey());
      for (String id : rules.getValue())
        list.addObject().put("id", id).put("description", "Rule " + id).putArray("matches");
    }
    wire.remove("unresolvedRules");
    if (!unresolved.isEmpty()) unresolved.forEach(wire.putArray("unresolvedRules")::add);
    return PolicyReport.parse(wire, wire.required("submissionId").asText());
  }

  private PolicyReport report(String verdict, List<String> violations, List<String> annotations,
      List<String> unresolved) throws IOException {
    return report("package-publication", "1.0.0", verdict, violations, annotations, unresolved);
  }

  private static void expect(PolicyReport report, DecisionMapping.Decision byVerdict,
      DecisionMapping.Decision decision, DecisionMapping.Basis basis, String rule) {
    JsonNode before = report.wire().deepCopy();
    var result = DecisionMapping.decide(report);
    String label = report.wire().path("policyVerdict") + " -> " + result;
    check(result.byVerdict() == byVerdict && result.decision() == decision, label);
    check(result.basis() == basis && java.util.Objects.equals(result.rule(), rule), label);
    check(!result.reason().isBlank(), label + " needs a reason");
    check(report.wire().equals(before), label + " changed the gateway's report");
  }

  private void verdicts() throws IOException {
    check(DecisionMapping.byVerdict(PolicyVerdict.SATISFIED) == PUBLISH, "satisfied publishes");
    check(DecisionMapping.byVerdict(PolicyVerdict.VIOLATED) == DENY, "violated denies");
    check(DecisionMapping.byVerdict(PolicyVerdict.UNDETERMINED) == REVIEW, "undetermined goes to review");
    check(DecisionMapping.byVerdict(PolicyVerdict.UNKNOWN) == REVIEW, "an unknown verdict never publishes");
    var none = List.<String>of();
    var verdict = DecisionMapping.Basis.VERDICT;
    expect(report("satisfied", none, none, none), PUBLISH, PUBLISH, verdict, null);
    expect(report("violated", List.of("known-malware"), none, none), DENY, DENY, verdict, "known-malware");
    expect(report("undetermined", none, none, List.of("critical-vulnerability", "known-malware")),
        REVIEW, REVIEW, verdict, "critical-vulnerability");
    expect(report("waived", none, none, none), REVIEW, REVIEW, verdict, null);
  }

  private void annotations() throws IOException {
    var none = List.<String>of();
    for (String note : List.of("needs-review", "provider-run-incomplete"))
      expect(report("satisfied", none, List.of(note), none),
          PUBLISH, REVIEW, DecisionMapping.Basis.ANNOTATION, note);
    for (String note : List.of("accepted-risk", "vulnerabilities-not-covered", "added-next-year"))
      expect(report("satisfied", none, List.of(note), none),
          PUBLISH, PUBLISH, DecisionMapping.Basis.VERDICT, null);
    expect(report("satisfied", none, List.of("accepted-risk", "needs-review"), none),
        PUBLISH, REVIEW, DecisionMapping.Basis.ANNOTATION, "needs-review");
    // An annotation cannot soften a violation or settle an undetermined verdict.
    for (String note : List.of("needs-review", "accepted-risk", "provider-run-incomplete")) {
      expect(report("violated", List.of("critical-vulnerability"), List.of(note), none),
          DENY, DENY, DecisionMapping.Basis.VERDICT, "critical-vulnerability");
      expect(report("undetermined", none, List.of(note), List.of("known-malware")),
          REVIEW, REVIEW, DecisionMapping.Basis.VERDICT, "known-malware");
      expect(report("waived", none, List.of(note), none),
          REVIEW, REVIEW, DecisionMapping.Basis.VERDICT, null);
    }
  }

  private void baselineOutage() throws IOException {
    var none = List.<String>of();
    String outage = "provider-run-incomplete";
    expect(report("baseline-security", "1.0.0", "violated", List.of(outage), none, none),
        DENY, REVIEW, DecisionMapping.Basis.BASELINE_EXCEPTION, outage);
    expect(report("baseline-security", "1.0.0", "violated", List.of("known-malware", outage), none, none),
        DENY, DENY, DecisionMapping.Basis.VERDICT, "known-malware");
    expect(report("violated", List.of(outage), none, none), DENY, DENY, DecisionMapping.Basis.VERDICT, outage);
  }

  private static Map<String, String> marks(PolicyFile policy, PolicyReport report) {
    var page = policy.marks(report);
    check(page.path("available").asBoolean(), "the report matches the policy file");
    var marks = new TreeMap<String, String>();
    page.required("rules").forEach(rule -> marks.put(rule.path("id").asText(), rule.path("mark").asText()));
    return marks;
  }

  private void explanation(Path file) throws IOException {
    var policy = PolicyFile.read(file);
    var json = policy.json();
    check(json.path("id").asText().equals("package-publication") && json.path("version").asText().equals("1.0.0"),
        "policy identity");
    check(policy.rules().stream().map(rule -> rule.type() + ":" + rule.id()).toList().equals(List.of(
        "violation:known-malware", "violation:critical-vulnerability", "annotation:needs-review",
        "annotation:accepted-risk", "annotation:provider-run-incomplete",
        "annotation:vulnerabilities-not-covered")), "every rule in file order: " + policy.rules());
    String[] lines = json.path("yaml").asText().split("\n");
    for (var rule : policy.rules()) {
      check(lines[rule.firstLine() - 1].strip().equals(rule.id() + ":"), "first line of " + rule.id());
      check(!lines[rule.lastLine() - 1].isBlank() && rule.lastLine() > rule.firstLine() + 1
          && !rule.description().isBlank() && !rule.when().isBlank(), "lines and text of " + rule.id());
    }
    check(json.at("/rules/1/when").asText().equals("""
        vulnerabilities.findings.any(f =>
          f.severity == "critical" &&
          !(f.id == "DEMO-OSS-J05" &&
            f.artifact.purl == "pkg:maven/org.example.inkwell/atlas-export@3.1.0")
        )"""), "critical exception keeps its nested conditions and indentation");
    check(json.at("/rules/3/when").asText().equals("""
        vulnerabilities.findings.any(f =>
          f.id == "DEMO-OSS-J05" &&
          f.artifact.purl == "pkg:maven/org.example.inkwell/atlas-export@3.1.0"
        )"""), "accepted risk keeps one condition per line without a trailing newline");
    var none = List.<String>of();
    var found = marks(policy, report("violated", List.of("known-malware"), List.of("needs-review"),
        List.of("critical-vulnerability")));
    check(found.equals(Map.of("known-malware", "matched", "critical-vulnerability", "not_evaluated",
        "needs-review", "matched", "accepted-risk", "not_reported", "provider-run-incomplete", "not_reported",
        "vulnerabilities-not-covered", "not_reported")), "matched, unevaluated and unreported: " + found);
    found = marks(policy, report("satisfied", none, none, none));
    check(found.get("known-malware").equals("not_matched") && found.get("critical-vulnerability").equals("not_matched")
        && found.get("needs-review").equals("not_reported"), "nothing matched: " + found);
    for (var other : List.of(
        report("package-publication", "1.0.1", "satisfied", none, none, none),
        report("baseline-security", "1.0.0", "satisfied", none, none, none),
        report("violated", List.of("rule-not-in-file"), none, none))) {
      var page = policy.marks(other);
      check(!page.path("available").asBoolean(true) && !page.has("rules"),
          "a report from another policy is never highlighted: " + other.policy());
    }
    String minimal = "id: a\nversion: 1\nviolations:\n  one:\n    description: One\n    when: \"x > 0\"\n";
    check(PolicyFile.parse(minimal.replace("\n", "\r\n")).rules().get(0).when().equals("x > 0"), "CRLF and quotes");
    String folded = minimal.replace("\"x > 0\"", ">-\n      x > 0 &&\n      y > 0");
    check(PolicyFile.parse(folded).rules().get(0).when().equals("x > 0 && y > 0"), "folded conditions");
    for (String bad : List.of(
        minimal.replace("version: 1\n", ""),
        minimal.replace("    when: \"x > 0\"\n", ""),
        minimal.replace("\"x > 0\"", "|\n      x > 0"),
        minimal.replace("\"x > 0\"", "|-"),
        minimal.replace("  one:\n", "  one: {when: x}\n"),
        minimal.replace("    description: One\n", "    description: One\n    severity: high\n"))) {
      try {
        PolicyFile.parse(bad);
      } catch (IOException expected) {
        continue;
      }
      throw new AssertionError("accepted an unsupported policy layout:\n" + bad);
    }
  }

  static void run(ObjectNode template, Path policy) throws IOException {
    var test = new DecisionTest(template);
    test.verdicts();
    test.annotations();
    test.baselineOutage();
    test.explanation(policy);
  }
}
