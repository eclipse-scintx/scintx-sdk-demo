// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import org.eclipse.scintx.sdk.Policy.EvaluationStatus;
import org.eclipse.scintx.sdk.Policy.EvidenceStatus;
import org.eclipse.scintx.sdk.Policy.PolicyReport;
import org.eclipse.scintx.sdk.Policy.PolicyVerdict;
import org.eclipse.scintx.sdk.Policy.TriggeredRule;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Turns the gateway's policy verdict into this registry's decision.
 *
 * <p>The verdict comes from SCINTX and is never changed here. The decision belongs to OpenJavaesque.
 * Another registry could read the same report and choose differently.
 */
final class DecisionMapping {
  /** What this registry does with a package. The gateway has no equivalent. */
  enum Decision {
    PUBLISH("allow"),
    REVIEW("review"),
    DENY("deny");

    /** The value saved in the job's {@code action} field. */
    final String action;

    Decision(String action) {
      this.action = action;
    }
  }

  /** Which part of the mapping settled the decision. */
  enum Basis {
    VERDICT,
    ANNOTATION,
    BASELINE_EXCEPTION
  }

  /**
   * @param byVerdict the decision from the verdict alone
   * @param decision the final decision
   * @param rule the policy rule behind the decision, or null when no rule matched
   */
  record Result(Decision byVerdict, Decision decision, Basis basis, String rule, String reason) {}

  // snippet:start decision
  /** Most registries need only this: one decision for each verdict. */
  static Decision byVerdict(PolicyVerdict verdict) {
    return switch (verdict) {
      case SATISFIED -> Decision.PUBLISH;
      case VIOLATED -> Decision.DENY;
      // Undetermined, or a verdict this SDK version doesn't know.
      default -> Decision.REVIEW;
    };
  }
  // snippet:end decision

  // snippet:start annotations
  /** OpenJavaesque's optional extra: the annotations it wants a person to look at. */
  static final List<String> REVIEWED_ANNOTATIONS = List.of("needs-review", "provider-run-incomplete");

  /** Annotations never change the verdict. This registry only consults them once it is satisfied. */
  static Optional<TriggeredRule> annotationToReview(PolicyReport report) {
    if (report.policyVerdict() != PolicyVerdict.SATISFIED) return Optional.empty();
    return report.annotations().stream()
        .filter(note -> REVIEWED_ANNOTATIONS.contains(note.id()))
        .findFirst();
  }
  // snippet:end annotations

  /**
   * The gateway's own baseline policy reports a provider outage as a violation. An outage says
   * nothing about the package, so OpenJavaesque reviews it instead of denying it.
   */
  static boolean onlyBaselineOutage(PolicyReport report) {
    return report.policy().id().equals("baseline-security")
        && report.policyVerdict() == PolicyVerdict.VIOLATED
        && !report.violations().isEmpty()
        && report.violations().stream().allMatch(rule -> rule.id().equals("provider-run-incomplete"));
  }

  /** A satisfied verdict rules out violations, unresolved rules and a failed evaluation. */
  static boolean contradictsSatisfied(PolicyReport report) {
    return report.policyVerdict() == PolicyVerdict.SATISFIED
        && (!report.violations().isEmpty() || !report.unresolvedRules().isEmpty()
            || report.evaluationStatus() == EvaluationStatus.FAILED);
  }

  static Result decide(PolicyReport report) {
    var byVerdict = byVerdict(report.policyVerdict());
    var note = annotationToReview(report);
    if (note.isPresent()) {
      String id = note.get().id();
      return new Result(byVerdict, Decision.REVIEW, Basis.ANNOTATION, id,
          "The policy is satisfied. OpenJavaesque chooses to review packages annotated " + id + ".");
    }
    if (contradictsSatisfied(report))
      return new Result(byVerdict, Decision.REVIEW, Basis.VERDICT,
          Stream.concat(report.violations().stream().map(TriggeredRule::id), report.unresolvedRules().stream())
              .findFirst().orElse(null),
          "The policy report contradicts its satisfied verdict. OpenJavaesque reviews these packages.");
    // A policy may not say that a provider is missing, so the evidence status decides.
    if (byVerdict == Decision.PUBLISH && report.evidenceStatus() != EvidenceStatus.COMPLETE)
      return new Result(byVerdict, Decision.REVIEW, Basis.VERDICT, null,
          "The policy is satisfied, but its evidence is incomplete. OpenJavaesque reviews these packages.");
    if (onlyBaselineOutage(report))
      return new Result(byVerdict, Decision.REVIEW, Basis.BASELINE_EXCEPTION, "provider-run-incomplete",
          "The only violation is an incomplete provider run. OpenJavaesque reviews these packages.");
    return switch (byVerdict) {
      case PUBLISH -> new Result(byVerdict, byVerdict, Basis.VERDICT, null,
          "The policy is satisfied. No violation rule matched.");
      case DENY -> new Result(byVerdict, byVerdict, Basis.VERDICT,
          report.violations().stream().map(TriggeredRule::id).findFirst().orElse(null),
          "The policy is violated by " + ids(report.violations().stream().map(TriggeredRule::id).toList()) + ".");
      case REVIEW -> new Result(byVerdict, byVerdict, Basis.VERDICT,
          report.unresolvedRules().stream().findFirst().orElse(null),
          report.unresolvedRules().isEmpty()
              ? "The gateway did not reach a verdict this registry recognizes."
              : "The gateway could not evaluate " + ids(report.unresolvedRules()) + ".");
    };
  }

  private static String ids(List<String> rules) {
    return rules.isEmpty() ? "an unnamed rule" : rules.stream().collect(Collectors.joining(", "));
  }
}
