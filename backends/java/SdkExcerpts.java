// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.ExpressionStatementTree;
import com.sun.source.tree.ForLoopTree;
import com.sun.source.tree.IfTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.ReturnTree;
import com.sun.source.tree.ThrowTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.TryTree;
import com.sun.source.tree.VariableTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreeScanner;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import javax.lang.model.element.Modifier;
import javax.tools.ToolProvider;

/** Build the source popovers from the same Java SDK inputs as the running registry. */
public final class SdkExcerpts {
  private static final Set<String> SYMBOLS = Set.of("""
      ScintxClient ScintxClient.ScintxClient ScintxClient.submissions ScintxClient.assessments
      ScintxClient.jsonMapper ScintxClient.health ScintxClient.ready ScintxClient.close
      Config Config.builder Builder.token Builder.timeout Builder.maxRetries Builder.uploadTimeout
      Builder.allowInsecureHttp Builder.build WaitOptions WaitOptions.defaults
      ArtifactInput PurlArtifact DigestArtifact DigestArtifact.fromHex ContentArtifact ContentArtifact.of ContentArtifact.fromFile
      Assessment Assessments.evaluate Assessment.submission Assessment.policyReport Assessment.verdict
      Assessments.evaluate(ArtifactInput) Assessments.evaluate(ArtifactInput,WaitOptions) Assessments.run
      SubmissionHandle.waitForCompletion(WaitOptions,Consumer<Submission>) SubmissionHandle.fetch(Consumer<Submission>)
      Submissions.create Submissions.get SubmissionHandle.id SubmissionHandle.acceptedSnapshot SubmissionHandle.fetch
      SubmissionHandle.waitForCompletion SubmissionHandle.fetchAggregateReport SubmissionHandle.fetchPolicyReport
      Submission Submission.wire Submission.id Submission.statusText Submission.isTerminal
      Submission.checks Submission.findings Submission.highestSeverity Submission.hasCompleteCoverage
      Submission.hasFindingAtLeast Submission.hasEvaluatedCheck Submission.reportsFor
      Submission.aggregateReport Submission.policyReport Severity Severity.HIGH Severity.wireValue AggregateReport
      AttributedCheck.provider AttributedCheck.providerRunId AttributedCheck.report AttributedCheck.capability
      AttributedCheck.coverage AttributedCheck.name AttributedCheck.check AttributedCheck.error
      AttributedCheck.isEvaluated AttributedCheck.findings ProviderReport.id CapabilityReport.statusText
      CheckReport.statusText CheckReport.wire Finding.id Finding.severity
      PolicyReport PolicyReport.policyVerdict PolicyReport.evidenceStatus PolicyReport.violations
      PolicyReport.annotations PolicyReport.unresolvedRules PolicyReport.policy PolicyReport.wire
      PolicyReport.hasViolation PolicyReport.hasAnnotation
      PolicyRef.id PolicyRef.version TriggeredRule TriggeredRule.id
      PolicyVerdict PolicyVerdict.SATISFIED PolicyVerdict.VIOLATED
      PollTimeoutException GatewayException.submissionId GatewayException.submission
      RequestTimeoutException RequestTimeoutException.submissionId RequestTimeoutException.submission
      AmbiguousSubmissionException HttpStatusException HttpStatusException.status
      """.strip().split("\\s+"));

  private record Excerpt(String file, long line, String code, boolean clipped) {}

  private record Preview(String file, long line, String code, List<Excerpt> implementation) {}

  public static void main(String[] args) throws IOException {
    var sdk = Path.of(args[0], "org/eclipse/scintx/sdk");
    var compiler = ToolProvider.getSystemJavaCompiler();
    var index = new SdkExcerpts();
    try (var files = compiler.getStandardFileManager(null, null, StandardCharsets.UTF_8);
        var paths = Files.list(sdk)) {
      var sources = files.getJavaFileObjectsFromPaths(
          paths.filter(path -> path.toString().endsWith(".java")).toList());
      var task = (JavacTask) compiler.getTask(null, files, null, List.of("-proc:none"), null, sources);
      var trees = Trees.instance(task);
      for (var unit : task.parse()) {
        String file = Path.of(unit.getSourceFile().toUri()).getFileName().toString();
        // Generated wire models reuse public type names and are not the client API.
        if (file.equals("GeneratedModels.java")) continue;
        var source = new Source(unit, trees.getSourcePositions(), file,
            unit.getSourceFile().getCharContent(false).toString());
        for (var declaration : unit.getTypeDecls())
          if (declaration instanceof ClassTree type) index.read(source, type);
      }
      // Resolve overloads with javac, including this(...) constructor calls.
      // Index the source first, before javac inserts synthetic declarations.
      task.analyze();
      index.resolve(trees);
    }
    var previews = new TreeMap<String, Preview>();
    for (var key : SYMBOLS) previews.put(key, index.preview(key));
    new ObjectMapper().writeValue(Path.of(args[1]).toFile(), previews);
  }

  private record Source(CompilationUnitTree unit, SourcePositions positions, String file, String text) {
    int start(Tree tree) {
      return Math.toIntExact(positions.getStartPosition(unit, tree));
    }

    Excerpt excerpt(Tree tree) {
      return excerpt(tree, tree);
    }

    Excerpt excerpt(Tree tree, Tree through) {
      int start = start(tree);
      int end = Math.toIntExact(positions.getEndPosition(unit, through));
      if (tree instanceof ClassTree type) {
        // Include the enum values that define ordering and wire spellings.
        end = type.getKind() == Tree.Kind.ENUM ? text.indexOf(';', start) + 1 : text.indexOf('{', start);
      }
      long line = unit.getLineMap().getLineNumber(start);
      int first = (int) unit.getLineMap().getStartPosition(line);
      if (text.substring(first, start).isBlank()) start = first;
      return new Excerpt(file, line, text.substring(start, end).stripIndent().stripTrailing(), through != tree);
    }
  }

  // Index declarations locally. Only the named examples and their selected dependencies
  // below leave the build stage, including when the implementation is package-private.
  private final Map<String, List<Excerpt>> members = new HashMap<>();
  private final Map<MethodTree, Excerpt> methods = new HashMap<>();
  private final Map<MethodTree, TreePath> calls = new HashMap<>();
  private final Map<Excerpt, Excerpt> delegates = new HashMap<>();
  private final Map<Excerpt, Excerpt> successPaths = new HashMap<>();

  // Show the guard that raises each exception, even when it lives inside a
  // long loop or catch block. Use syntax nodes so formatting changes are safe.
  private void indexGuards(Source source, MethodTree method, String key) {
    new TreeScanner<Void, IfTree>() {
      @Override public Void visitIf(IfTree node, IfTree parent) {
        return super.visitIf(node, node);
      }

      @Override public Void visitThrow(ThrowTree node, IfTree guard) {
        if (guard != null && node.getExpression() instanceof NewClassTree error) {
          String name = key + " throws " + error.getIdentifier();
          if (!members.containsKey(name)) add(name, source.excerpt(guard));
        }
        return null;
      }
    }.scan(method.getBody(), null);
  }

  private void indexMethod(Source source, MethodTree method, Excerpt code) {
    methods.put(method, code);
    if (method.getBody() == null) return;
    var statements = method.getBody().getStatements();
    if (statements.isEmpty()) return;
    var last = statements.get(statements.size() - 1);
    if (statements.size() == 1) {
      Tree call = last instanceof ReturnTree result ? result.getExpression()
          : last instanceof ExpressionStatementTree statement ? statement.getExpression() : null;
      if (call instanceof MethodInvocationTree) calls.put(method, TreePath.getPath(source.unit, call));
    }
    // For a method ending in a try/return and error handlers, show the entire
    // success path, starting at its signature and ending at the actual return.
    if (last instanceof TryTree attempt && attempt.getFinallyBlock() == null) {
      var body = attempt.getBlock().getStatements();
      if (!body.isEmpty() && body.get(body.size() - 1) instanceof ReturnTree result)
        successPaths.put(code, source.excerpt(method, result));
    }
  }

  // The request budget is set before the retry loop. The loop's first try
  // block covers the request and the response-based retry decision.
  private void indexTransport(Source source, MethodTree method) {
    var statements = method.getBody().getStatements();
    for (int i = 1; i < statements.size(); i++) {
      if (statements.get(i) instanceof ForLoopTree loop) {
        add("request budget", source.excerpt(method, statements.get(i - 1)));
        new TreeScanner<Void, Void>() {
          @Override public Void visitTry(TryTree attempt, Void unused) {
            add("retry decision", source.excerpt(loop, attempt.getBlock()));
            return null;
          }
        }.scan(loop, null);
      }
    }
  }

  private void resolve(Trees trees) {
    calls.forEach((caller, path) -> {
      var target = trees.getElement(path);
      if (target == null) throw new IllegalStateException("Unresolved SDK call in " + caller.getName());
      var callee = methods.get(trees.getTree(target));
      if (callee != null) delegates.put(methods.get(caller), callee);
    });
  }

  private void add(String name, Excerpt excerpt) {
    members.computeIfAbsent(name, ignored -> new ArrayList<>()).add(excerpt);
  }

  private void read(Source source, ClassTree type) {
    String name = type.getSimpleName().toString();
    var header = source.excerpt(type);
    add(name, header);
    for (var member : type.getMembers()) {
      if (member instanceof ClassTree nested) {
        read(source, nested);
      } else if (member instanceof MethodTree method) {
        String key = name + "." + (method.getReturnType() == null ? name : method.getName());
        String params = method.getParameters().stream().map(p -> p.getType().toString())
            .collect(Collectors.joining(",", "(", ")"));
        var body = source.excerpt(method);
        indexMethod(source, method, body);
        if (key.equals("GatewayHttp.send")) indexTransport(source, method);
        if (key.equals("Polling.waitUntil") || key.equals("Submissions.create")) indexGuards(source, method, key);
        add(key, body);
        add(key + params, body);
      } else if (member instanceof VariableTree field) {
        // Record components have no accessor body. Show the record they belong to.
        boolean component = type.getKind() == Tree.Kind.RECORD
            && source.start(field) < source.text.indexOf('{', source.start(type));
        if (component || (type.getKind() == Tree.Kind.ENUM && field.getInitializer() != null)) {
          add(name + "." + field.getName(), header);
        } else if (field.getModifiers().getFlags().contains(Modifier.PUBLIC)) {
          add(name + "." + field.getName(), source.excerpt(field));
        }
      }
    }
  }

  private Excerpt get(String name) {
    var matches = members.getOrDefault(name, List.of());
    if (matches.size() != 1) throw new IllegalArgumentException("Expected one SDK declaration for " + name);
    return matches.get(0);
  }

  private Preview preview(String key) {
    var entry = get(switch (key) {
      case "ScintxClient.ScintxClient" -> key + "(Config,HttpClient)";
      case "SubmissionHandle.fetch" -> key + "()";
      case "SubmissionHandle.waitForCompletion" -> key + "(WaitOptions)";
      case "Assessments.evaluate" -> key + "(ArtifactInput,WaitOptions,Consumer<Assessment>)";
      case "Assessments.run" -> key + "(ArtifactInput,WaitOptions)";
      case "Submissions.create" -> key + "(ArtifactInput)";
      case "ContentArtifact.of" -> key + "(InputStream,String,String)";
      case "ContentArtifact.fromFile" -> key + "(Path)";
      default -> key;
    });
    var helpers = new LinkedHashSet<Excerpt>();
    for (var next = delegates.get(entry); next != null && !next.equals(entry); next = delegates.get(next)) {
      if (!helpers.add(next)) break;
    }
    helpers.addAll(implementation(key));
    var excerpts = helpers.stream().map(helper -> successPaths.getOrDefault(helper, helper)).toList();
    return new Preview(entry.file, entry.line, entry.code, excerpts);
  }

  // Follow the part of each call that explains the example. Avoid dumping unrelated
  // validation, retries or error paths into the small preview.
  private List<Excerpt> implementation(String key) {
    return switch (key) {
      case "Submission.checks" -> List.of(get("Evidence.checks"));
      case "Submission.findings" -> List.of(get("Evidence.findings"), get("CheckReport.isEvaluated"));
      case "Submission.highestSeverity" -> List.of(get("Evidence.highestSeverity"), get("Severity"));
      case "Submission.hasFindingAtLeast" -> List.of(get("Evidence.hasFindingAtLeast"), get("Finding.severityAtLeast"));
      case "Submission.hasCompleteCoverage" -> List.of(get("Evidence.hasCompleteCoverage(Submission)"),
          get("Evidence.hasCompleteCoverage(ProviderReport)"), get("Evidence.hasCompleteCoverage(CapabilityReport)"));
      case "Submission.isTerminal" -> List.of(get("SubmissionStatus"), get("SubmissionStatus.isTerminal"));
      case "Submission", "Submission.wire" -> List.of(get("Submission.Submission"), get("Submission.parse"));
      case "Severity", "Severity.HIGH" -> List.of(get("Finding.severityAtLeast"));
      case "AttributedCheck.provider" -> List.of(get("ProviderReport.provider"));
      case "AttributedCheck.providerRunId" -> List.of(get("ProviderReport.providerRunId"));
      case "AttributedCheck.findings" -> List.of(get("CheckReport.findings"), get("GatewayJson.items"));
      case "AttributedCheck.error" -> List.of(get("CheckReport.error"));
      case "AttributedCheck.isEvaluated" -> List.of(get("CheckReport.isEvaluated"), get("CheckReport.status"));
      case "AttributedCheck.report", "AttributedCheck.capability", "AttributedCheck.coverage",
          "AttributedCheck.name", "AttributedCheck.check" -> List.of(get("Evidence.checks"));
      case "CheckReport.wire" -> List.of(get("CapabilityReport.checks"), get("CheckReport.findings"));

      case "PolicyReport", "PolicyReport.wire" -> List.of(get("PolicyReport.parse"), get("PolicyValidation.checkReport"));
      case "PolicyReport.policyVerdict" -> List.of(get("PolicyVerdict"), get("PolicyVerdict.fromWire"));
      case "PolicyVerdict", "PolicyVerdict.SATISFIED", "PolicyVerdict.VIOLATED" -> List.of(get("PolicyVerdict.fromWire"));
      case "PolicyReport.evidenceStatus" -> List.of(get("EvidenceStatus"), get("EvidenceStatus.fromWire"));
      case "PolicyReport.annotations", "PolicyReport.violations" -> List.of(get("Policy.rule"), get("GatewayJson.items"));
      case "PolicyReport.unresolvedRules" -> List.of(get("GatewayJson.items"));
      case "PolicyReport.policy", "PolicyRef.id", "PolicyRef.version" -> List.of(get("Policy.reference"));
      case "TriggeredRule", "TriggeredRule.id" -> List.of(get("Policy.rule"), get("Policy.match"));
      case "AggregateReport" -> List.of(get("AggregateReport.providerRuns"), get("AggregateReport.providerReports"));

      case "ScintxClient", "ScintxClient.submissions", "ScintxClient.assessments" ->
          List.of(get("ScintxClient.ScintxClient(Config,HttpClient,boolean)"));
      case "ScintxClient.jsonMapper" -> List.of(get("GatewayJson.consumerMapper"));
      case "ScintxClient.health", "ScintxClient.ready" ->
          List.of(get("GeneratedOperations." + key.substring(key.indexOf('.') + 1)), get("ScintxClient.probe"));
      case "Config", "Builder.build" -> List.of(get("Config.Config"));
      case "Config.builder" -> List.of(get("Builder.Builder"), get("Builder.build"));
      case "Builder.token", "Builder.allowInsecureHttp" -> List.of(get("GatewayHttp.validateEndpoint"));
      case "Builder.timeout", "Builder.uploadTimeout" -> List.of(get("request budget"));
      case "Builder.maxRetries" -> List.of(get("retry decision"));
      case "WaitOptions" -> List.of(get("WaitOptions.WaitOptions"), get("WaitOptions.defaults"));
      case "PurlArtifact" -> List.of(get("PurlArtifact.PurlArtifact"), get("Artifact.encode"));
      case "DigestArtifact" -> List.of(get("DigestArtifact.DigestArtifact(String,String)"),
          get("DigestArtifact.DigestArtifact(Digest)"));
      case "ArtifactInput", "ContentArtifact" -> List.of(get("SubmissionRequest.SubmissionRequest"));
      case "ContentArtifact.of" -> List.of(get("UploadSource.of(InputStream,String,String)"));
      case "ContentArtifact.fromFile" -> List.of(get("UploadSource.of(Path,String,String)"));
      case "DigestArtifact.fromHex" -> List.of(get("DigestArtifact.DigestArtifact(Digest)"));

      case "Assessment", "Assessment.submission", "Assessment.policyReport" ->
          List.of(get("Assessments.evaluate(ArtifactInput,WaitOptions,Consumer<Assessment>)"));
      case "Submissions.create" -> List.of(get("GeneratedOperations.createSubmission"));
      case "Submissions.get" -> List.of(get("SubmissionValidation.invalidId"), get("SubmissionHandle.SubmissionHandle"));
      case "SubmissionHandle.fetch" -> List.of(get("SubmissionHandle.read"), get("GeneratedOperations.getSubmissionPath"));
      case "SubmissionHandle.fetch(Consumer<Submission>)" -> List.of(get("SubmissionHandle.read"));
      case "SubmissionHandle.fetchPolicyReport" -> List.of(get("PolicyValidation.checkFetched"));
      case "SubmissionHandle.fetchAggregateReport" -> List.of(get("SubmissionValidation.checkAggregateIdentity"));
      case "GatewayException.submissionId", "GatewayException.submission" -> List.of(get("GatewayException.GatewayException"));
      case "PollTimeoutException" -> List.of(get("Polling.waitUntil throws PollTimeoutException"),
          get("PollTimeoutException.PollTimeoutException(String,Submission,Throwable)"));
      case "RequestTimeoutException", "RequestTimeoutException.submissionId", "RequestTimeoutException.submission" ->
          List.of(get("RequestTimeoutException.RequestTimeoutException"));
      case "AmbiguousSubmissionException" -> List.of(get("Submissions.create throws AmbiguousSubmissionException"),
          get("AmbiguousSubmissionException.AmbiguousSubmissionException"));
      case "HttpStatusException", "HttpStatusException.status" ->
          List.of(get("HttpStatusException.HttpStatusException(String,String,int,String,JsonNode)"));
      default -> List.of();
    };
  }
}
