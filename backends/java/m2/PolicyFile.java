// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.eclipse.scintx.sdk.Policy.PolicyReport;
import org.eclipse.scintx.sdk.Policy.TriggeredRule;
import org.eclipse.scintx.sdk.ScintxClient;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The policy file the gateway loads, read here only to explain a verdict. The gateway has no API for
 * reading a policy, and this registry never evaluates one.
 *
 * <p>This reads the layout SCINTX policies use: top-level fields, then rules indented by two spaces.
 * It is not a general YAML parser and rejects a file it can't follow.
 */
final class PolicyFile {
  record Rule(String id, String type, String description, String when, int firstLine, int lastLine) {}

  private static final Pattern TOP = Pattern.compile("([A-Za-z]+):(?:\\s+(.*))?");
  private static final Pattern RULE = Pattern.compile(" {2}([A-Za-z0-9_-]+):\\s*");
  private static final Pattern FIELD = Pattern.compile(" {4}(description|when):\\s+(.*)");
  private static final Map<String, String> TYPES = Map.of("violations", "violation", "annotations", "annotation");

  private final String yaml;
  private final Map<String, String> fields;
  private final List<Rule> rules;

  private PolicyFile(String yaml, Map<String, String> fields, List<Rule> rules) {
    this.yaml = yaml;
    this.fields = Map.copyOf(fields);
    this.rules = List.copyOf(rules);
  }

  static PolicyFile read(Path file) throws IOException {
    return parse(Files.readString(file));
  }

  static PolicyFile parse(String text) throws IOException {
    String yaml = text.replace("\r\n", "\n");
    String[] lines = yaml.split("\n", -1);
    var fields = new HashMap<String, String>();
    var rules = new ArrayList<Rule>();
    String type = null;
    for (int i = 0; i < lines.length; i++) {
      if (skip(lines[i])) continue;
      var top = TOP.matcher(lines[i]);
      if (top.matches()) {
        type = TYPES.get(top.group(1));
        if (top.group(2) != null) fields.put(top.group(1), unquote(top.group(2)));
        continue;
      }
      if (type == null) continue; // Capabilities and providers are shown in the YAML only.
      var name = RULE.matcher(lines[i]);
      if (!name.matches()) throw unsupported(i);
      int first = i;
      var values = new HashMap<String, String>();
      while (i + 1 < lines.length && (skip(lines[i + 1]) || lines[i + 1].startsWith("    "))) {
        if (skip(lines[++i])) continue;
        var field = FIELD.matcher(lines[i]);
        if (!field.matches()) throw unsupported(i);
        String value = field.group(2).strip();
        if (value.equals("|-") || value.equals(">-")) {
          boolean literal = value.equals("|-");
          var block = new ArrayList<String>();
          while (i + 1 < lines.length && lines[i + 1].startsWith("      ")) {
            String line = lines[++i].substring(6);
            block.add(literal ? line : line.strip());
          }
          value = String.join(literal ? "\n" : " ", block);
        } else {
          if (value.matches("[|>].*")) throw unsupported(i);
          value = unquote(value);
        }
        if (value.isBlank() || values.put(field.group(1), value) != null) throw unsupported(i);
      }
      int last = i;
      while (skip(lines[last])) last--;
      if (!values.keySet().equals(Set.of("description", "when"))) throw unsupported(first);
      rules.add(new Rule(name.group(1), type, values.get("description"), values.get("when"), first + 1, last + 1));
    }
    if (!fields.containsKey("id") || !fields.containsKey("version")
        || rules.stream().noneMatch(rule -> rule.type().equals("violation")))
      throw new IOException("The policy file needs an id, a version and at least one violation");
    return new PolicyFile(yaml, fields, rules);
  }

  private static boolean skip(String line) {
    return line.isBlank() || line.stripLeading().startsWith("#");
  }

  private static String unquote(String value) {
    return value.matches("\"[^\"]*\"|'[^']*'") ? value.substring(1, value.length() - 1) : value.strip();
  }

  private static IOException unsupported(int index) {
    return new IOException("Unsupported policy layout at line " + (index + 1));
  }

  List<Rule> rules() {
    return rules;
  }

  ObjectNode json() {
    var page = ScintxClient.jsonMapper().createObjectNode();
    for (String field : List.of("id", "version", "name", "description")) page.put(field, fields.get(field));
    var list = page.putArray("rules");
    for (var rule : rules)
      list.addObject().put("id", rule.id()).put("type", rule.type())
          .put("description", rule.description()).put("when", rule.when())
          .put("firstLine", rule.firstLine()).put("lastLine", rule.lastLine());
    return page.put("yaml", yaml);
  }

  // snippet:start rule_marks
  /**
   * Label each rule from the gateway's report. The report lists matching rules and the violations it
   * could not evaluate. It doesn't say when an annotation could not be evaluated.
   */
  ObjectNode marks(PolicyReport report) {
    var page = ScintxClient.jsonMapper().createObjectNode();
    var matched = new HashSet<String>();
    matched.addAll(report.violations().stream().map(TriggeredRule::id).toList());
    matched.addAll(report.annotations().stream().map(TriggeredRule::id).toList());
    var reported = new HashSet<>(matched);
    reported.addAll(report.unresolvedRules());
    // Highlighting the wrong file would explain the verdict incorrectly.
    if (!report.policy().id().equals(fields.get("id"))
        || !report.policy().version().equals(fields.get("version"))
        || !rules.stream().map(Rule::id).collect(Collectors.toSet()).containsAll(reported))
      return page.put("available", false);
    var list = page.put("available", true).putArray("rules");
    for (var rule : rules) {
      String mark =
          matched.contains(rule.id()) ? "matched"
              : rule.type().equals("annotation") ? "not_reported"
              : report.unresolvedRules().contains(rule.id()) ? "not_evaluated" : "not_matched";
      list.addObject().put("id", rule.id()).put("type", rule.type()).put("mark", mark);
    }
    return page;
  }
  // snippet:end rule_marks
}
