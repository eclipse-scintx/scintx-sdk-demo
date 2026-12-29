// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import {icon, escape as e} from "./icons.mjs"
import {loadPreviews, sdkKey, sdkMark, sdkSymbol} from "./sdk-preview.mjs"

const topics = [
  ["Start here", [
    ["minimal", "Get a verdict", "With a configured client, one call gives you the scan and the policy report. The registry decides what to publish."],
    ["inputs", "Build an artifact", "Choose one input for evaluate() or create(). Only versioned package URLs have provider coverage in this demo."],
    ["helpers", "Read an assessment", "These helpers run locally on an assessment. Embedded reports are optional. Use a handle to fetch a report separately if needed."],
  ]],
  ["Connect", [
    ["imports", "SDK imports", "The SDK gives artifacts, submissions and policy reports their own Java types."],
    ["client", "Configure the client", "Reuse one client. The upload timeout can be longer than the timeout for reads."],
    ["status", "Health and readiness", "health() checks the process. ready() tells you whether the gateway can accept work."],
  ]],
  ["Quick check", [
    ["evaluate", "Assess in one call", "evaluate() submits the artifact, waits and reads the policy. The callback runs once on completion."],
    ["quick_check", "Completion callback", "Record when the assessment finished. Resuming an existing submission takes a different path."],
    ["timeout_catches", "Handle a timeout", "One HTTP request can time out before the overall wait ends. In both cases, keep the gateway ID if the SDK received one."],
    ["timeout", "Keep the recovery ID", "Resume with the saved ID. Without a receipt the registry cannot safely resume."],
    ["submission_errors", "Rejected or missing receipt", "A rejection is explicit. If the response was lost, the gateway may have accepted the artifact. Never automatically repeat an uncertain submission."],
    ["resume", "Resume by ID", "get() binds the saved ID locally. waitForCompletion() resumes polling without a second POST."],
    ["aggregate", "Fetch the aggregate report", "A separate read gives this quick check the provider selection and run details."],
  ]],
  ["Compare SDK calls", [
    ["evaluate_sync", "Synchronous assessment", "evaluate() waits for a terminal scan and the policy report using the SDK’s default settings."],
    ["run_scan", "Wait for the scan", "run() returns the terminal submission. Read the policy report separately when you need it."],
    ["handle_wait", "SDK polling", "waitForCompletion() handles polling. The callback receives the scan before this code fetches the policy."],
    ["background", "Async with a Java executor", "Java runs the blocking SDK call on your worker. Calling Future.get() waits if the assessment is still running."],
    ["poll_once", "Single status check", "fetch() reads the submission once. Its callback runs only if the returned snapshot is terminal."],
  ]],
  ["Submit for publication", [
    ["input", "Package URL or digest", "Pass a PurlArtifact or DigestArtifact directly. The SDK builds the request body."],
    ["upload", "Upload a file", "ContentArtifact streams the input. Keep it open until the upload finishes."],
    ["submit", "Submit an artifact", "create() sends the package once. Keep handle.id() to resume. This registry also saves the original status and response from acceptedSnapshot()."],
    ["receipt", "Save the receipt", "Store the submission ID. If the receipt is lost, retrying could duplicate the scan."],
    ["registry_poll", "Poll from a worker", "The registry controls the schedule. fetch() reads a fresh snapshot for the same ID."],
    ["scan_job", "Handle worker errors", "The worker distinguishes a temporary failure from a report it cannot trust."],
  ]],
  ["Inspect the result", [
    ["summary", "Evidence helpers", "highestSeverity() returns Java’s Optional<Severity>. Optional[HIGH] holds one severity, HIGH. Optional.empty means no recognized severity was reported. Check coverage before drawing conclusions."],
    ["evidence", "Inspect each check", "checks() keeps each finding with its provider and check. A failed check cannot count as clean."],
    ["policy_read", "Fetch the policy report", "The handle retrieves the policy separately. The sample registry checks it against the saved snapshot."],
    ["policy", "Policy helpers", "Read the verdict and evidence status as enums. Violations and annotations have separate lists."],
  ]],
  ["OpenJavaesque code", [
    ["rule_marks", "Highlight policy rules", "The registry labels rules using the gateway report. It never runs policy expressions."],
    ["decision", "Map the verdict", "This switch belongs to OpenJavaesque. SCINTX leaves publication to the registry."],
    ["annotations", "Apply optional review rules", "The registry may act on an annotation. The gateway verdict stays the same."],
    ["verify", "Verify the artifact", "Before publication, match the artifact to the one in both gateway records."],
    ["visibility", "Control catalog visibility", "Only completed jobs marked visible appear in the public catalog."],
    ["shutdown", "Close the client", "Stop the worker and release resources owned by the SDK client."],
  ]],
]
const snippets = new Map()
const sources = [
  ["gateway", "GatewayReview"], ["registry", "Registry"],
  ["decision", "DecisionMapping"], ["policy", "PolicyFile"]
]

export async function loadSources() {
  const previews = loadPreviews(highlight)
  await Promise.all(sources.map(async ([route, file]) => {
    const response = await fetch(`/api/${route}-source`)
    if (!response.ok) return
    const lines = (await response.text()).split(/\r?\n/)
    for (const [i, line] of lines.entries()) {
      const name = line.trim().match(/^\/\/ snippet:start (\w+)$/)?.[1]
      if (!name) continue
      const end = lines.findIndex(row => row.trim() === `// snippet:end ${name}`)
      if (end <= i) continue
      const excerpt = lines.slice(i + 1, end).filter(row => !row.trim().startsWith("// snippet:"))
      const width = Math.min(...excerpt.filter(row => row.trim()).map(row => row.search(/\S/)))
      snippets.set(name, {
        location: `${file}.java, lines ${i+2}–${end}`,
        code: excerpt.map(row => row.slice(width)).join("\n"),
      })
    }
  }))
  await previews
}

function symbolAt(example, token, before, mode) {
  if (example === "summary" || example === "policy") {
    const helpers = example === "summary" ? evidence : policy
    if ((!before || before.endsWith(".")) && helpers.some(([, method]) => method.startsWith(token + "("))) {
      return (example === "summary" ? "Submission." : "PolicyReport.") + token
    }
  }
  return sdkSymbol(example, token, before, mode)
}

const javaKeywords = new Set([
  "new", "var", "boolean", "int", "import", "final", "static", "void", "if", "else", "return",
  "for", "try", "catch", "throw", "throws", "switch", "case", "private", "null", "true", "false",
  "default", "instanceof", "continue", "synchronized",
])

function highlight(code, example, mode) {
  // Read comments and strings as units so a name in either never gets an SDK mark.
  const tokens = /\/\/.*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|\borg\.eclipse\.scintx\.sdk\.[\w.]+|\b(?:Severity\.HIGH|PolicyVerdict\.SATISFIED)\b|\b[a-zA-Z_]\w*/g
  let html = "", cursor = 0
  for (const {0: token, index} of code.matchAll(tokens)) {
    const key = symbolAt(example, token, code.slice(0, index), mode)
    const gap = e(code.slice(cursor, index))
    html += example === "walkthrough" ? gap.replace(/\.$/, "<wbr>.") : gap
    if (token[0] === "/" || token[0] === '"') {
      html += `<span class="${token[0] === "/" ? "comment" : "literal"}">${e(token)}</span>`
    } else if (key) {
      if (token === "Severity.HIGH") html += "<wbr>"
      html += sdkMark(key, token)
    } else if (javaKeywords.has(token)) {
      html += `<span class="keyword">${e(token)}</span>`
    } else html += e(token)
    cursor = index + token.length
  }
  return html + e(code.slice(cursor))
}

const evidence = [
  ["findings", "findings().size()"],
  ["highestSeverity", "highestSeverity()"],
  ["highOrWorse", "hasFindingAtLeast(Severity.HIGH)"],
  ["completeCoverage", "hasCompleteCoverage()"],
]
const policy = [
  ["policyVerdict", "policyVerdict()"], ["evidenceStatus", "evidenceStatus()"],
  ["violations", "violations().size()"], ["annotations", "annotations().size()"],
  ["unresolvedRules", "unresolvedRules().size()"],
]

// The JSON summary stores a wire severity or null. Show the Java Optional
// beside the method, leaving the raw JSON unchanged.
function javaValue(summary, key) {
  const value = summary[key]
  if (key === "highestSeverity") return value == null ? "Optional.empty" : `Optional[${value.toUpperCase()}]`
  return String(value)
}

function severityHelp(level) {
  const note = level == null
    ? "Java’s Optional is empty. No recognized severity was reported. Check provider coverage."
    : `Java’s Optional holds one value or none. Here it holds ${level.toUpperCase()}.`
  return `<span class="severity-help">
    <button class="severity-info" aria-label="Explain Optional severity" aria-describedby="severity-note">${icon("info", 16)}</button>
    <span id="severity-note" role="tooltip" hidden>${e(note)}</span>
  </span>`
}

export function answers(summary, group) {
  if (!summary) return ""
  const scan = group === "summary"
  const rows = scan ? evidence : policy
  const show = ([key]) => key !== "evidenceStatus" && (key !== "unresolvedRules" || summary[key])
  return `<dl class="answers" aria-label="${scan ? "Submission" : "Policy report"} helper results">
    ${rows.filter(show).map(([key, method]) => `<div>
      <dt><code>${scan ? "scan" : "report"}.${highlight(method, group)}</code></dt>
      <dd>${key === "highestSeverity" ? severityHelp(summary[key]) : ""}<code data-answer="${key}">${e(javaValue(summary, key))}</code></dd>
    </div>`).join("")}
  </dl>`
}

function artifactCode(job) {
  const input = job.purl ? `new PurlArtifact(\n    ${JSON.stringify(job.purl)})` :
    job.digest ? `DigestArtifact.fromHex(\n    ${JSON.stringify(job.digest.algorithm + ":" + job.digest.value)})` :
    "ContentArtifact.fromFile(path)"
  return `var artifact = ${input};`
}

// Keep the snippet in source order. The replay order can differ, for example
// when evaluate invokes the callback declared above it.
const bind = [1, "Open the saved submission", `var handle = client.submissions()
    .get(submissionId);`]
const create = `var handle = client.submissions()
    .create(artifact);`
const readResult = [4, "Read the scan and policy report", `var scan = result.submission();
var report = result.policyReport();`]
const terminal = order => [order, "Check that the scan has finished", "if (!scan.isTerminal())", " return;"]
const fetchPolicy = order => [order, "Fetch the policy report", "var report = handle.fetchPolicyReport();"]

const flows = {
  evaluate_sync: {
    label: "Synchronous assessment",
    note: "Pass a package to <code>evaluate()</code>. The SDK submits it, waits for the scan and reads the policy report. <code>verdict()</code> gives you the gateway’s answer.",
    code: [
      [1, "Build the artifact input", artifactCode],
      [2, "Submit and wait for the policy report", `var result = client.assessments()
    .evaluate(artifact);`],
      [3, "Read the verdict", "var verdict = result.verdict();"],
    ],
  },
  evaluate: {
    label: "Completion callback",
    note: "The SDK calls <code>onComplete</code> once on the calling thread before <code>evaluate()</code> returns. Here the callback records the finish time.",
    code: [
      [1, "Set the wait options and callback", `var wait = new WaitOptions(
    Duration.ofSeconds(10),
    Duration.ofMillis(100));
Consumer<Assessment> onComplete = done ->`],
      [3, "Record the finish time in the callback", "    finishedAt.set(Instant.now());"],
      [2, "Submit and wait for the policy report", `var result = client.assessments()
  .evaluate(artifact, wait, onComplete);`],
      readResult,
    ],
  },
  background: {
    label: "Async with a Java executor",
    note: "A Java executor runs the blocking SDK call in the background. Your code can keep working until it needs the result from <code>future.get()</code>.",
    code: [
      [1, "Schedule the task on a Java executor", "var future = executor.submit(() ->"],
      [2, "Run the assessment on the worker", `    client.assessments()
        .evaluate(artifact, wait));`],
      [0, "", "// Do other work here."],
      [3, "Wait for the worker’s result", "var result = future.get();"],
      readResult,
    ],
  },
  run_scan: {
    label: "Wait for the scan",
    note: "<code>run()</code> submits and waits for the scan. Use its ID to fetch the policy report separately when you need it.",
    code: [
      [1, "Submit and wait for the scan", `var scan = client.assessments()
    .run(artifact, wait);`],
      [2, "Get a handle using the scan ID", `var handle = client.submissions()
    .get(scan.id());`],
      fetchPolicy(3),
    ],
  },
  handle_wait: {
    label: "SDK polling",
    note: "Set the deadline and initial poll interval. The SDK polls the handle until the scan finishes and calls <code>onComplete</code> with the scan. Fetch the report separately.",
    code: [
      [1, "Set the deadline and poll interval", `var wait = new WaitOptions(
    deadline, pollInterval);`],
      [2, "Submit and get a handle", create],
      [3, "Poll until the scan callback runs", `var scan = handle.waitForCompletion(
    wait, onComplete);`],
      fetchPolicy(4),
    ],
  },
  submit: {
    label: "Registry polling",
    note: "Save the ID to resume after a restart. OpenJavaesque also saves the initial response from <code>acceptedSnapshot()</code>. Only the worker repeats its check.",
    code: [
      [1, "Submit the artifact once", create],
      [2, "Keep the ID and original receipt", `var id = handle.id();
var receipt = handle.acceptedSnapshot();`],
    ],
    worker: [
      [3, "Have the worker read the saved ID", `var handle = client.submissions().get(id);
var scan = handle.fetch();`],
      terminal(4),
      fetchPolicy(5),
    ],
  },
  poll_once: {
    label: "Single status check",
    note: "Read an existing submission once. The SDK calls <code>onComplete</code> only if that snapshot is terminal. Your app decides when to check again.",
    code: [
      bind,
      [2, "Read the status once and run the callback", "var scan = handle.fetch(onComplete);"],
      terminal(3),
      fetchPolicy(4),
    ],
  },
  resume: {
    label: "Resume by ID",
    note: "After a timeout or restart, reuse the original submission ID. The SDK resumes polling without submitting the artifact again.",
    code: [
      bind,
      [2, "Resume polling until the scan finishes", "var scan = handle.waitForCompletion(wait);"],
      fetchPolicy(3),
    ],
  },
  aggregate: {
    label: "Read both reports",
    note: "For a finished submission, the aggregate report records provider selection and results. The policy report explains the gateway verdict.",
    code: [
      bind,
      [2, "Fetch the provider reports", `var evidence =
    handle.fetchAggregateReport();`],
      fetchPolicy(3),
    ],
  },
}

export function executionSteps(method) {
  const {code, worker = []} = flows[method]
  const steps = []
  for (const [order, label] of [...code, ...worker]) {
    if (order) steps[order - 1] = label
  }
  return steps
}

const quickStrategies = ["evaluate_sync", "evaluate", "background", "run_scan", "handle_wait"]

export function strategyPicker(id, selected, canRead = false) {
  const landing = id === "strategy"
  const choices = names => names.map(name =>
    `<option value="${name}" ${selected === name ? "selected" : ""}>${flows[name].label}</option>`).join("")
  const menu = landing ? `<optgroup label="New check">${choices(quickStrategies)}</optgroup>
    <optgroup label="Saved publication">${choices(["submit"])}</optgroup>
    ${canRead ? `<optgroup label="Reuse the sample’s gateway ID">${choices(["poll_once", "resume"])}</optgroup>` : ""}`
    : choices(quickStrategies)
  const label = landing ? `${icon("workflow")} Submission method` : "Run check with"
  const description = landing ? ' aria-describedby="strategy-note"' : ""
  return `<div class="strategy-row inline">
    <label for="${id}">${label}</label>
    <div class="picker"><select id="${id}"${description}>${menu}</select>${icon("down", 16)}</div>
  </div>`
}

function exampleCode(name, job) {
  if (name === "inputs") {
    const url = JSON.stringify(job.purl || "pkg:npm/lodash@4.17.20")
    return `var byPackage = new PurlArtifact(
    ${url});
var byFile = ContentArtifact.fromFile(path);
var byHash = DigestArtifact.fromHex(sha256);

// Choose one artifact. The wait settings are optional.
var wait = WaitOptions.defaults();
var result = client.assessments().evaluate(byPackage, wait);`
  }
  if (name === "helpers") return `var scan = result.submission();
var report = result.policyReport();

// Keep each finding with its provider.
var osv = scan.reportsFor("osv");
var checked = scan.hasEvaluatedCheck(
    "osv", "threats", "malware");
var complete = scan.hasCompleteCoverage();
var high = scan.hasFindingAtLeast(Severity.HIGH);

// Read policy rules by ID.
var malware = report.hasViolation("known-malware");
var review = report.hasAnnotation("needs-review");

// Inspect reports already embedded in this scan.
var evidence = scan.aggregateReport();
var policy = scan.policyReport();`
  return flows[name].code.map(([, , code]) => snippet(code, job)).join("\n")
}

function snippet(code, job) {
  return typeof code === "function" ? code(job) : code
}

function calls(name, job) {
  const {code, worker} = flows[name]
  const block = groups => `<code>${groups.map(([order, , source, skipped = ""]) => {
    const html = highlight(snippet(source, job), "walkthrough", name)
    if (!order) return html
    return `<span data-execution="${order}">${html}</span>${highlight(skipped, "walkthrough", name)}`
  }).join("\n")}</code>`
  if (!worker) return block(code)
  return `<span>Submit once · save the ID</span>${block(code)}<span class="worker">Later · worker reads the saved ID</span>${block(worker)}`
}

export function sdkStep(job) {
  const current = job.id ? "submit" : job.strategy || (job.callbackAt ? "evaluate" : "resume")
  const verb = job.id ? "Submit" : current === "resume" ? "Resume" : "Check"
  const options = Object.entries(flows).map(([name, flow]) =>
    `<option value="${name}" ${name === current ? "selected" : ""}>${flow.label}${name === current ? " · used here" : ""}</option>`)
  return `<section class="step sdk-stage">
    <div class="intro">
      <h2>${verb} with the Java SDK</h2>
      <div class="example-picker inline">
        <label for="sdk-flow">Submission method</label>
        <div class="picker"><select id="sdk-flow" aria-describedby="flow-note">${options.join("")}</select>${icon("down")}</div>
      </div>
      <p class="explain" id="flow-note" aria-live="polite">${flows[current].note}</p>
      <div class="between sdk-links">
        <button id="sdk" class="more" data-source="${current}" aria-haspopup="dialog">${icon("code", 16)} See Java SDK code</button>
        ${sdkKey()}
      </div>
    </div>
    <pre class="calls" aria-label="Java SDK calls">${calls(current, job)}</pre>
  </section>`
}

export function changeFlow(select, job) {
  const section = select.closest(".sdk-stage")
  const flow = flows[select.value]
  const used = select.selectedOptions[0].defaultSelected
  section.querySelector(".explain").innerHTML = flow.note +
    (used ? "" : '<small>Example only. The original scan and decision stay the same.</small>')
  section.querySelector(".calls").innerHTML = calls(select.value, job)
  section.querySelector("#sdk").dataset.source = select.value
}

function values(job, name) {
  if (name === "timeout_catches" || name === "timeout") return `<div class="helper-links">
    ${name === "timeout_catches" ? '<button class="text-link" data-source="timeout">See recovery ID handling</button>' : ""}
    <button class="text-link" data-source="resume">See how to resume</button>
    <button class="text-link" data-source="submission_errors">See submission errors</button>
  </div>`
  if (name === "minimal") return `<div class="helper-links">
    <button class="text-link" data-source="inputs">See artifact inputs ${icon("right", 15)}</button>
    <button class="text-link" data-source="helpers">See assessment helpers ${icon("right", 15)}</button>
    <button class="text-link" data-source="client">See client setup ${icon("right", 15)}</button>
  </div>`
  if (!job?.summary) return ""
  if (Object.hasOwn(flows, name)) {
    return `<div class="helper-links">
      ${name === "submit" ? `<button class="text-link" data-source="receipt">See receipt storage ${icon("right", 15)}</button>
        <button class="text-link" data-source="registry_poll">See registry polling ${icon("right", 15)}</button>` : ""}
      ${name === "evaluate" ? `<button class="text-link" data-source="quick_check">See completion callback ${icon("right", 15)}</button>` : ""}
      <button class="text-link" data-source="summary">See evidence helpers ${icon("right", 15)}</button>
      <button class="text-link" data-source="policy">See policy helpers ${icon("right", 15)}</button>
    </div>`
  }
  if (!["summary", "policy", "evidence", "policy_read", "rule_marks", "decision", "annotations"].includes(name)) return ""
  const fields = ["policy", "policy_read", "rule_marks", "decision", "annotations"].includes(name) ? policy : evidence
  return `<div class="summary">
    <div class="overline">${fields === policy ? "PolicyReport" : "Submission"} · helper results</div>
    ${fields.map(([key, method]) => `<div><code>${highlight(method, fields === policy ? "policy" : "summary")}</code>
      <code data-field="${key}">${e(javaValue(job.summary, key))}</code></div>`).join("")}
  </div>`
}

export function inspector(job, selected, sample) {
  let title, detail, group
  const menu = topics.map(([section, choices]) =>
    `<optgroup label="${section}">${choices.map(([name, label, hint]) => {
      if (name === selected) [title, detail, group] = [label, hint, section]
      return `<option value="${name}" ${name === selected ? "selected" : ""}>${label}</option>`
    }).join("")}</optgroup>`).join("")
  const example = {minimal: "evaluate_sync", inputs: "inputs", helpers: "helpers"}[selected]
  const source = example
    ? {location: "Java SDK · example", code: exampleCode(example, job || sample)}
    : snippets.get(selected)
  const excerpt = example ? highlight(source.code, "walkthrough", example) :
    source ? highlight(source.code, selected) : "Reload to retry."
  return `<div class="source-panel">
    <div class="snippet-menu" data-owner="${group === "OpenJavaesque code" ? "registry" : "sdk"}">
      <div class="picker"><select id="snippet" aria-label="Java source example">${menu}</select>${icon("down")}</div>
      <div class="inline">
        <button class="square" data-step="-1" title="Previous example" aria-label="Previous example">${icon("back")}</button>
        <button class="square" data-step="1" title="Next example" aria-label="Next example">${icon("right")}</button>
      </div>
    </div>
    <p>${e(detail)}</p>
    <div class="source-toolbar between">
      <code>${e(source?.location || "Source unavailable")}</code>
      ${excerpt.includes("<mark") ? sdkKey() : ""}
      <button class="quiet" data-copy="#excerpt" aria-label="Copy code" title="Copy code">${icon("copy", 15)} Copy</button>
    </div>
    <pre tabindex="0" id="excerpt" aria-label="${title}">${excerpt}</pre>
    ${values(job, selected)}
  </div>`
}
