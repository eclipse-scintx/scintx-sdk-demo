// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import {icon, escape as e} from "./icons.mjs"
import {loadPreviews, sdkKey, sdkMark, sdkSymbol} from "./sdk-preview.mjs"

const topics = [
  ["Connect", [
    ["imports", "SDK imports", "The SDK gives artifacts, submissions and policy reports their own Java types."],
    ["client", "Configure the client", "Reuse one client. The upload timeout can be longer than the timeout for reads."],
    ["status", "Health and readiness", "health() checks the process. ready() tells you whether the gateway can accept work."],
  ]],
  ["Quick check", [
    ["evaluate", "Assess in one call", "evaluate() submits the artifact, waits and reads the policy. The callback runs once on completion."],
    ["quick_check", "Completion callback", "Record when the assessment finished. Resuming an existing submission takes a different path."],
    ["timeout", "Handle a timeout", "A polling deadline ends the wait. Save the submission ID when available."],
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
    ["submit", "Submit an artifact", "create() returns a handle. acceptedSnapshot() is its original receipt."],
    ["receipt", "Save the receipt", "Store the submission ID. If the receipt is lost, retrying could duplicate the scan."],
    ["registry_poll", "Poll from a worker", "The registry controls the schedule. fetch() reads a fresh snapshot for the same ID."],
    ["scan_job", "Handle worker errors", "The worker distinguishes a temporary failure from a report it cannot trust."],
  ]],
  ["Inspect the result", [
    ["summary", "Evidence helpers", "Read all providers from one typed Submission. These helpers run locally without another request."],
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

// Use the same methods and actual SDK values in the walkthrough and the source dialog.
export function answers(summary, group) {
  if (!summary) return ""
  const scan = group === "summary"
  const rows = scan ? evidence : policy
  const show = ([key]) => key !== "evidenceStatus" && (key !== "unresolvedRules" || summary[key])
  return `<dl class="answers" aria-label="${scan ? "Submission" : "Policy report"} helper results">
    ${rows.filter(show).map(([key, method]) => `<div>
      <dt><code>${scan ? "scan" : "report"}.${highlight(method, group)}</code></dt>
      <dd><code data-answer="${key}">${e(String(summary[key]))}</code></dd>
    </div>`).join("")}
  </dl>`
}

// Only the example changes. Provider results and decisions always belong to the original scan.
const flows = {
  evaluate_sync: {
    label: "Synchronous assessment",
    note: "One call submits the artifact and waits for both the scan and policy report. The SDK manages polling with its default settings.",
    code: `var result = client.assessments()
    .evaluate(artifact);
var scan = result.submission();
var report = result.policyReport();`,
  },
  evaluate: {
    label: "Completion callback",
    note: "The SDK waits for the scan and policy report. Before <code>evaluate()</code> returns, it calls <code>onComplete</code> once. Here the callback records the finish time.",
    code: `Consumer<Assessment> onComplete = done ->
    finishedAt.set(Instant.now());
var result = client.assessments()
  .evaluate(artifact, wait, onComplete);
var scan = result.submission();
var report = result.policyReport();`,
  },
  background: {
    label: "Async with a Java executor",
    note: "A Java executor runs the blocking SDK call in the background. Your code can keep working until it needs the result from <code>future.get()</code>.",
    code: `var future = executor.submit(() ->
    client.assessments()
        .evaluate(artifact, wait));
// Do other work here.
var result = future.get();
var scan = result.submission();
var report = result.policyReport();`,
  },
  run_scan: {
    label: "Wait for the scan",
    note: "<code>run()</code> submits and waits for the scan. Use its ID to fetch the policy report separately when you need it.",
    code: `var scan = client.assessments()
    .run(artifact, wait);
var handle = client.submissions()
    .get(scan.id());
var report = handle.fetchPolicyReport();`,
  },
  handle_wait: {
    label: "SDK polling",
    note: "Set the deadline and initial poll interval. The SDK polls the handle until the scan finishes and calls <code>onComplete</code> with the scan. Fetch the report separately.",
    code: `var wait = new WaitOptions(
    deadline, pollInterval);
var handle = client.submissions()
    .create(artifact);
var scan = handle.waitForCompletion(
    wait, onComplete);
var report = handle.fetchPolicyReport();`,
  },
  submit: {
    label: "Registry polling",
    note: "OpenJavaesque submits once to the SCINTX gateway. Its worker uses the receipt ID to check progress on each poll, then reads the policy report.",
    code: `var receipt = client.submissions()
    .create(artifact).acceptedSnapshot();
var handle = client.submissions()
    .get(receipt.id());
var scan = handle.fetch();
if (!scan.isTerminal()) return;
var report = handle.fetchPolicyReport();`,
  },
  poll_once: {
    label: "Single status check",
    note: "Read an existing submission once. The SDK calls <code>onComplete</code> only if that snapshot is terminal. Your app decides when to check again.",
    code: `var handle = client.submissions()
    .get(submissionId);
var scan = handle.fetch(onComplete);
if (!scan.isTerminal()) return;
var report = handle.fetchPolicyReport();`,
  },
  resume: {
    label: "Resume by ID",
    note: "After a timeout or restart, reuse the original submission ID. The SDK resumes polling without submitting the artifact again.",
    code: `var handle = client.submissions()
    .get(submissionId);
var scan = handle.waitForCompletion(wait);
var report = handle.fetchPolicyReport();`,
  },
  aggregate: {
    label: "Read both reports",
    note: "For a finished submission, the aggregate report records provider selection and results. The policy report explains the gateway verdict.",
    code: `var handle = client.submissions()
    .get(submissionId);
var evidence =
    handle.fetchAggregateReport();
var report = handle.fetchPolicyReport();`,
  },
}

export function sdkStep(job) {
  const current = job.id ? "submit" : job.callbackAt ? "evaluate" : "resume"
  const verb = job.id ? "Submit" : job.callbackAt ? "Check" : "Resume"
  const options = Object.entries(flows).map(([name, flow]) =>
    `<option value="${name}" ${name === current ? "selected" : ""}>${flow.label}${name === current ? " · used here" : ""}</option>`)
  return `<section class="step sdk-stage">
    <div class="intro">
      <h2>${verb} with the Java SDK</h2>
      <div class="example-picker inline">
        <label for="sdk-flow">Example</label>
        <div class="picker"><select id="sdk-flow" aria-describedby="flow-note">${options.join("")}</select>${icon("down")}</div>
      </div>
      <p class="explain" id="flow-note" aria-live="polite">${flows[current].note}</p>
      <div class="between sdk-links">
        <button id="sdk" class="more" data-source="${current}" aria-haspopup="dialog">${icon("code", 16)} See Java SDK code</button>
        ${sdkKey()}
      </div>
    </div>
    <pre class="calls" aria-label="Java SDK calls"><code>${highlight(flows[current].code, "walkthrough", current)}</code></pre>
  </section>`
}

export function changeFlow(select) {
  const section = select.closest(".sdk-stage")
  const flow = flows[select.value]
  const used = select.selectedOptions[0].defaultSelected
  section.querySelector(".explain").innerHTML = flow.note +
    (used ? "" : '<small>Example only. The original scan and decision stay the same.</small>')
  section.querySelector(".calls code").innerHTML = highlight(flow.code, "walkthrough", select.value)
  section.querySelector("#sdk").dataset.source = select.value
}

function values(job, name) {
  if (!job?.summary) return ""
  if (Object.hasOwn(flows, name)) {
    return `<div class="helper-links">
      ${name === "submit" ? `<button class="text-link" data-source="registry_poll">See registry polling ${icon("right", 15)}</button>` : ""}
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
      <code data-field="${key}">${e(String(job.summary[key]))}</code></div>`).join("")}
  </div>`
}

export function inspector(job, selected) {
  let title, detail, group
  const menu = topics.map(([section, choices]) =>
    `<optgroup label="${section}">${choices.map(([name, label, hint]) => {
      if (name === selected) [title, detail, group] = [label, hint, section]
      return `<option value="${name}" ${name === selected ? "selected" : ""}>${label}</option>`
    }).join("")}</optgroup>`).join("")
  const source = snippets.get(selected)
  const excerpt = source ? highlight(source.code, selected) : "Reload to retry."
  return `<div class="source-panel">
    <div class="snippet-menu" data-owner="${group === "OpenJavaesque code" ? "registry" : "sdk"}">
      <div class="picker"><select id="snippet" aria-label="Java source example">${menu}</select>${icon("down")}</div>
      <div class="inline">
        <button class="square" data-step="-1" title="Previous example" aria-label="Previous example">${icon("back")}</button>
        <button class="square" data-step="1" title="Next example" aria-label="Next example">${icon("right")}</button>
      </div>
    </div>
    <p>${detail}</p>
    <div class="source-toolbar between">
      <code>${e(source?.location || "Source unavailable")}</code>
      ${excerpt.includes("<mark") ? sdkKey() : ""}
      <button class="quiet" data-copy="#excerpt" aria-label="Copy code" title="Copy code">${icon("copy", 15)} Copy</button>
    </div>
    <pre tabindex="0" id="excerpt" aria-label="${title}">${excerpt}</pre>
    ${values(job, selected)}
  </div>`
}
