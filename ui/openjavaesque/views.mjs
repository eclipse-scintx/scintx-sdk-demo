// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import {escape as e, icon, tile} from "./icons.mjs"
import {answers, executionSteps, sdkStep} from "./source.mjs"

const decisions = {allow: "Publish", deny: "Deny", review: "Review"}
const verdicts = {satisfied: "allow", violated: "deny", undetermined: "review"}
const providers = {osv: "OSV", ossindex: "OSS Index"}
let live = false
export const setLive = value => { live = value }
export const recordedPurls = [
  "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
  "pkg:npm/lodash@4.17.20",
]
const descriptions = {
  "inkwell-syntax": "No findings",
  "canopy-outline": "Low severity",
  "atlas-export-3.1.0": "Accepted exception",
  "folio-preview": "High severity",
  "atlas-export-3.2.0": "Critical vulnerability",
  "brass-indent": "Known malware",
  "glyph-bridge": "Partial coverage",
  "java-archive-upload": "View saved file check",
}
// Each rule lists its replay sample, then its live one if a real package matches.
const examples = {
  "known-malware": ["brass-indent", "flatmap-stream-0.1.1"],
  "critical-vulnerability": ["atlas-export-3.2.0", "log4j-core-2.14.1"],
  "accepted-risk": ["atlas-export-3.1.0"],
  "needs-review": ["folio-preview", "gson-2.8.5"],
  "provider-run-incomplete": ["glyph-bridge"],
  "vulnerabilities-not-covered": ["java-archive-upload"],
}
export const newButton = `<button class="btn" id="new">${icon("plus")} New submission</button>`
export const time = value => value ? e(new Date(value).toLocaleString()) : "—"
const badge = (label, style = "") => `<span class="tag ${e(style)}">${e(label)}</span>`

export function identifier(job) {
  const {purl, digest, filename} = job
  return purl || filename || (digest && `${digest.algorithm}:${digest.value}`) || job.label || "Unknown artifact"
}

export function packageName(job) {
  const id = identifier(job)
  const name = job.purl ? id.split("/").pop().split("@")[0] : job.digest ? job.digest.algorithm.toUpperCase() : id
  const version = job.purl?.split("/").pop().split("@").slice(1).join("@")
  return `${tile(name)}<b>${e(name)}</b>${version ? `<span class="version">${e(version)}</span>` : ""}`
}

export function samples(list, current) {
  return `<div class="samples">${list.map(row => `<button data-job="${e(row.jobId)}" aria-pressed="${row.jobId === current}">
      <span class="package-name">${packageName(row)}</span><span>${e(descriptions[row.key] || row.label)}</span>
    </button>`).join("")}</div>`
}

function ruleNames(rules) {
  return rules.map(rule => `<strong>${e(rule.id || rule)}</strong>`).join(" and ")
}

// Explain only the rules in the saved gateway report. A policy file may have changed since the scan.
function policyReason(report) {
  const {policyVerdict, violations = [], annotations = [], unresolvedRules = []} = report
  const tagged = id => annotations.some(rule => rule.id === id)
  const publication = report.policy.id === "package-publication" && report.policy.version === "1.0.0"
  let why, note
  if (policyVerdict === "violated") {
    const reason = {
      "known-malware": "A provider identified this package as malware.",
      "critical-vulnerability": "The critical finding has no exception for this version.",
      "provider-run-incomplete": "This policy treats an incomplete provider run as a violation.",
    }[violations[0]?.id]
    why = `The SCINTX gateway matched ${ruleNames(violations)}. ${reason || "A single violation is enough to fail the policy."}`
  } else if (policyVerdict === "undetermined") {
    why = `The SCINTX gateway lacked evidence for ${ruleNames(unresolvedRules) || "some rules"}. A missing result can’t count as a pass.`
  } else if (policyVerdict !== "satisfied") {
    why = "The SCINTX gateway returned a verdict this registry doesn’t recognize."
  } else if (tagged("accepted-risk")) {
    why = "The SCINTX gateway exempts this critical finding for this exact version."
    note = "records the exception."
  } else if (tagged("provider-run-incomplete")) {
    why = "No violation matched the evidence available to the SCINTX gateway."
    note = "flags the missing check without failing the policy."
  } else if (publication && tagged("needs-review")) {
    why = "The SCINTX gateway found no malware or critical vulnerability."
    note = "flags high severity without failing the policy."
  } else {
    why = publication ? "The SCINTX gateway found no malware or critical vulnerability, so the policy passed."
      : "The SCINTX gateway found no policy violations."
  }
  if (!annotations.length) return why
  if (annotations.length === 1 && note) return `${why} The ${ruleNames(annotations)} annotation ${note}`
  return `${why} The gateway also added ${ruleNames(annotations)} as a note.`
}

function registryReason({decision: d, id, policyReport}) {
  if (d.basis === "annotation") {
    return `OpenJavaesque requires a maintainer to approve releases marked <strong>${e(d.rule)}</strong>, even when the policy passes.`
  }
  if (d.basis === "baseline_exception") {
    return "OpenJavaesque makes an exception when a provider outage is the only violation. A person must review the release before publication."
  }
  if (d.action === "allow") {
    const reason = policyReport.annotations?.length ? "This annotation needs no review." : "No review rule applies."
    return `${reason} OpenJavaesque ${id ? "listed" : "would list"} this release in the public catalog.`
  }
  if (d.action === "deny") return "OpenJavaesque blocks publication when the policy is violated. The release stays private."
  return "OpenJavaesque needs a clear verdict to publish automatically. It keeps the release private for a person to review."
}

function decisionPath(d) {
  const condition = d.basis === "annotation" ? `With <strong data-rule-used>${e(d.rule)}</strong>` :
    d.basis === "baseline_exception" ? "With outage exception" : "With registry rules"
  return `<dl class="answers path" aria-label="OpenJavaesque decision">
    <div><dt>By verdict alone</dt><dd data-default>${decisions[d.byVerdict]}</dd></div>
    <div><dt>${condition}</dt><dd>${decisions[d.action]}</dd></div>
  </dl>`
}

function providerContext(job, rows) {
  const data = rows.filter(row => !row.unconfigured)
  if (data.length && data.every(row => row.unsupported)) {
    return "The gateway accepted the input. No provider ran because they all require a versioned package URL."
  }
  if (data.some(row => row.explanation?.includes("requires a versioned package PURL"))) {
    return "Providers need a version. Try a package URL such as pkg:npm/lodash@4.17.20."
  }
  if (live) return liveContext(job, data)
  if (data.length && data.every(row => row.explanation?.includes("HTTP 404"))) {
    return "No local recording matched this package and version. Neither provider supplied evidence. Try a recorded URL under Custom input."
  }
  if (data.some(row => row.explanation?.includes("HTTP 401"))) {
    return "The replay simulates a provider authentication failure. No login is needed. Coverage is incomplete."
  }
  if (job.gatewayEvidenceStatus === "unavailable") return "Neither provider could assess this input. Zero findings here means no coverage."
  if (job.gatewayEvidenceStatus === "partial") return "One provider didn’t finish. The SDK marks coverage as incomplete."
  if (recordedPurls.includes(job.purl)) {
    return "These recorded provider responses describe this version at capture time. Two reports can refer to the same vulnerability."
  }
  if (/^pkg:(maven\/org\.example\.inkwell\/|npm\/scintx-demo-)/.test(job.purl)) {
    return "The gateway evaluated synthetic sample data. The SDK reads the findings locally from the scan."
  }
  return "The SDK reads findings from the gateway’s response without another request."
}

function liveContext(job, data) {
  if (data.some(row => row.explanation?.includes("HTTP 401"))) {
    return "A provider rejected the gateway’s credentials. Check the token in the gateway settings. Coverage is incomplete."
  }
  if (job.gatewayEvidenceStatus === "unavailable") return "No provider could assess this input. Zero findings here means no coverage."
  if (job.gatewayEvidenceStatus === "partial") return "A provider didn’t finish. The SDK marks coverage as incomplete."
  if (data.every(row => !row.findings.length)) {
    return "No advisories were reported. A provider can give the same answer for a package it doesn’t know, so check the name and version."
  }
  return "The gateway looked up this version with the live providers. Two reports can refer to the same vulnerability."
}

function providerLines(job) {
  const data = providerData(job)
  return `<p class="explain">${providerContext(job, data)}</p><div class="provider-list">
    ${data.map(({slug, findings, status, skipped, unsupported, unconfigured}) => {
      const empty = unconfigured ? "Not configured" : unsupported ? "Unsupported input" : skipped ? "Not selected" : status === "completed" ? "No findings" : "Check incomplete"
      return `<div class="provider-line" data-provider-line="${e(slug)}">
        <span>${e(providers[slug] || slug)}</span>
        <div>${findings.map(f => `<div class="issue"><b data-severity="${e(f.severity)}">${e(f.severity)}</b> ${e(f.title || f.id)}</div>`).join("") ||
          `<span class="no-issue">${icon(status === "completed" ? "check" : "info", 15)} ${empty}</span>`}</div>
      </div>`
    }).join("")}</div>`
}

const symbols = {
  verdict: {satisfied: "check", violated: "close", undetermined: "info"},
  decision: {allow: "check", deny: "close", review: "clock"},
}

function statusBadge(type, value, fallback = "—") {
  const known = typeof value === "string" && Object.hasOwn(symbols[type] || {}, value)
  const symbol = known ? symbols[type][value] : type === "evidence" ? "" : "neutral"
  const label = type === "decision" ? (known ? decisions[value] : fallback) : value || fallback
  return `<span class="big ${type}" data-symbol="${symbol}">
    ${known ? icon(symbol, 16) : ""}<span>${e(label)}</span>
  </span>`
}

function stage(tab, type, title, value, label, content, example) {
  return `<section class="step ${type}-stage">
    <div class="stage">
      <h2>${title}${statusBadge(type, value)}</h2>
      ${content}
      <button class="more" data-tab="${tab}" aria-expanded="false" aria-controls="panel-${tab}">
        ${label} ${icon("down", 15)}
      </button>
    </div>
    ${example}
    <div id="panel-${tab}" class="expanded" hidden></div>
  </section>`
}

// Presentation time only. Activity always uses the timestamps from the request.
const methodDuration = {
  evaluate_sync: 2850, evaluate: 3400, background: 3400, run_scan: 2950,
  handle_wait: 3450, submit: 3700, poll_once: 2300, resume: 2550,
}

export function playback(job) {
  if (!job.decision) return null
  const method = job.id ? "submit" : job.strategy
  if (!Object.hasOwn(methodDuration, method)) return null
  return [
    {duration: methodDuration[method], statements: executionSteps(method)},
    {duration: 1250, message: job.gatewayEvidenceStatus === "unavailable"
      ? "Checking which providers could assess this input"
      : "Checking provider coverage and counting findings"},
    {duration: 1200, message: "Reading the gateway’s policy verdict and matched rules"},
    {duration: 1100, message: job.id
      ? "Applying the registry’s publication rules"
      : "Checking whether the registry would publish"},
  ]
}

export function outcome(job) {
  const count = job.summary?.findings
  const findings = job.gatewayEvidenceStatus === "unavailable" ? "Unavailable" :
    count == null ? job.gatewayEvidenceStatus : `${count} provider finding${count === 1 ? "" : "s"}`
  const visibility = job.id ? (job.visible ? "Public" : "Private") : "Unsaved"
  return `<div class="outcome">
    ${sdkStep(job)}
    ${stage("providers", "evidence", "Provider results", findings, "Provider reports",
      providerLines(job), answers(job.summary, "summary"))}
    ${stage("rules", "verdict", "Policy verdict", job.gatewayPolicyVerdict, "Policy rules",
      `<p class="explain">${policyReason(job.policyReport)}</p>`, answers(job.summary, "policy"))}
    ${stage("decision", "decision", `Registry decision${job.id ? "" : " preview"}`, job.decision.action, "Decision mapping",
      `<p class="explain">${registryReason(job)}</p>`, decisionPath(job.decision))}
  </div>
  <div class="tools">
    <span class="visibility">${visibility}</span>
    <button class="quiet" data-tab="activity" aria-controls="panel-activity" aria-expanded="false">${icon("history", 16)}Activity</button>
    <button class="quiet" data-tab="json" aria-controls="panel-json" aria-expanded="false">${icon("braces", 16)}JSON</button>
    ${job.id ? `<a class="catalog-link quiet" href="#submissions/published">View published releases ${icon("right", 16)}</a>` :
      `<div class="publish">
        <p>Starts a new scan and saves the decision.</p>
        <button class="btn primary" id="submit">Submit for publication ${icon("right")}</button>
      </div>`}
  </div>
  <div id="panel-activity" class="expanded" hidden></div>
  <div id="panel-json" class="expanded" hidden></div>`
}

function providerData(job) {
  const {snapshot, evidence} = job
  const runs = snapshot.aggregateReport?.providerRuns || []
  const selection = snapshot.aggregateReport?.providers || job.providers || []
  const names = new Set([...selection.map(row => row.slug), ...runs.map(row => row.provider),
    ...evidence.map(row => row.provider), ...(snapshot.reports || []).map(row => row.provider)])
  return [...names].map(slug => {
    const run = runs.find(row => row.provider === slug)
    const checks = evidence.filter(row => row.provider === slug)
    const report = snapshot.reports?.find(row => row.provider === slug)
    const findings = checks.flatMap(row => row.findings.map(finding => {
      const check = report?.capabilities?.[row.capability]?.checks?.[row.check]
      return check?.findings?.find(item => item.id === finding.id) || finding
    }))
    const adapter = selection.find(row => row.slug === slug)
    const skipped = adapter?.selected === false
    const error = run?.error || checks.find(row => row.error)?.error
    const unsupported = skipped && adapter.reasons?.includes("unsupported_artifact_input")
    const unconfigured = skipped && adapter.reasons?.includes("provider_not_registered")
    const status = unconfigured ? "Not configured" : unsupported ? "Unsupported input" : run?.status || (skipped ? "Not selected" : "No run recorded")
    const explanation = unconfigured
      ? "The gateway has no token for this provider, so it was left out of this check."
      : unsupported
      ? "This adapter checks versioned package URLs. It cannot scan file contents or digests."
      : error?.message || error?.code || adapter?.reasons?.join(", ")
    return {slug, checks, report, findings, status, skipped, unsupported, unconfigured, explanation}
  })
}

function checkTable(slug, checks) {
  if (!checks.length) return ""
  return `<table class="checks" aria-label="${e(providers[slug] || slug)} checks">
    <thead><tr><th>Capability</th><th>Check</th><th>Status</th><th>Findings</th></tr></thead>
    <tbody>${checks.map(row => `<tr>
      <td>${e(row.capability)}</td><td>${e(row.check)}</td>
      <td>${e(row.status.replaceAll("_", " "))}</td>
      <td>${row.status === "evaluated" ? row.findings.length : "—"}</td>
    </tr>`).join("")}</tbody>
  </table>`
}

function providerResults(job) {
  const coverage = job.gatewayEvidenceStatus
  const data = providerData(job)
  const configured = data.filter(row => !row.unconfigured)
  const unsupported = configured.length > 0 && configured.every(row => row.unsupported)
  const reports = data.filter(row => row.report && !row.skipped)
  const noVerdict = reports.length > 0 && reports.every(row => row.report.providerVerdict == null)
  return `<div class="between"><button class="text-link" data-source="summary">${icon("code")} See evidence helpers</button>
    <span class="coverage">Evidence ${badge(coverage, coverage === "complete" ? "good" : "")}</span></div>
    <p>OSV (Open Source Vulnerabilities) and Sonatype OSS Index look up known vulnerabilities by package and version. OSV also checks for reported malware. A capability groups related checks.</p>
    ${unsupported ? "<p>No provider ran. The gateway marks the unsupported checks as errored. The file or digest was not sent to any provider.</p>" : ""}
    ${noVerdict ? "<p>These adapters supply findings without a separate provider verdict. The gateway applies the policy.</p>" : ""}
    ${data.map(({slug, checks, report, findings, status, explanation}) => {
      return `<section class="provider" data-provider="${e(slug)}">
        <div class="between"><div class="inline"><h3>${e(providers[slug] || slug)}</h3>
          <span class="run-state ${status === "completed" ? "" : "incomplete"}">${icon(status === "completed" ? "check" : "info", 15)} ${e(status)}</span></div>
          <button class="text-link" data-report="${e(slug)}">${icon("braces", 15)} ${report ? "Report" : "Run"}</button>
        </div>
        ${checkTable(slug, checks)}
        ${findings.map(f => `<div class="finding">
          ${badge(f.severity, f.severity)} <code>${e(f.id)}</code> <span>${e(f.title || f.type)}</span>
        </div>`).join("")}
        ${(!unsupported || status === "Not configured") && explanation ? `<p>${e(explanation)}</p>` : ""}
        ${report?.providerVerdict != null ? `<p>Provider verdict · ${e(report.providerVerdict)}</p>` : ""}
      </section>`
    }).join("") || "<p>There are no provider runs for this artifact.</p>"}
    <div class="helper-links">
      <button class="text-link" data-source="helpers">${icon("code")} See assessment helpers</button>
      <button class="text-link" data-source="evidence">${icon("code")} See how the SDK reads checks</button>
    </div>`
}

const markNames = {matched: "Matched", not_matched: "Did not match", not_evaluated: "Could not evaluate", not_reported: "Not reported"}

// Color the policy file as written, including folded "when" expressions.
// Rule boundaries still come from PolicyFile, one source line per outer span.
function yamlLine(line) {
  const tokens = /#.*|"(?:\\.|[^"\\])*"|'(?:''|[^'])*'|^\s*[\w-]+(?=:)|^\s*-(?=\s)|\|\||[>|][-+]?|=>|==|!=|&&|!|\b\w+(?=\()|\b(?:true|false|null|\d+(?:\.\d+)*(?:ms|s|m|h)?)\b|[[\],]/g
  let html = "", cursor = 0
  for (const {0: token, index} of line.matchAll(tokens)) {
    let kind
    if (token.startsWith("#")) kind = "comment"
    else if (index === 0 && line[token.length] === ":") kind = "yaml-key"
    else if (/^["']/.test(token)) kind = "literal"
    else if (line[index + token.length] === "(") kind = "yaml-call"
    else if (/^\w/.test(token)) kind = "yaml-value"
    else kind = "keyword"
    html += e(line.slice(cursor, index)) + `<span class="${kind}">${e(token)}</span>`
    cursor = index + token.length
  }
  return html + e(line.slice(cursor))
}

function ruleMarks(job) {
  return new Map(job?.policyRules?.rules?.map(row => [row.id, row.mark]))
}

function yamlButton(focus = "") {
  return `<button class="text-link" data-yaml="${e(focus)}" aria-haspopup="dialog">${icon("code")} See policy YAML</button>`
}

export function policyYaml(file, job, focus) {
  const marks = focus ? new Map() : ruleMarks(job)
  return `<div class="source-toolbar between">
    <code>${e(file.id)} · v${e(file.version)}</code>
    <button class="quiet" data-copy=".yaml" aria-label="Copy YAML" title="Copy YAML">${icon("copy", 15)} Copy YAML</button>
  </div>
  <pre class="yaml" tabindex="0" aria-label="Gateway policy source">${file.yaml.split("\n").map((line, i) => {
    const rule = file.rules.find(r => r.firstLine <= i+1 && r.lastLine >= i+1)
    const id = rule?.id
    return `<span ${id ? `data-line-rule="${e(id)}" data-mark="${e(marks.get(id))}" ${focus === id ? "data-focus" : ""}` : ""}>${yamlLine(line)}</span>`
  }).join("\n")}</pre>`
}

function condition(when) {
  const lines = when.split("\n")
  const block = lines.length > 1 ? '<span class="keyword">|-</span>\n  ' : ""
  return `<pre class="condition"><span class="yaml-key">when:</span> ${block}<code>${lines.map(yamlLine).join("\n  ")}</code></pre>`
}

function rules(file, marks, report, list = [], focus = "") {
  const triggered = [...(report?.violations || []), ...(report?.annotations || [])]
  const heading = report ? "h3" : "h2"
  return ["violation", "annotation"].map(type => {
    const description = type === "violation"
      ? "A match violates the policy. With no match, an unresolved rule makes the verdict undetermined."
      : "Annotations add context without changing the verdict. An absent note may be unmatched or unevaluated."
    return `<section class="rules"><${heading}>${type === "violation" ? "Violations" : "Annotations"}</${heading}>
      <p>${description}</p>
      ${file.rules.filter(rule => rule.type === type).map(({id, description, when}) => {
        const result = triggered.find(item => item.id === id)
        const citations = result?.matches?.flatMap(match => match.evidence || []) || []
        const example = list.find(row => examples[id]?.includes(row.key))
        const sample = example?.purl?.split("/").pop() || example?.filename || example?.label
        return `<div class="rule" data-rule="${e(id)}" data-mark="${e(marks.get(id))}" ${id === focus ? "data-focus" : ""}>
          <div class="between"><button class="rule-name" data-yaml-rule="${e(id)}" aria-haspopup="dialog"
              aria-label="See ${e(id)} in policy YAML" title="See in policy YAML"><code>${e(id)}</code></button>
            ${example ? `<button class="text-link" data-job="${e(example.jobId)}" data-replay>Try ${e(sample)} ${icon("right", 15)}</button>` : ""}
            ${marks.has(id) ? badge(markNames[marks.get(id)]) : ""}</div>
          <p>${e(description)}</p>
          ${condition(when)}
          ${citations.map(ref => `<button class="text-link" data-report="${e(ref.provider)}">
            ${e(providers[ref.provider] || ref.provider)} · ${e(ref.findingId || ref.errorCode || ref.status || ref.capability)} ${icon("next", 14)}
          </button>`).join("")}
        </div>`
      }).join("")}
    </section>`
  }).join("")
}

function reportedRules(job, file) {
  const report = job.policyReport
  const policy = report.policy
  const heading = `<h2>${e(policy.id)} <code class="version">${e(policy.version)}</code></h2>`
  if (!file || !job.policyRules?.available || file.id !== policy.id || file.version !== policy.version) {
    return heading + `<p>No matching policy file is available. Showing the gateway report without highlighting rules.</p>
      ${jsonViewer(report)}`
  }
  return heading + `<div class="helper-links">
    <button class="text-link" data-source="policy">${icon("code")} See policy helpers</button>
    ${yamlButton()}
  </div>` + rules(file, ruleMarks(job), report)
}

export function policyPage(file, list, focus) {
  if (!file) return "<h1>Policy file unavailable</h1><p>The registry can still read the gateway’s policy report.</p>"
  const marks = new Map()
  return `<div class="heading"><div><h1>Gateway policy</h1>
      <p>${e(file.id)} · v${e(file.version)} · Read-only reference</p></div>
      ${yamlButton(focus)}</div>
    <p class="policy-note">Maintainers configure policies on the gateway server. The Java SDK uses the default policy and can’t select or edit it.</p>
    <div class="policy-layout">${rules(file, marks, null, list, focus)}</div>`
}

function mapping(job) {
  const d = job.decision
  const rows = Object.entries(verdicts).map(([verdict, action]) =>
    `<tr ${job.gatewayPolicyVerdict === verdict ? "data-current" : ""}>
      <td><code class="verdict">${verdict}</code></td><td class="decision">${decisions[action]}</td></tr>`)
  const extra = d.basis === "annotation" ? `Review on <code>${e(d.rule)}</code>` :
    d.basis === "baseline_exception" ? "Provider outage only" : "Verdict alone"
  return `<button class="text-link" data-source="decision">${icon("code")} See registry code</button>
    <table><thead><tr><th>Gateway verdict</th><th>By verdict alone</th></tr></thead>
      <tbody>${rows.join("")}</tbody></table>
    <p>Publish adds a release to this demo’s catalog. Review keeps it out of the catalog. The sample has no approval queue.</p>
    <h3>Optional registry rules</h3>
    <p>OpenJavaesque reviews a satisfied release if it carries <code>needs-review</code> or
    <code>provider-run-incomplete</code>. Other annotations are informational. None change the gateway verdict.</p>
    ${job.policyReport.policy.id === "baseline-security" ?
      "<p>For this policy, the registry also reviews an incomplete provider run when it is the only violation.</p>" : ""}
    <table><thead><tr><th>Rule used here</th><th>Registry ${job.id ? "decision" : "preview"}</th></tr></thead>
      <tbody><tr data-current><td>${extra}</td><td class="decision">${decisions[d.action]}</td></tr></tbody></table>
    <div class="between"><button data-source="annotations" class="text-link">${icon("code")} See annotation handling</button>
      <a href="#submissions/published" class="text-link">Published releases ${icon("right")}</a></div>`
}

function activity(job) {
  const events = {
    submitted: ["Saved gateway receipt", "receipt"],
    registry_poll: ["Registry checked gateway status", "registry_poll"],
    decision: [job.id ? "Recorded registry decision" : "Calculated decision preview", "decision"],
    error: ["Registry error", "scan_job"],
    callback: ["SDK completion callback", job.strategy === "evaluate" ? "quick_check" : job.strategy || "quick_check"],
    resumed: ["Resumed by submission ID", "resume"],
    evaluate_sync: ["Assess with SDK defaults", "evaluate_sync"],
    evaluate: ["Assess with a completion callback", "evaluate"],
    handle_wait: ["Submit and let the SDK poll", "handle_wait"],
    run_scan: ["Wait for the terminal scan", "run_scan"],
    background: ["Run assessment on a Java executor", "background"],
    poll_once: ["Read the saved ID once", "poll_once"],
    resume: ["Resume by submission ID", "resume"],
    http_create: ["POST /v1/submissions", job.strategy],
    http_status: ["GET /v1/submissions/{id}", job.strategy],
    http_policy: ["GET /v1/submissions/{id}/policy-report", "policy_read"],
    http_aggregate: ["GET /v1/submissions/{id}/aggregate-report", "aggregate"],
    timeout: ["Wait ended", "timeout"],
    pending: ["Submission still pending", "poll_once"],
  }
  const history = job.activity || (job.callbackAt ? [{kind: "callback", at: job.callbackAt}] : [{kind: "resumed"}])
  return `<h2>${job.id ? "Submission activity" : "Quick check"}</h2>
    <p>Gateway ID · <code>${e(job.submissionId)}</code></p>
    ${job.id ? `<p>Registry job · <a href="#${e(job.id)}"><code>${e(job.id)}</code></a></p>` :
      "<p>Only the gateway received this submission. The registry saved no job.</p>"}
    ${history.map(event => {
      const key = event.type || event.kind
      const [name, source] = events[key] || [key, "registry_poll"]
      const label = key.startsWith("http_")
        ? `<code>${e(name)}</code> <span class="tag">${e(event.status ?? "No response")}</span>` : e(name)
      return `<div class="event">
        <div>${label}${event.count ? ` × ${e(event.count)}` : ""}<small>${time(event.at)}</small></div>
        <button class="text-link" data-source="${source}" aria-label="See code for ${e(name)}">${icon("code")} See code</button>
      </div>`
    }).join("")}`
}

// Hide only the rendered children. Copying always includes the complete report.
function tree(value, indent = "") {
  if (value === null || typeof value !== "object") return e(JSON.stringify(value))
  const array = Array.isArray(value)
  const next = indent + "  "
  const entries = Object.entries(value)
  const [start, end] = array ? "[]" : "{}"
  if (!entries.length) return start + end
  const rows = entries.map(([key, item]) => next + (array ? "" : e(JSON.stringify(key)) + ": ") + tree(item, next))
  return `<button class="json-toggle" aria-label="Toggle branch" aria-expanded="false">${start}</button><span hidden>\n${rows.join(",\n")}\n${indent}</span>${end}`
}

export function jsonViewer(value) {
  return `<div class="json-viewer"><div class="between">
    <button class="btn" data-tree>Expand all</button><button class="btn" data-copy=".code-block">${icon("copy")} Copy JSON</button>
    </div><pre class="code-block" tabindex="0">${tree(value)}</pre></div>`
}

export function panel(job, tab, file) {
  const content = {
    providers: () => providerResults(job),
    rules: () => reportedRules(job, file),
    decision: () => mapping(job),
    activity: () => activity(job),
    json: () => `<div class="between"><h2>Gateway response</h2>
       <select id="payload" aria-label="JSON document"><option value="snapshot">Submission</option>
       <option value="policyReport">Policy report</option><option value="full">${job.id ? "Registry job" : "Quick check"}</option></select>
       </div><div id="payload-body">${jsonViewer(job.snapshot)}</div>`,
  }
  return content[tab]()
}

export function submissions(rows, filter = "") {
  const filters = [
    ["all", "", "All"], ["allow", "published", "Published"],
    ["deny", "denied", "Denied"], ["review", "review", "In review"],
  ]
  const description = filter === "published"
    ? "Only submissions listed in the public catalog appear here."
    : filter === "review" ? "These releases stay out of the catalog. The sample registry has no approval queue."
    : "<strong>Submit for publication</strong> saves a request here. <strong>Run check</strong> only previews the decision."
  return `<div class="heading"><div><h1>Submissions</h1>
      <p>${description}</p></div>${newButton}</div>
    <div class="card">
      <div class="tabs" role="group" aria-labelledby="decision-filter">
        <span id="decision-filter">Filter by registry decision</span>
        ${filters.map(([key, path, label]) =>
        `<a data-filter="${key}" href="#submissions${path ? "/" + path : ""}" ${filter === path ? 'aria-current="page"' : ""}>${label}</a>`).join("")}</div>
      <div class="row-labels"><span>Package</span><span>Policy verdict</span><span>Registry decision</span><span>Submitted</span></div>
      <ul class="rows">${rows.map(row =>
        `<li><a href="#${e(row.jobId)}">
          <span class="package-name">${packageName(row)}</span>
          ${statusBadge("verdict", row.gatewayPolicyVerdict)}
          ${statusBadge("decision", row.action, row.status || "—")}
          <span>${time(row.createdAt)}</span>${icon("next")}</a></li>`
      ).join("")}</ul>
      ${!rows.length ? '<p class="pad">No matching submissions.</p>' : ""}
    </div>
    <button class="btn" id="reset-submissions">Remove manual submissions</button>`
}
