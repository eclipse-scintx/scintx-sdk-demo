// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import {escape as e} from "./icons.mjs"

// Each example has a known set of receivers. For instance, gateway.evaluate()
// is a local wrapper, but client.assessments().evaluate() calls the SDK.
const types = new Set([
  "ScintxClient", "Config", "ArtifactInput", "PurlArtifact", "DigestArtifact", "ContentArtifact",
  "Assessment", "Submission", "PolicyReport", "PolicyVerdict", "TriggeredRule", "WaitOptions",
  "PollTimeoutException", "RequestTimeoutException", "HttpStatusException", "AmbiguousSubmissionException",
  "Severity", "AggregateReport",
])
const assessment = {ScintxClient: ["assessments"], Assessments: ["evaluate"], Assessment: ["submission", "policyReport"]}
const polling = {
  ScintxClient: ["submissions"], Submissions: ["get"],
  SubmissionHandle: ["fetch", "fetchPolicyReport"], Submission: ["isTerminal"],
}
const members = {
  client: {Config: ["builder"], Builder: ["token", "timeout", "uploadTimeout", "maxRetries", "allowInsecureHttp", "build"]},
  status: {ScintxClient: ["jsonMapper", "health", "ready"]},
  evaluate: assessment,
  evaluate_sync: assessment,
  background: assessment,
  run_scan: {
    ...polling, ScintxClient: ["assessments", "submissions"], Assessments: ["run"], Submission: ["id"],
  },
  handle_wait: {
    ScintxClient: ["submissions"], Submissions: ["create"], SubmissionHandle: ["waitForCompletion", "fetchPolicyReport"],
  },
  poll_once: polling,
  timeout: {Submission: ["statusText"]},
  submission_errors: {HttpStatusException: ["status"]},
  resume: {...polling, SubmissionHandle: ["waitForCompletion", "fetchPolicyReport"]},
  aggregate: {...polling, Submission: ["id"], SubmissionHandle: ["fetchAggregateReport"]},
  submit: {ScintxClient: ["submissions"], Submissions: ["create"], SubmissionHandle: ["acceptedSnapshot"]},
  receipt: {Submission: ["id", "wire", "statusText"], HttpStatusException: ["status"]},
  registry_poll: polling,
  policy_read: {SubmissionHandle: ["fetchPolicyReport"]},
  evidence: {
    ScintxClient: ["jsonMapper"], Submission: ["checks"],
    AttributedCheck: ["provider", "providerRunId", "report", "capability", "coverage", "name", "check",
      "error", "isEvaluated", "findings"],
    CheckReport: ["wire"], Finding: ["severity"],
  },
  rule_marks: {ScintxClient: ["jsonMapper"], PolicyReport: ["violations", "annotations", "unresolvedRules", "policy"], PolicyRef: ["version"]},
  annotations: {PolicyReport: ["policyVerdict", "annotations"], TriggeredRule: ["id"]},
  walkthrough: {
    ...assessment, ScintxClient: ["assessments", "submissions"], Assessments: ["evaluate", "run"], Submissions: ["get", "create"],
    SubmissionHandle: ["acceptedSnapshot", "fetch", "fetchPolicyReport", "fetchAggregateReport", "waitForCompletion"],
    Submission: ["id", "isTerminal"],
  },
}

// The same spelling can have different return types. Match the receiver before
// falling back to the members used in a particular excerpt.
const receivers = {
  handle: "SubmissionHandle", scan: "Submission", snapshot: "Submission", submission: "Submission",
  result: "Assessment", assessment: "Assessment", report: "PolicyReport",
  waitTimeout: "GatewayException", requestTimeout: "RequestTimeoutException",
}

export function sdkSymbol(example, token, before, mode = example) {
  if (!example) return
  if (token.startsWith("org.eclipse.scintx.sdk.")) return token.split(".").pop()
  if (token === "ScintxClient" && before.endsWith("new ")) return "ScintxClient.ScintxClient"
  if (types.has(token) || token === "Severity.HIGH" || token === "PolicyVerdict.SATISFIED") return token
  if (example === "decision" && ["SATISFIED", "VIOLATED"].includes(token)) return "PolicyVerdict." + token
  const receiver = before.match(/\b(\w+)(?:\.|::)$/)?.[1]
  if (example === "shutdown" && receiver === "gateway" && token === "close") return "ScintxClient.close"
  if (receiver && (types.has(receiver) || Object.hasOwn(receivers, receiver))) {
    const key = (receivers[receiver] || receiver) + "." + token
    if (Object.hasOwn(local, key)) return key
  }
  if (example === "rule_marks" && token === "id") {
    if (before.endsWith("TriggeredRule::")) return "TriggeredRule.id"
    if (before.endsWith("report.policy().")) return "PolicyRef.id"
  }
  if (example === "evidence" && before.endsWith(".")) {
    if (token === "id") return before.endsWith("c.report().") ? "ProviderReport.id" : "Finding.id"
    if (token === "statusText") return before.endsWith("c.coverage().") ? "CapabilityReport.statusText" : "CheckReport.statusText"
  }
  if (token === "wire") {
    if (before.endsWith("submission.") || before.endsWith("snapshot.")) return "Submission.wire"
    if (before.endsWith("report.") || before.endsWith("policy.") || before.endsWith("result.policyReport().")) return "PolicyReport.wire"
  }
  if (!before.endsWith(".")) return
  if (mode === "background" && token === "get" && before.endsWith("future.")) return
  if ((mode === "background" || mode === "inputs") && token === "evaluate") return "Assessments.evaluate(ArtifactInput,WaitOptions)"
  if (mode === "evaluate_sync" && token === "evaluate") return "Assessments.evaluate(ArtifactInput)"
  if (mode === "handle_wait" && token === "waitForCompletion") return "SubmissionHandle.waitForCompletion(WaitOptions,Consumer<Submission>)"
  if (mode === "poll_once" && token === "fetch") return "SubmissionHandle.fetch(Consumer<Submission>)"
  for (const [owner, names] of Object.entries(members[example] || {})) {
    if (names.includes(token)) return owner + "." + token
  }
}

// Explain why a consumer would use a call before showing how the pinned SDK
// implements it. Keep these hints available in builds that only have a JAR.
const gateway = {
  "ScintxClient.health": "Checks whether the gateway process is alive.",
  "ScintxClient.ready": "Checks whether the gateway can take work. A provider can still fail during a scan.",
  "Assessments.evaluate(ArtifactInput)": "Submits once, waits for a terminal scan and reads the policy report. Call verdict() on the result for the outcome.",
  "Assessments.evaluate(ArtifactInput,WaitOptions)": "Submits, waits and reads the policy report within one deadline. This call blocks the thread that runs it.",
  "Assessments.evaluate": "Submits, waits and reads the policy report. The completion callback runs once on the calling thread before the assessment returns.",
  "Assessments.run": "Submits and waits for the terminal scan. Use evaluate() to retrieve the policy report too.",
  "Submissions.create": "Submits once and returns a handle. Save handle.id() to check progress later without sending the artifact again.",
  "SubmissionHandle.fetch": "Reads the latest state once. If the scan is still running, your application chooses when to check again.",
  "SubmissionHandle.fetch(Consumer<Submission>)": "Reads once. Every call that finds a terminal scan invokes the callback, even for the same submission.",
  "SubmissionHandle.waitForCompletion": "Polls an existing submission as needed until it finishes or the wait expires. A failed scan can also be terminal.",
  "SubmissionHandle.waitForCompletion(WaitOptions,Consumer<Submission>)": "Waits for the scan and calls your function with its terminal state. The callback can also receive a partial or failed scan.",
  "SubmissionHandle.fetchAggregateReport": "Requests the stored provider selection, runs and results for this submission.",
  "SubmissionHandle.fetchPolicyReport": "Requests the stored policy report. If the scan is unfinished, the SDK can raise PolicyReportPendingException.",
}

const local = {
  ScintxClient: "The Java entry point for submitting artifacts and reading gateway results.",
  "ScintxClient.ScintxClient": "Reuses the HTTP client you supply. OpenJavaesque uses it to show gateway requests in Activity and closes it separately.",
  "ScintxClient.assessments": "Groups the methods that submit an artifact and wait for a result.",
  "ScintxClient.submissions": "Gives you control over submitting, saving an ID and polling on your own schedule.",
  "ScintxClient.jsonMapper": "Creates a JSON mapper for your application. Customizing it leaves the SDK’s own JSON handling unchanged.",
  "ScintxClient.close": "Releases client-owned resources when supported. Your application still owns any HTTP client it supplied.",
  Config: "Settings for a gateway connection, including authentication, timeouts and read retries.",
  "Config.builder": "Starts a configuration with the gateway’s base URL.",
  "Builder.token": "Sets the bearer token for gateway requests. The gateway manages provider credentials separately.",
  "Builder.timeout": "Sets the time budget for an individual request, including its retries. WaitOptions controls the overall wait.",
  "Builder.uploadTimeout": "Allows a separate timeout for content uploads. Otherwise uploads use the regular request timeout.",
  "Builder.maxRetries": "Limits retries for transient read failures. The SDK never repeats an ambiguous submission automatically.",
  "Builder.allowInsecureHttp": "Allows an HTTP connection in a controlled environment. Use HTTPS to protect credentials in transit.",
  "Builder.build": "Validates the settings and produces an immutable configuration for the client.",
  WaitOptions: "Sets a deadline and the initial interval between polls. The SDK increases the interval while it waits.",
  "WaitOptions.defaults": "Uses a 30-second deadline and starts polling at 150-millisecond intervals in this SDK version.",

  ArtifactInput: "A submission accepts one package URL, digest or file.",
  PurlArtifact: "Constructs a package URL input. Both demo providers need the version to look up advisories.",
  DigestArtifact: "Identifies an artifact by a SHA-256, SHA-384 or SHA-512 hash without sending its contents.",
  "DigestArtifact.fromHex": "Infers the algorithm from the hex length and validates any prefix, such as sha256.",
  ContentArtifact: "Holds the bytes, file or stream to upload. The configured providers determine which inputs they can check.",
  "ContentArtifact.of": "Prepares a one-use stream for upload. Keep it open until submission finishes, then close it yourself.",
  "ContentArtifact.fromFile": "Prepares an upload from a path. Keep the file accessible until the SDK finishes sending it.",

  Assessment: "Pairs a terminal submission with its policy report. Read verdict() for the gateway’s conclusion.",
  "Assessment.verdict": "Returns the policy verdict directly. Your application still decides whether to publish.",
  "Assessment.submission": "Returns the terminal scan, including the provider evidence used for this assessment.",
  "Assessment.policyReport": "Returns the report already read by evaluate(). Inspect its rules to explain the verdict.",
  "Submissions.get": "Builds a handle from a saved ID. Use fetch() to contact the gateway for the latest state.",
  "SubmissionHandle.id": "Returns the gateway ID. This is all you need to resume a submission later.",
  "SubmissionHandle.acceptedSnapshot": "Copies the original receipt so you can save the initial state. It never refreshes. A handle created with get(id) returns null.",

  Submission: "A snapshot of the gateway’s work at one point in time. Call fetch() on a handle for a fresh view.",
  "Submission.id": "Identifies this submission across receipt, progress and terminal snapshots.",
  "Submission.wire": "Exposes the snapshot’s underlying JSON. Treat it as read-only because the SDK accessors use the same data.",
  "Submission.statusText": "Reads the exact status string the gateway sent, including unfamiliar values.",
  "Submission.isTerminal": "Checks whether processing ended. Completed, partial and failed scans are all terminal.",
  "Submission.reportsFor": "Filters this snapshot to all runs from the named provider, in gateway order.",
  "Submission.aggregateReport": "Reads the embedded provider report if present. An empty Optional means the snapshot has no aggregate report.",
  "Submission.policyReport": "Reads the embedded policy report if present. Use the handle’s fetchPolicyReport() to request it separately.",
  "Submission.checks": "Lists checks with their provider and capability, including checks that could not run.",
  "Submission.findings": "Collects findings from evaluated checks. Two providers can report the same vulnerability.",
  "Submission.highestSeverity": "Java’s Optional holds one value or none. Optional[HIGH] means HIGH was the highest recognized severity. Optional.empty means no recognized severity was reported.",
  "Submission.hasFindingAtLeast": "Checks whether any evaluated finding meets or exceeds the chosen severity.",
  "Submission.hasCompleteCoverage": "Requires a completed scan and evaluated checks throughout the returned reports. It cannot guarantee coverage of every possible risk.",
  "Submission.hasEvaluatedCheck": "Checks whether any run evaluated this specific provider, capability and check, even if overall coverage was partial.",
  Severity: "The SDK orders recognized severities from informational to critical.",
  "Severity.HIGH": "As a minimum threshold, HIGH includes high and critical findings.",
  "Severity.wireValue": "Converts a severity enum to the lowercase value used in gateway JSON.",

  AggregateReport: "Groups the gateway’s provider selection, individual runs and reports for a submission.",
  "AttributedCheck.provider": "Names the provider responsible for this check.",
  "AttributedCheck.providerRunId": "Identifies the specific provider run that produced this check.",
  "AttributedCheck.report": "Returns the provider report containing this check.",
  "AttributedCheck.capability": "Names the category of evidence, such as vulnerabilities or threats.",
  "AttributedCheck.coverage": "Returns the results for the whole capability that contains this check.",
  "AttributedCheck.name": "Identifies the specific check, such as malware or known-vulnerabilities.",
  "AttributedCheck.check": "Returns this individual check’s status, findings and error details.",
  "AttributedCheck.error": "Returns error details when the provider reported a problem with this check.",
  "AttributedCheck.isEvaluated": "Tells you whether the provider actually evaluated this check. An empty finding list alone cannot tell you that.",
  "AttributedCheck.findings": "Lists the findings reported for this specific check.",
  "ProviderReport.id": "Identifies this provider report within the gateway evidence.",
  "CapabilityReport.statusText": "Reads the reported status of the entire capability.",
  "CheckReport.statusText": "Reads the reported status of this individual check.",
  "CheckReport.wire": "Exposes the underlying check JSON, including any provider error details.",
  "Finding.id": "Identifies the provider finding. Another provider may use a different ID for the same issue.",
  "Finding.severity": "Reads the severity string as reported, even if the SDK does not recognize it.",

  PolicyReport: "The gateway’s evaluation of the evidence against its configured rules.",
  "PolicyReport.policyVerdict": "Reads the gateway verdict. The registry applies its own publication rules afterward.",
  "PolicyReport.evidenceStatus": "Describes how much evidence was available. Partial coverage can still satisfy policy.",
  "PolicyReport.violations": "Lists matched violation rules. Any match makes the verdict violated.",
  "PolicyReport.hasViolation": "Checks whether a specific violation rule matched.",
  "PolicyReport.annotations": "Lists notes that leave the verdict unchanged. The registry may use a note to require review.",
  "PolicyReport.hasAnnotation": "Checks whether the report includes a specific annotation.",
  "PolicyReport.unresolvedRules": "Lists violation rules the gateway could not evaluate. With no matching violation, these make the verdict undetermined.",
  "PolicyReport.policy": "Identifies the server policy used to assess this submission.",
  "PolicyReport.wire": "Exposes the report’s underlying JSON for inspection and comparison.",
  "PolicyRef.id": "Names the policy that produced this evaluation.",
  "PolicyRef.version": "Identifies which version of the server policy the report names.",
  TriggeredRule: "A matched violation or annotation with its description and supporting evidence.",
  "TriggeredRule.id": "Links a match in the report to the rule in the policy.",
  PolicyVerdict: "The gateway can return satisfied, violated or undetermined. UNKNOWN preserves compatibility with future outcomes.",
  "PolicyVerdict.SATISFIED": "No violation matched or remained unresolved. Registry review rules may still apply.",
  "PolicyVerdict.VIOLATED": "At least one violation matched. This demo blocks publication for a matched security rule.",

  PollTimeoutException: "The wait expired. Use the submission ID, if available, to check progress without sending the artifact again.",
  RequestTimeoutException: "One gateway request timed out. The overall deadline may still be in the future.",
  "GatewayException.submissionId": "The gateway ID, if known. Use it to resume instead of creating another submission.",
  "GatewayException.submission": "The last available snapshot. This can be null even when an ID is known.",
  "RequestTimeoutException.submissionId": "A known ID lets you resume after a timed-out request without submitting twice.",
  "RequestTimeoutException.submission": "The latest snapshot available before the request timed out, if any.",
  AmbiguousSubmissionException: "The gateway may have accepted the request even though the client lost the receipt. Resubmitting could create a duplicate.",
  HttpStatusException: "The gateway sent an unexpected HTTP status. Inspect the status and problem details before deciding how to recover.",
  "HttpStatusException.status": "The HTTP status code returned by the gateway.",
}

const sources = new Map()

function explanation(key) {
  if (Object.hasOwn(gateway, key)) return {label: "Gateway operation", text: gateway[key]}
  if (Object.hasOwn(local, key)) {
    const method = /\.[a-z]/.test(key)
    return {label: method ? "Local · No HTTP request" : "", text: local[key]}
  }
}

export function sdkMark(key, token) {
  const link = sources.has(key) || explanation(key) ? ` data-sdk="${e(key)}" role="button" tabindex="0"` : ""
  return `<mark class="sdk"${link}>${e(token)}</mark>`
}

export function sdkKey() {
  return `<span class="sdk-key">Hover or tap <mark class="sdk">SDK code</mark></span>`
}

// Only contiguous source goes into a code block. Keep omission markers in
// the dividers so copying Java never picks up a synthetic line of code.
export function preview(key, entry, render) {
  const hint = explanation(key)
  const label = hint?.label ? `<small>${e(hint.label)}</small> ` : ""
  const help = hint ? `<p class="sdk-help">${label}${e(hint.text)}</p>` : ""
  const heading = `<strong>${e(key.split("(")[0])}</strong>`
  if (!entry) return `<div class="between">${heading}</div>${help}`
  const blocks = []
  for (const part of [entry, ...(entry.implementation || [])]) {
    const last = blocks.at(-1)
    const end = part.line + part.code.split("\n").length - 1
    const distance = last && part.line - last.end
    if (last?.file === part.file && !last.clipped && (distance === 1 || distance === 2)) {
      last.code += "\n".repeat(distance) + part.code
      last.end = end
      last.clipped = part.clipped
    } else {
      blocks.push({...part, end})
    }
  }
  const omitted = '<span aria-label="Source omitted">…</span>'
  const body = blocks.map(({file, line, code}, index) => {
    const previous = blocks[index - 1]
    const gap = previous?.clipped || previous?.file === file
    const title = index === 0 ? heading : gap ? omitted : ""
    return `<div class="between">${title}<span class="location">${e(file)} · line ${e(line)}</span></div>` +
      (index === 0 ? help : "") + `<pre>${render(code)}</pre>`
  }).join("")
  return blocks.at(-1).clipped ? body + `<div class="between">${omitted}</div>` : body
}

export async function loadPreviews(render) {
  // A standalone package has no matching source to quote.
  try {
    const response = await fetch("/sdk-symbols.json")
    if (response.ok) {
      for (const [key, source] of Object.entries(await response.json())) sources.set(key, source)
    }
  } catch { /* Descriptions still work when the source manifest is unavailable. */ }

  const peek = document.createElement("div")
  peek.id = "sdk-peek"
  peek.setAttribute("popover", "manual")
  peek.setAttribute("role", "tooltip")
  let active, timer
  function hide() {
    clearTimeout(timer)
    active?.removeAttribute("aria-describedby")
    active = null
    peek.remove()
  }
  function show(mark) {
    hide()
    if (!mark.isConnected) return
    const key = mark.dataset.sdk
    active = mark
    peek.innerHTML = preview(key, sources.get(key), render)
    // Describe the method without reading the entire implementation on every Tab.
    const help = peek.querySelector(".sdk-help")
    if (help) help.id = "sdk-help"
    mark.setAttribute("aria-describedby", help?.id || peek.id)
    // Keep the popup inside the active dialog's accessibility tree, above its scroll area.
    const root = mark.closest("dialog") || document.body
    root.append(peek)
    peek.showPopover()
    const box = mark.getBoundingClientRect()
    const below = innerHeight - box.bottom
    const above = box.top
    peek.style.maxHeight = Math.min(520, Math.max(above, below) - 24) + "px"
    const top = below >= peek.offsetHeight + 20 ? box.bottom + 8 : above - peek.offsetHeight - 8
    const left = Math.min(box.left, innerWidth - peek.offsetWidth - 12)
    peek.style.top = Math.max(12, top) + "px"
    peek.style.left = Math.max(12, left) + "px"
    peek.scrollTop = 0
  }
  const target = event => event.target.closest?.("mark[data-sdk]")
  document.addEventListener("pointerover", event => {
    const mark = target(event)
    if (!mark || event.pointerType === "touch") return
    clearTimeout(timer)
    timer = setTimeout(() => show(mark), 180)
  })
  document.addEventListener("pointerout", event => {
    if (!target(event) || event.pointerType === "touch") return
    clearTimeout(timer)
    timer = setTimeout(hide, 180)
  })
  peek.onpointerenter = () => clearTimeout(timer)
  peek.onpointerleave = event => { if (event.pointerType !== "touch") hide() }
  document.addEventListener("focusin", event => {
    const mark = target(event)
    if (mark?.matches(":focus-visible")) show(mark)
  })
  document.addEventListener("focusout", event => { if (target(event)) hide() })
  document.addEventListener("click", event => {
    const mark = target(event)
    if (mark && mark !== active) show(mark)
    else if (!peek.contains(event.target)) hide()
  })
  document.addEventListener("keydown", event => {
    const mark = target(event)
    if (event.key === "Escape" && active) {
      event.preventDefault()
      hide()
    } else if (mark && mark === active && ["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault()
      peek.scrollBy(0, event.key === "ArrowDown" ? 48 : -48)
    } else if (mark && ["Enter", " "].includes(event.key)) {
      event.preventDefault()
      show(mark)
    }
  })
  document.addEventListener("scroll", event => {
    if (active && !peek.contains(event.target)) hide()
  }, true)
  window.addEventListener("resize", hide)
  window.addEventListener("hashchange", hide)
  document.addEventListener("close", hide, true)
}
