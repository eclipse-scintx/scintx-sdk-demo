// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import {escape as e} from "./icons.mjs"

// Each example has a known set of receivers. For instance, gateway.evaluate()
// is a local wrapper, but client.assessments().evaluate() calls the SDK.
const types = new Set([
  "ScintxClient", "Config", "ArtifactInput", "PurlArtifact", "DigestArtifact", "ContentArtifact",
  "Assessment", "Submission", "PolicyReport", "PolicyVerdict", "TriggeredRule", "WaitOptions",
  "PollTimeoutException", "HttpStatusException", "AmbiguousSubmissionException",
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
  timeout: {GatewayException: ["submissionId", "submission"], Submission: ["statusText"]},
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
  shutdown: {ScintxClient: ["close"]},
  walkthrough: {
    ...assessment, ScintxClient: ["assessments", "submissions"], Assessments: ["evaluate", "run"], Submissions: ["get", "create"],
    SubmissionHandle: ["acceptedSnapshot", "fetch", "fetchPolicyReport", "fetchAggregateReport", "waitForCompletion"],
    Submission: ["id", "isTerminal"],
  },
}

export function sdkSymbol(example, token, before, mode = example) {
  if (!example) return
  if (token.startsWith("org.eclipse.scintx.sdk.")) return token.split(".").pop()
  if (token === "ScintxClient" && before.endsWith("new ")) return "ScintxClient.ScintxClient"
  if (types.has(token) || token === "Severity.HIGH" || token === "PolicyVerdict.SATISFIED") return token
  if (example === "decision" && ["SATISFIED", "VIOLATED"].includes(token)) return "PolicyVerdict." + token
  if (example === "upload" && token === "of" && before.endsWith("ContentArtifact.")) return "ContentArtifact.of"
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
    if (before.endsWith("report.") || before.endsWith("policy.")) return "PolicyReport.wire"
  }
  if (!before.endsWith(".")) return
  if (mode === "background" && token === "get" && before.endsWith("future.")) return
  if (mode === "background" && token === "evaluate") return "Assessments.evaluate(ArtifactInput,WaitOptions)"
  if (mode === "evaluate_sync" && token === "evaluate") return "Assessments.evaluate(ArtifactInput)"
  if (mode === "handle_wait" && token === "waitForCompletion") return "SubmissionHandle.waitForCompletion(WaitOptions,Consumer<Submission>)"
  if (mode === "poll_once" && token === "fetch") return "SubmissionHandle.fetch(Consumer<Submission>)"
  for (const [owner, names] of Object.entries(members[example] || {})) {
    if (names.includes(token)) return owner + "." + token
  }
}

const sources = new Map()

export function sdkMark(key, token) {
  const link = sources.has(key) ? ` data-sdk="${e(key)}" role="button" tabindex="0"` : ""
  return `<mark class="sdk"${link}>${e(token)}</mark>`
}

export function sdkKey() {
  return `<span class="sdk-key">${sources.size ? "Hover or tap" : "Highlights show"} <mark class="sdk">SDK code</mark></span>`
}

// Only contiguous source goes into a code block. Keep omission markers in
// the dividers so copying Java never picks up a synthetic line of code.
export function preview(key, entry, render) {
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
    const title = index === 0 ? `<strong>${e(key.split("(")[0])}</strong>` : gap ? omitted : ""
    return `<div class="between">${title}<span class="location">${e(file)} · line ${e(line)}</span></div><pre>${render(code)}</pre>`
  }).join("")
  return blocks.at(-1).clipped ? body + `<div class="between">${omitted}</div>` : body
}

export async function loadPreviews(render) {
  // A package-only build has no source. Keep the examples usable without previews.
  try {
    const response = await fetch("/sdk-symbols.json")
    if (!response.ok) return
    for (const [key, source] of Object.entries(await response.json())) sources.set(key, source)
  } catch { return }
  if (!sources.size) return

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
    mark.setAttribute("aria-describedby", peek.id)
    peek.innerHTML = preview(key, sources.get(key), render)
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
