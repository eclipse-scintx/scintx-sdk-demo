// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import {icon, escape as e} from "./icons.mjs"
import {changeFlow, inspector, loadSources} from "./source.mjs"
import * as view from "./views.mjs"

const $ = selector => document.querySelector(selector)
const main = $("main")
const dialog = $("dialog")
const emptyHash = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
const slow = {purl: "pkg:npm/osv-http500-oss-http500@1.0.0"}
let policy, manifest, examples = [], selected, job, revision = 0, toastTimer
let submitting = false, assessment, operation

async function request(path, body) {
  const options = !body ? {} : body instanceof FormData ? {method: "POST", body} : {
    method: "POST", body: JSON.stringify(body), headers: {"Content-Type": "application/json"},
  }
  const response = await fetch(path, options)
  const data = await response.json()
  if (!response.ok) throw new Error(data.reason || data.error || `Request failed (${response.status})`)
  return data
}

function toast(message) {
  clearTimeout(toastTimer)
  const notice = $("#toast")
  const container = dialog.open ? dialog : document.body
  container.append(notice)
  notice.textContent = message
  toastTimer = setTimeout(() => notice.textContent = "", 3300)
}

function modal(title, content) {
  $("#modal-title").textContent = title
  $("#modal-body").innerHTML = content
  if (!dialog.open) dialog.showModal()
  else $("#modal-body").querySelector("select, button")?.focus({preventScroll: true})
  dialog.scrollTop = 0
}

function showPolicy(rule) {
  modal("Policy YAML", view.policyYaml(policy, job, rule))
  const yaml = dialog.querySelector(".yaml")
  const lines = [...yaml.querySelectorAll("[data-focus], [data-mark=matched]")]
  if (!lines.length) return
  // Center the first highlighted rule as a unit. Keep its name visible
  // when the full rule is taller than the viewport.
  const first = lines[0]
  const last = lines.findLast(line => line.dataset.lineRule === first.dataset.lineRule)
  const top = first.getBoundingClientRect().top
  const height = last.getBoundingClientRect().bottom - top
  yaml.scrollTop = top - yaml.getBoundingClientRect().top - Math.max(0, (yaml.clientHeight - height) / 2)
}

function theme() {
  const dark = document.documentElement.dataset.theme === "dark"
  $("#theme").innerHTML = icon(dark ? "sun" : "moon", 19)
  $("#theme").setAttribute("aria-pressed", String(dark))
}

async function gateway(show) {
  const status = await request("/api/gateway").catch(() => ({}))
  const ready = status.ready?.status === "ready"
  $("#gateway").innerHTML = `<i class="dot ${ready ? "online" : ""}"></i>Gateway ${ready ? "ready" : "unavailable"}`
  if (show) {
    modal("SCINTX gateway", `<div id="connection"><p>The Java client checks gateway health and readiness.</p>
      <dl>${["health", "ready"].map(key => `<div class="between"><dt><code>client.${key}()</code></dt>
        <dd>${e(status[key]?.status || "unreachable")}</dd></div>`).join("")}</dl>
      <p>${ready ? "The gateway accepts submissions." : "Check that the gateway is running and reachable."}</p>
      <div class="actions"><button class="btn" data-source="client">See client setup</button>
      <button class="btn" data-source="status">See health checks</button>
      <button class="btn primary" id="recheck">Check again</button></div></div>`)
  }
}

async function catalog() {
  const [index, registry] = await Promise.all([request("/api/examples"), request("/api/scans")])
  const byId = new Map(registry.scans.map(row => [row.jobId, row]))
  examples = index.examples.map(row => ({...row, ...byId.get(row.jobId)}))
}

function source(name) {
  const canTryTimeout = manifest.referenceMode !== "official" && ["evaluate", "quick_check", "timeout", "resume"].includes(name)
  const content = inspector(job, name) + (canTryTimeout
    ? `<div class="experiment"><span>Wait just one second for a slow sample.</span>
        <button id="deadline" class="btn">Try a timeout</button></div>` : "")
  modal("Java SDK", content)
  if ($(".snippet-menu").dataset.owner === "registry") $("#modal-title").textContent = "Registry code"
}

function toggle(button) {
  const expand = button.getAttribute("aria-expanded") === "false"
  for (const item of main.querySelectorAll("[data-tab]")) {
    const panel = document.getElementById(item.getAttribute("aria-controls"))
    const active = item === button && expand
    item.setAttribute("aria-expanded", String(active))
    panel.hidden = !active
    panel.innerHTML = active ? view.panel(job, item.dataset.tab, policy) : ""
  }
  if (expand) button.scrollIntoView({block: "nearest"})
}

function start() {
  main.className = "shell landing"
  main.replaceChildren($("#start").content.cloneNode(true))
  $("#sample").innerHTML = `<span class="package-name">${view.packageName(selected)}</span>${icon("down", 17)}`
  $("#quick").innerHTML = `Run check ${icon("right", 17)}`
  $("#new").innerHTML = `${icon("plus", 16)} Custom input`
  $("#sdk").insertAdjacentHTML("afterbegin", icon("code", 17))
}

function display(data) {
  job = data
  main.className = "shell reading"
  main.dataset.job = job.id || ""
  main.dataset.submission = job.submissionId || ""
  const file = job.filename && job.contentSha256
  main.innerHTML = `<div class="release">
      <div class="identity">
        <h1 class="package-name">${view.packageName(job)}</h1>
        <div class="inline">
          <span id="artifact">${e(file ? "sha256:" + job.contentSha256 : view.identifier(job))}</span>
          <button data-copy="#artifact" class="square" title="Copy artifact ID" aria-label="Copy artifact ID">${icon("copy", 14)}</button>
        </div>
      </div>
      <div class="inline">
        ${job.decision ? "" : `<button class="quiet" id="sdk" aria-haspopup="dialog">${icon("code", 17)} See Java SDK code</button>`}
        <a href="#workbench" id="again" class="btn">${icon("back", 18)}<span>Check another</span></a>
      </div>
    </div>
    <div class="results"></div>`
  const results = $(".results")
  if (job.decision) {
    results.innerHTML = view.outcome(job)
  } else if (job.completed === false) {
    results.innerHTML = `<div class="timeout">
      <h2>The check is still running</h2>
      <p>The SDK raised <code>PollTimeoutException</code> when the wait ended. Resume with the same ID to avoid a second submission.</p>
      <code class="submission-id">${e(job.submissionId)}</code>
      <div class="actions"><button class="btn primary" id="resume">Resume by ID ${icon("right")}</button>
        <button class="quiet" data-source="timeout">${icon("code")} See timeout handling</button></div></div>`
  } else {
    const waiting = pending(job)
    results.innerHTML = `<div role="status">
      <h2>${waiting ? "Waiting for the gateway…" : "Publication stopped"}</h2>
      <p>${e(job.reason || "The registry is checking progress using the saved ID.")}</p>
      <code>${e(job.submissionId)}</code><p>Private · No registry decision yet</p>
      ${job.snapshot ? view.jsonViewer(job.snapshot) : ""}</div>`
  }
}

function pending(data) {
  return ["pending", "awaiting_submission"].includes(data.status)
}

function markPage(page) {
  job = null
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === "#" + page) link.setAttribute("aria-current", "page")
    else link.removeAttribute("aria-current")
  }
  main.className = "shell"
  main.removeAttribute("data-job")
  main.removeAttribute("data-submission")
}

async function route(poll = false) {
  if (!poll) dialog.close()
  const version = poll ? revision : ++revision
  if (location.hash === "#packages") history.replaceState(null, "", "#submissions/published")
  const [page, focus] = location.hash.slice(1).split("/")
  const current = () => version === revision
  if (!poll) window.scrollTo(0, 0)
  try {
    if (!poll) markPage(["submissions", "policy"].includes(page) ? page : "workbench")
    if (page === "policy") {
      main.innerHTML = view.policyPage(policy, examples, focus)
      main.querySelector(".rule[data-focus]")?.scrollIntoView({block: "nearest"})
      return
    }
    if (page === "submissions") {
      const {scans} = await request("/api/scans")
      let rows = scans
      if (focus === "published") {
        const {packages} = await request("/packages")
        const published = new Set(packages.map(row => row.jobId))
        rows = scans.filter(row => published.has(row.jobId))
      } else if (focus === "denied" || focus === "review") {
        const action = focus === "denied" ? "deny" : "review"
        rows = scans.filter(row => row.action === action)
      }
      if (current()) main.innerHTML = view.submissions(rows, focus)
      return
    }
    if (page === "check" && assessment) return display(assessment)
    if (!page || page === "workbench" || page === "check") return start()
    const data = await request("/jobs/" + encodeURIComponent(page))
    if (!current()) return
    const busy = dialog.open || (poll && submitting)
    if ((!poll || !pending(data)) && !busy) display(data)
    if (pending(data) || busy) {
      setTimeout(() => { if (current()) route(true) }, 600)
    }
  } catch (error) {
    if (!current()) return
    main.innerHTML = `<div class="card pad"><h2>Unable to load this view</h2>
      <p>${e(error.message)}</p><a href="#workbench">Return to demo</a></div>`
  }
}

function navigate(id) {
  if (location.hash === "#" + id) route()
  else location.hash = id
}

function newSubmission() {
  modal("New submission", $("#submit-form").innerHTML)
  const official = manifest.referenceMode === "official"
  const purls = manifest.samples.filter(row => row.purl)
  $("#purl").value = job?.purl || selected?.purl || purls[0]?.purl || ""
  $("#purl-help").textContent = official ? "Choose one of the recorded package URLs." :
    "Only recorded package URLs have meaningful results."
  const select = document.createElement("select")
  select.setAttribute("aria-label", "Use a recorded package URL")
  select.add(new Option("Choose a recorded URL…", ""))
  purls.forEach(row => select.add(new Option(row.purl, row.purl)))
  select.onchange = () => { if (select.value) $("#purl").value = select.value }
  $("#purl").after(select)
  $("#digest").value = emptyHash
  const form = $("dialog form")
  form.onchange = () => {
    for (const node of form.querySelectorAll("[data-mode]")) {
      node.hidden = node.dataset.mode !== form.elements.mode.value
      node.querySelector("input").disabled = node.hidden
    }
    $("#input-error").textContent = ""
    $("#check-input").hidden = form.elements.mode.value === "file"
  }
  form.onsubmit = event => { event.preventDefault(); submitForm(false) }
}

function submitForm(quick) {
  const form = $("dialog form")
  if (!form.reportValidity()) return
  let artifact
  const mode = form.elements.mode.value
  if (mode === "file") {
    const file = $("#file").files[0]
    if (file.size > 64 * 1024 ** 2) {
      $("#input-error").textContent = "Choose a file up to 64 MiB."
      return
    }
    artifact = new FormData()
    artifact.append("content", file)
  } else if (mode === "digest") {
    const match = $("#digest").value.trim().match(/^(?:sha(256|384|512):)?([a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128})$/i)
    if (!match || (match[1] && match[2].length !== Number(match[1])/4)) {
      $("#input-error").textContent = "Enter a SHA-256, SHA-384 or SHA-512 digest."
      return
    }
    artifact = {digest: {algorithm: "sha" + (4 * match[2].length), value: match[2].toLowerCase()}}
  } else {
    artifact = {purl: $("#purl").value.trim()}
  }
  run(quick, artifact)
}

async function run(quick, artifact, options = {}) {
  if (submitting) return
  submitting = true
  $("#request-error")?.remove()
  const version = revision
  const busy = document.createElement("div")
  busy.className = "notice"
  busy.role = "status"
  busy.textContent = quick ? "Waiting for the gateway assessment…" : "Submitting to the registry…"
  const origin = dialog.open ? $("#modal-body") : main
  const form = origin.querySelector("form")
  if (form) form.prepend(busy)
  else (origin.querySelector(".start, .results") || origin).append(busy)
  const buttons = document.querySelectorAll("#new, #sample, #quick, #submit, #publish, #resume, #deadline, #check-input, #sdk")
  buttons.forEach(btn => { btn.disabled = true })
  try {
    if (quick) {
      const result = await request("/api/check", options.submissionId ? options : {...artifact, ...options})
      if (revision !== version || (origin !== main && !dialog.open)) return
      assessment = {...result, ...artifact}
      operation = result.completed ? (options.submissionId ? "resume" : "evaluate") : "timeout"
      dialog.close()
      navigate("check")
    } else {
      const receipt = await request("/jobs", artifact)
      if (version === revision) navigate(receipt.id)
      else toast("Submission saved. See Submissions for its status.")
    }
  } catch (error) {
    if (version !== revision) return
    if (form && dialog.open) $("#input-error").textContent = error.message
    else {
      busy.id = "request-error"
      busy.setAttribute("role", "alert")
      busy.textContent = error.message
      return
    }
  } finally {
    if (busy.role !== "alert") busy.remove()
    submitting = false
    buttons.forEach(btn => { btn.disabled = false })
  }
}

async function compare(index) {
  const [, a, b] = view.pairs[index]
  const version = revision
  try {
    const jobs = await Promise.all([a, b].map(key => request("/jobs/" + examples.find(row => row.key === key).jobId)))
    if (version === revision) modal("Compare samples", view.comparison(jobs, index))
  } catch (error) { toast(error.message) }
}

document.addEventListener("click", async event => {
  const button = event.target.closest("button")
  if (!button) return
  const d = button.dataset
  const root = button.closest(".json-viewer") || button.closest("dialog") || main
  if (d.job) {
    const choice = examples.find(row => row.jobId === d.job)
    const picking = !!button.closest(".samples") && choice && !choice.filename
    dialog.close()
    if (picking) {
      selected = choice
      start()
      $("#quick").focus({preventScroll: true})
    } else navigate(d.job)
  }
  else if (d.copy) {
    try {
      await navigator.clipboard.writeText(root.querySelector(d.copy).textContent)
      toast("Copied to clipboard")
    } catch { toast("Clipboard unavailable. Select the text to copy it.") }
  } else if (d.tab) toggle(button)
  else if (d.source) source(d.source)
  else if (button.hasAttribute("data-yaml") || d.yamlRule) showPolicy(d.yamlRule || d.yaml)
  else if (d.step) {
    const select = $("#snippet")
    const index = (select.selectedIndex + Number(d.step) + select.length) % select.length
    source(select.options[index].value)
    $(`[data-step="${d.step}"]`).focus({preventScroll: true})
  } else if (d.report) {
    const report = job.snapshot.reports?.find(item => item.provider === d.report)
    const run = job.snapshot.aggregateReport?.providerRuns?.find(item => item.provider === d.report)
    modal(report ? "Provider report" : "Provider run", view.jsonViewer(report || run || job.snapshot))
  } else if (button.matches(".json-toggle, [data-tree]")) {
    const all = button.hasAttribute("data-tree")
    const open = all ? button.textContent === "Expand all" : button.nextElementSibling.hidden
    const toggles = root.querySelectorAll(".json-toggle")
    for (const branch of toggles) {
      if (!all && branch !== button) continue
      branch.setAttribute("aria-expanded", String(open))
      branch.nextElementSibling.hidden = !open
    }
    root.querySelector("[data-tree]").textContent =
      [...toggles].some(branch => branch.nextElementSibling.hidden) ? "Expand all" : "Collapse all"
  } else switch (button.id) {
    case "theme":
      document.documentElement.dataset.theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark"
      try { localStorage.setItem("oj-theme", document.documentElement.dataset.theme) } catch {}
      theme()
      break
    case "close": dialog.close(); break
    case "gateway": case "recheck": gateway(true); break
    case "compare": compare(0); break
    case "new": newSubmission(); break
    case "sample": modal("Choose a sample", view.samples(examples, selected.jobId)); break
    case "sdk":
      source(!job ? "evaluate" : job.id ? (pending(job) ? "registry_poll" : "submit") : operation)
      break
    case "deadline": run(true, slow, {deadlineMs: 1000}); break
    case "resume": run(true, job.purl ? {purl: job.purl} : {digest: job.digest}, {submissionId: job.submissionId, deadlineMs: 30000}); break
    case "check-input": submitForm(true); break
    case "quick": run(true, selected.purl ? {purl: selected.purl} : {digest: selected.digest}); break
    case "submit": run(false, job.purl ? {purl: job.purl} : {digest: job.digest}); break
    case "reset-submissions":
      if (!confirm("Remove all manual submissions from OpenJavaesque? Sample submissions and gateway records will remain.")) break
      try {
        const result = await request("/api/reset-submissions", {confirm: true})
        toast(`Removed ${result.removed} manual submissions.`)
        route()
      } catch (error) { toast(error.message) }
  }
})

document.addEventListener("change", event => {
  if (event.target.id === "sdk-flow") changeFlow(event.target)
  if (event.target.id === "pair") compare(Number(event.target.value))
  if (event.target.id === "snippet") {
    source(event.target.value)
    $("#snippet").focus({preventScroll: true})
  }
  if (event.target.id === "payload") {
    const key = event.target.value
    $("#payload-body").innerHTML = view.jsonViewer(key === "full" ? job : job[key])
  }
})

$("#close").innerHTML = icon("close", 20)
dialog.addEventListener("close", () => {
  if (!dialog.open) $("#modal-body").replaceChildren()
})
theme()
gateway(false)
try {
  ;[policy, manifest] = await Promise.all([
    request("/api/policy").catch(() => null),
    request("/samples/outcomes.json"),
    catalog(),
    loadSources().catch(() => {}),
  ])
  if (!examples.length) {
    const scenarios = {allow: "No findings", review: "High severity", deny: "Critical vulnerability", defer: "Partial coverage"}
    examples = manifest.samples.filter(row => row.purl || row.digest).map((row, index) =>
      ({...row, jobId: "recorded-" + index, label: row.label || scenarios[row.action]}))
  }
  selected = examples.find(row => ["folio-preview", "m2-review"].includes(row.key)) || examples[0]
  window.addEventListener("hashchange", () => route())
  route()
} catch (error) {
  main.innerHTML = `<div class="card pad"><h2>Registry unavailable</h2>
    <p>${e(error.message)}. Reload once the sample catalog is ready.</p></div>`
}
