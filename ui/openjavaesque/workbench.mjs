// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import {icon, escape as e} from "./icons.mjs"
import {changeFlow, inspector, loadSources, strategyPicker} from "./source.mjs"
import * as view from "./views.mjs"

const $ = selector => document.querySelector(selector)
const main = $("main")
const dialog = $("dialog")
const emptyHash = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
const slow = {purl: "pkg:npm/osv-http500-oss-http500@1.0.0"}
let policy, manifest, examples = [], selected, job, revision = 0, toastTimer
let submitting = false, assessment, operation, replayTarget
let strategy = "evaluate_sync"

const lookups = {
  live: {
    footer: "Live lookups · results can change",
    note: "The gateway sends each package name and version to OSV. It also queries OSS Index if the gateway has a token.",
  },
  replay: {
    footer: "Local replay · recorded and synthetic provider responses",
    note: "Providers answer from recorded and synthetic responses. No live advisory lookup takes place.",
  },
}
const live = () => manifest?.referenceMode === "live"
const lookup = () => lookups[live() ? "live" : "replay"]

async function request(path, body) {
  const options = !body ? {} : body instanceof FormData ? {method: "POST", body} : {
    method: "POST", body: JSON.stringify(body), headers: {"Content-Type": "application/json"},
  }
  const response = await fetch(path, options)
  const data = await response.json()
  if (!response.ok) {
    const guidance = {
      rejected: "Check the artifact or submission ID before trying again.",
      ambiguous: "The gateway may have accepted it. A second submission could duplicate the scan.",
      unavailable: "The gateway was unable to complete this request. Check its availability.",
    }[data.kind]
    throw new Error([data.reason || data.error || `Request failed (${response.status})`, guidance].filter(Boolean).join(" "))
  }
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
      <p>The Java SDK contacts a real gateway. ${manifest ? lookup().note : ""}</p>
      <div class="actions"><button class="btn" data-source="client">See client setup</button>
      <button class="btn" data-source="status">See health checks</button>
      <button class="btn primary" id="recheck">Check again</button></div></div>`)
  }
}

async function catalog() {
  const [index, registry] = await Promise.all([request("/api/examples"), request("/api/scans")])
  const byId = new Map(registry.scans.map(row => [row.jobId, row]))
  examples = index.examples.map(row => ({...row, ...byId.get(row.jobId), label: row.label}))
}

function source(name) {
  const canTryTimeout = !manifest.referenceMode &&
    ["minimal", "evaluate", "quick_check", "timeout_catches", "timeout", "resume"].includes(name)
  const content = inspector(job, name, selected) + (canTryTimeout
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

function selectStrategy() {
  strategy = $("#strategy").value
  const action = {submit: "Submit for publication", resume: "Resume by ID", poll_once: "Check status"}
  $("#quick").innerHTML = `${action[strategy] || "Run check"} ${icon("right", 17)}`
  $("#strategy-note").textContent = {
    evaluate_sync: "One call waits for the scan and returns the verdict.",
    evaluate: "A callback records when the assessment finishes.",
    background: "A Java worker thread runs the check in the background.",
    run_scan: "Wait for the scan, then fetch the policy report separately.",
    handle_wait: "The SDK checks the status until the scan finishes.",
    submit: "The registry saves the request and checks for results.",
    resume: "Continue waiting on the saved ID without resubmitting.",
    poll_once: "Read the saved submission’s status once.",
  }[strategy]
}

function start() {
  main.className = "shell landing"
  main.replaceChildren($("#start").content.cloneNode(true))
  $("#sample").innerHTML = `<span class="package-name">${view.packageName(selected)}</span>${icon("down", 17)}`
  $("#strategy-picker").insertAdjacentHTML("afterbegin", strategyPicker("strategy", strategy, !!selected.submissionId))
  selectStrategy()
  $("#new").innerHTML = `${icon("plus", 16)} Custom input`
  $("#sdk").insertAdjacentHTML("afterbegin", icon("code", 17))
}

function replayCheck(results, data) {
  const steps = view.playback(data)
  const motion = matchMedia("(prefers-reduced-motion: reduce)")
  if (!steps || !results.animate || motion.matches) return

  const cards = [...results.querySelectorAll(".step")]
  const picker = results.querySelector("#sdk-flow")
  const tools = results.querySelector(".tools")
  const controls = document.createElement("div")
  controls.className = "inline replay-controls"
  controls.innerHTML = `<button class="square"></button>
    <button class="square" aria-label="Next step" title="Next step">${icon("step")}</button>
    <button class="quiet">Skip replay</button>`
  const [pause, next, skip] = controls.children
  $("#again").before(controls)
  const progress = document.createElement("span")
  progress.className = "playback"
  progress.role = "status"
  progress.title = "Illustrative timing. See Activity for actual event times."
  let sweep, active, paused = false

  function setPaused(value) {
    paused = value
    pause.innerHTML = icon(paused ? "play" : "pause")
    pause.title = paused ? "Resume replay" : "Pause replay"
    pause.setAttribute("aria-label", pause.title)
    if (paused) sweep.pause()
    else sweep.play()
  }

  function finish() {
    if (sweep) {
      sweep.onfinish = null
      sweep.cancel()
    }
    picker.removeEventListener("change", finish)
    motion.removeEventListener("change", finish)
    window.removeEventListener("hashchange", finish)
    controls.remove()
    active?.removeAttribute("data-running")
    progress.remove()
    for (const card of cards) delete card.dataset.replay
    tools.hidden = false
  }

  function show(index, line = 0) {
    const card = cards[index]
    if (!card || !results.isConnected) return finish()
    const {duration, message, statements} = steps[index]
    const count = statements?.length ?? 1
    active?.removeAttribute("data-running")
    active = card.querySelector(`[data-execution="${line + 1}"]`)
    active?.setAttribute("data-running", "")
    const track = document.createElement("span")
    progress.replaceChildren(statements?.[line] ?? message, track)
    if (line === 0) {
      card.querySelector(".sdk-links, .stage .explain").append(progress)
      card.dataset.replay = "loading"
      card.animate([{opacity: 0, transform: "translateY(6px)"}, {opacity: 1, transform: "none"}],
        {duration: 260, easing: "ease-out"})
    }
    sweep = track.animate({transform: [`scaleX(${line / count})`, `scaleX(${(line + 1) / count})`]}, {
      duration: duration / count, fill: "both",
    })
    if (paused) sweep.pause()
    sweep.onfinish = () => {
      if (line + 1 < count) return show(index, line + 1)
      delete card.dataset.replay
      show(index + 1)
    }
  }

  for (const card of cards) card.dataset.replay = "waiting"
  tools.hidden = true
  pause.onclick = () => setPaused(!paused)
  next.onclick = () => {
    setPaused(true)
    sweep.finish()
  }
  skip.onclick = finish
  picker.addEventListener("change", finish)
  motion.addEventListener("change", finish)
  window.addEventListener("hashchange", finish)
  show(0)
  setPaused(false)
}

function bindSeverityHelp(button) {
  const note = button.nextElementSibling
  const hide = () => { note.hidden = true }
  const show = () => {
    note.hidden = false
    note.classList.toggle("below", button.getBoundingClientRect().top < note.offsetHeight + 12)
  }
  button.onpointerenter = event => { if (event.pointerType !== "touch") show() }
  button.parentElement.onpointerleave = event => {
    if (event.pointerType !== "touch" && !button.matches(":focus-visible")) hide()
  }
  button.onfocus = show
  button.onclick = () => {
    button.focus({preventScroll: true})
    show()
  }
  button.onblur = hide
}

document.addEventListener("keydown", event => {
  if (event.key === "Escape") $("#severity-note")?.setAttribute("hidden", "")
})

function display(data, replay = false) {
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
    const info = results.querySelector(".severity-info")
    if (info) bindSeverityHelp(info)
    if (replay) replayCheck(results, job)
  } else if (job.pending) {
    results.innerHTML = `<div class="timeout">
      <h2>Scan in progress</h2><p>The SDK read this submission once. Its status is <code>${e(job.gatewayStatus)}</code>.</p>
      <code class="submission-id">${e(job.submissionId)}</code>
      <div class="actions"><button class="btn primary" id="poll-once">Check again</button>
        <button class="btn" id="resume">Resume by ID</button></div></div>`
  } else if (job.completed === false) {
    results.innerHTML = `<div class="timeout">
      <h2>${job.timeout === "request" ? "A gateway request timed out" : "The wait timed out"}</h2>
      <p>The SDK raised <code>${job.timeout === "request" ? "RequestTimeoutException" : "PollTimeoutException"}</code>.
        The gateway may have finished. Read the latest status or resume waiting with the same ID.</p>
      <code class="submission-id">${e(job.submissionId)}</code>
      <div class="actions"><button class="btn primary" id="resume">Resume by ID ${icon("right")}</button>
        <button class="btn" id="poll-once">Check status once</button>
        <button class="quiet" data-source="timeout_catches">${icon("code")} See timeout handling</button></div></div>`
  } else {
    const waiting = pending(job)
    results.innerHTML = `<div role="status">
      <h2>${waiting ? "Waiting for the gateway…" : "Publication stopped"}</h2>
      <p>${e(job.reason || "The registry is checking progress using the saved ID.")}</p>
      ${job.status === "ambiguous" ? `<p>The gateway may have received the artifact. A retry could create a second submission.</p>
        <button class="text-link" data-source="receipt">See receipt handling</button>` : ""}
      <code>${e(job.submissionId)}</code><p>Private · No registry decision yet</p>
      ${job.snapshot ? view.jsonViewer(job.snapshot) : ""}</div>`
  }
  if (!job.decision && job.activity?.length) {
    results.insertAdjacentHTML("beforeend", `<div class="expanded">${view.panel(job, "activity", policy)}</div>`)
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

async function route(poll = false, replay = false) {
  if (!poll) dialog.close()
  const version = poll ? revision : ++revision
  if (location.hash === "#packages") history.replaceState(null, "", "#submissions/published")
  const [page, focus] = location.hash.slice(1).split("/")
  const current = () => version === revision
  if (!poll) {
    replay = page === replayTarget
    replayTarget = undefined
    window.scrollTo(0, 0)
  }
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
    if (page === "check" && assessment) return display(assessment, replay)
    if (!page || page === "workbench" || page === "check") return start()
    const data = await request("/jobs/" + encodeURIComponent(page))
    if (!current()) return
    const busy = dialog.open || (poll && submitting)
    if ((!poll || !pending(data)) && !busy) display(data, replay)
    if (pending(data) || busy) {
      setTimeout(() => { if (current()) route(true, replay) }, 600)
    }
  } catch (error) {
    if (!current()) return
    main.innerHTML = `<div class="card pad"><h2>Unable to load this view</h2>
      <p>${e(error.message)}</p><a href="#workbench">Return to demo</a></div>`
  }
}

function navigate(id, replay = false) {
  replayTarget = replay ? id : undefined
  if (location.hash === "#" + id) route()
  else location.hash = id
}

function newSubmission() {
  modal("New submission", $("#submit-form").innerHTML)
  const official = manifest.referenceMode === "official"
  const purls = manifest.samples.filter(row => row.purl).map(row => row.purl)
  const field = $("#purl")
  field.value = job?.purl || selected?.purl || purls[0] || ""
  $("#purl-help").textContent = live() ? "Use a public package with an exact version. The gateway sends it to the live providers." : official ? "Choose one of the recorded package URLs." :
    "Use a versioned URL from the local replay. Other versions may have no recording."
  const select = document.createElement("select")
  const choice = live() ? "sample" : "recorded"
  select.setAttribute("aria-label", `Use a ${choice} package URL`)
  select.add(new Option(`Choose a ${choice} URL…`, ""))
  const group = (label, urls) => {
    const choices = document.createElement("optgroup")
    choices.label = label
    for (const url of urls) choices.append(new Option(url, url))
    select.append(choices)
  }
  if (live()) group("Sample packages", purls)
  else if (official) group("Recorded packages", purls)
  else {
    group("Recorded advisories", view.recordedPurls)
    group("Synthetic examples", purls)
  }
  select.onchange = () => { if (select.value) field.value = select.value }
  field.oninput = () => { select.value = "" }
  field.after(select)
  $("#digest").value = emptyHash
  const form = $("dialog form")
  $("#input-error").insertAdjacentHTML("beforebegin", strategyPicker("input-strategy", strategy))
  form.onchange = () => {
    for (const node of form.querySelectorAll("[data-mode]")) {
      node.hidden = node.dataset.mode !== form.elements.mode.value
      node.querySelector("input").disabled = node.hidden
    }
    $("#input-error").textContent = ""
    const upload = form.elements.mode.value === "file"
    $("#check-input").hidden = upload
    $("#input-strategy").closest(".strategy-row").hidden = upload
  }
  // Implicit submission (Enter) must never publish a package.
  form.onsubmit = event => { event.preventDefault(); submitForm(true) }
}

function submitForm(quick) {
  const form = $("dialog form")
  if (!form.reportValidity()) return
  let artifact
  const mode = form.elements.mode.value
  if (mode === "file") {
    if (quick) return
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
  run(quick, artifact, {strategy: $("#input-strategy").value})
}

function runStrategy(input, mode) {
  const artifact = input.purl ? {purl: input.purl} : {digest: input.digest}
  const existing = mode === "resume" || mode === "poll_once"
  run(mode !== "submit", artifact, existing
    ? {strategy: mode, submissionId: input.submissionId, deadlineMs: 30000}
    : {strategy: mode})
}

async function run(quick, artifact, options = {}) {
  if (submitting) return
  submitting = true
  $("#request-error")?.remove()
  const version = revision
  const busy = document.createElement("div")
  busy.className = main.querySelector(".start") && !dialog.open ? "sr-only" : "notice"
  busy.role = "status"
  busy.textContent = quick ? "Waiting for the gateway assessment…" : "Submitting to the registry…"
  const origin = dialog.open ? $("#modal-body") : main
  const form = origin.querySelector("form")
  if (form) form.prepend(busy)
  else (origin.querySelector(".start, .results") || origin).append(busy)
  const buttons = document.querySelectorAll("#new, #sample, #strategy, #input-strategy, #quick, #submit, #publish, #resume, #poll-once, #deadline, #check-input, #sdk")
  buttons.forEach(btn => { btn.disabled = true })
  try {
    if (quick) {
      const result = await request("/api/check", options.submissionId ? options : {...artifact, ...options})
      if (revision !== version || (origin !== main && !dialog.open)) return
      assessment = {...result, ...artifact}
      operation = result.completed || result.pending ? result.strategy : "timeout"
      dialog.close()
      navigate("check", true)
    } else {
      const receipt = await request("/jobs", artifact)
      if (version === revision) navigate(receipt.id, true)
      else toast("Submission saved. See Submissions for its status.")
    }
  } catch (error) {
    if (version !== revision) return
    if (form && dialog.open) $("#input-error").textContent = error.message
    else {
      busy.id = "request-error"
      busy.className = "notice"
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
    } else navigate(d.job, button.hasAttribute("data-replay"))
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
    case "about":
      modal("About this demo", $("#limitations").innerHTML)
      $("dialog [data-lookup]").textContent = manifest ? lookup().note : ""
      break
    case "gateway": case "recheck": gateway(true); break
    case "new": newSubmission(); break
    case "sample": modal("Choose a sample", view.samples(examples, selected.jobId)); break
    case "sdk":
      source(!job ? (strategy === "evaluate_sync" ? "minimal" : strategy) :
        job.id ? (pending(job) ? "registry_poll" : "submit") : operation)
      break
    case "deadline": run(true, slow, {deadlineMs: 1000}); break
    case "resume": runStrategy(job, "resume"); break
    case "poll-once": runStrategy(job, "poll_once"); break
    case "publish": submitForm(false); break
    case "quick": runStrategy(selected, strategy); break
    case "submit": runStrategy(job, "submit"); break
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
  if (event.target.id === "strategy") selectStrategy()
  if (event.target.id === "sdk-flow") changeFlow(event.target, job)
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
  $("#provider-mode").textContent = lookup().footer
  view.setLive(live())
  if (!examples.length) {
    const scenarios = {allow: "No findings", review: "High severity", deny: "Critical vulnerability", defer: "Partial coverage"}
    examples = manifest.samples.filter(row => row.purl || row.digest).map((row, index) =>
      ({...row, jobId: "recorded-" + index, label: row.label || scenarios[row.action]}))
  }
  selected = examples.find(row => ["folio-preview", "gson-2.8.5", "m2-review"].includes(row.key)) || examples[0]
  window.addEventListener("hashchange", () => route())
  route()
} catch (error) {
  main.innerHTML = `<div class="card pad"><h2>Registry unavailable</h2>
    <p>${e(error.message)}. Reload once the sample catalog is ready.</p></div>`
}
