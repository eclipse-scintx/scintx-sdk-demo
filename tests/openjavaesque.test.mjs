// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import assert from "node:assert/strict"
import {test} from "node:test"
import {answers, inspector, sdkStep, strategyPicker} from "../ui/openjavaesque/source.mjs"
import {outcome, panel, playback, policyPage, samples, setLive, submissions} from "../ui/openjavaesque/views.mjs"

const purl = "pkg:npm/lodash@4.17.20"
const plain = html => html.replace(/<[^>]*>/g, "")

test("the review filter explains that no approval queue exists", () => {
  assert.match(submissions([], "review"), /no approval queue/)
  assert.doesNotMatch(submissions([], "published"), /no approval queue/)
  assert.match(submissions([], ""), /only previews/)
})

test("the walkthrough and inspector agree on Java types without altering the gateway values", () => {
  for (const [level, expected] of [["high", "Optional[HIGH]"], ["critical", "Optional[CRITICAL]"], [null, "Optional.empty"]]) {
    const summary = Object.freeze({highestSeverity: level, highOrWorse: !!level})
    const scan = answers(summary, "summary")
    assert.ok(scan.includes(`data-answer="highestSeverity">${expected}`))
    assert.match(scan, /<button class="severity-info" aria-label="Explain Optional severity" aria-describedby="severity-note">/)
    assert.match(scan, /<span id="severity-note" role="tooltip" hidden>/)
    assert.equal(scan.match(/class="severity-info"/g).length, 1)
    assert.ok(scan.indexOf('class="severity-info"') < scan.indexOf('data-answer="highestSeverity"'))
    assert.ok(plain(scan).includes(level ? `Here it holds ${level.toUpperCase()}` : "No recognized severity"))
    assert.doesNotMatch(answers(summary, "policy"), /Optional/)
    assert.ok(inspector({summary}, "summary").includes(`data-field="highestSeverity">${expected}`))
    assert.ok(answers(summary, "summary").includes(`data-answer="highOrWorse">${!!level}`))
  }
})

test("the sample picker contains only package choices", () => {
  const keys = ["folio-preview", "inkwell-syntax", "glyph-bridge", "atlas-export-3.1.0", "atlas-export-3.2.0"]
  const menu = samples(keys.map(key => ({key, jobId: key})), keys[0])
  assert.equal(menu.match(/<button /g).length, keys.length)
  assert.equal(menu.match(/aria-pressed="true"/g).length, 1)
  for (const key of keys) assert.ok(menu.includes(`data-job="${key}"`))
})

test("only the policy shortcut asks to replay the saved example", () => {
  const file = {rules: [{id: "needs-review", type: "annotation", when: "true"}]}
  const examples = [{key: "folio-preview", jobId: "saved", purl}]
  assert.match(policyPage(file, examples), /data-job="saved" data-replay>Try /)
  assert.doesNotMatch(samples(examples), /data-replay/)
})

test("activity reflects observed calls and does not invent a submission on resume", () => {
  const trace = plain(panel({submissionId: "existing", strategy: "resume", activity: [
    {type: "resume"}, {type: "http_status", status: 200}, {type: "http_policy", status: 409},
    {type: "timeout"},
  ]}, "activity"))
  assert.match(trace, /GET \/v1\/submissions\/\{id\} 200[\s\S]*policy-report 409[\s\S]*Wait ended/)
  assert.doesNotMatch(trace, /POST|Calculated decision/)
  assert.match(plain(panel({id: "job", activity: [{kind: "registry_poll", count: 3}]}, "activity")), /status × 3/)
})

test("demo playback explains the chosen method and keeps saved reads short", () => {
  const play = strategy => playback({strategy, decision: {action: "review"}})[0]
  assert.match(play("evaluate_sync").statements[2], /verdict/)
  assert.match(play("evaluate").statements[2], /callback/)
  assert.match(play("background").statements[1], /worker/)
  assert.match(play("run_scan").statements[2], /policy/)
  assert.match(play("handle_wait").statements[2], /Poll/)
  assert.match(play("poll_once").statements[1], /once/)
  assert.match(play("resume").statements[1], /Resume/)
  assert.ok(play("poll_once").duration < play("resume").duration)
  assert.ok(play("resume").duration < play("handle_wait").duration)
  const [saved] = playback({id: "saved", decision: {action: "allow"}})
  assert.match(saved.statements[2], /worker/)
  for (const data of [{completed: false}, {pending: true}, {id: "pending"}, {strategy: "other"}]) {
    assert.equal(playback(data), null)
  }
})

test("each step gets its own explanation before the result is shown", () => {
  const job = Object.freeze({strategy: "evaluate_sync", decision: {action: "review"}})
  const steps = playback(job)
  assert.equal(steps.length, 4)
  assert.match(steps[1].message, /provider coverage/)
  assert.match(steps[2].message, /gateway.*policy/)
  assert.match(steps[3].message, /registry.*publish/)
  assert.ok(steps.slice(1).every(step => step.duration >= 1000))
  assert.match(playback({...job, id: "saved"})[3].message, /publication rules/)
  assert.doesNotMatch(playback({...job, gatewayEvidenceStatus: "unavailable"})[1].message, /counting findings/)
})

test("SDK examples cover input factories, defaults and local report access", () => {
  const inputs = plain(inspector(null, "inputs", {purl}))
  for (const call of ["ContentArtifact.fromFile", "DigestArtifact.fromHex", "WaitOptions.defaults"]) {
    assert.ok(inputs.includes(call))
  }
  const helpers = plain(inspector(null, "helpers", {purl}))
  for (const method of ["reportsFor", "hasEvaluatedCheck", "hasAnnotation", "hasViolation", "aggregateReport", "policyReport"]) {
    assert.ok(helpers.includes(method + "("))
  }
})

test("the starter example uses the selected artifact and direct verdict accessor", () => {
  const example = plain(inspector(null, "minimal", {purl}))
  assert.ok(example.includes(purl))
  assert.match(example, /evaluate\(artifact\)[\s\S]+result\.verdict\(\)/)
  assert.doesNotMatch(inspector(null, "minimal", {purl: "<script>"}), /<script>/)
})

test("the worker only reads the saved ID and never re-submits", () => {
  const [once, worker] = sdkStep({id: "saved", purl}).split('class="worker"')
  assert.match(plain(once), /create\(artifact\)[\s\S]*handle.id\(\)[\s\S]*acceptedSnapshot\(\)/)
  assert.match(plain(worker), /get\(id\)[\s\S]*fetch\(\)[\s\S]*isTerminal\(\)[\s\S]*fetchPolicyReport\(\)/)
  assert.doesNotMatch(plain(worker), /create\(/)
})

test("launch choices distinguish new checks, saved publication and ID-bound reads", () => {
  const custom = strategyPicker("input-strategy", "evaluate_sync")
  assert.match(custom, /<label for="input-strategy">Run check with<\/label>/)
  assert.doesNotMatch(custom, /value="(resume|submit|poll_once)"/)
  assert.doesNotMatch(strategyPicker("strategy", "evaluate_sync"), /value="resume"/)
  const start = strategyPicker("strategy", "evaluate_sync", true)
  assert.match(plain(start), /Submission method/)
  assert.match(start, /<label for="strategy">\s*<svg aria-hidden="true"/)
  assert.match(start, /<select id="strategy" aria-describedby="strategy-note">/)
  for (const strategy of ["evaluate_sync", "evaluate", "run_scan", "background", "handle_wait", "resume", "poll_once", "submit"]) {
    assert.ok(start.includes(`value="${strategy}"`))
    const result = sdkStep({purl, strategy, id: strategy === "submit" ? "job" : null})
    assert.match(result, /<label for="sdk-flow">Submission method<\/label>/)
    assert.ok(result.includes(`value="${strategy}" selected`))
    assert.equal(result.match(/used here/g).length, 1)
  }
})

test("live results explain missing providers and never call an unknown package safe", t => {
  setLive(true)
  t.after(() => setLive(false))
  const check = (row, findings = []) => ({purl, strategy: "evaluate_sync",
    gatewayEvidenceStatus: "complete", gatewayPolicyVerdict: "satisfied",
    decision: {action: "allow", byVerdict: "allow", basis: "verdict"},
    policyReport: {policyVerdict: "satisfied", policy: {id: "package-publication", version: "1.0.0"}},
    snapshot: {}, evidence: [{provider: "osv", capability: "threats", check: "malware", status: "evaluated", findings, ...row}],
    providers: [{slug: "osv", selected: true}, {slug: "ossindex", selected: false, reasons: ["provider_not_registered"]}]})
  const clean = plain(outcome(check()))
  assert.match(clean, /package it doesn’t know/)
  assert.match(clean, /OSS Index\s+Not configured/)
  assert.doesNotMatch(clean, /recorded|synthetic|replay/i)
  assert.match(plain(panel(check(), "providers")), /no token for this provider/)
  assert.match(plain(outcome(check({}, [{id: "GHSA-1", severity: "high"}]))), /live providers/)
  assert.match(plain(outcome(check({status: "errored", error: {message: "HTTP 401"}}))), /rejected the gateway’s credentials/)
})
