// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import assert from "node:assert/strict"
import {readFileSync} from "node:fs"
import {test} from "node:test"
import {preview, sdkMark, sdkSymbol} from "../ui/openjavaesque/sdk-preview.mjs"
import {executionSteps, inspector, sdkStep} from "../ui/openjavaesque/source.mjs"

const entry = {file: "Example.java", line: 3, code: "return read(id);"}

function check(implementation, expectedCode, omissions) {
  const rendered = []
  const html = preview("Example.read", {...entry, implementation}, code => {
    rendered.push(code)
    return code
  })
  assert.deepEqual(rendered, expectedCode)
  assert.deepEqual([...html.matchAll(/<pre>(.*?)<\/pre>/gs)].map(match => match[1]), expectedCode)
  assert.equal(html.match(/…/g)?.length ?? 0, omissions)
  const dividers = [...html.matchAll(/<div class="between">(.*?)<\/div>/gs)]
  assert.equal(dividers.filter(match => match[1].includes("…")).length, omissions)
}

test("a skipped section stays in a divider even when both fragments are in one method", () => {
  check([
    {...entry, line: 5, code: "try {", clipped: true},
    {...entry, line: 12, code: "return result;", clipped: true},
    {file: "Result.java", line: 1, code: "class Result {}"},
  ], ["return read(id);\n\ntry {", "return result;", "class Result {}"], 2)
})

test("a trailing omission has its own divider and a complete excerpt has none", () => {
  check([{...entry, line: 9, code: "try {", clipped: true}], [entry.code, "try {"], 2)
  check([{...entry, file: "Other.java", code: "class Other {}"}], [entry.code, "class Other {}"], 0)
})

test("the receipt explanation comes before the original Java source", () => {
  const text = preview("SubmissionHandle.acceptedSnapshot", entry, code => code)
  assert.match(text, /Local · No HTTP request/)
  assert.match(text, /original receipt.*get\(id\) returns null/)
  assert.ok(text.indexOf("original receipt") < text.indexOf("<pre>"))
  assert.equal(text.split("<pre>")[1], `${entry.code}</pre>`)
  assert.match(preview("SubmissionHandle.fetch"), /Gateway operation.*latest state/)
  assert.match(preview("Submissions.get"), /Local .*saved ID/)
})

test("every generated SDK symbol also has keyboard-accessible help without a source archive", () => {
  const generator = readFileSync(new URL("../backends/java/SdkExcerpts.java", import.meta.url), "utf8")
  const list = generator.match(/SYMBOLS = Set\.of\("""([\s\S]+?)"""/)[1].trim().split(/\s+/)
  for (const symbol of list) {
    const mark = sdkMark(symbol, "example")
    assert.match(mark, /data-sdk=".+?" role="button" tabindex="0"/, symbol)
    const html = preview(symbol)
    assert.match(html, /<p class="sdk-help">.+<\/p>/, symbol)
    assert.doesNotMatch(html, /<pre>|class="location"/, symbol)
  }
})

test("preview keys follow the receiver and overload, leaving ordinary Java calls alone", () => {
  const lookup = (token, before, mode) => sdkSymbol("walkthrough", token, before, mode)
  assert.equal(lookup("policyReport", "result."), "Assessment.policyReport")
  assert.equal(lookup("policyReport", "scan."), "Submission.policyReport")
  assert.equal(lookup("aggregateReport", "scan."), "Submission.aggregateReport")
  assert.equal(lookup("reportsFor", "scan."), "Submission.reportsFor")
  assert.equal(lookup("id", "handle."), "SubmissionHandle.id")
  assert.equal(lookup("id", "scan."), "Submission.id")
  assert.equal(lookup("verdict", "result."), "Assessment.verdict")
  assert.equal(lookup("fromFile", "ContentArtifact."), "ContentArtifact.fromFile")
  assert.equal(lookup("fromHex", "DigestArtifact."), "DigestArtifact.fromHex")
  assert.equal(lookup("wireValue", "map(Severity::"), "Severity.wireValue")
  assert.equal(lookup("evaluate", "client.assessments().", "evaluate_sync"), "Assessments.evaluate(ArtifactInput)")
  assert.equal(lookup("get", "future.", "background"), undefined)
  assert.equal(sdkSymbol("quick_check", "evaluate", "gateway."), undefined)
  assert.equal(sdkSymbol("upload", "of", "HexFormat."), undefined)
  assert.equal(sdkSymbol("shutdown", "close", "gateway."), "ScintxClient.close")
  assert.equal(sdkSymbol("shutdown", "close", "trace."), undefined)
  assert.equal(sdkSymbol("aggregate", "wire", "result.policyReport()."), "PolicyReport.wire")
  for (const field of ["submissionId", "submission"]) {
    assert.equal(sdkSymbol("timeout_catches", field, "requestTimeout."), "RequestTimeoutException." + field)
    assert.equal(sdkSymbol("timeout_catches", field, "waitTimeout."), "GatewayException." + field)
  }
})

test("starter examples link each helper and the two-argument assessment to its own implementation", () => {
  const symbols = example => [...inspector(null, example, {}).matchAll(/data-sdk="([^"]+)"/g)].map(match => match[1])
  assert.deepEqual(symbols("inputs"), [
    "PurlArtifact", "ContentArtifact", "ContentArtifact.fromFile", "DigestArtifact", "DigestArtifact.fromHex",
    "WaitOptions", "WaitOptions.defaults", "ScintxClient.assessments", "Assessments.evaluate(ArtifactInput,WaitOptions)",
  ])
  assert.deepEqual(symbols("helpers"), [
    "Assessment.submission", "Assessment.policyReport", "Submission.reportsFor", "Submission.hasEvaluatedCheck",
    "Submission.hasCompleteCoverage", "Submission.hasFindingAtLeast", "Severity.HIGH", "PolicyReport.hasViolation",
    "PolicyReport.hasAnnotation", "Submission.aggregateReport", "Submission.policyReport",
  ])
})

function walkthrough(strategy, input = {}) {
  const html = sdkStep({...input, strategy, id: strategy === "submit" ? "job" : null})
  return html.match(/<pre class="calls"[^>]*>([\s\S]*?)<\/pre>/)[1]
}

test("each replay visits the matching Java statements in execution order", () => {
  const methods = {
    evaluate_sync: ["PurlArtifact", ".evaluate(", ".verdict()"],
    evaluate: ["WaitOptions", ".evaluate(", "finishedAt.set(", ".policyReport()"],
    background: ["executor.submit(", ".evaluate(", "future.get()", ".policyReport()"],
    run_scan: [".run(", ".get(scan.id())", ".fetchPolicyReport()"],
    handle_wait: ["WaitOptions", ".create(", ".waitForCompletion(", ".fetchPolicyReport()"],
    submit: [".create(", ".acceptedSnapshot()", ".fetch()", ".isTerminal()", ".fetchPolicyReport()"],
    poll_once: [".get(submissionId)", ".fetch(onComplete)", ".isTerminal()", ".fetchPolicyReport()"],
    resume: [".get(submissionId)", ".waitForCompletion(", ".fetchPolicyReport()"],
  }
  for (const [method, expected] of Object.entries(methods)) {
    const calls = walkthrough(method, {purl: "pkg:npm/lodash@4.17.20"})
    const steps = executionSteps(method)
    assert.equal(steps.length, expected.length, method)
    assert.ok(steps.every(label => label.trim()), method)
    const groups = [...calls.matchAll(/data-execution="(\d+)">([\s\S]*?)(?=<span data-execution|<\/code>)/g)]
    assert.equal(groups.length, steps.length, method)
    expected.forEach((landmark, index) => {
      const group = groups.find(match => Number(match[1]) === index + 1)
      assert.ok(group?.[2].replace(/<[^>]+>/g, "").includes(landmark), method + " " + landmark)
    })
  }
  assert.match(walkthrough("submit"), /data-execution="2"[\s\S]*<\/code><span class="worker">[^<]+<\/span><code><span data-execution="3"/)
  assert.match(walkthrough("poll_once"), /<\/span> <span class="keyword">return<\/span>;/)
  assert.match(walkthrough("background"), /<\/span>\n<span class="comment">\/\/ Do other work here\.<\/span>\n<span data-execution="3">/)
})

test("replay preserves Java formatting, SDK links and escaped artifact inputs", () => {
  const input = {purl: 'pkg:npm/<custom>@1"\nvar bad = client.assessments();'}
  const calls = walkthrough("evaluate_sync", input)
  const code = calls.slice("<code>".length, -"</code>".length).replace(/<span data-execution="\d+">|<\/span>(?=\n|$)/g, "")
  const excerpt = inspector(null, "minimal", input).match(/<pre [^>]*id="excerpt"[^>]*>([\s\S]*?)<\/pre>/)[1]
  assert.equal(code, excerpt)
  assert.ok(code.includes("&lt;custom&gt;"))
  assert.match(code, /data-sdk="Assessments.evaluate\(ArtifactInput\)"/)
  const digest = walkthrough("evaluate_sync", {digest: {algorithm: "sha256", value: "ab"}})
  assert.match(digest, /data-sdk="DigestArtifact.fromHex"/)
  assert.ok(digest.includes('\n    <span class="literal">&quot;sha256:ab&quot;<\/span>);'))
})
