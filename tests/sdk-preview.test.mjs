// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

import assert from "node:assert/strict"
import {test} from "node:test"
import {preview} from "../ui/openjavaesque/sdk-preview.mjs"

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
