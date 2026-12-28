// SPDX-License-Identifier: EPL-2.0
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { test } from "node:test";
import { withUpload } from "../backends/typescript/m2/upload.mjs";

test("the Node registry reads fragmented file uploads and rejects a second part before dispatch", async () => {
  const contentType = "multipart/form-data; boundary=test";
  const header = Buffer.from(
    '--test\r\nContent-Disposition: form-data; name="content"; filename="file.bin"\r\n\r\n',
  );
  const file = Buffer.from([0, 13, 10, 255]);
  const closing = Buffer.from("\r\n--test--\r\n");
  const request = (parts) =>
    Object.assign(Readable.from(parts), {
      headers: { "content-type": contentType },
    });
  const parsed = await withUpload(
    request([header, file, closing]),
    async (input) => {
      const chunks = [];
      for await (const bytes of input.content) chunks.push(bytes);
      return { file: Buffer.concat(chunks), filename: input.filename };
    },
  );
  assert.deepEqual(parsed, { file, filename: "file.bin" });
  const second = Buffer.from(
    '\r\n--test\r\nContent-Disposition: form-data; name="other"\r\n\r\nextra',
  );
  await assert.rejects(
    withUpload(request([header, file, second, closing]), () =>
      assert.fail("Unexpected submission"),
    ),
    SyntaxError,
  );
});
