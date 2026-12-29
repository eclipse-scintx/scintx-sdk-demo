// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
import { createHash, randomUUID } from "node:crypto";
import { open, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MIMEType } from "node:util";

const FILE_LIMIT = 64 * 1024 * 1024;
const HEADER_LIMIT = 16 * 1024;
const BODY_LIMIT = FILE_LIMIT + 64 * 1024;
const badForm = () =>
  new SyntaxError("Expected a single nonempty content file");

async function readAt(file, start, count) {
  const result = Buffer.allocUnsafe(count);
  let filled = 0;
  while (filled < count) {
    const { bytesRead } = await file.read(
      result,
      filled,
      count - filled,
      start + filled,
    );
    if (bytesRead === 0) throw badForm();
    filled += bytesRead;
  }
  return result;
}

// A second part would otherwise become bytes in the first file. Include the CRLF
// preceding the final boundary so it can also end an embedded delimiter line.
async function assertSinglePart(file, start, end, boundary) {
  const marker = "\r\n--" + boundary;
  let previous = "";
  for (let pos = start; pos < end + 2; ) {
    const chunk = await readAt(file, pos, Math.min(65536, end + 2 - pos));
    const window = previous + chunk.toString("latin1");
    previous = window.slice(1 - marker.length);
    for (let at = window.indexOf(marker); at >= 0; at = window.indexOf(marker, at + marker.length)) {
      const suffix = window.slice(at + marker.length);
      if (/^(?:--)?[ \t]*\r\n/.test(suffix)) throw badForm();
      // Keep a split delimiter, collapsing any MIME transport padding to bound memory.
      if (/^(?:-|(?:--)?[ \t]*\r?)$/.test(suffix)) {
        previous = marker + suffix.replace(/[ \t]+/, " ");
        break;
      }
    }
    pos += chunk.length;
  }
}

async function locateFile(file, size, contentType, boundary) {
  const head = await readAt(file, 0, Math.min(size, HEADER_LIMIT));
  const start = head.indexOf("\r\n\r\n") + 4;
  const opening = Buffer.from("--" + boundary + "\r\n");
  if (start === 3 || !head.subarray(0, opening.length).equals(opening))
    throw badForm();
  const closing = Buffer.from("\r\n--" + boundary + "--");
  const tail = await readAt(
    file,
    Math.max(0, size - closing.length - 2),
    Math.min(size, closing.length + 2),
  );
  const newline = tail.subarray(-2).equals(Buffer.from("\r\n")) ? 2 : 0;
  if (
    !tail
      .subarray(tail.length - closing.length - newline, tail.length - newline)
      .equals(closing)
  )
    throw badForm();
  const end = size - closing.length - newline;
  if (end <= start) throw badForm();
  if (end - start > FILE_LIMIT) throw new RangeError("File exceeds 64 MiB");
  // Let the platform multipart parser decode the headers and original filename.
  // Only the bounded header goes through formData().
  const headerOnly = new Response(
    Buffer.concat([head.subarray(0, start), closing]),
    { headers: { "Content-Type": contentType } },
  );
  let fields;
  try {
    fields = [...(await headerOnly.formData())];
  } catch {
    throw badForm();
  }
  if (
    fields.length !== 1 ||
    fields[0][0] !== "content" ||
    !(fields[0][1] instanceof File)
  )
    throw badForm();
  const part = fields[0][1];
  const filename = part.name.split(/[/\\]/).at(-1);
  if (
    !filename?.trim() ||
    filename === "." ||
    filename === ".." ||
    /[\x00-\x1f\x7f]/.test(filename)
  )
    throw badForm();
  await assertSinglePart(file, start, end, boundary);
  return {
    start,
    end,
    filename,
    mediaType: part.type || "application/octet-stream",
  };
}

export async function withUpload(request, submit) {
  const contentType = request.headers["content-type"];
  let boundary;
  try {
    boundary = new MIMEType(contentType).params.get("boundary");
  } catch {
    throw badForm();
  }
  if (
    !boundary ||
    !/^[\w'()+_,.\-/:=? ]{1,70}$/.test(boundary) ||
    boundary.endsWith(" ")
  )
    throw badForm();
  if (Number(request.headers["content-length"]) > BODY_LIMIT)
    throw new RangeError("Request is too large");
  const path = join(tmpdir(), "scintx-upload-" + randomUUID());
  const file = await open(path, "wx+", 0o600);
  let named = true;
  try {
    // On the container filesystem the open descriptor is sufficient. Unlinking now
    // also cleans up interrupted uploads if the process exits before the request does.
    try {
      await unlink(path);
      named = false;
    } catch (error) {
      if (error.code !== "EPERM" && error.code !== "EBUSY") throw error;
    }
    let size = 0;
    for await (const chunk of request.iterator({ destroyOnReturn: false })) {
      size += chunk.length;
      if (size > BODY_LIMIT) throw new RangeError("Request is too large");
      await file.writeFile(chunk);
    }
    const { start, end, filename, mediaType } = await locateFile(
      file,
      size,
      contentType,
      boundary,
    );
    const hash = createHash("sha256");
    for (let at = start; at < end; ) {
      const data = await readAt(file, at, Math.min(65536, end - at));
      if (!data.length) throw badForm();
      hash.update(data);
      at += data.length;
    }
    const content = file.createReadStream({
      start,
      end: end - 1,
      autoClose: false,
    });
    try {
      return await submit({ content, filename, mediaType }, hash.digest("hex"));
    } finally {
      content.destroy();
    }
  } finally {
    try {
      await file.close();
    } finally {
      if (named) await unlink(path);
    }
  }
}
