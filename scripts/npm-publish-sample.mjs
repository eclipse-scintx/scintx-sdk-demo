// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
//
// Publish a sample archive to The Node Lode's npm endpoint exactly as `npm publish <tarball>` would,
// without repacking it. These private archives stay on loopback. The registry keeps the version
// private because the active adapters cannot evaluate an upload.
//
//   node scripts/npm-publish-sample.mjs samples/scintx-demo-allow-1.0.0.tgz [registry]
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";

const [file, registry = "http://127.0.0.1:8082/npm/"] = process.argv.slice(2);
if (!file) {
  console.error("Usage: node scripts/npm-publish-sample.mjs <package.tgz> [registry URL]");
  process.exit(2);
}
const target = new URL(registry);
if (target.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]"].includes(target.hostname) ||
    target.username || target.password || target.search || target.hash)
  throw new Error("Use a local HTTP registry URL");
const tarball = readFileSync(file);

// Read package/package.json from the tar stream (512-byte headers, size in octal).
function packageJson(tgz) {
  const tar = gunzipSync(tgz);
  for (let at = 0; at + 512 <= tar.length;) {
    const name = tar.subarray(at, at + 100).toString("utf8").replace(/\0.*$/s, "");
    if (!name) break;
    const size = parseInt(tar.subarray(at + 124, at + 136).toString("utf8").replace(/\0.*$/s, "").trim() || "0", 8);
    if (name === "package/package.json") return JSON.parse(tar.subarray(at + 512, at + 512 + size).toString("utf8"));
    at += 512 + Math.ceil(size / 512) * 512;
  }
  throw new Error("No package/package.json in " + file);
}

const { name, version, ...rest } = packageJson(tarball);
const filename = `${name.replace(/^@[^/]+\//, "")}-${version}.tgz`;
const base = registry.endsWith("/") ? registry : registry + "/";
const document = {
  _id: name,
  name,
  "dist-tags": { latest: version },
  versions: {
    [version]: {
      ...rest, name, version, _id: `${name}@${version}`,
      dist: {
        shasum: createHash("sha1").update(tarball).digest("hex"),
        integrity: "sha512-" + createHash("sha512").update(tarball).digest("base64"),
        tarball: `${base}${name}/-/${filename}`,
      },
    },
  },
  _attachments: {
    [filename]: { content_type: "application/octet-stream", data: tarball.toString("base64"), length: tarball.length },
  },
};

const response = await fetch(base + encodeURIComponent(name).replace("%40", "@"), {
  method: "PUT", redirect: "error",
  headers: { "Content-Type": "application/json", Authorization: "Bearer demo" },
  body: JSON.stringify(document),
});
console.log(`${response.status} ${basename(file)} -> ${name}@${version}: ${await response.text()}`);
process.exit(response.ok ? 0 : 1);
