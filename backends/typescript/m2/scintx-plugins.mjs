// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0
//
// The Node Lode passes both plugins a shared scans object. The publish middleware
// submits new tarballs through the SDK. The manifest filter uses the saved
// decisions to show only versions approved for download.

/**
 * The demo host reserves the bytes privately before invoking this hook with a parsed body.
 * A real host must enforce tarball access separately and verify its middleware ordering.
 */
export class ScintxPublishMiddleware {
  constructor(config, options) {
    this.scans = config.scans;
    this.logger = options.logger;
  }

  // snippet:start publish_hook
  register_middlewares(app, _auth, _storage) {
    app.use(async (req, res, next) => {
      const manifest = req.body;
      if (req.method !== "PUT" || !manifest?._attachments) return next();
      try {
        const publication = parsePublication(manifest);
        const job = await this.scans.submit(publication);
        this.logger.info({ name: manifest.name, version: publication.version, job: job.id }, "SCINTX scan started");
      } catch (error) {
        this.logger.error({ name: manifest.name, error: error.message }, "SCINTX scan did not start");
        return res.status(503).json({ error: "The SCINTX scan could not start, so the publish was refused" });
      }
      return next();
    });
  }
  // snippet:end publish_hook
}

/**
 * If the decision lookup fails, hide every version. Returning an unfiltered manifest
 * would expose packages that the registry has not approved.
 */
export class ScintxManifestFilter {
  constructor(config, options) {
    this.scans = config.scans;
    this.logger = options.logger;
  }

  // snippet:start filter_metadata
  async filter_metadata(manifest) {
    let allowed;
    try {
      allowed = new Set(await this.scans.allowedVersions(manifest.name));
    } catch (error) {
      this.logger.error({ name: manifest.name, error: error.message }, "SCINTX decisions unavailable");
      allowed = new Set();
    }
    const blocked = Object.keys(manifest.versions ?? {}).filter(version => !allowed.has(version));
    return filterBlockedVersions(manifest, blocked);
  }
  // snippet:end filter_metadata
}

/** One npm publish request is one immutable version and its single tarball. */
export function parsePublication(manifest) {
  const {name, versions, _attachments: attachments} = manifest;
  const [version] = Object.keys(versions ?? {});
  const [filename] = Object.keys(attachments ?? {});
  const metadata = versions?.[version];
  const attachment = attachments?.[filename];
  if (typeof name !== "string" || !version || !filename ||
      Object.keys(versions).length !== 1 || Object.keys(attachments).length !== 1 ||
      !/^[0-9]+\.[0-9]+\.[0-9]+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(version) ||
      metadata?.name !== name || metadata.version !== version ||
      filename !== name.replace(/^@[^/]+\//, "") + "-" + version + ".tgz" ||
      (metadata.dist?.tarball !== undefined &&
       !String(metadata.dist.tarball).endsWith("/" + filename)) ||
      typeof attachment?.data !== "string" || !attachment.data)
    throw new SyntaxError("Expected one matching version and attachment");
  const content = Buffer.from(attachment.data, "base64");
  if (!content.length || content.toString("base64") !== attachment.data ||
      (attachment.length !== undefined && attachment.length !== content.length))
    throw new SyntaxError("Invalid tarball data");
  return {name, version, filename, content};
}

/** Same cleanup as the package-filter plugin: versions, their times, tags, then `latest`. */
export function filterBlockedVersions(manifest, blocked) {
  if (!blocked.length) return manifest;
  const result = structuredClone(manifest);
  for (const version of blocked) {
    delete result.versions[version];
    if (result.time) delete result.time[version];
  }
  const tags = (result["dist-tags"] ??= {});
  for (const [tag, version] of Object.entries(tags)) if (blocked.includes(version)) delete tags[tag];
  setupLatestTag(result);
  return result;
}

function setupLatestTag(manifest) {
  const tags = manifest["dist-tags"];
  if (tags.latest && manifest.versions[tags.latest]) return;
  const versions = Object.keys(manifest.versions).sort(compareVersions);
  if (versions.length) tags.latest = versions.at(-1);
  else delete tags.latest;
}

function compareVersions(a, b) {
  const parse = v => v.split(/[.+-]/).slice(0, 3).map(n => Number.parseInt(n, 10) || 0);
  const [x, y] = [parse(a), parse(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return a.localeCompare(b);
}
