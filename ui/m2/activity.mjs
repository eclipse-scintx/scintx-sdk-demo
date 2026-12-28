// SPDX-License-Identifier: EPL-2.0
// The first excerpt in each step is the starting point. Other excerpts show
// supporting code from that same registry. Activity links use these IDs too.
const steps = [
  "Import the SDK", "Configure the client", "Connect the registry", "Submit an artifact",
  "Track the submission", "Read the policy report", "Decide publication", "Control visibility",
];

const modes = {
  "registry-polling": {
    label: "Registry-managed polling",
    description: "OpenJavaesque gives its scanner an extension, saves the external job ID and polls for a result. The scanner turns findings into threats before the registry decides whether to activate the extension.",
    file: "backends/java/m2/Registry.java", syntax: "java", language: "Java",
    guide: [
      {
        imports: ["SDK imports", "Start with ScintxClient and Config. The artifact types describe what to scan. Submission and the policy types describe what comes back. The timeout below uses java.time.Duration."],
      },
      {
        client: ["Client setup", "Build one Config at startup and pass the client to the registry as gateway. The demo explicitly sets a ten-second request timeout and two retries for eligible reads."],
        shutdown: ["Shutdown & worker", "The registry schedules its own checks with a 250 ms delay. On shutdown it stops the server and worker before closing the gateway client."],
      },
      {
        scanner_contract: ["Scanner interface", "Implement the registry’s three operations. Start a scan, poll by external job ID, then turn the result into threats. The registry owns this interface."],
        input: ["Package URL or digest", "Admin validates one input and constructs a PurlArtifact or DigestArtifact before the scanner receives it."],
        upload: ["File upload", "For an uploaded extension, pass the file stream, filename and media type to ContentArtifact.of. Keep the file available until submission finishes."],
        scanner: ["Full scanner", "Follow the full adapter from the Scanner interface to ScintxScanner. The registry supplies the file and the SDK handles communication with the gateway."],
      },
      {
        submit: ["Create submission", "Pass the artifact to create once. The handle carries the gateway ID and the original acceptance snapshot. Return that ID to the registry so a worker can resume the scan."],
        receipt: ["Save the receipt", "Store the gateway ID on the private job. If the response was lost, record the uncertainty and avoid repeating the upload."],
      },
      {
        registry_poll: ["Check status", "Bind a handle to the saved ID with get. Call fetch for the current snapshot. Accepted and running scans stay pending until another worker check."],
        scan_job: ["Registry worker", "The worker calls the scanner again for pending extensions. A completed scan can supply results. A failed required scan keeps the extension inactive."],
      },
      {
        policy_read: ["Get the report", "Use the policy report saved by the terminal status check. If it is missing, fetch it by submission ID. Read the verdict and evidence before deciding what to publish."],
        fetch_results: ["Map threats", "See how the scanner translates blocking violations and the needs-review annotation into threats. An incomplete provider run can leave the decision unresolved."],
      },
      {
        decision: ["Map scanner status", "The registry applies its enforcement rules. A pass allows activation, quarantine requests review, rejection denies publication and an errored required scan defers it."],
        verify: ["Check artifact identity", "Before making a release visible, match the submitted artifact against the gateway snapshot and policy report."],
      },
      {
        visibility: ["Public catalog", "Only terminal jobs marked visible enter the package index. Try Review in Admin and compare the job with the versions shown under Packages."],
      },
    ],
  },
  "sdk-polling": {
    label: "SDK-managed polling",
    description: "The Pip Stop queues work by file ID after saving a private release and its receipt. The worker lets the SDK poll and applies the report through a completion callback.",
    file: "backends/python/m2/server.py", syntax: "python", language: "Python",
    guide: [
      {
        imports: ["SDK imports", "Start with ScintxClient from scintx. The artifact classes represent inputs. The policy types and exceptions help the worker distinguish a decision from an interrupted scan."],
      },
      {
        client: ["Client setup", "Create one client with the gateway URL and optional token. The registry shares that client with its worker. The with block closes the client when the service exits."],
        lifecycle: ["Worker lifetime", "Keep the SDK client open while the server and worker are using it. Signal the worker to stop and join its thread before leaving the context."],
      },
      {
        release_file: ["File upload", "Register an uploaded distribution as a private release file. Build a ContentArtifact from its bytes, name and media type. Save the file record before submitting."],
        input: ["Package URL or digest", "Admin also accepts a PURL or a digest. Turn validated JSON into the matching SDK artifact type."],
        registration: ["Register a scan", "A package URL or digest needs a private scan record too. Its ID lets the same worker handle these inputs without an uploaded release file."],
      },
      {
        submit: ["Create submission", "Call create once. Save the handle ID and acceptance snapshot, then queue the file ID for the worker. If acceptance is uncertain, keep the file private."],
        receipt: ["Save the receipt", "Save the submission ID, snapshot and activity together. Use the ID to resume work after a restart."],
      },
      {
        sdk_wait: ["Wait for completion", "Let the SDK poll for up to two seconds per worker attempt. The stop event cancels the wait. A terminal snapshot triggers on_complete, including partial and failed results."],
        bind: ["Resume by ID", "Look up the saved gateway ID using the queued file ID. Calling get binds a handle locally. The wait makes the status requests."],
        worker: ["Full worker task", "Follow the task from its retry settings to the completion callback. A later task can resume a pending scan using the saved ID."],
      },
      {
        report_read: ["Fetch the report", "Fetch the policy report in the completion callback. This read uses the client’s request timeout, so the worker also checks its own deadline before applying the result."],
        sdk_callback: ["Apply the callback", "Verify the terminal snapshot and its matching policy report. Persist the decision, evidence and any observation against the original file."],
      },
      {
        decision: ["Release rules", "Blocking findings lead to denial. Incomplete evidence defers publication. A needs-review annotation can hold a release even when the gateway policy is satisfied."],
      },
      {
        visibility: ["Public catalog", "The public query selects only terminal, visible releases. Try a file upload in Admin to see what remains private when providers need a package URL."],
      },
    ],
  },
  "npm-polling": {
    label: "npm publication checks",
    description: "The Node Lode intercepts npm publishes and saves submission IDs. Its worker reads the gateway status. The registry checks each decision before listing a version or serving a tarball.",
    file: "backends/typescript/m2/server.mjs", syntax: "javascript", language: "Node · TypeScript SDK",
    plugin: {file: "backends/typescript/m2/scintx-plugins.mjs", route: "/api/plugin-source", snippets: ["publish_hook", "filter_metadata"]},
    guide: [
      {
        imports: ["SDK imports", "Import ScintxClient from @eclipse-scintx/sdk. This Node service uses the TypeScript SDK from a JavaScript module. It also imports helpers to read evidence and recognize terminal states."],
      },
      {
        client: ["Client setup", "Create one client and pass it into the registry. The client gets the gateway address and optional token. The polling interval and data directory belong to the registry."],
        shutdown: ["Shutdown", "When the server closes, stop the timer and abort outstanding requests. The registry closes the database once the worker is idle."],
      },
      {
        publish_hook: ["Publish middleware", "Intercept npm PUT requests with attachments. The middleware parses the publication and asks the registry to scan the tarball before continuing. Admin uses a separate submission route."],
        npm_upload: ["Bind the tarball", "Send the tarball as a content artifact. Require a saved submission ID before linking the scan to the reserved package version."],
        input: ["Package URL or digest", "Admin submits a PURL or digest through the jobs endpoint. Validate the input and build the plain object expected by the SDK."],
      },
      {
        submit: ["Create submission", "Call create once with the artifact. Save the returned ID and acceptance snapshot. A lost receipt can mean the upload was accepted, so the registry records that uncertainty."],
      },
      {
        resume: ["Resume pending jobs", "The registry starts a worker at startup and checks pending jobs every 2.5 seconds by default. Each observe call works from a saved submission ID."],
      },
      {
        snapshot_fetch: ["Read status and policy", "Bind a handle with get, then call fetch for one live status read. On completion, save the snapshot and fetch its policy report. The shutdown signal can cancel either read."],
      },
      {
        decision: ["Apply the decision", "Check that the policy report agrees with the snapshot. Before publishing, match both artifacts to the registry entry. Save the outcome and its evidence."],
        policy_rules: ["Publication rules", "Follow the verdict, evidence and annotations to see why a version can be held for review, denied or deferred."],
      },
      {
        filter_metadata: ["Filter metadata", "Return only approved versions in npm metadata. If the lookup fails, hide every version. Publishing a PURL in the demo catalog does not create an npm tarball."],
        download: ["Protect downloads", "A direct tarball request bypasses metadata filtering. Check the version again before serving its bytes."],
        visibility: ["Public catalog", "The Packages screen reads terminal, visible jobs from the registry. Compare this query with the separate npm version filter."],
      },
    ],
  },
};

function clientOptions(syntax) {
  const python = syntax === "python";
  const java = syntax === "java";
  const timeout = java ? "Duration.ofSeconds(10)" : python ? "10 seconds" : "10,000 ms";
  return [
    [java ? "Config.builder(baseUrl)" : python ? "base_url" : "baseUrl", "Required", "Use SCINTX_BASE_URL for the gateway address."],
    ["token", "Optional", "Read a bearer token from SCINTX_TOKEN. The demo omits empty tokens."],
    [python ? "allow_insecure_http" : "allowInsecureHttp", "Off by default", "Use HTTPS for credentials. The local demo opts into HTTP for synthetic data only."],
    [syntax === "javascript" ? "timeoutMs" : "timeout", timeout, "Budget for one request, including retries."],
    [java ? "uploadTimeout" : python ? "upload_timeout" : "uploadTimeoutMs", "Inherits timeout", "Override the budget for multipart uploads."],
    [python ? "max_retries" : "maxRetries", "2 retries", "Choose 0–5 retries for eligible GET requests. The SDK never retries a POST automatically."],
    [java ? "HttpClient" : python ? "http_client" : "fetch", "Optional", java ?
      "Pass a custom HTTP client to the ScintxClient constructor alongside Config." :
      "Supply your own HTTP transport if you need to control how requests are sent."],
  ];
}

const eventLabels = {
  submitted: "Gateway receipt saved", registry_poll: "Registry checked gateway status",
  sdk_wait: "Registry started an SDK wait", sdk_callback: "SDK called the completion handler",
  snapshot_fetch: "Worker checked gateway status", decision: "Publication decision recorded",
  error: "Registry reported an error",
};

export function readSnippets(source) {
  const snippets = new Map();
  const open = new Map();
  const lines = source.split(/\r?\n/);
  for (const [index, line] of lines.entries()) {
    const mark = /^\s*(?:\/\/|#)\s*snippet:(start|end)\s+(\w+)\s*$/.exec(line);
    if (!mark) {
      for (const block of open.values()) block.lines.push(line);
      continue;
    }
    const [, type, id] = mark;
    if (type === "start") {
      open.set(id, {start: index + 2, lines: []});
    } else if (open.has(id)) {
      const block = open.get(id);
      const widths = block.lines.filter(line => line.trim()).map(line => line.search(/\S/));
      const indent = widths.length ? Math.min(...widths) : 0;
      snippets.set(id, {start: block.start, end: index, code: block.lines.map(line => line.slice(indent)).join("\n")});
      open.delete(id);
    }
  }
  return snippets;
}

// Tokenize the three source languages served by the registries, leaving whitespace
// and punctuation as plain text so selecting or copying an excerpt preserves it.
const quoted = /"(?:\\[\s\S]|[^"\\\r\n])*"?|'(?:\\[\s\S]|[^'\\\r\n])*'?/.source;
const blockString = /"""[\s\S]*?(?:"""|$)/.source;
const cComment = /\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$)/.source;
function grammar(comment, string, keywords, literals) {
  const pattern = new RegExp([
    "(?<comment>" + comment + ")", "(?<string>" + string + ")",
    "(?<number>" + /\b(?:0[xX][\da-fA-F_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[Ee][+-]?\d+)?)\b/.source + ")",
    "(?<word>[$A-Za-z_][$\\w]*)",
  ].join("|"), "g");
  return {pattern, keywords: new Set(keywords.split(" ")), literals: new Set(literals.split(" "))};
}
const grammars = {
  json: {pattern: /(?<key>"(?:\\.|[^"\\])*")(?=\s*:)|(?<string>"(?:\\.|[^"\\])*")|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[Ee][+-]?\d+)?|\b(?:true|false|null)\b/g},
  java: grammar(cComment, blockString + "|" + quoted,
    "abstract boolean break case catch class default else enum extends final finally for if implements import instanceof int interface long new private protected public record return static super switch this throw throws try var void while yield", "true false null"),
  javascript: grammar(cComment, /`(?:\\[\s\S]|[^`\\])*`?/.source + "|" + quoted,
    "async await break case catch class const continue default else export extends finally for from function if import in instanceof let new of return switch this throw try typeof var void while yield", "true false null undefined"),
  python: grammar(/#[^\n]*/.source, "(?:[rRuUbBfF]{1,2})?(?:" + blockString + "|" + /'''[\s\S]*?(?:'''|$)/.source + "|" + quoted + ")",
    "and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield", "True False None"),
};

function highlight(element, code, language) {
  const {pattern, keywords, literals} = grammars[language];
  const nodes = [];
  let end = 0;
  for (const match of code.matchAll(pattern)) {
    const {key, word, comment, string} = match.groups;
    let kind;
    if (key !== undefined) kind = "key";
    else if (comment !== undefined) kind = "comment";
    else if (string !== undefined) kind = "string";
    else if (!word || literals.has(word)) kind = "literal";
    else if (keywords.has(word)) kind = "keyword";
    else if (/^\s*\(/.test(code.slice(match.index + word.length))) kind = "call";
    else if (/^[A-Z]/.test(word)) kind = "type";
    else continue;
    if (end < match.index) nodes.push(code.slice(end, match.index));
    const span = document.createElement("span");
    span.className = "syntax-" + kind;
    span.textContent = match[0];
    nodes.push(span);
    end = match.index + match[0].length;
  }
  element.replaceChildren(...nodes, code.slice(end));
}

export function renderProviderReport(element, snapshot) {
  if (!snapshot) {
    element.textContent = "Awaiting a gateway submission.";
    return;
  }
  // Only JSON goes into the text nodes. Folding a branch leaves its full text
  // available for copying, including the indentation before its closing brace.
  const branches = [];
  function append(parent, value, prefix, path, depth) {
    const entries = value && typeof value === "object" ? Object.entries(value) : [];
    if (!entries.length) {
      const leaf = document.createElement("span");
      highlight(leaf, prefix + JSON.stringify(value), "json");
      parent.append(leaf);
      return;
    }
    const array = Array.isArray(value);
    const [open, close] = array ? "[]" : "{}";
    const body = document.createElement("span");
    if (depth) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "json-toggle";
      const count = entries.length + (array ? " item" : " field") + (entries.length === 1 ? "" : "s");
      button.dataset.summary = " … " + count + " ";
      button.setAttribute("aria-label", path + ", " + count);
      highlight(button, prefix + open, "json");
      function expand(state) {
        button.setAttribute("aria-expanded", state);
        body.hidden = !state;
      }
      button.addEventListener("click", () => expand(body.hidden));
      branches.push(expand);
      expand(false);
      parent.append(button);
    } else parent.append(open);
    const indent = "  ".repeat(depth);
    entries.forEach(([key, child], index) => {
      body.append((index ? ",\n" : "\n") + indent + "  ");
      const name = array ? "" : JSON.stringify(key) + ": ";
      const location = array ? path + "[" + key + "]" : (path ? path + "." : "") + key;
      append(body, child, name, location, depth + 1);
    });
    body.append("\n" + indent);
    parent.append(body, close);
  }
  element.replaceChildren();
  append(element, snapshot, "", "", 0);
  return expanded => branches.forEach(expand => expand(expanded));
}

export function createActivityView() {
  const el = id => document.getElementById(id);
  const mode = modes[document.documentElement.dataset.monitor];
  const topics = Object.assign({}, ...mode.guide);
  const preview = el("code-preview");
  let jobId = "";
  let selected = "";
  const sourcePromises = {};
  let previousTrace;
  let previewLink;
  let closeTimer;
  // Plugin snippets come from the plugin module; all others from the registry's own source.
  const fromPlugin = id => Boolean(mode.plugin?.snippets.includes(id));
  function excerpts(id) {
    const route = fromPlugin(id) ? mode.plugin.route : "/api/registry-source";
    if (!sourcePromises[route]) {
      sourcePromises[route] = fetch(route).then(async response => {
        if (!response.ok) throw new Error("Source unavailable");
        return readSnippets(await response.text());
      }).catch(error => { delete sourcePromises[route]; throw error; });
    }
    return sourcePromises[route];
  }
  function snippetHref(id = "") {
    return "#snippets" + (id ? "/" + id : "") + (jobId ? "?job=" + encodeURIComponent(jobId) : "");
  }
  function closePreview() {
    clearTimeout(closeTimer);
    if (previewLink) previewLink.removeAttribute("aria-describedby");
    previewLink = undefined;
    preview.hidden = true;
  }
  function hideSoon() { clearTimeout(closeTimer); closeTimer = setTimeout(closePreview, 160); }
  function positionPreview() {
    if (preview.hidden || !previewLink) return;
    const rect = previewLink.getBoundingClientRect();
    if (rect.bottom <= 0 || rect.top >= innerHeight) { closePreview(); return; }
    const body = el("preview-body");
    body.style.maxHeight = "";
    const box = preview.getBoundingClientRect();
    const spaceBelow = innerHeight - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    const below = box.height <= spaceBelow || (box.height > spaceAbove && spaceBelow >= spaceAbove);
    const space = below ? spaceBelow : spaceAbove;
    let height = box.height;
    if (height > space) {
      const frame = height - body.getBoundingClientRect().height;
      body.style.maxHeight = Math.max(0, space - frame) + "px";
      height = preview.getBoundingClientRect().height;
    }
    preview.style.left = Math.max(8, Math.min(rect.left, innerWidth - box.width - 8)) + "px";
    preview.style.top = (below ? rect.bottom + 4 : Math.max(8, rect.top - height - 4)) + "px";
  }
  async function openPreview(link, id) {
    closePreview();
    previewLink = link;
    const snippets = await excerpts(id).catch(() => null);
    const entry = snippets?.get(id);
    if (previewLink !== link || !entry || !link.isConnected) return;
    el("preview-title").textContent = topics[id][0];
    highlight(el("preview-body"), entry.code, mode.syntax);
    el("preview-body").scrollTop = 0;
    preview.hidden = false;
    link.setAttribute("aria-describedby", "code-preview");
    positionPreview();
  }
  preview.addEventListener("pointerenter", () => clearTimeout(closeTimer));
  preview.addEventListener("pointerleave", hideSoon);
  document.addEventListener("keydown", event => { if (event.key === "Escape") closePreview(); });
  window.addEventListener("resize", positionPreview);
  window.addEventListener("scroll", positionPreview);
  function codeLink(id, text, className) {
    const a = document.createElement("a");
    a.className = className;
    a.href = snippetHref(id);
    a.textContent = text;
    a.addEventListener("pointerenter", event => { if (event.pointerType !== "touch") openPreview(a, id); });
    a.addEventListener("pointerleave", hideSoon);
    a.addEventListener("focus", () => openPreview(a, id));
    a.addEventListener("blur", hideSoon);
    return a;
  }
  function current(node, state, value = "page") {
    if (state) node.setAttribute("aria-current", value);
    else node.removeAttribute("aria-current");
  }
  const list = el("snippet-list");
  const options = el("snippet-options");
  const body = el("snippet-body");
  const copy = el("copy-snippet");
  let copyTimer;
  function linkToStep(index, id) {
    const primary = Object.keys(mode.guide[index])[0];
    const link = document.createElement("a");
    link.href = snippetHref(primary);
    link.textContent = steps[index];
    link.dataset.number = String(index + 1);
    current(link, Object.hasOwn(mode.guide[index], id), "step");
    return link;
  }
  function settings() {
    const rows = clientOptions(mode.syntax).map(([name, value, note]) => {
      const row = document.createElement("div");
      const key = document.createElement("code");
      const setting = document.createElement("strong");
      const detail = document.createElement("span");
      key.textContent = name;
      setting.textContent = value;
      detail.textContent = note;
      row.append(key, setting, detail);
      return row;
    });
    el("option-rows").replaceChildren(...rows);
  }
  settings();
  copy.addEventListener("click", async () => {
    const id = selected;
    const status = el("snippet-copy-status");
    try {
      await navigator.clipboard.writeText(body.textContent);
      if (id === selected) status.textContent = "Copied";
    } catch {
      if (id === selected) status.textContent = "Select the code to copy it manually.";
    }
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => { status.textContent = ""; }, 3000);
  });

  function navigate(index, id) {
    const previous = el("snippet-previous");
    const next = el("snippet-next");
    const last = index === steps.length - 1;
    const primary = i => Object.keys(mode.guide[i])[0];
    el("snippet-language").textContent = mode.language;
    el("snippet-progress").textContent = "Step " + (index + 1) + " of " + steps.length;
    el("snippet-meter").value = index + 1;
    el("snippet-meter").max = steps.length;
    previous.hidden = !index;
    previous.href = index ? snippetHref(primary(index - 1)) : "#snippets";
    next.href = last ? "#" + (jobId || "admin") : snippetHref(primary(index + 1));
    el("next-label").textContent = last ? (jobId ? "Return to submission" : "Try it in Admin") : "Next";
    el("snippet-title").textContent = steps[index];
    el("snippet-help").textContent = mode.guide[index][id][1];
    list.replaceChildren(...steps.map((_, i) => linkToStep(i, id)));
    options.hidden = index !== 1;
    const extras = Object.entries(mode.guide[index]);
    el("snippet-extras").replaceChildren(...(extras.length > 1 ? extras.map(([key, [label]]) => {
      const link = document.createElement("a");
      link.href = snippetHref(key);
      link.textContent = label;
      current(link, key === id, "true");
      return link;
    }) : []));
  }

  async function showSnippet(id) {
    navigate(mode.guide.findIndex(group => Object.hasOwn(group, id)), id);
    const file = fromPlugin(id) ? mode.plugin.file : mode.file;
    el("snippet-source").textContent = file;
    copy.disabled = true;
    el("snippet-copy-status").textContent = "";
    body.textContent = "Loading source…";
    body.scrollTo(0, 0);
    try {
      const entry = (await excerpts(id)).get(id);
      if (selected !== id) return;
      if (!entry) throw new Error("Excerpt unavailable");
      el("snippet-source").textContent = file + " · lines " + entry.start + "–" + entry.end;
      highlight(body, entry.code, mode.syntax);
      copy.disabled = false;
    } catch {
      if (selected === id) body.textContent = "This source excerpt could not be loaded. Reopen it to retry.";
    }
  }
  function show(job) {
    const monitor = modes[job?.monitor] || mode;
    const events = job?.activity || [];
    // Keep focused links and previews intact when a refresh returns the same events.
    const key = JSON.stringify([job?.id, job?.status, job?.action, job?.monitor, events]);
    if (previousTrace === key) return;
    previousTrace = key;
    closePreview();
    el("mode-label").textContent = monitor.label;
    el("mode-description").textContent = monitor.description;
    let lastSource = "submit";
    const rows = events.map(event => {
      const row = document.createElement("li");
      const id = event.kind === "submitted" ? "submit" : event.kind;
      const title = eventLabels[event.kind] || "Registry event";
      if (Object.hasOwn(topics, id)) {
        lastSource = id;
        row.append(codeLink(id, title, "event-link"));
      } else {
        const label = document.createElement("strong");
        label.textContent = title; row.append(label);
      }
      const time = document.createElement("time");
      const at = new Date(event.at);
      if (Number.isFinite(at.getTime())) {
        time.dateTime = event.at;
        time.textContent = at.toLocaleTimeString(undefined, {hour:"2-digit", minute:"2-digit", second:"2-digit"});
        time.title = (event.count > 1 ? "Most recent occurrence · " : "") + at.toLocaleString();
      }
      row.append(time);
      const parts = [];
      if (event.count > 1) parts.push(event.count + (event.kind === "sdk_wait" ? " wait calls" : " checks"));
      if (event.detail) parts.push(event.detail);
      if (parts.length) {
        const note = document.createElement("small");
        note.textContent = parts.join(" · "); row.append(note);
      }
      if (event.kind === "error") row.append(codeLink(lastSource, "View related code", "code-link"));
      return row;
    });
    el("activity-events").replaceChildren(...rows);
    let hint = "";
    if (!job) hint = "Submit a package or open a scan to view its recorded activity.";
    else if (["pending", "awaiting_submission"].includes(job.status)) hint = "Waiting for the next update…";
    else if (!rows.length) hint = "No activity was recorded for this job.";
    else hint = "Hover over or focus an event to preview its code.";
    el("activity-hint").textContent = hint;
    el("activity-hint").hidden = !hint;
    el("decision-code").replaceChildren(...(job?.action ? [codeLink("decision", "View decision code", "code-link")] : []));
  }
  function route(hash) {
    closePreview();
    const [path, query = ""] = hash.slice(1).split("?");
    const codeView = path === "snippets" || path.startsWith("snippets/");
    const packages = !path || path.startsWith("package/");
    const requestedJob = codeView ? new URLSearchParams(query).get("job") || "" : path === "admin" ? "" : path;
    jobId = /^[\w-]+$/.test(requestedJob) ? requestedJob : "";
    el("nav-admin").href = codeView && jobId ? "#" + jobId : "#admin";
    el("back-to-scan").href = el("nav-admin").getAttribute("href");
    el("back-to-scan").textContent = jobId ? "← Back to submission" : "← Back to Admin";
    el("nav-code").href = snippetHref();
    current(el("nav-registry"), packages);
    current(el("nav-admin"), !packages && !codeView);
    current(el("nav-code"), codeView);
    el("packages-view").hidden = !packages;
    el("registry-view").hidden = codeView || packages;
    el("snippets-view").hidden = !codeView;
    selected = "";
    if (codeView) {
      const id = path.split("/")[1];
      selected = Object.hasOwn(topics, id) ? id : "imports";
      showSnippet(selected);
      return "";
    }
    previousTrace = undefined;
    show(null);
    return jobId;
  }
  return {route, show};
}
