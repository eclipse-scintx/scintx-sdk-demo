// SPDX-License-Identifier: EPL-2.0
// The visitor view is built exclusively from the public package index.
const el = id => document.getElementById(id);
const node = (type, className, text) => {
  const element = document.createElement(type);
  if (className) element.className = className;
  if (text) element.textContent = text;
  return element;
};

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS(svg.namespaceURI, "use");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}

let toast;
function copyButton(purl) {
  const button = node("button", "icon-button");
  button.type = "button";
  button.title = "Copy package URL";
  button.setAttribute("aria-label", "Copy " + purl);
  button.append(icon("copy"));
  button.addEventListener("click", async () => {
    const status = el("copy-status");
    try {
      await navigator.clipboard.writeText(purl);
      status.textContent = "Package URL copied";
      button.replaceChildren(icon("check"));
      setTimeout(() => button.replaceChildren(icon("copy")), 1800);
    } catch {
      status.textContent = "Select and copy this URL manually. " + purl;
    }
    clearTimeout(toast);
    toast = setTimeout(() => { status.textContent = ""; }, 3500);
  });
  return button;
}

function release(item) {
  const path = item.purl.slice(4).split(/[?#]/, 1)[0];
  const at = path.lastIndexOf("@");
  const key = at > path.lastIndexOf("/") ? path.slice(0, at) : path;
  const [type, ...parts] = key.split("/");
  const name = parts.pop() || key;
  const version = path.slice(key.length + 1);
  return {...item, name, key, type, namespace:parts.join("/"), version};
}

function row(item) {
  const li = node("li");
  li.dataset.jobId = item.jobId;
  const link = node("a", "release");
  link.href = "#package/" + encodeURIComponent(item.jobId);
  const mark = node("span", "package-icon");
  mark.append(icon("package"));
  const info = node("span", "release-info");
  info.append(node("strong", null, item.name), node("span", "purl", item.purl));
  link.append(mark, info, node("span", "version", item.version));
  li.append(link, copyButton(item.purl));
  return li;
}

export function createCatalog(request) {
  const search = el("package-search");
  const sort = el("sort");
  const detail = el("package-detail");
  const status = el("packages-status");
  let packages = [];
  let sequence = 0;

  function render() {
    const term = search.value.trim().toLowerCase();
    const matches = packages.filter(pkg => pkg.purl.toLowerCase().includes(term));
    const entries = [...new Map(matches.map(pkg => [pkg.purl, pkg])).values()];
    entries.sort((a,b) => sort.value * a.name.localeCompare(b.name));
    el("public-count").textContent = entries.length;
    el("packages-list").replaceChildren(...entries.map(row));
    status.textContent = entries.length ? "" : packages.length ?
      "No matching packages. Try another name or clear the search." : "No packages published yet.";
  }

  function showDetail(id, failure) {
    const back = node("a", "back", "Published packages");
    back.href = "#";
    back.prepend(icon("arrow"));
    detail.replaceChildren(back);
    const item = packages.find(pkg => pkg.jobId === id);
    if (!item || failure) {
      detail.append(node("h1", null, "Package unavailable"),
        node("p", null, failure || "This release is not in the public catalog."));
      return;
    }
    const panel = node("div", "panel package-card");
    const heading = node("h1", null, item.name);
    heading.append(node("span", "version", item.version));
    const url = node("div", "url");
    url.append(node("code", null, item.purl), copyButton(item.purl));
    const versions = packages.filter(pkg => pkg.key === item.key);
    const list = node("ul", "versions");
    for (const pkg of new Map(versions.map(pkg => [pkg.purl, pkg])).values()) {
      const link = node("a", "version", pkg.version || pkg.purl);
      link.href = "#package/" + encodeURIComponent(pkg.jobId);
      if (pkg.purl === item.purl) link.setAttribute("aria-current", "page");
      const li = node("li");
      li.append(link);
      list.append(li);
    }
    panel.append(heading, node("p", null, [item.type, item.namespace, "Published"].filter(Boolean).join(" · ")),
      node("h2", null, "Package URL"), url, node("h2", null, "Published versions"), list);
    const demo = node("a", "secondary", "Try the demo");
    demo.href = "#admin";
    panel.append(document.createElement("hr"), demo);
    detail.append(panel);
  }

  async function load() {
    const current = ++sequence;
    if (el("packages-view").hidden) return;
    const id = location.hash.slice("#package/".length);
    detail.hidden = !id;
    el("browse").hidden = Boolean(id);
    if (id) detail.textContent = "Loading package…";
    try {
      const data = await request("/packages");
      if (current !== sequence) return;
      packages = data.packages.filter(pkg => pkg.purl).map(release);
      if (id) showDetail(id);
      else render();
    } catch {
      if (current !== sequence) return;
      packages = [];
      render();
      status.textContent = "The public index is unavailable. Reload to try again.";
      if (id) showDetail(id, status.textContent);
    }
  }

  search.addEventListener("input", render);
  sort.addEventListener("change", render);
  document.addEventListener("keydown", event => {
    if (event.key !== "/" || event.ctrlKey || event.altKey || event.metaKey ||
        el("packages-view").hidden || !detail.hidden || event.target === search) return;
    event.preventDefault();
    search.focus();
  });
  return {load};
}
