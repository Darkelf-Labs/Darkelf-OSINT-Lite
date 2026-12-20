"use strict";
const input = document.getElementById("file");
const report = document.getElementById("report");
function add(type, text, parent = report) {
  const node = document.createElement(type);
  node.textContent = String(text ?? "");
  parent.append(node);
  return node;
}
function section(name, value) {
  add("h2", name);
  if (Array.isArray(value)) {
    const ul = add("ul", "");
    value.forEach(item => add("li", item, ul));
  } else {
    add("p", value);
  }
}
function render(data) {
  report.replaceChildren();
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    add("p", "Invalid or unsupported report.");
    return;
  }
  if (!data.summary && typeof data.content === "string") {
    section("Legacy report", data.content);
    return;
  }
  section("Summary", data.summary);
  section("Evidence", data.evidence ?? []);
  section("Sources", data.sources ?? []);
}
input.addEventListener("change", async () => {
  const f = input.files[0];
  if (!f) return;
  report.replaceChildren();
  if (f.size > 2 * 1024 * 1024) {
    add("p", "Report exceeds the 2 MB viewer limit.");
    return;
  }
  try {
    const text = await f.text();
    if (f.name.toLowerCase().endsWith(".md")) section("Report", text);
    else render(JSON.parse(text));
  } catch {
    add("p", "Invalid or unsupported report.");
  }
});
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./service-worker.js").catch(() => {});
}
