// Jumpcheck auditor page (docs/ux/operator-and-auditor-screens.md section 6; decisions SQ4 to SQ8).
// Everything runs on this computer: the verifier is WebAssembly in a Web Worker, the page's CSP allows no network.
// Bundle content is untrusted: it is only ever inserted as text (el() below), never as HTML.
"use strict";

const STEP_TITLES = ["", "Files match SHA256SUMS", "Genesis matches your pin; manifest and topology chains",
  "Checkpoints, witnesses and consistency", "Records checked and opened", "Leaf keys match; no live credentials exposed",
  "Delivery record of this bundle"];
const STEP_NAMES = ["", "files", "genesis and chains", "checkpoints", "records", "leaf keys", "release"];

// Plain reasons (design note section 7). Placeholders: {path} {log} {idx}.
const REASONS = {
  "auditor_bundle_invalid@1": ["A file is missing, extra or changed since the bundle was made, or the statement does not match the files ({path}).", "Ask for a fresh copy; compare with sha256sum -c SHA256SUMS."],
  "auditor_bundle_invalid@2": ["A manifest or topology file is missing or has no signature ({path}).", "Ask for a fresh copy."],
  "auditor_bundle_invalid@3": ["A checkpoint, consistency proof or record file is missing or malformed ({path}).", "Ask for a complete bundle."],
  "auditor_bundle_invalid@4": ["A session record was checked against a policy other than the one the node ran ({log}).", "Do not rely on the bundle; ask the fleet's owner."],
  "auditor_bundle_invalid@5": ["The bundle holds a key that opens a credential that was still valid when the bundle was made ({log} #{idx}).", "Tell the fleet's owner: that credential was exposed."],
  "auditor_bundle_invalid@6": ["The delivery files changed after the bundle was made.", "Ask for a fresh copy."],
  genesis_mismatch: ["This bundle is for a different fleet than the genesis you pinned, or your pin is wrong.", "Ask the fleet's owner to read the pin to you again, by another channel."],
  fleet_id_mismatch: ["The fleet id does not follow from the fleet's root keys.", "Do not rely on the bundle."],
  manifest_chain: ["The fleet's chain of manifests or topologies is broken: a serial is missing or out of order, or the log address changed.", "Ask the fleet's owner."],
  sig_invalid: ["A signature does not verify ({path}).", "Ask the fleet's owner."],
  sig_threshold: ["An object has fewer valid signatures than the fleet requires ({path}).", "Ask the fleet's owner."],
  sig_key_unknown: ["Signed by a key the fleet does not know ({path}).", "Ask the fleet's owner."],
  checkpoint_format: ["A checkpoint is malformed ({path}).", "Ask for a fresh copy."],
  checkpoint_origin: ["A checkpoint belongs to another log or fleet ({path}).", "Ask the fleet's owner."],
  checkpoint_inconsistent: ["Two checkpoints of {log} do not agree: the log was forked or truncated.", "Keep the bundle; ask the fleet's owner and the witnesses."],
  not_yet_valid: ["A signature is dated in the future beyond the allowed clock difference.", "Check this computer's clock, then verify again."],
  inclusion_invalid: ["The records of {log} do not add up to its checkpoint: a record was changed, added or removed.", "Keep this report; ask the fleet's owner."],
  leaf_invalid: ["Record {log} #{idx} is malformed, or its key does not match it.", "Ask the fleet's owner."],
  leaf_evidence_invalid: ["Record {log} #{idx} carries a signature, certificate, ticket or receipt that does not verify.", "Keep this report; ask the fleet's owner."],
  receipt_missing: ["A read record has no signed receipt from its reader ({log} #{idx}).", "Ask the fleet's owner."],
  receipt_mismatch: ["A read record says something other than the receipt its reader signed ({log} #{idx}).", "Keep this report; ask the fleet's owner."],
  export_mismatch: ["The delivery record does not match this bundle: other contents, another export, or a time outside 24 hours of the bundle.", "Ask for a fresh copy."],
};
const FORMAT_REASON = ["A file is not in the expected format ({path}).", "Ask for a fresh copy; this verifier may also be too old."];
const FORMAT_CODES = /^(enc_|field_|size_exceeded|type_mismatch|version_unsupported|unknown_critical|crit_invalid)/;

// ---------- small helpers ----------
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
const $ = (id) => document.getElementById(id);
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function ts(sec) {
  const d = new Date(sec * 1000), p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}
const groups = (hex) => hex.match(/.{1,4}/g).join(" ");
const shortHex = (hex) => hex.slice(0, 8) + "..." + hex.slice(-4);
function prov(kind, text) { return el("span", { class: "prov " + kind }, el("i", { "aria-hidden": "true" }), text); }
function fill(s, w) {
  return s.replace("{path}", (w && w.path) || "unknown file").replace("{log}", (w && w.log) || "a log")
    .replace("{idx}", w && w.index >= 0 ? w.index : "?");
}
function plainReason(code, where) {
  const r = REASONS[code + "@" + (where && where.step)] || REASONS[code] || (FORMAT_CODES.test(code) ? FORMAT_REASON : null) ||
    ["A check failed; the code below names it.", "Keep this report; ask the fleet's owner."];
  return [fill(r[0], where), r[1]];
}
function announce(msg) { $("live").textContent = msg; }
function download(name, text) {
  const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: name });
  document.body.append(a); a.click(); a.remove();
}

// ---------- state ----------
const S = { files: null, name: "", pin: "", worker: null, ready: false, result: null, passed: new Set(), running: 0 };
const PAGE = decodeURIComponent(location.pathname.split("/").pop() || "");

// ---------- worker ----------
function b64bytes(s) {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(s);
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
let WASM = null;
function startWorker() {
  S.ready = false;
  const w = new Worker(URL.createObjectURL(new Blob([$("worker-src").textContent], { type: "text/javascript" })));
  w.onmessage = (ev) => onWorker(ev.data);
  w.onerror = (e) => fatal("The verifier could not start: " + e.message);
  WASM = WASM || b64bytes($("wasm").textContent.trim());
  w.postMessage({ type: "init", wasm: WASM });
  S.worker = w;
}
function onWorker(m) {
  if (m.type === "ready") { S.ready = true; updateVerify(); return; }
  if (m.type === "error") { fatal(m.message); return; }
  if (m.type === "progress") { progress(m); return; }
  if (m.type === "result") { S.result = JSON.parse(m.json); S.result.verdict === "accept" ? showAccept() : showRefused(); return; }
  if (m.type === "held") { heldResult(m.name, JSON.parse(m.json)); }
}
function fatal(msg) {
  render(el("main", { class: "narrow" }, el("div", { class: "verdict bad", role: "alert" },
    el("div", { class: "stone", "aria-hidden": "true" }, el("span", {}, "!")),
    el("div", {}, el("h1", { tabindex: "-1" }, "The verifier did not run"), el("p", {}, msg),
      el("p", { class: "hint" }, "Nothing was verified. Open this page in a current Chrome, Edge or Firefox.")))));
}

// ---------- loading a bundle ----------
function stripTop(map) {
  const keys = Object.keys(map);
  const tops = new Set(keys.map((k) => k.split("/")[0]));
  if (tops.size === 1 && keys.every((k) => k.includes("/")) && !keys.includes("SHA256SUMS")) {
    const t = [...tops][0] + "/", out = {};
    for (const k of keys) out[k.slice(t.length)] = map[k];
    return out;
  }
  return map;
}
function parseTar(buf) {
  const u8 = new Uint8Array(buf), map = {}, dec = new TextDecoder();
  const str = (o, n) => { const s = dec.decode(u8.subarray(o, o + n)); const z = s.indexOf("\0"); return z < 0 ? s : s.slice(0, z); };
  let off = 0, longName = null, paxPath = null;
  while (off + 512 <= u8.length) {
    if (u8.subarray(off, off + 512).every((b) => b === 0)) break;
    let name = str(off, 100);
    const size = parseInt(str(off + 124, 12).trim() || "0", 8);
    const type = String.fromCharCode(u8[off + 156] || 48);
    if (str(off + 257, 6).startsWith("ustar")) { const pre = str(off + 345, 155); if (pre) name = pre + "/" + name; }
    if (!Number.isFinite(size) || size < 0) throw new Error("not a tar file");
    const body = u8.subarray(off + 512, off + 512 + size);
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === "L") { longName = str(off - Math.ceil(size / 512) * 512, size); continue; }
    if (type === "x") { const m = /\d+ path=([^\n]*)\n/.exec(dec.decode(body)); paxPath = m ? m[1] : null; continue; }
    if (type === "g") continue;
    name = paxPath || longName || name; paxPath = longName = null;
    if (type !== "0" && type !== "\0") continue;
    name = name.replace(/^\.\//, "");
    if (!name || name.endsWith("/")) continue;
    map[name] = body.slice();
  }
  if (!Object.keys(map).length) throw new Error("no files in the tar");
  return stripTop(map);
}
async function readEntries(entry, prefix, map) {
  if (entry.isFile) {
    const f = await new Promise((res, rej) => entry.file(res, rej));
    map[prefix + entry.name] = new Uint8Array(await f.arrayBuffer());
  } else if (entry.isDirectory) {
    const r = entry.createReader();
    for (;;) {
      const batch = await new Promise((res, rej) => r.readEntries(res, rej));
      if (!batch.length) break;
      for (const e of batch) await readEntries(e, prefix + entry.name + "/", map);
    }
  }
}
function loaded(map, name) {
  S.files = map; S.name = name; S.result = null;
  const keys = Object.keys(map);
  const logs = new Set(keys.filter((k) => k.startsWith("logs/")).map((k) => k.split("/")[1]));
  const line = $("loaded");
  line.replaceChildren(keys.includes("SHA256SUMS")
    ? el("span", {}, "Loaded: ", el("b", {}, name), `, ${keys.length} files, ${logs.size} log${logs.size === 1 ? "" : "s"}`)
    : el("span", { class: "err" }, `${name} has no SHA256SUMS at its top level. Choose the bundle folder itself.`));
  announce(line.textContent);
  updateVerify();
}
async function fromFileList(list) {
  const map = {};
  for (const f of list) map[f.webkitRelativePath || f.name] = new Uint8Array(await f.arrayBuffer());
  const first = list[0] && (list[0].webkitRelativePath || "").split("/")[0];
  loaded(stripTop(map), first || "folder");
}
async function fromTar(file) {
  try { loaded(parseTar(await file.arrayBuffer()), file.name); }
  catch (e) { $("loaded").replaceChildren(el("span", { class: "err" }, `${file.name}: ${e.message}.`)); }
}
async function onDrop(ev) {
  ev.preventDefault(); $("drop").classList.remove("over");
  const items = [...(ev.dataTransfer.items || [])].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
  if (items.length === 1 && items[0].isFile && /\.tar$/i.test(items[0].name)) {
    return fromTar(await new Promise((res, rej) => items[0].file(res, rej)));
  }
  const map = {};
  for (const e of items) await readEntries(e, "", map);
  loaded(stripTop(map), items.length === 1 ? items[0].name : "dropped files");
}

// ---------- pin ----------
function normPin(s) { const h = s.replace(/\s+/g, "").toLowerCase().replace(/^sha256:/, ""); return /^[0-9a-f]{64}$/.test(h) ? h : null; }
function onPin() {
  const v = $("pin").value, h = normPin(v);
  $("pin").setAttribute("aria-invalid", v.trim() && !h ? "true" : "false");
  $("pin-err").textContent = v.trim() && !h ? "A genesis digest is 64 hex characters, optionally after sha256:." : "";
  $("readback").textContent = h ? groups(h) : "";
  S.pin = h ? "sha256:" + h : "";
  updateVerify();
}
function savedPins() { try { return JSON.parse(localStorage.getItem("jc.pins") || "[]"); } catch { return null; } }
function savePin() {
  const pins = savedPins(); if (!pins || !S.pin) return;
  const label = $("pin-label").value.trim(); if (!label) { $("pin-label").focus(); return; }
  pins.push({ label, pin: S.pin });
  try { localStorage.setItem("jc.pins", JSON.stringify(pins)); } catch { return; }
  renderPins(); announce("Pin saved on this computer as " + label);
}
function renderPins() {
  const pins = savedPins(), box = $("pins");
  if (!pins) { box.hidden = true; return; }
  const sel = el("select", { id: "pin-select", "aria-label": "Saved pins", onchange: (e) => { if (e.target.value) { $("pin").value = e.target.value; onPin(); } } },
    el("option", { value: "" }, pins.length ? "Use a saved pin..." : "No saved pins yet"),
    pins.map((p) => el("option", { value: p.pin }, p.label)));
  box.replaceChildren(el("div", { class: "row" }, sel,
    el("input", { id: "pin-label", class: "pin", style: "width:auto;flex:1;min-width:180px", placeholder: "Label, e.g. Fleet a, from contract annex 3" }),
    el("button", { class: "btn", type: "button", onclick: savePin }, "Save this pin")),
    el("p", { class: "hint" }, "Saved pins stay in this browser on this computer. A pin is never filled in from a bundle."));
}
function updateVerify() { const b = $("verify"); if (b) b.disabled = !(S.files && S.files.SHA256SUMS && S.pin && S.ready); }

// ---------- screens ----------
function render(node) { $("app").replaceChildren(node); const h = node.querySelector("h1"); if (h) h.focus(); }
function showStart() {
  render(el("main", { class: "narrow" },
    el("h1", { tabindex: "-1" }, "Verify an auditor bundle"),
    el("p", { class: "sub" }, "Everything happens on this computer. The bundle is never uploaded."),
    el("section", { class: "panel" }, el("h2", {}, "1. Bundle"),
      el("div", { id: "drop", class: "drop", ondragover: (e) => { e.preventDefault(); $("drop").classList.add("over"); },
        ondragleave: () => $("drop").classList.remove("over"), ondrop: onDrop },
        "Drop the bundle folder or its .tar file here", el("br"), el("br"),
        el("div", { class: "row", style: "justify-content:center" },
          el("button", { class: "btn", type: "button", onclick: () => $("in-dir").click() }, "Choose folder"),
          el("button", { class: "btn", type: "button", onclick: () => $("in-tar").click() }, "Choose .tar file"))),
      el("input", { id: "in-dir", type: "file", webkitdirectory: true, hidden: true, onchange: (e) => fromFileList([...e.target.files]) }),
      el("input", { id: "in-tar", type: "file", accept: ".tar", hidden: true, onchange: (e) => e.target.files[0] && fromTar(e.target.files[0]) }),
      el("p", { id: "loaded", class: "loaded" }, S.files ? "" : "No bundle loaded yet.")),
    el("section", { class: "panel" }, el("h2", {}, el("label", { for: "pin" }, "2. Genesis pin")),
      el("p", { style: "margin-top:0" }, "Get this digest from the fleet's owner by another channel than the bundle: a signed contract annex, a letter, or read aloud on a call."),
      el("input", { id: "pin", class: "pin", autocomplete: "off", spellcheck: "false", placeholder: "sha256:", "aria-describedby": "pin-err readback-hint", oninput: onPin }),
      el("div", { id: "pin-err", class: "err", role: "alert" }),
      el("div", { id: "readback", class: "readback", "aria-hidden": "true" }),
      el("p", { id: "readback-hint", class: "hint", style: "margin:0" }, "Your pin, in groups of 4, to read back."),
      el("div", { id: "pins", style: "margin-top:14px" }),
      el("p", { style: "text-align:right;margin:14px 0 0" },
        el("button", { id: "verify", class: "btn primary", type: "button", disabled: true, onclick: verify }, "Verify")))));
  if (S.files) loaded(S.files, S.name);
  if (S.pin) { $("pin").value = S.pin; onPin(); }
  renderPins(); updateVerify();
}
function stepList(stateOf) {
  return el("ol", { class: "steps", id: "steps" }, [1, 2, 3, 4, 5, 6].map((n) => {
    const [cls, text] = stateOf(n);
    return el("li", { class: cls, id: "step-" + n, "aria-current": cls === "run" ? "step" : false },
      el("span", { class: "n", "aria-hidden": "true" }, el("span", {}, n)),
      el("span", {}, el("span", { class: "sr" }, `Step ${n}: `), STEP_TITLES[n], cls === "run" ? el("div", { class: "prog" }, el("b", { id: "bar" })) : null),
      el("span", { class: "st" }, text));
  }));
}
function verify() {
  S.passed = new Set(); S.running = 1;
  render(el("main", { class: "narrow" },
    el("h1", { tabindex: "-1" }, "Checking the bundle on this computer"),
    el("p", { class: "sub" }, "The page stays usable while it runs. ",
      el("button", { class: "btn", type: "button", onclick: () => { S.worker.terminate(); startWorker(); showStart(); } }, "Cancel")),
    el("section", { class: "panel" }, stepList((n) => n === 1 ? ["run", "Running"] : ["", "Not started"]))));
  announce("Verification started.");
  S.worker.postMessage({ type: "verify", files: S.files, pin: S.pin });
}
function progress(m) {
  const li = $("step-" + m.step); if (!li) return;
  const st = li.querySelector(".st");
  if (m.passed) {
    S.passed.add(m.step);
    li.className = "ok"; li.removeAttribute("aria-current");
    st.textContent = "Passed" + (m.unit ? `: ${m.done} ${m.unit}` : "");
    const bar = li.querySelector(".prog"); if (bar) bar.remove();
    announce(`Step ${m.step} passed.`);
    const next = $("step-" + (m.step + 1));
    if (next && !S.passed.has(m.step + 1)) {
      next.className = "run"; next.setAttribute("aria-current", "step");
      next.querySelector(".st").textContent = "Running";
      next.children[1].append(el("div", { class: "prog" }, el("b", {})));
    }
    return;
  }
  st.textContent = "Running" + (m.log ? `: ${m.log}` : "") + (m.total ? `, ${m.done} of ${m.total}` : m.done ? `, ${m.done} ${m.unit}` : "");
  const b = li.querySelector(".prog b"); if (b && m.total) b.style.width = Math.round((100 * m.done) / m.total) + "%";
}

// ---------- refused ----------
function showRefused() {
  const r = S.result, w = r.where || { step: 0, index: -1 };
  const [why, next] = plainReason(r.code, w);
  const kids = [];
  if (r.code === "genesis_mismatch") {
    let bg = "";
    try { bg = (JSON.parse(new TextDecoder().decode(S.files["statement.json"])).genesis || "").replace(/^sha256:/, ""); } catch {}
    const mine = S.pin.replace(/^sha256:/, "");
    kids.push(el("p", { style: "margin:12px 0 0" }, "Your pin starts with ", el("b", {}, groups(mine.slice(0, 8))), ".",
      /^[0-9a-f]{8}/.test(bg) ? [" The bundle's genesis starts with ", el("b", {}, groups(bg.slice(0, 8))), "."] : null),
      el("p", { style: "margin:4px 0 0" }, "Only a match in all 16 groups counts: if the first groups agree, the rest still differ. Do not copy the digest from the bundle. " + next));
  } else kids.push(el("p", { style: "margin:12px 0 0" }, next));
  const loc = [w.path && "File " + w.path, w.log && "log " + w.log, w.index >= 0 && "record " + w.index].filter(Boolean).join(", ");
  render(el("main", { class: "narrow" },
    el("div", { class: "verdict bad", role: "alert" }, el("div", { class: "stone", "aria-hidden": "true" }, el("span", {}, "×")),
      el("div", {}, el("h1", { tabindex: "-1" }, "Not verified"),
        el("div", {}, el("b", {}, `Step ${w.step} of 6, ${STEP_NAMES[w.step] || "unknown"}: `), why),
        el("span", { class: "code" }, r.code), loc ? el("div", { class: "hint", style: "margin-top:6px" }, loc) : null, kids)),
    el("section", { class: "panel", style: "margin-top:20px" },
      stepList((n) => S.passed.has(n) ? ["ok", "Passed"] : n === w.step ? ["bad", "Failed"] : ["", "Not run"]),
      el("p", { style: "margin:14px 0 0" }, el("b", {}, "Nothing from this bundle is shown."), " Do not rely on any part of it."),
      el("div", { class: "row", style: "margin-top:12px" },
        el("button", { class: "btn primary", type: "button", onclick: showStart }, r.code === "genesis_mismatch" ? "Change pin" : "Start again"),
        el("button", { class: "btn", type: "button", onclick: () => download("jumpcheck-refusal.txt", refusalText()) }, "Save refusal report")))));
  announce("Not verified: " + r.code);
}
function refusalText() {
  const r = S.result, w = r.where || {};
  return ["jumpcheck auditor page: refused", `reason: ${r.code}`, `step: ${w.step} of 6 (${STEP_NAMES[w.step] || ""})`,
    w.path ? `file: ${w.path}` : "", w.log ? `log: ${w.log}` : "", w.index >= 0 ? `record: ${w.index}` : "",
    `pin: ${S.pin}`, `bundle: ${S.name}, ${Object.keys(S.files).length} files`, `page: ${PAGE}`, `checked: ${new Date().toISOString()}`,
    "", "Reproduce: jumpcheck-verify bundle -genesis " + S.pin + " <folder>"].filter((l) => l !== "").join("\n") + "\n";
}

// ---------- accepted ----------
const TABS = ["Summary", "Checkpoints", "Access ledger", "Approver decisions", "Release", "Notes", "Files"];
function showAccept(tab) {
  const R = S.result.report;
  const pin = S.pin.replace(/^sha256:/, "");
  const tablist = el("div", { class: "tabs", role: "tablist", "aria-label": "Verification report" },
    TABS.map((t, i) => el("button", { role: "tab", id: "tab-" + i, "aria-selected": String((tab || 0) === i), "aria-controls": "panel",
      tabindex: (tab || 0) === i ? "0" : "-1", onclick: () => selectTab(i), onkeydown: tabKeys }, t)));
  render(el("main", {},
    el("div", { class: "verdict" }, el("div", { class: "stone", "aria-hidden": "true" }, "✓"),
      el("div", {}, el("h1", { tabindex: "-1" }, "Verified"),
        el("div", {}, "This bundle is the genuine record of the fleet you pinned. Nothing in it was changed after it was written."),
        el("div", { style: "font-size:13.5px;margin-top:4px" }, `Your pin matched in all 16 groups (sha256:${groups(pin.slice(0, 8))} ... ${groups(pin.slice(-8))}).`),
        el("div", { class: "not", style: "font-size:13.5px" }, "Checked on this computer by this page. The same checks as jumpcheck-verify bundle."))),
    tablist, el("div", { id: "panel", role: "tabpanel", tabindex: "0" })));
  selectTab(tab || 0, true);
  announce("Verified.");
}
function tabKeys(e) {
  const i = Number(e.target.id.slice(4));
  const j = e.key === "ArrowRight" ? (i + 1) % TABS.length : e.key === "ArrowLeft" ? (i + TABS.length - 1) % TABS.length :
    e.key === "Home" ? 0 : e.key === "End" ? TABS.length - 1 : -1;
  if (j >= 0) { e.preventDefault(); selectTab(j); $("tab-" + j).focus(); }
}
function selectTab(i, initial) {
  TABS.forEach((_, k) => { const b = $("tab-" + k); b.setAttribute("aria-selected", String(k === i)); b.tabIndex = k === i ? 0 : -1; });
  const p = $("panel"); p.setAttribute("aria-labelledby", "tab-" + i);
  p.replaceChildren(...[summary, checkpoints, ledger, decisions, release, notes, files][i](S.result.report));
}
function lastSizes(R) { const m = {}; for (const c of R.Checkpoints || []) m[c.Log] = c.Size; return m; }
// coverage: the nodes of the newest verified topology against the logs this bundle carries checkpoints for.
function coverage(R) {
  const logs = new Set((R.Checkpoints || []).map((c) => c.Log));
  const nodes = R.Nodes || [];
  const covered = nodes.filter((n) => logs.has(n)), missing = nodes.filter((n) => !logs.has(n));
  return { nodes, covered, missing };
}
function coverageText(R) {
  const c = coverage(R);
  if (!c.nodes.length) return "No topology node list in this bundle.";
  return `Nodes in this fleet: ${c.nodes.length}. Covered: ${c.covered.length}` + (c.covered.length ? ` (${c.covered.join(", ")})` : "") +
    "." + (c.missing.length ? ` Not covered: ${c.missing.join(", ")}.` : " All nodes are covered.");
}
function custodyText(R) {
  return { opener: "Only the fleet owner's opener can open sealed details",
    single_party: "The operator can open sealed details (single party)",
    keyless: "Nobody online can open sealed details (keyless)" }[R.Custody] || ("Custody " + (R.Custody || "unknown"));
}
function witnessText(R) {
  const cps = R.Checkpoints || [], names = R.WitnessNames || [];
  const minCos = cps.length ? Math.min(...cps.map((c) => c.Cosigned)) : 0;
  return `${minCos} of ${names.length} witness${names.length === 1 ? "" : "es"} co-signed every checkpoint` +
    (names.length ? `: ${names.join(", ")}` : "") + ".";
}
const GLOSSARY = [
  ["Genesis pin", "The fingerprint of the fleet's first signed description. It names the fleet; you got it from the owner, not from the bundle."],
  ["Record", "One logged event: a login, a session's end, a read. Records are chained, so none can be changed or removed without showing."],
  ["Checkpoint", "A signed summary of a log at a moment. Everything up to it is covered; anything after it is not."],
  ["Witness", "An independent party that co-signs checkpoints, so the operator cannot show you one history and someone else another."],
  ["Quorum", "How many witnesses must co-sign. Fewer than a majority means two groups of witnesses could each sign a different history."],
  ["ctl log", "The controller's own log: approvals, refusals and reads of evidence. The operator keeps it."],
  ["Operator statement", "Something the operator vouches for but cannot prove with a signature, such as a refusal or that nothing was left out."],
  ["Custody", "Who holds the key that opens sealed details. The fleet's owner declares it; a bundle cannot show where a key lives."],
  ["Epoch marker", "A record that only marks the start of a new key period. It holds no access, so it is not opened."],
];
function spanText(span) {
  const a = ts(span[0]).slice(0, -13), b = ts(span[1]).slice(0, -13);
  return a === b ? `on ${a}` : `between ${a} and ${b}`;
}
function summary(R) {
  const sizes = lastSizes(R), notOpened = R.Leaves - R.Opened, cov = coverage(R);
  const accesses = (R.Accesses || []).length;
  const span = accesses ? [Math.min(...R.Accesses.map((a) => a.Time)), Math.max(...R.Accesses.map((a) => a.Time))] : null;
  const card = el("section", { class: "panel" }, el("h2", {}, "What you can rely on"), el("ul", { class: "plain" },
    el("li", {}, accesses ? `Every one of the ${accesses} accesses listed happened, by the holder of the ticket shown, ${spanText(span)}.` : "No access was opened in this bundle."),
    el("li", {}, "Every access had the approvals listed; each approver signed with their own key."),
    el("li", {}, witnessText(R) + " Who runs them is declared by the fleet, not shown by the bundle."),
    el("li", { class: cov.missing.length ? "warn-line" : "" }, coverageText(R)),
    el("li", {}, custodyText(R) + ", as declared by the fleet's owner.")),
    el("details", { style: "margin-top:12px" }, el("summary", {}, "What do these words mean?"),
      el("dl", { class: "kv" }, GLOSSARY.map(([t, d]) => [el("dt", {}, t), el("dd", {}, d)]))));
  const out = el("div", { class: "two" },
    el("section", { class: "panel" }, el("dl", { class: "kv" },
      el("dt", {}, "Fleet"), el("dd", {}, shortHex(R.Fleet)),
      el("dt", {}, "Made"), el("dd", {}, `${ts(R.Created)}, export ${R.ExportID}`),
      el("dt", {}, "Chains"), el("dd", {}, `${R.Manifests} manifest${R.Manifests === 1 ? "" : "s"}, ${R.Topologies} topolog${R.Topologies === 1 ? "y" : "ies"}`),
      el("dt", {}, "Records"), el("dd", {}, `${R.Leaves} verified; ${R.Opened} opened` + (notOpened ? `, ${notOpened} not opened (epoch markers, or no key in this bundle)` : "")),
      el("dt", {}, "Covers"), el("dd", {}, "logs " + Object.entries(sizes).map(([l, s]) => `${l} (${s} records)`).join(", ") + ", up to their last witnessed checkpoints"),
      R.ReleaseTo ? [el("dt", {}, "Released to"), el("dd", {}, `${R.ReleaseTo}, ${tierName(R.ReleaseTier)} `, prov("v", "signed by " + R.ReleaseTo))] : null),
      el("div", { class: "row", style: "margin-top:18px" },
        el("button", { class: "btn", type: "button", onclick: () => download(`jumpcheck-verification-${R.ExportID}.txt`, reportText(R)) }, "Save verification report"),
        el("button", { class: "btn", type: "button", "aria-expanded": "false", onclick: (e) => {
          const box = $("cmds"), open = box.hidden; box.hidden = !open; e.target.setAttribute("aria-expanded", String(open)); } }, "Show the command to reproduce")),
      el("div", { id: "cmds", hidden: true, style: "margin-top:12px" },
        el("pre", { class: "cmd" }, `jumpcheck-verify bundle -genesis ${S.pin} <folder>\ncd <folder> && sha256sum -c SHA256SUMS && (cd release && sha256sum -c SHA256SUMS)`))),
    el("section", { class: "panel" }, el("h2", {}, "What this proves"), el("ul", { class: "plain" },
      el("li", {}, "The records in these logs are exactly what the fleet logged, and the witnesses saw the same history (quorum per checkpoint under Checkpoints)."),
      el("li", {}, "Each access in the ledger used a ticket that the listed approvers signed on their own keys."),
      R.ReleaseTo ? el("li", {}, `This bundle was released to ${R.ReleaseTo}, who signed for it with the reason under Release.`) : null),
      el("h2", { style: "margin-top:18px" }, "What this does not prove"), el("ul", { class: "plain not" },
        el("li", {}, "That every read and every refusal was logged. The controller's own log is kept by the operator: approvals in it carry the approvers' signatures, but refusals and its completeness rest on the operator's word."),
        el("li", {}, "Anything after the last checkpoint of each log."),
        cov.missing.length ? el("li", {}, `Anything on ${cov.missing.join(", ")}: this bundle has no records of ${cov.missing.length === 1 ? "that node" : "those nodes"}.`) : null,
        el("li", {}, "What was done inside a session: no session content is recorded."),
        el("li", {}, "What was changed on the target. That is in the plant's change records and the target's own log."))));
  return [card, out];
}
function tierName(t) { return { t0: "T0, counts only", t1: "T1, pseudonymous", t2: "T2, identified" }[t] || t || "unknown tier"; }
function checkpoints(R) {
  const warn = (R.Checkpoints || []).find((c) => c.Warnings && c.Warnings.length);
  return [el("section", { class: "panel" }, el("h2", {}, "Checkpoints ", prov("v", "Verified")),
    warn ? el("div", { class: "warn", role: "note" }, `Witness quorum ${warn.Quorum} of ${warn.Witnesses} is not a strict majority: two disjoint witness sets could each have cosigned a different view of this log. A split view is possible and this bundle alone would not show it.`) : null,
    el("table", {}, el("thead", {}, el("tr", {}, ["Log", "Size", "Cosigned", "Quorum", ""].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, (R.Checkpoints || []).map((c) => el("tr", {}, el("td", {}, c.Log), el("td", {}, c.Size),
        el("td", {}, `${c.Cosigned} of ${c.Witnesses} witnesses`), el("td", {}, c.Quorum),
        el("td", {}, c.Warnings && c.Warnings.length ? c.Warnings.join(", ") : ""))))))];
}
function exceptional(a) { return !a.Closed || !a.Approvers || !a.Approvers.length || a.NotAfter - a.NotBefore > 8 * 3600; }
function ledger(R, only) {
  const list = (R.Accesses || []).filter((a) => !only || exceptional(a));
  const box = el("section", { class: "panel" },
    el("div", { class: "row", style: "justify-content:space-between" }, el("h2", { style: "margin:0" }, "Access ledger ", prov("v", "Verified: decoded from verified records only")),
      el("label", {}, el("input", { type: "checkbox", checked: !!only, onchange: (e) => $("panel").replaceChildren(...ledger(R, e.target.checked)) }), " Exceptions only")),
    el("p", { class: "hint" }, "Exceptions: no close record in this bundle, no approvers, or a window longer than 8 hours."),
    list.length ? el("table", {}, el("thead", {}, el("tr", {}, ["When (UTC)", "Who", "Target", "Path", "Window", "Ticket", "Approvers", "Session"].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, list.map((a) => el("tr", {},
        el("td", {}, ts(a.Time).replace(" UTC", "")), el("td", {}, a.Principal), el("td", {}, `${a.Kind || ""} ${a.Target || ""}`.trim() || "-", a.Rule ? el("div", { class: "hint" }, "rule " + a.Rule) : null),
        el("td", {}, (a.Path || []).join(" > ") || "-", el("div", { class: "hint" }, "on " + a.Log)),
        el("td", {}, a.NotBefore ? `${ts(a.NotBefore).slice(-12, -4)} to ${ts(a.NotAfter).slice(-12, -4)}` : "-"),
        el("td", {}, a.TicketID ? shortHex(a.TicketID) : "-", a.ChangeRef ? el("div", { class: "hint" }, "change " + a.ChangeRef) : null, a.Scope ? el("div", { class: "hint" }, "scope " + a.Scope) : null),
        el("td", {}, (a.Approvers || []).join(", ") || "none"),
        el("td", {}, a.Closed ? `closed after ${Math.round(a.DurMS / 1000)} s` : "No close record in this bundle"))))) :
      el("p", {}, only ? "No exceptions." : "No access records were opened in this bundle."));
  return [box];
}
function decisions(R) {
  const ids = Object.keys(R.Decisions || {});
  return [el("section", { class: "panel" }, el("h2", {}, "Approver decisions (from the ctl log)"),
    ids.length ? ids.map((id) => el("div", { style: "margin-bottom:14px" }, el("b", {}, "Ticket " + shortHex(id)),
      el("table", {}, el("tbody", {}, R.Decisions[id].map((d) => {
        const [who, what] = d.split(" ");
        return el("tr", {}, el("td", {}, who), el("td", {}, what),
          el("td", {}, what === "approve" ? prov("v", `Verified: ${who}'s signature over the segment`) : prov("o", "Operator statement: a deny carries no signature")));
      }))))) : el("p", {}, "No approver decisions were opened in this bundle."))];
}
function release(R) {
  return [el("section", { class: "panel" }, el("h2", {}, "Release (this bundle's own delivery)"),
    R.ReleaseTo ? el("dl", { class: "kv" },
      el("dt", {}, "Released to"), el("dd", {}, R.ReleaseTo, " ", prov("v", "Verified")),
      el("dt", {}, "Tier"), el("dd", {}, tierName(R.ReleaseTier)),
      el("dt", {}, "Time"), el("dd", {}, `${ts(R.ReleaseTime)}, ${R.ReleaseTime - R.Created} s after the bundle was made`),
      el("dt", {}, "Reason"), el("dd", {}, R.ReleaseReason ? `"${R.ReleaseReason}", signed by ${R.ReleaseTo}` : "none given")) :
      el("p", {}, "No release record.")),
    el("section", { class: "panel" }, el("h2", {}, "Check my receipts"),
      el("p", { style: "margin-top:0" }, "If you received this bundle, or read from this fleet, choose the receipts you kept. Each is checked against the verified records of this bundle, on this computer."),
      el("button", { class: "btn", type: "button", onclick: () => $("in-held").click() }, "Choose receipt files"),
      el("input", { id: "in-held", type: "file", multiple: true, hidden: true, onchange: async (e) => {
        $("held").replaceChildren();
        for (const f of e.target.files) S.worker.postMessage({ type: "held", name: f.name, receipt: new Uint8Array(await f.arrayBuffer()), now: Math.floor(Date.now() / 1000) });
      } }),
      el("ul", { id: "held", class: "plain", "aria-live": "polite", style: "margin-top:12px" }))];
}
function heldResult(name, r) {
  let li;
  if (r.state === "logged") li = el("li", {}, el("b", {}, name + ": "), prov("v", "In the log"), " A verified read record in this bundle carries exactly this receipt.");
  else if (r.state === "pending") li = el("li", {}, el("b", {}, name + ": "), "Too recent to judge. No checkpoint in this bundle covers it yet. Check again after ", ts(r.until), " with a newer bundle.");
  else if (r.code === "receipt_unlogged") li = el("li", {}, el("b", {}, name + ": "), prov("f", "Not in the log"), " The fleet holds no record of this read. (receipt_unlogged)",
    el("div", { class: "hint" }, "If you also hold the answer and it contains leaf keys that match this fleet's records, together they prove the read took place. Otherwise this is a finding to raise with the fleet's owner, not a proof."));
  else li = el("li", {}, el("b", {}, name + ": "), prov("f", "Failed check"), ` Not a valid receipt of a reader of this fleet. (${r.code})`);
  $("held").append(li);
}
function notes(R) {
  return [el("section", { class: "panel" }, el("h2", {}, "Notes"), el("ul", { class: "plain" }, (R.Notes || []).map((n) => el("li", {}, n[0].toUpperCase() + n.slice(1) + "."))))];
}
function files() {
  const keys = Object.keys(S.files).sort();
  return [el("section", { class: "panel" }, el("h2", {}, `Files (${keys.length})`),
    el("p", { class: "hint" }, "Every file listed in SHA256SUMS and release/SHA256SUMS matched its hash. README.md is not checked: it is the fleet's own text."),
    el("ul", { class: "files" }, keys.map((k) => el("li", {}, k))))];
}
function reportText(R) {
  const L = ["jumpcheck auditor page: verified", `pin: ${S.pin}`, `fleet: ${R.Fleet}`, `made: ${ts(R.Created)}, export ${R.ExportID}`,
    `chains: ${R.Manifests} manifests, ${R.Topologies} topologies`, `records: ${R.Leaves} verified, ${R.Opened} opened`,
    `coverage: ${coverageText(R)}`, `witnesses: ${witnessText(R)} (declared by the fleet)`, `custody: ${custodyText(R)} (declared by the fleet's owner)`,
    "", "checkpoints"];
  for (const c of R.Checkpoints || []) L.push(`  ${c.Log} size ${c.Size} cosigned ${c.Cosigned} of ${c.Witnesses}, quorum ${c.Quorum}${c.Warnings && c.Warnings.length ? "  warning: " + c.Warnings.join(", ") : ""}`);
  L.push("", "access ledger (decoded from verified records)");
  for (const a of R.Accesses || []) L.push(`  ${ts(a.Time)}  ${a.Principal} on ${a.Log}`, `    ticket ${a.TicketID}, change ${a.ChangeRef || "-"}, scope ${a.Scope}`,
    `    path ${(a.Path || []).join(" > ")}, to ${a.Kind} ${a.Target} (rule ${a.Rule})`, `    window ${ts(a.NotBefore)} to ${ts(a.NotAfter)}`,
    `    approvers ${(a.Approvers || []).join(", ") || "-"}`, a.Closed ? `    closed after ${Math.round(a.DurMS / 1000)}s` : "    no close record in the bundle");
  if (R.ReleaseTo) L.push("", "release", `  ${R.ReleaseTo} (${R.ReleaseTier}) at ${ts(R.ReleaseTime)}`, R.ReleaseReason ? `  reason, signed by the reader: "${R.ReleaseReason}"` : "");
  L.push("", "notes", ...(R.Notes || []).map((n) => "  - " + n), "", `page: ${PAGE}`, `checked: ${new Date().toISOString()}`,
    `reproduce: jumpcheck-verify bundle -genesis ${S.pin} <folder>`);
  return L.filter((l) => l !== "").join("\n") + "\n";
}

// ---------- test hooks (drive the page without a file picker) ----------
window.jcTest = {
  load(mapB64, name) { const m = {}; for (const [k, v] of Object.entries(mapB64)) m[k] = b64bytes(v); loaded(m, name || "bundle"); },
  loadTar(b64, name) { try { loaded(parseTar(b64bytes(b64).buffer), name || "bundle.tar"); } catch (e) { $("loaded").textContent = e.message; } },
  pin(p) { $("pin").value = p; onPin(); },
  verify() { verify(); },
  held(name, b64) { S.worker.postMessage({ type: "held", name, receipt: b64bytes(b64), now: Math.floor(Date.now() / 1000) }); },
  tab(i) { selectTab(i); },
  ready: () => S.ready,
};

$("page-name").textContent = PAGE ? "This page: " + PAGE : "";
startWorker();
showStart();
