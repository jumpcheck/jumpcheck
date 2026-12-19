// End-to-end check of the built auditor page in a real browser, opened from disk (file://).
// usage: node tools/auditorpage/e2e.mjs <cdp|bidi> <browser exe> <page.html> <bundle dir> <bundle.tar> <genesis> <shots dir> <profile dir>
// Scenarios: accept (folder), accept (tar), wrong pin, unlisted file, held receipts. Exit 1 when any fails.
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";

const [mode, exe, page, bundle, tar, genesis, shots, prof] = process.argv.slice(2);
const tag = mode === "cdp" ? (exe.toLowerCase().includes("edge") ? "edge" : "chrome") : "firefox";
mkdirSync(shots, { recursive: true }); mkdirSync(prof, { recursive: true });
const port = 9400 + Math.floor(Math.random() * 400);
const args = mode === "cdp"
  ? ["--headless=new", "--disable-gpu", "--hide-scrollbars", `--remote-debugging-port=${port}`, `--user-data-dir=${prof}`, "--window-size=1280,900", "about:blank"]
  : ["--headless", `--remote-debugging-port=${port}`, "--profile", prof, "--no-remote"];
const proc = spawn(exe, args, { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const quit = (code) => { try { proc.kill(); } catch {} process.exit(code); };
setTimeout(() => { console.log(`${tag}: timeout`); quit(2); }, 240000);

const walk = (d) => readdirSync(d).flatMap((n) => statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]);
const files = {};
for (const f of walk(bundle)) files[relative(bundle, f).split(sep).join("/")] = readFileSync(f).toString("base64");
const tarB64 = readFileSync(tar).toString("base64");
const receipt = files["release/receipt.json"];

const open = (u) => new Promise((res, rej) => { const ws = new WebSocket(u); ws.onopen = () => res(ws); ws.onerror = rej; });
let ws;
for (let i = 0; i < 80 && !ws; i++) {
  await sleep(500);
  try {
    if (mode === "cdp") {
      const p = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((x) => x.type === "page");
      if (p) ws = await open(p.webSocketDebuggerUrl);
    } else ws = await open(`ws://127.0.0.1:${port}/session`);
  } catch {}
}
if (!ws) { console.log(`${tag}: no connection`); quit(2); }
let id = 0; const wait = new Map();
ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.id && wait.has(m.id)) { wait.get(m.id)(m); wait.delete(m.id); } };
const call = (method, params = {}) => new Promise((res) => { const i = ++id; wait.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });

let ctx;
const url = page.startsWith("file:") ? page : pathToFileURL(page).href;
if (mode === "cdp") { await call("Page.enable"); await call("Runtime.enable"); }
else {
  await call("session.new", { capabilities: {} });
  ctx = (await call("browsingContext.getTree", {})).result.contexts[0].context;
  await call("browsingContext.setViewport", { context: ctx, viewport: { width: 1280, height: 900 } });
}
async function ev(expr) {
  if (mode === "cdp") { const r = await call("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true }); return r.result?.result?.value; }
  const r = await call("script.evaluate", { expression: expr, target: { context: ctx }, awaitPromise: true, resultOwnership: "none" });
  return r.result?.result?.value;
}
async function nav() {
  if (mode === "cdp") await call("Page.navigate", { url }); else await call("browsingContext.navigate", { context: ctx, url, wait: "complete" });
  for (let i = 0; i < 120; i++) { await sleep(250); if (await ev("!!(window.jcTest && jcTest.ready())")) return true; }
  console.log(`${tag}: verifier not ready; page says: ` + String(await ev("document.getElementById('app').innerText")).slice(0, 300));
  return false;
}
async function until(expr, ms = 30000) { for (let t = 0; t < ms; t += 200) { if (await ev(expr)) return true; await sleep(200); } return false; }
async function shot(name, dark) {
  if (mode === "cdp") {
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: dark ? "dark" : "light" }] });
    await sleep(150);
    const s = await call("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(join(shots, `${tag}-${name}${dark ? "-dark" : ""}.png`), Buffer.from(s.result.data, "base64"));
    await call("Emulation.setEmulatedMedia", { features: [] });
  } else {
    const s = await call("browsingContext.captureScreenshot", { context: ctx, origin: "document" });
    writeFileSync(join(shots, `${tag}-${name}.png`), Buffer.from(s.result.data, "base64"));
  }
}
const h1 = "document.querySelector('h1') && document.querySelector('h1').textContent";
const results = [];
async function scenario(name, fn) {
  try { const ok = await fn(); results.push([name, !!ok]); console.log(`${tag}: ${ok ? "pass" : "FAIL"}  ${name}`); }
  catch (e) { results.push([name, false]); console.log(`${tag}: FAIL  ${name}: ${e.message}`); }
}
const J = JSON.stringify;

await scenario("page loads, verifier ready, CSP holds", async () => {
  if (!await nav()) return false;
  return await ev(`fetch("https://csp-probe.invalid/").then(() => false, () => true)`);
});
await scenario("accept: folder", async () => {
  await ev(`jcTest.load(${J(files)}, "auditor-bundle")`);
  await ev(`jcTest.pin(${J(genesis)})`);
  if (tag === "chrome") await shot("start");
  await ev(`jcTest.verify()`);
  if (!await until(`${h1} === "Verified"`)) return false;
  await shot("verdict"); if (tag === "chrome") await shot("verdict", true);
  const sum = await ev(`document.getElementById("app").innerText`);
  if (!sum.includes("Not covered: node-2") || !sum.includes("matched in all 16 groups") || !sum.includes("What you can rely on")) return false;
  await ev(`jcTest.tab(2)`); if (tag === "chrome") await shot("ledger");
  const ledger = await ev(`document.getElementById("panel").innerText`);
  await ev(`jcTest.tab(4)`);
  await ev(`jcTest.held("receipt.json", ${J(receipt)})`);
  await ev(`jcTest.held("junk.json", ${J(Buffer.from("not a receipt").toString("base64"))})`);
  await until(`document.querySelectorAll("#held li").length === 2`);
  if (tag === "chrome") await shot("release");
  const held = await ev(`document.getElementById("held").innerText`);
  return ledger.includes("alice") && ledger.includes("approver-carol, approver-dave") && held.includes("In the log") && held.includes("Failed check");
});
await scenario("accept: tar", async () => {
  await nav();
  await ev(`jcTest.loadTar(${J(tarB64)}, "auditor-bundle.tar")`);
  const line = await ev(`document.getElementById("loaded").textContent`);
  await ev(`jcTest.pin(${J(genesis)})`); await ev(`jcTest.verify()`);
  return /Loaded: auditor-bundle\.tar, \d+ files, 3 logs/.test(line) && await until(`${h1} === "Verified"`);
});
await scenario("refuse: wrong pin, 8-hex prefixes only", async () => {
  await nav();
  await ev(`jcTest.load(${J(files)}, "auditor-bundle")`);
  await ev(`jcTest.pin("sha256:" + "0".repeat(64))`); await ev(`jcTest.verify()`);
  if (!await until(`${h1} === "Not verified"`)) return false;
  await shot("refused"); if (tag === "chrome") await shot("refused", true);
  const t = await ev(`document.getElementById("app").innerText`);
  const hex = genesis.replace(/^sha256:/, ""), g8 = hex.slice(0, 4) + " " + hex.slice(4, 8), g12 = hex.slice(0, 12);
  return t.includes("genesis_mismatch") && t.includes("Step 2 of 6") && t.includes(g8) && !t.includes(g12);
});
await scenario("refuse: unlisted file, located at step 1", async () => {
  await nav();
  const f = { ...files, "notes.txt": Buffer.from("x").toString("base64") };
  await ev(`jcTest.load(${J(f)}, "auditor-bundle")`);
  await ev(`jcTest.pin(${J(genesis)})`); await ev(`jcTest.verify()`);
  if (!await until(`${h1} === "Not verified"`)) return false;
  const t = await ev(`document.getElementById("app").innerText`);
  return t.includes("auditor_bundle_invalid") && t.includes("Step 1 of 6") && t.includes("File notes.txt");
});
await scenario("phone width renders without horizontal scroll", async () => {
  if (mode !== "cdp") return true;
  await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  await nav();
  await ev(`jcTest.load(${J(files)}, "auditor-bundle")`); await ev(`jcTest.pin(${J(genesis)})`); await ev(`jcTest.verify()`);
  await until(`${h1} === "Verified"`);
  if (tag === "chrome") await shot("phone");
  const ok = await ev(`document.documentElement.scrollWidth <= window.innerWidth + 1`);
  await call("Emulation.clearDeviceMetricsOverride");
  return ok;
});

const failed = results.filter((r) => !r[1]).length;
console.log(`${tag}: ${results.length - failed} of ${results.length} passed`);
quit(failed ? 1 : 0);
