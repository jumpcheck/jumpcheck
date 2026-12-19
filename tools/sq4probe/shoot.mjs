// Drive a local browser over CDP (Chrome, Edge) or WebDriver BiDi (Firefox): open the probe from disk, wait until
// its title reports the checks are done, print the title and the check lines, save a screenshot.
// usage: node shoot.mjs <cdp|bidi> <browser exe> <file url> <out.png> <profile dir>
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";

const [mode, exe, url, out, prof] = process.argv.slice(2);
const port = mode === "cdp" ? 9333 : 9334;
mkdirSync(prof, { recursive: true });
const args = mode === "cdp"
  ? ["--headless=new", "--disable-gpu", "--hide-scrollbars", `--remote-debugging-port=${port}`, `--user-data-dir=${prof}`, "--window-size=1100,640", "about:blank"]
  : ["--headless", `--remote-debugging-port=${port}`, "--profile", prof, "--no-remote", "--width=1100", "--height=640"];
const proc = spawn(exe, args, { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const done = (code) => { try { proc.kill(); } catch {} process.exit(code); };
setTimeout(() => { console.log("timeout"); done(2); }, 90000);

async function rpc(ws) {
  let id = 0; const wait = new Map();
  ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.id && wait.has(m.id)) { wait.get(m.id)(m); wait.delete(m.id); } };
  return (method, params = {}, extra = {}) => new Promise((res) => { const i = ++id; wait.set(i, res); ws.send(JSON.stringify({ id: i, method, params, ...extra })); });
}
const open = (u) => new Promise((res, rej) => { const ws = new WebSocket(u); ws.onopen = () => res(ws); ws.onerror = rej; });
const STATE = `document.title + "\\n" + [...document.querySelectorAll("li")].map(l => l.innerText.replace(/\\n+/g, " | ")).join("\\n")`;

let ws;
for (let i = 0; i < 60 && !ws; i++) {
  await sleep(500);
  try {
    if (mode === "cdp") {
      const t = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
      const p = t.find((x) => x.type === "page");
      if (p) ws = await open(p.webSocketDebuggerUrl);
    } else ws = await open(`ws://127.0.0.1:${port}/session`);
  } catch {}
}
if (!ws) { console.log("no connection"); done(2); }
const call = await rpc(ws);

if (mode === "cdp") {
  await call("Page.enable");
  await call("Page.navigate", { url });
  let state = "";
  for (let i = 0; i < 120; i++) {
    await sleep(500);
    const r = await call("Runtime.evaluate", { expression: STATE, returnByValue: true });
    state = r.result?.result?.value || "";
    if (/checks (passed|failed)/.test(state.split("\n")[0])) break;
  }
  console.log(state);
  const s = await call("Page.captureScreenshot", { format: "png" });
  writeFileSync(out, Buffer.from(s.result.data, "base64"));
} else {
  await call("session.new", { capabilities: {} });
  const tree = await call("browsingContext.getTree", {});
  const ctx = tree.result.contexts[0].context;
  await call("browsingContext.setViewport", { context: ctx, viewport: { width: 1100, height: 640 } });
  await call("browsingContext.navigate", { context: ctx, url, wait: "complete" });
  let state = "";
  for (let i = 0; i < 120; i++) {
    await sleep(500);
    const r = await call("script.evaluate", { expression: STATE, target: { context: ctx }, awaitPromise: false });
    state = r.result?.result?.value || "";
    if (/checks (passed|failed)/.test(state.split("\n")[0])) break;
  }
  console.log(state);
  const s = await call("browsingContext.captureScreenshot", { context: ctx });
  writeFileSync(out, Buffer.from(s.result.data, "base64"));
}
done(0);
