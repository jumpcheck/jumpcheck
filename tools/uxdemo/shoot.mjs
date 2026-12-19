// usage: node shoot.mjs <chrome exe> <dir with NN.html> <profile dir>: writes NN.png next to each page
import { spawn } from "node:child_process";
import { readdirSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
const [exe, dir, prof] = process.argv.slice(2);
mkdirSync(prof, { recursive: true });
const port = 9800 + Math.floor(Math.random() * 100);
const proc = spawn(exe, ["--headless=new", "--disable-gpu", "--hide-scrollbars", `--remote-debugging-port=${port}`, `--user-data-dir=${prof}`, "--window-size=1244,900", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ws;
for (let i = 0; i < 60 && !ws; i++) { await sleep(500); try { const p = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((x) => x.type === "page"); if (p) ws = await new Promise((res, rej) => { const w = new WebSocket(p.webSocketDebuggerUrl); w.onopen = () => res(w); w.onerror = rej; }); } catch {} }
let id = 0; const wait = new Map();
ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.id && wait.has(m.id)) { wait.get(m.id)(m); wait.delete(m.id); } };
const call = (method, params = {}) => new Promise((res) => { const i = ++id; wait.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
await call("Page.enable"); await call("Runtime.enable");
for (const f of readdirSync(dir).filter((x) => x.endsWith(".html")).sort()) {
  await call("Emulation.setDeviceMetricsOverride", { width: 1244, height: 900, deviceScaleFactor: 1, mobile: false });
  await call("Emulation.setDeviceMetricsOverride", { width: 1244, height: 100, deviceScaleFactor: 1, mobile: false }); await call("Page.navigate", { url: pathToFileURL(join(dir, f)).href }); await sleep(600);
  const h = (await call("Runtime.evaluate", { expression: "document.documentElement.scrollHeight", returnByValue: true })).result.result.value;
  await call("Emulation.setDeviceMetricsOverride", { width: 1244, height: h, deviceScaleFactor: 2, mobile: false }); await sleep(200);
  const s = await call("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(dir, f.replace(".html", ".png")), Buffer.from(s.result.data, "base64"));
  console.log(f, h);
}
proc.kill(); process.exit(0);
