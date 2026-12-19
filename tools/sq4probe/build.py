"""Build the SQ4 probe: one self-contained HTML file (verifier wasm, wasm_exec.js, demo bundle, B612) named by digest."""
import base64, hashlib, json, pathlib, subprocess

HERE = pathlib.Path(__file__).parent
REPO = HERE.parents[1]
GOROOT = subprocess.run(["go", "env", "GOROOT"], capture_output=True, text=True).stdout.strip()
b64 = lambda b: base64.b64encode(b).decode()

wasm = b64((HERE / "verifier.wasm").read_bytes())
wasm_exec = (pathlib.Path(GOROOT) / "lib/wasm/wasm_exec.js").read_text(encoding="utf-8")
bundle_dir = REPO / "demo/auditor-bundle"
files = {p.relative_to(bundle_dir).as_posix(): b64(p.read_bytes()) for p in sorted(bundle_dir.rglob("*")) if p.is_file()}
font = b64((REPO / "brand/fonts/b612-latin-400.ttf").read_bytes())
fontb = b64((REPO / "brand/fonts/b612-latin-700.ttf").read_bytes())
PIN = "sha256:660b8c040b473366968d6187d2726bf4a3f65294e805802a6acaa8fb54a72ef3"

worker = wasm_exec + r"""
self.jcReady = () => self.postMessage({ready: true});
self.onmessage = async (ev) => {
  const m = ev.data;
  if (m.wasm) {
    try {
      const go = new Go();
      const t0 = performance.now();
      const {instance} = await WebAssembly.instantiate(m.wasm, go.importObject);
      self.postMessage({instantiated: Math.round(performance.now() - t0)});
      go.run(instance);
    } catch (e) { self.postMessage({error: "instantiate: " + e}); }
    return;
  }
  self.postMessage({job: m.job, result: self.jcVerify(m.files, m.pin)});
};
"""

CSP = ("default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; worker-src blob:; "
       "style-src 'unsafe-inline'; font-src data:; connect-src 'none'; img-src 'none'; form-action 'none'; base-uri 'none'")

html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<title>Jumpcheck SQ4 probe</title>
<style>
@font-face {{ font-family: B612; src: url(data:font/ttf;base64,{font}); }}
@font-face {{ font-family: B612; font-weight: 700; src: url(data:font/ttf;base64,{fontb}); }}
body {{ margin: 0; background: #EDEFEA; color: #16211D; font: 15px/1.5 B612, sans-serif; }}
header {{ padding: 14px 32px; border-bottom: 2px solid #16211D; font-weight: 700; font-size: 18px; }}
main {{ padding: 24px 32px; max-width: 1000px; }}
h1 {{ font-size: 22px; margin: 0 0 4px; }} .sub {{ color: #4E5B55; margin: 0 0 18px; font-size: 13.5px; }}
ol {{ list-style: none; padding: 0; margin: 0; background: #F7F8F5; border: 1px solid #C9CFC8; border-radius: 6px; }}
li {{ display: grid; grid-template-columns: 110px 1fr; gap: 14px; padding: 11px 18px; border-top: 1px solid #C9CFC8; }}
li:first-child {{ border-top: 0; }}
.st {{ font-weight: 700; }} .pass {{ color: #1F5C46; }} .fail {{ color: #A3332B; }} .wait {{ color: #4E5B55; }}
.d {{ color: #4E5B55; font-size: 13px; }}
</style></head><body>
<header>jumpcheck &nbsp;SQ4 probe: the verifier from one file, no network</header>
<script type="text/plain" id="w">{worker}</script>
<main><h1 id="sum">Running...</h1><p class="sub" id="ua"></p><ol id="list"></ol></main>
<script>
const rows = {{}};
function row(id, label) {{
  const li = document.createElement("li");
  li.innerHTML = '<span class="st wait">waiting</span><span><b>' + label + '</b><br><span class="d"></span></span>';
  document.getElementById("list").appendChild(li); rows[id] = li;
}}
function set(id, ok, detail) {{
  const s = rows[id].querySelector(".st");
  s.textContent = ok ? "Passed" : "Failed"; s.className = "st " + (ok ? "pass" : "fail");
  rows[id].querySelector(".d").textContent = detail; console.log("JC", id, ok, detail); done();
}}
const checks = [["file", "Opened from disk (file://)"], ["csp", "Network blocked by the page's own policy"],
  ["worker", "Worker starts from a Blob URL"], ["wasm", "Verifier instantiated from embedded bytes"],
  ["accept", "Demo bundle with the right pin: accepted"], ["refuse", "Demo bundle with a zero pin: refused, genesis_mismatch"]];
checks.forEach(c => row(c[0], c[1]));
function done() {{
  const sts = Object.values(rows).map(r => r.querySelector(".st").textContent);
  if (sts.includes("waiting")) return;
  const f = sts.filter(s => s === "Failed").length;
  const h = document.getElementById("sum");
  h.textContent = f ? f + " of 6 checks failed" : "All 6 checks passed"; h.className = f ? "fail" : "pass";
  document.title = h.textContent;
}}
document.getElementById("ua").textContent = navigator.userAgent;
set("file", location.protocol === "file:", "location.protocol = " + location.protocol);

let violation = "";
document.addEventListener("securitypolicyviolation", e => {{ violation = e.violatedDirective; }});
fetch("https://csp-probe.invalid/").then(() => set("csp", false, "the request was allowed"))
  .catch(e => setTimeout(() => set("csp", true, "fetch refused" + (violation ? ", violated " + violation : "") + ": " + e.name), 50));

const FILES = {json.dumps(files)};
const PIN = "{PIN}";
const ZERO = "sha256:" + "0".repeat(64);
let worker;
try {{
  const src = document.getElementById("w").textContent;
  worker = new Worker(URL.createObjectURL(new Blob([src], {{type: "text/javascript"}})));
}} catch (e) {{ set("worker", false, String(e)); }}
if (worker) {{
  worker.onerror = e => set("worker", false, "worker error: " + e.message);
  worker.onmessage = ev => {{
    const m = ev.data;
    if (m.error) {{ set("wasm", false, m.error); return; }}
    if (m.instantiated !== undefined) {{ set("worker", true, "blob: worker running"); set("wasm", true, "{len(wasm) * 3 // 4 // 1024} KiB of WebAssembly, instantiated in " + m.instantiated + " ms"); return; }}
    if (m.ready) {{
      worker.postMessage({{job: "accept", files: FILES, pin: PIN}});
      worker.postMessage({{job: "refuse", files: FILES, pin: ZERO}});
      return;
    }}
    const p = m.result.split("|");
    if (m.job === "accept") set("accept", p[0] === "accept", p.slice(1).join(", "));
    else set("refuse", p[0] === "refuse" && p[1] === "genesis_mismatch", p.slice(1).join(", "));
  }};
  const bin = atob("{wasm}");
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  worker.postMessage({{wasm: bytes}});
}}
</script>
</body></html>"""

data = html.encode("utf-8")
name = "jumpcheck-auditor-probe-" + hashlib.sha256(data).hexdigest()[:16] + ".html"
for old in HERE.glob("jumpcheck-auditor-probe-*.html"):
    old.unlink()
(HERE / name).write_bytes(data)
print(name, len(data) // 1024, "KiB")
