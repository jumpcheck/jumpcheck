// Worker half of the auditor page: runs the WebAssembly verifier off the main thread. Appended to Go's wasm_exec.js.
"use strict";
let lastPost = 0;
self.jcReady = () => self.postMessage({ type: "ready" });
self.onmessage = async (ev) => {
  const m = ev.data;
  if (m.type === "init") {
    try {
      const go = new Go();
      const { instance } = await WebAssembly.instantiate(m.wasm, go.importObject);
      go.run(instance);
    } catch (e) {
      self.postMessage({ type: "error", message: "The verifier could not be loaded: " + e });
    }
    return;
  }
  if (m.type === "verify") {
    const json = self.jcVerify(m.files, m.pin, (step, passed, log, done, total, unit) => {
      const now = performance.now();
      if (!passed && now - lastPost < 80) return; // running counts at most ~12 per second; passes always
      lastPost = now;
      self.postMessage({ type: "progress", step, passed, log, done, total, unit });
    });
    self.postMessage({ type: "result", json });
    return;
  }
  if (m.type === "held") {
    self.postMessage({ type: "held", name: m.name, json: self.jcHeld(m.receipt, m.now) });
  }
};
