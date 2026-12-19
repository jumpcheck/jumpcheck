"""Generate static mockups of the operator and auditor screens (design note draft 1). Layout only: no API, no WASM."""
import pathlib

OUT = pathlib.Path(__file__).parent

def page(body, theme="", extra=""):
    mark = "mark-small-dark.svg" if "dark" in theme else "mark-small.svg"
    body = body.replace("{MARK}", mark)
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><link rel="stylesheet" href="jc.css">
<style>{extra}</style></head><body class="{theme}">{body}</body></html>"""

def prov(kind, text):
    return f'<span class="prov {kind}"><i aria-hidden="true"></i>{text}</span>'

OP_MAST = """<header class="mast"><span class="brand"><img src="{MARK}" alt="">jumpcheck</span>
<nav><a class="on">Overview</a><a>Access</a><a>Requests</a><a>Evidence</a><a>Nodes</a><a>Readers</a></nav>
<span class="right">fleet a &#9662;<span>carol (T1)</span></span></header>
<div class="pinbar">Genesis <b>1476 7bdc ... 4f94 a9f</b> pinned on this device</div>"""

def bar(n, late=0):
    return '<div class="bar">' + "<span></span>" * (n - late) + '<span class="late"></span>' * late + "</div>"

OVERVIEW = OP_MAST + f"""<main>
<h1>Overview</h1><p class="sub">Fleet a, 3 nodes, 2 witnesses. Refreshed 14:02 local.</p>
<div class="grid"><div>
<section class="panel attn"><h2>Needs attention</h2>
<div class="item"><span class="ic">!</span><div><b>node-3 log:</b> no witnessed checkpoint for 1 h 20 min; expected every 1 h.</div><a class="btn">Evidence</a>
{prov("v","Verified: checkpoint times checked on this device")}</div>
<div class="item"><span class="ic">!</span><div><b>node-2 bundle 41</b> refreshes in 6 h. After that, new connections are refused (on_stale: refuse).</div><a class="btn">Nodes</a>
{prov("v","Verified: bundle signature checked")}</div>
<div class="item"><span class="ic">!</span><div><b>Ticket 7c1e...a2f0</b> was used after a deny was logged.</div><a class="btn">Access</a>
{prov("o","Operator statement: a deny carries no signature")}</div>
</section>
<section class="panel" style="margin-top:22px"><h2>Activity, last 24 h</h2>
<p style="margin:-6px 0 12px">{prov("v","Signed read, T1, ctl #1042")} <a style="font-size:12.5px;margin-left:8px">view receipt</a></p>
<table><tr><th>What</th><th>Count</th><th></th></tr>
<tr><td>Open now</td><td><b>2</b> sessions on 2 targets</td><td><a>Access</a></td></tr>
<tr><td>Recent</td><td><b>14</b> accesses, 1 break-glass</td><td></td></tr>
<tr><td>Requests</td><td><b>3</b> waiting, 1 on a security-key approver</td><td><a>Requests</a></td></tr>
<tr><td>Detections</td><td><b>1</b> ticket used after a deny</td><td><a>Access</a></td></tr></table>
</section></div>
<section class="panel"><h2>Evidence health</h2><p class="sub" style="margin:-6px 0 8px;font-size:13px">No read needed: these are public checkpoints.</p>
<div class="meter"><span>Logs</span>{bar(4,1)}<span><span class="num">3 of 4</span> current</span></div>
<div class="meter"><span>Witnesses</span>{bar(2)}<span><span class="num">2 of 2</span> cosigning</span></div>
<div class="meter"><span>Nodes</span>{bar(3)}<span><span class="num">3 of 3</span> report in</span></div>
<table style="margin-top:14px"><tr><th>Log</th><th>Last witnessed</th><th>Size</th><th>How known</th></tr>
<tr><td>ctl</td><td>13:41</td><td>1 042</td><td>{prov("v","Verified")}</td></tr>
<tr><td>node-1</td><td>13:38</td><td>3 118</td><td>{prov("v","Verified")}</td></tr>
<tr><td>node-2</td><td>13:52</td><td>2 077</td><td>{prov("w","Logged, 1 of 2 witnesses")}</td></tr>
<tr><td>node-3</td><td><b>12:42</b> (1 h 20 min)</td><td>904</td><td>{prov("v","Verified")}</td></tr></table>
<h2 style="margin-top:20px">Node reports</h2>
<dl class="kv"><dt>node-1</dt><dd>clock +0.2 s, spool 0 {prov("s","Signed report from node-1")}</dd>
<dt>node-2</dt><dd>clock -1.1 s, spool 3 {prov("s","Signed report from node-2")}</dd>
<dt>node-3</dt><dd>clock +0.4 s, spool 12 {prov("s","Signed report from node-3")}</dd></dl>
</section></div></main>"""

PHONE = """<header class="mast"><span class="brand"><img src="{MARK}" alt="">jumpcheck</span><span class="right">fleet a &#9776;</span></header>
<div class="pinbar">Genesis <b>1476 7bdc ... a9f</b> pinned</div><main>
<section class="panel attn"><h2>Needs attention (2)</h2>
<div class="item" style="grid-template-columns:22px 1fr"><span class="ic">!</span><div><b>node-3 log overdue</b><br>1 h 20 min, expected 1 h</div>
""" + prov("v", "Verified") + """</div>
<div class="item" style="grid-template-columns:22px 1fr"><span class="ic">!</span><div><b>node-2 bundle refreshes</b><br>in 6 h, then refuses</div>
""" + prov("v", "Verified") + """</div></section>
<section class="panel" style="margin-top:16px"><h2>Evidence health</h2>
<div class="meter"><span>Logs</span>""" + bar(4, 1) + """<span class="num">3 of 4</span></div>
<div class="meter"><span>Witnesses</span>""" + bar(2) + """<span class="num">2 of 2</span></div>
<div class="meter"><span>Nodes</span>""" + bar(3) + """<span class="num">3 of 3</span></div></section>
<section class="panel" style="margin-top:16px"><h2>Activity</h2>""" + prov("v", "Signed read, T1") + """
<dl class="kv" style="grid-template-columns:90px 1fr;margin-top:10px"><dt>Open now</dt><dd><b>2</b> <a>show</a></dd><dt>Waiting</dt><dd><b>3</b> requests <a>show</a></dd></dl></section></main>"""

AU_MAST = """<header class="mast"><span class="brand"><img src="{MARK}" alt="">jumpcheck</span><nav><a class="on">Verify an auditor bundle</a></nav>
<span class="right">Verifier 0.1.0, page sha256:9a1f...c03e</span></header>"""

START = AU_MAST + """<main style="max-width:860px"><h1>Verify an auditor bundle</h1>
<p class="sub">Everything happens on this computer. The bundle is never uploaded.</p>
<section class="panel"><h2>1. Bundle</h2><div class="drop">Drop the bundle folder or its .tar file here<br><br>
<a class="btn">Choose folder</a> &nbsp; <a class="btn">Choose .tar file</a></div>
<p style="margin:12px 0 0">Loaded: <b>auditor-bundle</b>, 49 files, 3 logs</p></section>
<section class="panel" style="margin-top:20px"><h2>2. Genesis pin</h2>
<p style="margin-top:0">Get this digest from the fleet's owner by another channel than the bundle: a signed contract annex, a letter, or read aloud on a call.</p>
<input class="pin" value="sha256:660b8c040b473366968d6187d2726bf4a3f65294e805802a6acaa8fb54a72ef3">
<div class="readback">1476 7bdc a125 029a fac1 76bf a496 4002 0939 7699 039c 772c 91b4 7d03 4f94 a9f</div>
<p class="sub" style="margin:2px 0 0;font-size:13px">Your pin, in groups of 4, to read back.</p>
<p style="text-align:right;margin:10px 0 0"><a class="btn primary">Verify</a></p></section></main>"""

def steps(states):
    names = ["Files match SHA256SUMS", "Genesis matches your pin; manifest and topology chains",
             "Checkpoints, witnesses and consistency", "Records checked and opened",
             "Leaf keys match; no live credentials exposed", "Delivery record of this bundle"]
    out = '<ol class="steps">'
    for n, (cls, st) in zip(names, states):
        cur = ' aria-current="step"' if cls == "run" else ""
        prog = '<div class="prog"><b></b></div>' if cls == "run" else ""
        out += f'<li class="{cls}"{cur}><span>{n}{prog}</span><span class="st">{st}</span></li>'
    return out + "</ol>"

VERIFYING = AU_MAST + """<main style="max-width:860px"><h1>Checking the bundle on this computer</h1>
<p class="sub">You can keep reading while it runs. <a class="btn" style="margin-left:10px">Cancel</a></p>
<section class="panel">""" + steps([("ok", "Passed"), ("ok", "Passed: 2 manifests, 1 topology"),
                                    ("ok", "Passed: 5 checkpoints"), ("run", "Running: node-3, 9 of 15"),
                                    ("", "Not started"), ("", "Not started")]) + "</section></main>"

VERDICT = AU_MAST + f"""<main>
<div class="verdict"><div class="stone" aria-hidden="true">&#10003;</div><div><h1>Verified</h1>
<div>This bundle checks out against the genesis you pinned (sha256:1476 7bdc ... 4f94 a9f).</div>
<div class="not" style="font-size:13.5px">Checked on this computer, verifier 0.1.0. The same checks as jumpcheck-verify bundle.</div></div></div>
<nav class="tabs"><a class="on">Summary</a><a>Checkpoints</a><a>Access ledger</a><a>Approver decisions</a><a>Release</a><a>Notes</a><a>Files</a></nav>
<div class="two"><section class="panel"><dl class="kv">
<dt>Fleet</dt><dd class="mono">cea2865e...fde0</dd>
<dt>Made</dt><dd>28 May 2026 21:26:40 UTC, export demo-export-1</dd>
<dt>Chains</dt><dd>2 manifests, 1 topology</dd>
<dt>Records</dt><dd>15 verified; 12 opened, 3 are epoch markers with no content</dd>
<dt>Covers</dt><dd>logs ctl, node-1, node-3, up to their last witnessed checkpoints</dd>
<dt>Released to</dt><dd>erin, T2, reason "annual access audit 2026" {prov("v","signed by erin")}</dd></dl>
<p style="margin:18px 0 0"><a class="btn">Save verification report</a> &nbsp; <a class="btn">Show the command to reproduce</a></p></section>
<section class="panel"><h2>What this proves</h2><ul class="proves">
<li>The records in these logs are exactly what the fleet logged, and the witnesses saw the same history.</li>
<li>Each access in the ledger used a ticket that the listed approvers signed on their own keys.</li>
<li>This bundle was released to erin, who signed for it with the reason under Release.</li></ul>
<h2 style="margin-top:18px">What this does not prove</h2><ul class="proves not">
<li>That the fleet logged every read and every deny: the ctl log is an operator statement.</li>
<li>Anything after the last checkpoint of each log.</li>
<li>What was done inside a session: no session content is recorded.</li></ul></section></div>
<section class="panel" style="margin-top:22px"><h2>Access ledger (first entry)</h2>
<table><tr><th>When (UTC)</th><th>Who</th><th>Target</th><th>Path</th><th>Window</th><th>Approvers</th><th>How known</th></tr>
<tr><td>28 May 20:21:40</td><td>alice</td><td>ssh 10.0.3.10:22 (Control)</td><td>edge &gt; inner, 2 hops, closed after 420 s</td>
<td>20:16:40 to 20:36:40</td><td>carol, dave</td><td>{prov("v","Verified")}</td></tr></table></section></main>"""

REFUSED = AU_MAST + """<main style="max-width:860px">
<div class="verdict bad" role="alert"><div class="stone" aria-hidden="true">&#10005;</div><div><h1>Not verified</h1>
<div><b>Step 2 of 6, genesis:</b> this bundle is for a different fleet than the genesis you pinned, or your pin is wrong.</div>
<span class="code">genesis_mismatch</span>
<p style="margin:12px 0 0">Your pin starts with <b>0000 0000</b>. The bundle's genesis starts with <b>1476 7bdc</b>.<br>
Do not copy the digest from the bundle. Ask the fleet's owner to read the pin to you again, by another channel.</p></div></div>
<section class="panel" style="margin-top:20px">""" + steps([("ok", "Passed"), ("bad", "Failed"), ("", "Not run"),
                                                          ("", "Not run"), ("", "Not run"), ("", "Not run")]) + """
<p style="margin:14px 0 0"><b>Nothing from this bundle is shown.</b> Do not rely on any part of it.</p>
<p style="margin:12px 0 0"><a class="btn primary">Change pin</a> &nbsp; <a class="btn">Save refusal report</a></p></section></main>"""

PAGES = {"operator-overview": OVERVIEW, "operator-phone": PHONE, "auditor-start": START,
         "auditor-verifying": VERIFYING, "auditor-verdict": VERDICT, "auditor-refused": REFUSED}

for name, body in PAGES.items():
    extra = ".phone{}" if name != "operator-phone" else ""
    cls = "phone" if name == "operator-phone" else ""
    (OUT / f"{name}.html").write_text(page(body, cls), encoding="utf-8")
    (OUT / f"{name}-dark.html").write_text(page(body, (cls + " dark").strip()), encoding="utf-8")
print("ok", len(PAGES) * 2)
