# ADR-0016: Isolated browser access: the browser is the SSH client, the server a keyless relay
Status: direction accepted (operator, 2026-12-06), revision 2; NOT built and not scheduled: the gates and
open points below come first. Date: 2026-12-06.
Builds on ADR-0001 (scope), ADR-0005 (tickets), ADR-0006 (evidence), ADR-0009 (data protection), ADR-0010 (tenancy),
ADR-0012 (identity), ADR-0013 (HA by groups), ADR-0015 (data surfaces).

## Revision 2 (red team round 1, 2026-12-06): supersedes the server-side viewer below

Red team: an internal review, 30 findings (4 critical,
10 high). Revision 1 put a gate and a decoding microVM between the person and the node. The critical findings: the gate
is a plaintext man in the middle of every session in every fleet (BR-1); nothing in the browser verifies the "signed
page" (BR-2); holder binding falls back from the person to whatever key the pool presents, so a compromised gate can
put a person's identity, a ticket and its own key into the node log (BR-3); the gate and spawner, not the verified
ticket, pick mode and image (BR-4). Revision 1 also made the viewer the first component that sees content and added a
second, operator-vouched log, against the core claim (BR-25). Revision 2 adopts the red team's rebuild:

1. **The browser is the SSH client.** The page runs a small SSH client compiled to WebAssembly and holds a fresh,
   non-extractable per-session WebCrypto key (ECDSA P-256 by default; Ed25519 where the browser supports it).
2. **The person's passkey endorses that key.** The issuer, on its own origin and page, runs WebAuthn over
   (fleet, request id, session key fingerprint, target, mode, window) and shows target and mode itself. The assertion
   becomes a `jumpcheck-delegation-v1` object carried in the certificate and written into the node leaf. The node
   checks it with the FIDO path it already has for approvers.
3. **Approvals bind to the person and the request**, with the person's registered passkey as holder; one approval
   covers reconnects within its window. No pending VM, no approval of an opaque key.
4. **The server side is one keyless relay per fleet**: WebSocket to TCP, one destination (the first hop group's pinned
   addresses), no parser, no TLS to targets, no log of its own. It sees only SSH ciphertext; its compromise yields DoS
   and metadata, not sessions.
5. **The node log stays the only proof.** The first hop sees the person's endorsed key exactly as for a native client.
6. **Decoding runs in a dedicated Worker in the user's browser** (WebAssembly RFB client first, an RDP decoder later),
   no DOM access, posting raw pixel tiles drawn with `putImageData`; no target string reaches the page and no browser
   image codec is used. The browser's site-isolated sandbox is the per-session boundary; there is no server-side tenant
   boundary to defend for VNC or RDP.
7. **View-only is enforced at the target** where it can be (view-only VNC password or port, read-only RDP policy) and
   named in the rule; where the target cannot enforce it, the rule and the record say "view-only by client".
8. **Co-viewing**: each observer opens its own view-only connection through the node with its own ticket and endorsed
   key, so each presence is a node leaf; a control ticket can require an observer's co-signature at start.
9. **Page delivery**: separate static origin, hash-addressed immutable files, no service worker, CAA with account
   binding and DNS-01, HSTS preload, certificate-transparency monitoring, an independent multi-vantage page-hash
   monitor; an installable isolated web app for customers who accept an install. Residual, stated: whoever controls
   the page origin can steal the session key of users who load a bad page, bounded by the session TTL and the
   endorsement scope (one target, one mode).
10. **Per-fleet relay hygiene**: `__Host-` SameSite=Strict cookies, Origin check, one-time upgrade tokens, separate
    registrable domains per fleet, RFC 9207 issuer identification in OIDC.
11. **No server-side recording.** If a customer requires it: at the target side, or a customer-run recorder joining as
    an observer with its own ticket.
12. **Web HMIs** are the only case needing a server-side renderer. Out of the first viewer; if evidence demands it,
    Firecracker per session on pools dedicated to one fleet, no virtio-net (vsock to a pinned forwarder), virtio-rng,
    ticket scope verified inside the unit, separate encoder process, SMT, KSM and swap off, control mode only, a 72 h
    Chromium patch SLA. The revision 1 text below applies only to this mode.
13. **No gVisor exception.**
14. **Safety**: control of a staffed panel needs a local acknowledgement; the monitoring notice covers people at the
    target.
15. **Build gate**: also a census of the protocols and authentication types the viewer must handle.
16. **Budgets**: page plus WebAssembly under 400 kB; relay a few MB and near-zero CPU per session; no KVM fleet for VNC
    or RDP.

Trade-offs accepted: no server-enforced view-only where the target cannot enforce it; no server-side recording; a
hostile target reaches a memory-safe, DOM-less Worker in the user's browser; the page-origin residual remains (as in
every product surveyed) but no longer yields plaintext of sessions opened from a good page.

Verification of the red team's memory claims (2026-12-06, primary sources):

- OpenSSH WebAuthn: PARTLY. PROTOCOL.u2f defines `webauthn-sk-ecdsa-sha2-nistp256@openssh.com`; release 8.4 added
  verification of WebAuthn signatures in sshd and ssh-keygen. Not verified: the default `PubkeyAcceptedAlgorithms`
  list, and whether `ssh-keygen -Y verify` accepts sk or WebAuthn SSHSIG signatures (needs a test).
  Consequence: stock sshd accepts a passkey only as a long-lived key in `authorized_keys`; it does not understand
  "a passkey endorses a session key". So the endorsement travels as a certificate: the issuer verifies the WebAuthn
  assertion and issues a short-lived certificate to the browser's session key, with the delegation in a certificate
  extension. The node checks that extension itself (R3). Input to ADR-0002 (corrected 2026-12-06): the Go node checks
  it in process; the OpenSSH variant can check it too, in an `AuthorizedPrincipalsCommand` helper that receives the
  full certificate (`%k`) and returns `permitopen` limits, but sshd itself ignores the extension, so the check lives
  only in that helper and its evidence leaf is written outside sshd.
- RFC 9207 (issuer identification, `iss` in the authorization response, mix-up defence): VERIFIED, Proposed Standard,
  March 2022.
- Firecracker host hardening: VERIFIED (prod-host-setup.md): SMT off where tenants are separated, KSM off, swap off,
  jailer with unique uid/gid, netns and cgroups, default seccomp, current microcode; it cannot mitigate host hardware
  flaws. SPECIFICATION.md: boot at most 125 ms and VMM overhead at most 5 MiB, best case. SMT off halves threads per
  host: the web-HMI budgets must assume it.
- libwebp CVE-2023-4863: NOT FOUND at a primary source in this pass; the claim (heap overflow in WebP decoding,
  exploited in the wild, bundled widely) stays [M]. The design does not depend on it: R16 already bans browser image
  codecs for target pixels.
- Nested virtualisation at common cloud providers: PARTLY; a third-party test (2026-05) found no `/dev/kvm` on its
  cloud VMs; bare-metal servers run KVM natively. The web-HMI mode needs bare metal; check `/dev/kvm` first.
- WebCrypto non-extractable signing: PARTLY. ECDSA P-256 signing is baseline in all major browsers; signatures are
  IEEE P1363 (r||s) and must be converted to SSH encoding. Ed25519: Safari 17, Firefox 129, Chrome 137 [V-vendor].
  WebAssembly cannot hold a CryptoKey: JS glue calls `crypto.subtle.sign` through an import. Non-extractable stops
  export, not use: script injected into the page can still sign while it is open (the page-origin residual, R21).
  P-256 stays the default.
- Prior art: Tailscale SSH Console runs a Go SSH client compiled to WebAssembly in the browser (beta); no browser
  SSH client found that authenticates with a non-extractable WebCrypto key. Google Secure Shell not checked.

Still open before acceptance: test `ssh-keygen -Y verify` with an sk signature; the format freeze (phase 1b) reserves
the ticket `scope` and `origin` fields, the certificate extension and the `jumpcheck-delegation-v1` namespace.

The proposed R cases below were revised against this revision on 2026-12-06 (R1-R42; R35-R42 web-HMI mode only).

## Trigger and gates (nothing is built before both)
1. **Need.** Users for whom an RDP or VNC session through the node with a native viewer is not enough state
   browser access as a condition, with the protocols and authentication types they use.
2. **Red team.** This ADR moves to accepted only after an adversarial review of the design, and the component ships
   only after a second one against the built viewer with a hostile target, a hostile user and a hostile co-tenant.

Until then v1 stays as ADR-0001 says: graphical sessions are opaque TCP through the node with the user's own viewer.

## Decision (revision 1; superseded by revision 2 except for the web-HMI mode)

### 1. Placement: a separate role, a client of the node
- The **viewer** is its own product role with its own hosts, keys, release artefacts and budgets. It never runs on a
  node and never on the controller, issuer or signer host. The node binary, its formats and its budgets do not change.
- The viewer reaches a target only through the node, as any client does: an SSH connection with a user certificate
  and a ticket, then `direct-tcpip` to the literal `host:port` of a rule. It has no other route to any target and no
  place in the bundle as a trusted hop.
- Each session has its own key pair, generated inside the session's isolation unit and never leaving it. The ticket's
  `holder_key_fp` is that key; the issuer mints the certificate for it with the person as principal (ADR-0012) and an
  extension naming the viewer pool. The node's `auth_ok` leaf therefore records the person, the ticket and the
  session key exactly as for a native client (ADR-0006), and a rule can refuse or require the viewer origin.
- The first hop admits a viewer session only from the pool's pinned egress addresses, the same predecessor check
  ADR-0005 applies between hops.
- The viewer holds no fleet key, no approver key, no policy key and no ticket-signing ability. A fully compromised
  viewer pool can misuse the sessions that people open through it while it is compromised, and nothing else.

### 2. Three parts, no database
- **Gate**: the only part that faces browsers. Terminates TLS, serves one static page, checks the OIDC session,
  relays one WebSocket per participant to a session. Unprivileged, stateless, no keys except its TLS key.
- **Spawner**: starts and reaps session units through the jailer. No network listener; takes requests from the gate
  over a local socket with a fixed message set.
- **Session unit**: one microVM per session (section 3) with two processes: `link` (the SSH client, holds the session
  key, talks to the node) and `decode` (parses the target's protocol, holds nothing). In browser mode a third,
  the remote browser, replaces `decode` as the parser of target content.
- State lives in memory and in the viewer's evidence log. A restart of any part ends its sessions; users reconnect
  (the ADR-0013 rule: a live session does not move).

### 3. Isolation unit: a Firecracker microVM per session
Chosen: one Firecracker microVM per session, started cold through the jailer, destroyed at session end.

Why this and not a gVisor container:
- The threat is a hostile target feeding a parser, in a pool shared by customers that distrust each other (lessons 1,
  3 and 10 of the research). A microVM puts hardware virtualisation and a minimal device model between sessions; a
  container sandbox, however good, leaves the tenants on one kernel interface implemented in software.
- It is light enough: at most 125 ms to guest init and at most 5 MiB of monitor overhead per guest (project
  specification). The session's own memory dominates either way.
- One mechanism serves all three modes. The remote browser for web HMIs is a full Chromium, the worst case for a
  user-space kernel's compatibility surface and the case where a kernel boundary is most wanted.
- Each session boots the same read-only image; nothing is restored from a snapshot, so no two sessions share
  random-number or address-layout state. Cold boot is cheap enough to afford this.

Inside the microVM the decoder is still treated as hostile: an unprivileged user, a seccomp allowlist limited to
reading and writing the descriptors it was given, no file system, no network device (only a socket pair to `link` and
a vsock stream for frames). The microVM is the tenant boundary; the inner sandbox protects the session key in `link`
from the decoder.

Cost accepted: viewer hosts need KVM (bare metal or nested virtualisation). Exception: a pool dedicated to one tenant
on hosts without KVM may use gVisor as the unit. Every session leaf states the isolation class (`microvm` or
`sandbox`) so the record never claims more than was run. A shared pool never uses the exception.

Rejected: decoding in the browser tab with a byte relay on the server (noVNC with websockify, IronRDP as WebAssembly).
It is the thinnest design and keeps pixels off the server, but the server could then not enforce view-only,
co-viewing or recording without parsing the stream anyway, and the hostile target would speak directly to the user's
browser. Also rejected: a process sandbox alone (one kernel bug in the allowed set crosses tenants) and Cloud
Hypervisor (a wider device model with nothing this use needs).

### 4. Protocols and the frame path
- **VNC first.** An own RFB client in Rust, small on purpose: security types VeNCrypt with TLS, and None only where
  the rule says the target is reached on its own loopback; encodings Raw, CopyRect and ZRLE with a pure Rust inflate.
  Classic VNC authentication stays refused (`data/refuse-list.toml`, case G3). Framebuffer size, rectangle counts and
  inflated sizes are bounded before allocation.
- **RDP second**, only on its own evidence: IronRDP's sans-I/O crates in the same `decode` process, NLA with TLS only.
- **Re-encode, never relay.** `decode` paints into a pixel buffer; an encoder emits changed tiles in one fixed
  format. The browser receives tile frames and nothing else that the target wrote: no protocol bytes, no strings (the
  desktop name, clipboard text and bell are dropped), no cursor shapes except as pixels.
- **The page**: one static HTML file and one script, no framework, no third-party origin, a strict content security
  policy, subresource integrity, drawing to a canvas with the browser's image decoder. The release signs its hash.
- **Off, and absent from the default build**: clipboard in either direction, file transfer, drive, printer, audio,
  USB and smart card redirection. Each could return only as a rule field with its own acceptance case.

### 5. Modes
- **Escort view (default).** Read-only. The session unit is started in a mode in which `decode` has no code path
  that writes input or clipboard messages toward the target, and the gate has no input message type on that
  WebSocket. View-only is the absence of an input path at two layers, not a flag. VNC connects as a shared session so
  the person at the panel keeps control.
- **Control.** Needs a ticket whose scope says `control`, approved by a second approver who is not the requester
  (k of n with k at least 2, ADR-0005). A session's mode is fixed at start: going from view to control is a new
  ticket and a new session, never an upgrade in place.
- **Four-eyes co-viewing.** A rule may require an observer. Observers sign in themselves (OIDC, their own step-up),
  are named in the ticket or approved for the session, receive the same frames and never have input. An observer can
  end the session. With `require_observer`, input is accepted only while an observer is connected; the record states
  presence, not attention. At most four participants per session.
- **Isolated browser for web HMIs.** The microVM runs a browser in kiosk mode on a virtual display; its only route is
  `link`'s forward to the one target of the rule, and the target's TLS certificate is pinned in the rule (device
  certificates are often self-signed). The same tile encoder sends pixels: pixel push only, no DOM, no draw commands.
  No downloads, uploads, extensions, printing, clipboard or address bar; the profile lives in memory and dies with
  the microVM. The browser's debugging interface is never reachable from outside the microVM. View and control
  modes apply as above; a page that needs a login needs control mode.

### 6. Identity
- Sign-in is OIDC at the fleet's own provider (ADR-0012), one realm or organisation per fleet. The gate is a relying
  party only; it mints nothing.
- Opening a session needs a fresh step-up with WebAuthn (an `acr` the rule names). Control mode asks again at start.
- The issuer mints the session certificate (lifetime at most the session TTL) after its own check of the step-up; the
  gate cannot obtain a certificate for a person who did not just sign in at the issuer.
- A browser session cookie is bound to one fleet's origin, is not accepted for another fleet, and ends with the
  session.

### 7. Tenancy (ADR-0010)
- One origin (host name) per fleet, so the browser's same-origin rule separates fleets on the user's side.
- Per-fleet keys only: the fleet's issuer, approvers and audit key. The viewer pool has one key of its own per fleet,
  used only to sign that fleet's viewer evidence log. No viewer key can sign for another fleet.
- No shared state between sessions: one microVM, one key, one memory-backed scratch area each; the root image is
  shared read-only; no cache, pool of connections or decoder state survives a session.
- Default placement is strict session isolation on shared hosts. A fleet can require a dedicated pool (its own hosts);
  the bundle rule can then name the only pool it accepts.
- Limits (sessions, pending sessions, bandwidth) are per fleet, so one tenant cannot starve another.
- Every viewer evidence leaf carries the fleet id; evidence and recordings export per fleet.

### 8. Evidence
- The node's log is unchanged and stays the anchor: it proves the person, the ticket (with scope and origin) and the
  session key. It does not prove what the viewer did with the stream.
- The viewer pool keeps its own Merkle log per fleet in the ADR-0006 format, witnessed the same way. Leaves:
  `session_start` (fleet id, ticket id hash, session key fingerprint, mode, isolation class, image digest),
  `participant_join` and `participant_leave`, `input_enabled`, `recording_open` and `recording_close`, `session_end`
  (duration, frame count, input event count, reason). The session key fingerprint and ticket id hash join the two
  logs; a viewer session without a matching node leaf, or the reverse, is a detection (ADR-0015 point 6).
- Stated limit: the scope in the ticket is proven by the node; that the viewer honoured view-only is asserted by the
  viewer, backed by the reproducible image digest and the red team, not by cryptography.

### 9. Recording
- None by default: no frame, key or pointer event is stored anywhere, and T3 stays empty (ADR-0015).
- If a rule enables it, participants see a banner before the first frame. The session unit encrypts frame chunks to
  the fleet's audit public key (a fresh data key per session, wrapped to the audit key); the viewer never holds a key
  that can decrypt. Chunk hashes are chained and the final hash is the `recording_close` leaf.
- Keystrokes are not recorded. Pointer positions are, in control mode.
- Replay is T3 under ADR-0015: four-eyes, the subject excluded as approver, never through MCP, each replay an
  evidence leaf; decryption happens on the fleet's side with a standalone tool, not in the viewer.
- Retention follows the checkpoint epoch (ADR-0009); destroying the wrapped data key erases a recording. Recordings
  are personal data of the people on screen and at the keyboard: the deployment guide's monitoring text applies.

### 10. Footprint budgets (targets; they become counted ceilings in `data/budgets.toml` only when work starts)

| Item | Target |
|---|---|
| Gate plus spawner, static binaries | 15 MB together; gate idle RSS 30 MB |
| Session image for VNC or RDP (kernel plus read-only root) | 16 MB |
| RAM per VNC session at 1920x1080 | 64 MiB guest plus 5 MiB monitor; 96 MiB at 4K |
| RAM per RDP session | 128 MiB guest |
| Cold start, approval already given | 300 ms to `link` ready; 1.5 s from click to first frame |
| Density | 100 concurrent VNC sessions on an 8 GiB host |
| Page (HTML plus script, uncompressed) | 60 kB, zero third-party requests |
| Bandwidth, HMI at rest | under 50 kbit/s; 5 frames per second ceiling in escort view |
| Browser-mode image | 400 MB |
| RAM per browser-mode session | 768 MiB |
| Cold start, browser mode | 4 s to first frame |
| Direct dependencies of gate, spawner, `link`, `decode` | counted and capped per binary, as for the node |

Browser mode is 10 times the weight of the rest. It is built last, and only on its own evidence.

### 11. Hardening
- Egress of a session unit is pinned to the first hop group's addresses and port; there is no DNS, no default route
  and no other destination. The gate has no route to nodes or targets; the spawner has no network.
- Read-only root file system; scratch in memory with a size cap; no persistent volume.
- seccomp in the monitor (Firecracker's own filters), in the jailer's child, and inside the guest around `decode`.
- One vCPU and a fixed memory size per session; rate limits on the virtual network device; cgroup caps per fleet.
- Session TTL 30 minutes by default, 60 at most, bounded by certificate and ticket expiry, whichever ends first.
  No renewal in place.
- Reap on disconnect: when the last non-observer participant leaves, the unit is destroyed within 5 seconds. A
  reconnect is a new session. A session waiting for approval holds only an unused key and is reaped after 10 minutes.
- Internal channels (gate to spawner, gate to session) are local sockets and vsock with a fixed message set; no
  internal TCP listener exists (the 2020 lesson).
- Viewer hosts run nothing else, take updates by the ADR-0008 release path and are replaced, not patched in place.
- Images are reproducible; the digest in every `session_start` leaf can be checked against the signed release.

### 12. Refused
- Credential vaulting, injection or caching by the viewer. What a person types for the target passes through the
  session unit's memory for that session only; nothing is stored, logged or reused.
- Persistent or resumable sessions, session sharing by link, unattended sessions.
- Browser extensions, a native helper or any install on the user's device.
- Clipboard, file transfer and device redirection (section 4).
- A terminal in the browser: SSH stays with real SSH clients (the 2024 console-code lesson; no terminal emulator).
- Decoding on the gate, any parser outside a session unit, any session unit shared by two sessions.
- Running on a node, the controller, the issuer or the signer; reaching a target without the node.
- Legacy protocol modes: classic VNC authentication, RDP without NLA and TLS.
- Recording keystrokes; replay inside the viewer; recordings reachable through MCP.

## Consequences
- The node keeps its promise (content-blind, jump only), and ADR-0001's line holds: the browser gateway is another
  role with its own keys and host.
- The viewer is the first Jumpcheck component that sees content. Sessions through it are no longer end to end
  between the user's device and the target; rules, the record and the positioning text must say so.
- A second evidence log (per fleet, at the viewer) joins the node's. It reuses the format and the verifier.
- Ticket format: two fields are needed, a scope (`view`, `control`, `observe`) and an origin (the viewer pool). If the
  format freeze of phase 1b comes before this ADR is accepted, reserve them then; the node only has to carry and
  record them.
- Operating cost: KVM-capable hosts, a guest kernel and image to keep patched, and a release train separate from the
  node's.

## Open points (ordered by risk)
1. **The gate serves the page.** Whoever controls the gate or its TLS key can serve a page that shows or sends
   something else, to every user who signs in while that lasts. Per-session isolation does not touch this; every
   product in the survey has the same residual. Mitigations in the design (static signed page, separate host, no keys,
   the issuer checks the step-up itself, control needs a second approver) reduce it and do not remove it. This is the
   first target for the red team and the reason the default mode is read-only.
2. View-only is enforced by the viewer, not provable from the node's log (section 8).
3. A pending session exists before approval, because the ticket binds to a key generated inside the unit. The
   alternative, binding the ticket to the person's passkey and delegating, would put WebAuthn verification into the
   node and is not acceptable there.
4. KVM availability on small hosts, and whether the gVisor exception is worth keeping at all.
5. VNC targets in the field: how many HMIs offer VeNCrypt at all. If most offer only classic authentication, the
   viewer inherits the G3 refusal and the loopback route needs an agent on the target, which is out of scope.
6. The capture path of the remote browser (virtual display and encoder) is not chosen.
7. Input in control mode passes keystrokes, including passwords, through the session unit in clear.

## Proposed cases (not yet in docs/acceptance-criteria.md)
Revised against revision 2. Cases marked "(web-HMI mode only)" apply only if the server-side renderer of revision 2
item 12 is ever built.
- R1: a browser session appears in the node log as an ordinary `auth_ok` and `open_ok` whose leaf carries the
  `jumpcheck-delegation-v1` object; no other component writes an evidence log; `jumpcheck-verify` checks the
  endorsement offline from the node log alone.
- R2: the page generates a fresh session key per session with WebCrypto `extractable: false`: `exportKey` fails, a
  network capture of the page and relay shows no private key material, and two sessions never share a key.
- R3: a certificate whose holder key is not endorsed by a passkey assertion of the principal is refused by the node;
  an assertion changed in any one bound field (other fleet, request id, key fingerprint, target, mode, or outside its
  window) is refused, and an assertion made for target A does not open target B.
- R4: the WebAuthn ceremony runs only on the issuer's origin and page, which displays target and mode; an assertion
  requested with the page or relay origin as relying party is refused, and the issuer refuses an ID token whose
  audience is not its own client (no token passthrough).
- R5: a rule that refuses the browser origin refuses every session whose certificate carries a delegation object; a
  rule that requires it refuses a native session.
- R6: with the attacker holding the relay process and its TLS key, no frame, keystroke or target credential is
  readable and no input reaches the target (packet capture at the target plus a planted-relay test build); the
  security notes list DoS and metadata as the relay's only compromise impact.
- R7: the relay holds no key other than its TLS key: a search of its configuration, memory dump and storage finds no
  SSH key, certificate, ticket, approver or signing key.
- R8: the relay opens TCP only to its fleet's first hop group's pinned addresses; every other destination, DNS
  included, is refused; its code contains no parser of SSH or target protocols and no TLS client toward targets.
- R9: a reconnect within the approval window starts with a new session key and a new endorsement but without a new
  approval, and appears as a new node leaf; after the window a new approval is required.
- R10: a person cannot hold more than one pending request; a pending request allocates no server-side session
  resource; 1000 pending requests from one fleet do not delay another fleet's session start.
- R11: control mode starts only with a ticket of scope `control` carrying approvals from at least two approvers other
  than the requester and an endorsement naming mode `control`; a view endorsement cannot open a control session and
  a session cannot change mode in place; both attempts are node leaves.
- R12: with a view ticket on a rule naming target-enforced view-only, input sent by a modified page has no effect at
  the target (view-only VNC password or port, read-only RDP policy); a rule without target enforcement says
  "view-only by client", and the node leaf and auditor bundle say the same, never plain "view-only".
- R13: each co-viewer opens its own view-only connection through the node with its own ticket and endorsed key and
  appears as its own node leaf; the requester's subject cannot be the observer; one observer leaving ends only that
  observer's connection and is recorded as a leave of that person.
- R14: a control ticket that requires an observer's co-signature does not start without it; the record states
  presence at start, not attention.
- R15: target decoding runs in a dedicated Worker with no DOM access that posts only raw pixel tiles in the fixed tile
  grammar; the main thread draws them only with `putImageData`; the page contains no use of a browser image codec on
  target data (code check), and a fuzzed page-side validator rejects any message outside the grammar.
- R16: a target that sets a hostile desktop name, clipboard text and cursor produces no string from the target
  anywhere in the page (injection probes for HTML and script find nothing).
- R17: a hostile VNC server (malformed rectangles, oversized framebuffer, inflate bomb, endless updates, fuzzed
  handshake) ends at most its own session: the Worker stays within its memory cap or is terminated, other sessions in
  the same browser keep running, and 72 h of fuzzing the decoder shows no crash that is not a clean abort.
- R18: the page is served from a static origin separate from every relay, as hash-addressed immutable files
  (`Cache-Control: immutable, no-transform`); no service worker is ever registered; the page makes no third-party
  request, has no inline script and sends a strict content security policy.
- R19: an ACME order for the page or a fleet host name from any account other than the pinned one, or by a challenge
  other than DNS-01, fails (CAA with `accounturi`); a CT-logged certificate the operator did not order raises a
  finding within one hour; the names are HSTS preloaded.
- R20: the page-hash monitor fetches from several independent vantage points; a modified page served to one vantage
  raises a finding within one monitor interval; the deployment check refuses TLS termination or a CDN in front of the
  page origin.
- R21: a session key and certificate taken by a bad page open only the endorsed target in the endorsed mode, at most
  one connection per node, and are refused after the session TTL.
- R22: relay cookies are `__Host-` prefixed, SameSite=Strict and rotated at login and step-up; a cookie of fleet A is
  refused at fleet B; the deployment check refuses fleet host names on a shared registrable domain or containing the
  fleet's display name.
- R23: a WebSocket upgrade with a foreign Origin, without a one-time upgrade token, with a reused token or with a
  token older than 60 s is refused.
- R24: an authorization response whose `iss` (RFC 9207) does not match the fleet's provider is refused; a code issued
  by fleet A's provider is refused on fleet B even with a valid state; PKCE and nonce are required.
- R25: a fleet at its connection limit at its relay does not delay another fleet's session start; a relay restart or
  crash drops only its own fleet's connections; pre-authentication limits on the relay match the node's.
- R26: nothing typed toward a target appears in relay or page-origin logs, metrics, debug output or crash dumps;
  access logs follow a fixed schema with no query strings, codes, upgrade tokens or session ids; the relay has no
  configuration field that could hold a target credential.
- R27: no frame or input event exists on any disk of the relay or page origin after a session (searched by marker
  frames); a customer-run recorder joins only as an observer with its own ticket and appears as its own node leaf.
- R28: clipboard, file transfer, audio, drive, printer, USB and smart card redirection are absent: the browser
  clients never offer them in capability negotiation, the default build has no handler, control mode sends only
  allowlisted keysyms and no paste-as-keystrokes, and the security notes state that pixels still leak what is shown.
- R29: classic VNC authentication, anonymous-TLS VeNCrypt, a VeNCrypt server certificate not pinned in the rule and
  RDP without NLA and TLS are refused by the browser client exactly as through the client (G3, K1); the WebAssembly
  SSH client refuses a node host key not certified by the fleet host CA in the signed manifest.
- R30: a session ends at the earliest of session TTL, certificate expiry and ticket expiry; closing the tab closes
  the relay connection within 5 seconds and leaves no session state on the relay.
- R31: the page keeps a permanent trusted frame outside the canvas, never asks for input inside the canvas, and
  sign-in and step-up happen only on the issuer's origin.
- R32: the bundle compiler refuses a control rule on a target class `staffed_panel` without `local_ack`; the
  deployment guide's monitoring notice covers people at the target, not only participants.
- R33: gate 1 is recorded as met only with a census of protocol, authentication type and TLS
  per interviewed site; no viewer code is merged before that record exists.
- R34: page plus WebAssembly is under 400 kB uncompressed, counted in CI; relay memory per session (a few MB) and CPU
  per session are measured on a named reference host; the VNC and RDP path runs on a host without KVM.
- R35: (web-HMI mode only) a unit requested for a ticket whose scope, verified inside the unit against the signed
  fleet bundle, is not `control` refuses to start with a leaf `mode_mismatch`; the bundle compiler refuses a view rule
  on a web-HMI target; a fuzzed spawner socket never yields a unit with a fleet, pin or image the signed inputs did not
  name.
- R36: (web-HMI mode only) the unit has no network device; the per-session forwarder's namespace has one route, to the
  pinned first hop addresses; a guest with full root cannot open any other destination.
- R37: (web-HMI mode only) a unit without the entropy device refuses to generate a key; key generation never precedes
  CRNG-ready (instrumented guest); session keys are unique over 10,000 starts.
- R38: (web-HMI mode only) the host self-test refuses to start the spawner with SMT on, KSM on, swap on or core dumps
  enabled, or without KVM; there is no sandbox isolation class.
- R39: (web-HMI mode only) a pool is dedicated to one fleet by the pool registry in the customer-signed fleet manifest;
  a unit for another fleet on that pool is refused.
- R40: (web-HMI mode only) with code execution assumed in the renderer (planted primitive), the session key is not
  readable, no system call outside the allowlist succeeds, the bytes leaving the separate encoder still match its
  grammar, and no memory, key or frame of another session is reachable.
- R41: (web-HMI mode only) the remote browser reaches only the rule's target with the pinned certificate (a different
  certificate, a redirect to another host and a link to another origin all fail); downloads, uploads, extensions and
  printing are unavailable; the profile is gone with the unit; the debugging interface is unreachable from outside.
- R42: (web-HMI mode only) a unit image older than its patch SLA (72 h for an in-the-wild Chromium fix) refuses to
  start and says why.

Traceability:
- R1: BR-6, BR-25, rev2 item 2, 5
- R2: BR-1, BR-8, rev2 item 1
- R3: BR-3, BR-4, rev2 item 2
- R4: BR-3, rev2 item 2
- R5: BR-3, rev2 item 2, 5
- R6: BR-1, rev2 item 4
- R7: BR-1, BR-6, rev2 item 4
- R8: BR-1, BR-10, rev2 item 4
- R9: BR-7, rev2 item 3
- R10: BR-7, BR-18, rev2 item 3
- R11: BR-4, rev2 item 2, 3
- R12: BR-4, rev2 item 7
- R13: BR-14, BR-30, rev2 item 8
- R14: BR-14, rev2 item 8
- R15: BR-5, rev2 item 6
- R16: BR-5, rev2 item 6
- R17: BR-5, rev2 item 6
- R18: BR-2, rev2 item 9
- R19: BR-2, BR-22, rev2 item 9
- R20: BR-2, rev2 item 9
- R21: BR-26, rev2 item 9
- R22: BR-12, BR-22, rev2 item 10
- R23: BR-12, rev2 item 10
- R24: BR-12, rev2 item 10
- R25: BR-18, rev2 item 4, 10
- R26: BR-23, rev2 item 4
- R27: BR-21, rev2 item 11
- R28: BR-27, BR-28, rev2 item 6
- R29: BR-19, rev2 item 1, 6
- R30: BR-26, rev2 item 1, 4
- R31: BR-20, rev2 item 2, 9
- R32: BR-13, rev2 item 14
- R33: BR-24, rev2 item 15
- R34: BR-17, rev2 item 16
- R35: BR-4, BR-15, rev2 item 12
- R36: BR-10, rev2 item 12
- R37: BR-8, rev2 item 12
- R38: BR-9, BR-11, BR-17, rev2 item 12, 13
- R39: BR-11, rev2 item 12
- R40: BR-5, rev2 item 12
- R41: BR-10, BR-15, rev2 item 12
- R42: BR-16, rev2 item 12
