# Fuzzing

Jumpcheck parses hostile input at every edge (signed objects, signatures, SSH packets), so every parser gets a fuzz
target, and a parser change runs its fuzzer before it lands.

## Targets (Go native fuzzing)

| Target | Package | Property checked |
|---|---|---|
| `FuzzParse` | `formats/jcss` | no panic; anything accepted re-serialises byte-identical and holds only bytes 0x20-0x7E; every refusal carries a registry reason code |
| `FuzzVerify` | `formats/sshsig` | no panic; every refusal carries a registry reason code |
| `FuzzParseCert` | `formats/objects` | no panic; registry code on every refusal; the type string decides first; only the three certificate types are accepted, P-256 only on a browser node |
| `FuzzTicket` | `node` | ticket bytes inside a certificate whose signatures hold (`vecgen.LabTicketProbe`): no panic; registry code on every refusal; only a ticket the approvers signed is admitted |
| `FuzzPackets` | `node` | bytes on the listener before login (banner, hop frame, key exchange): no handler panic; the connection is closed; the node still serves |
| `FuzzAuditorBundle` | `cmd/jumpcheck-verify` | one file of the demo auditor bundle replaced, sums fixed so the bytes reach the parsers: no panic; every refusal is located (step and file); slow, each run verifies a whole bundle |

Run one target locally:

    go test ./formats/jcss -run '^$' -fuzz '^FuzzParse$' -fuzztime 60s
    go test ./formats/sshsig -run '^$' -fuzz '^FuzzVerify$' -fuzztime 60s

A crash leaves its input under `testdata/fuzz/<Target>/`; commit that file with the fix, so it stays a regression
test that `go test ./...` runs every time.

## Where it runs

- Locally: `python tools/lint.py --fuzz` runs every target for 30 seconds (the smoke).
- In CI (public repository): the same smoke on every pull request, and a longer run on a schedule.
- ClusterFuzzLite (batch and code-change fuzzing in GitHub Actions) is planned, not set up yet; OSS-Fuzz is applied
  for once there is a release.

## Rules

- Every new parser or decoder (objects, tickets, bundles, the node's SSH input, the browser client's decoder) lands
  with a fuzz target and its property.
- The Rust browser client gets `cargo fuzz` targets when it leaves the spike stage.
- A fuzz finding is a security finding until shown otherwise: reported privately, fixed, and its input committed.
