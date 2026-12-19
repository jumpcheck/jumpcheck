# Test vectors (SPEC-formats section 17)

Everything in this directory except this README is **generated** by `cmd/vecgen` from the committed generator
(`internal/vecgen`); never edit a vector by hand. Coverage per object and the open questions the generator had to
decide are in `COVERAGE.md`.

## Regenerate and check

```
go run ./cmd/vecgen            # rewrite the generated files
go run ./cmd/vecgen -check     # regenerate in a temporary directory and compare byte for byte
go test ./internal/vecgen      # the same check, plus determinism and the curve self-test
go run ./cmd/vecharness        # run the Go format library over the vectors it can judge and list differences
```

The output is deterministic: test keys are derived from their names (section 17.1: Ed25519 seed =
SHA-256(`jumpcheck-test-key-v1:` + name); P-256 scalar from `jumpcheck-test-key-p256-v1:` + name), Ed25519
signatures are deterministic, sk signatures come from a software authenticator with counter 1, and JCS-S is written
byte by byte. RSA keys are public only (a modulus derived from the name) and appear only in vectors refused by key
type before any signature math. No private key file is ever written.

The Ed25519 edge cases of section 3.1 (small-order and non-canonical keys and R values, S at or above L, torsion
components) are built with the generator's own curve arithmetic (`internal/vecgen/ed.go`), not with the library under
test, so a library bug cannot become an expected verdict.

## Layout

| Path | What |
|---|---|
| `keys/keys.json` | every test key: name, role, public key, fingerprint, derivation label |
| `context/<name>.json` | verifier state a vector runs against (`typ` `jumpcheck-vector-context-v1`) |
| `<object>/<valid, invalid, sequence, produce>/<id>.json` | one vector each (section 17.2) |
| `expected.jsonl` | the verdict file (section 17.3), one line per vector, sorted by id |
| `COVERAGE.md` | counts per object, what is not generated yet, open questions |

## Status

First increments (2026-12-06): `encoding` (JCS-S, the parser table and the schema-level table), `sshsig` (framing,
algorithm, namespace, presence, armor, 12 Ed25519 edge cases) `manifest` (the generic signed-object matrix of
section 17.4, every manifest-specific vector of its row including two sequences, the edge cases inside an envelope, and a producer vector), `topology` (the generic matrix, its row of section 17.4, and the address rules of section 2 for IPv4 and IPv6 as `listen` and `egress`), `bundle` (the generic matrix and its row: serials, node and agent binding, window, compiled-against digests, `min_version`, policy bytes and re-sign, embedded acceptance, listen and rule targets for IPv4 and IPv6, rule member rules; the open-time rows wait for certificate vectors), `acceptance` (matrix, window, principal and label grammar, peer_egress for IPv4 and IPv6, the per-peer high-water as sequences), `holder` (matrix with a 2-of-3 sk enrolment role, native, passkey and reader, signer and uv rules, peer holders against `peer_enrolment`) and `ticket` (op `auth`: each segment inside a container inside an OpenSSH user certificate with the RFC 4252 user signature; signers, holders, chain and route, rules per position, approvals, predecessor sources and opens over IPv4 and IPv6, sid replay; KeyClerk proofs and second-fleet nodes wait) and `certificate` (the section 17.4 row except the ECDSA signature set, which waits for the delegation object; cross-checked with `ssh-keygen -L`). Every other object is listed as not
started in `COVERAGE.md`. Not built yet: the independent cross-check (`crosscheck/`, `ssh-keygen -Y verify` over the
sshsig vectors), sequence vectors, `check_context` vectors, and copying inputs into the fuzz corpora.
