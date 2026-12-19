- First public preview (ADR-0020): not for production; formats, commands and evidence may change before 1.0, with
  notice here first.
- The format library with its conformance vectors (`formats/`, `spec/vectors/`) and the offline verifier
  `jumpcheck-verify`.
- The jump node: monitor and worker split with a sandbox per connection, ticket and path verification, a sealed and
  checkpointed log that it uploads, flood counters and clock protections.
- The controller (bundles), witnesses and the collector, and the opener for auditor bundles.
- Adapters that bring an existing OpenSSH, Warpgate or Teleport bastion's own log into a witnessed log, and the OCSF
  export record.
- Reproducible release builds with SHA-256 sums, an SBOM per binary, a CBOM and an AIBOM.
