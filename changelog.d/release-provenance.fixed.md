- The release workflow starts under the organisation's SHA pinning: the separate SLSA generator, which refuses a
  SHA pin, is gone; provenance is GitHub's build provenance attestation over SHA256SUMS, with its Sigstore bundle
  attached to the release (`gh attestation verify FILE --repo jumpcheck/jumpcheck`).
