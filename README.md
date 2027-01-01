# supply-chain-attestor

[![CI](https://github.com/mueezahmed455/supply-chain-attestor/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/supply-chain-attestor/actions/workflows/ci.yml)

Zero-dependency Node 24 TypeScript implementation of:

- **SPDX-2.3 JSON SBOM generation** ([`src/sbom.ts`](src/sbom.ts)) with deterministic `SPDXID`s, sorted dependencies, SHA-256 checksums, license metadata, and strict manifest/dependency validation.
- **SLSA-style / in-toto provenance attestation** ([`src/attestation.ts`](src/attestation.ts)) with canonical JSON serialization, real **Ed25519** signing/verification via `node:crypto`, and a DSSE-style envelope using Pre-Authentication Encoding (`DSSEv1`).
- **Deployment policy gate** ([`src/gate.ts`](src/gate.ts)) refusing unsigned artifacts, untrusted keys, tampered payloads, digest mismatches, disallowed `builder.id`s, missing/invalid SBOMs, denied licenses, and stale attestations.

## Run

Requires Node.js >= 24 (native erasable TypeScript execution, zero npm dependencies).

```sh
node --test
node src/demo.ts
```

## Scope Note

This library uses local Ed25519 keypairs via `node:crypto` instead of a Sigstore/Fulcio OIDC keyless signing ceremony or Rekor transparency log. Companion integrations such as a GitHub Actions workflow gate, OPA/Rego policy adapter, and cryptographic SBOM-to-artifact attestation binding are future work.
