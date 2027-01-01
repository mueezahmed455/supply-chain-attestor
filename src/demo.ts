import {
  createProvenanceStatement,
  generateSigningKeyPair,
  sha256Hex,
  signStatement,
} from "./attestation.ts";
import { verifyDeployment } from "./gate.ts";
import type { DeploymentPolicy } from "./gate.ts";
import { generateSbom } from "./sbom.ts";

const now = Date.now();
const trustedKey = generateSigningKeyPair();
const rogueKey = generateSigningKeyPair();

const artifactBytes = Buffer.from("release-binary:demo-app@1.2.0", "utf8");
const artifactDigest = sha256Hex(artifactBytes);
const allowedBuilder = "https://ci.example.invalid/builders/release-v1";

const sbom = generateSbom(
  {
    name: "demo-app",
    version: "1.2.0",
    sha256: artifactDigest,
    license: "MIT",
  },
  [
    {
      name: "tiny-log",
      version: "0.4.1",
      sha256: sha256Hex("tiny-log@0.4.1"),
      license: "Apache-2.0",
    },
    {
      name: "fast-hash",
      version: "2.0.0",
      sha256: sha256Hex("fast-hash@2.0.0"),
      license: "ISC",
    },
  ],
  { created: new Date(now).toISOString() },
);

const badLicenseSbom = generateSbom(
  {
    name: "demo-app",
    version: "1.2.0",
    sha256: artifactDigest,
    license: "MIT",
  },
  [
    {
      name: "copyleft-lib",
      version: "1.0.0",
      sha256: sha256Hex("copyleft-lib@1.0.0"),
      license: "GPL-3.0-only",
    },
  ],
  { created: new Date(now).toISOString() },
);

const validStatement = createProvenanceStatement({
  subjects: [{ name: "demo-app", digest: { sha256: artifactDigest } }],
  builderId: allowedBuilder,
  buildConfig: { target: "linux-arm64", reproducible: true },
  materials: [{ uri: "git+https://example.invalid/demo-app@refs/tags/v1.2.0", digest: { sha256: sha256Hex("commit-tree") } }],
  finishedOn: new Date(now - 60_000).toISOString(),
});

const validEnvelope = signStatement(validStatement, trustedKey.privateKeyPem, trustedKey.publicKeyPem);
const rogueEnvelope = signStatement(validStatement, rogueKey.privateKeyPem, rogueKey.publicKeyPem);
const badBuilderEnvelope = signStatement(
  createProvenanceStatement({
    subjects: [{ name: "demo-app", digest: { sha256: artifactDigest } }],
    builderId: "https://ci.example.invalid/builders/dev-laptop",
    finishedOn: new Date(now - 60_000).toISOString(),
  }),
  trustedKey.privateKeyPem,
  trustedKey.publicKeyPem,
);
const staleEnvelope = signStatement(
  createProvenanceStatement({
    subjects: [{ name: "demo-app", digest: { sha256: artifactDigest } }],
    builderId: allowedBuilder,
    finishedOn: new Date(now - 48 * 3_600_000).toISOString(),
  }),
  trustedKey.privateKeyPem,
  trustedKey.publicKeyPem,
);

const policy: DeploymentPolicy = {
  trustedPublicKeys: [trustedKey.publicKeyPem],
  allowedBuilders: [allowedBuilder],
  deniedLicenses: ["GPL-3.0-only", "AGPL-3.0-only"],
  maxAgeMs: 24 * 3_600_000,
  now,
};

const scenarios = [
  { label: "valid artifact", input: { artifactBytes, artifactName: "demo-app", envelope: validEnvelope, sbom } },
  { label: "tampered artifact bytes", input: { artifactBytes: Buffer.from("tampered!"), artifactName: "demo-app", envelope: validEnvelope, sbom } },
  { label: "untrusted signer key", input: { artifactBytes, artifactName: "demo-app", envelope: rogueEnvelope, sbom } },
  { label: "denied license in SBOM", input: { artifactBytes, artifactName: "demo-app", envelope: validEnvelope, sbom: badLicenseSbom } },
  { label: "disallowed builder.id", input: { artifactBytes, artifactName: "demo-app", envelope: badBuilderEnvelope, sbom } },
  { label: "stale attestation", input: { artifactBytes, artifactName: "demo-app", envelope: staleEnvelope, sbom } },
];

console.log(`Trusted keyid: ${trustedKey.keyid}`);
console.log(`Artifact sha256: ${artifactDigest}`);
for (const { label, input } of scenarios) {
  const result = verifyDeployment(input, policy);
  const verdict = result.allowed ? "ALLOW" : "BLOCK";
  const detail = result.reasons.length ? ` — ${result.reasons.join("; ")}` : "";
  console.log(`[${verdict}] ${label}${detail}`);
}
