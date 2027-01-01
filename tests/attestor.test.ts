import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  canonicalJson,
  createProvenanceStatement,
  generateSigningKeyPair,
  sha256Hex,
  signStatement,
} from "../src/attestation.ts";
import type { ProvenanceStatement } from "../src/attestation.ts";
import { verifyDeployment } from "../src/gate.ts";
import type { DeploymentPolicy } from "../src/gate.ts";
import { generateSbom } from "../src/sbom.ts";

const NOW = Date.parse("2027-01-01T12:00:00.000Z");
const BUILDER = "https://ci.example.invalid/builders/release-v1";
const ARTIFACT = Buffer.from("service-bundle-v1", "utf8");
const DIGEST = sha256Hex(ARTIFACT);

function makeFixture() {
  const trusted = generateSigningKeyPair();
  const untrusted = generateSigningKeyPair();
  const sbom = generateSbom(
    { name: "service", version: "1.0.0", sha256: DIGEST, license: "MIT" },
    [{ name: "dep-a", version: "0.2.0", sha256: sha256Hex("dep-a"), license: "Apache-2.0" }],
    { created: new Date(NOW).toISOString() },
  );
  const statement = createProvenanceStatement({
    subjects: [{ name: "service", digest: { sha256: DIGEST } }],
    builderId: BUILDER,
    buildConfig: { arch: "arm64", node: "24" },
    materials: [{ uri: "git+https://example.invalid/repo@abc", digest: { sha256: sha256Hex("src") } }],
    finishedOn: new Date(NOW - 60_000).toISOString(),
  });
  const envelope = signStatement(statement, trusted.privateKeyPem, trusted.publicKeyPem);
  const policy: DeploymentPolicy = {
    trustedPublicKeys: [trusted.publicKeyPem],
    allowedBuilders: [BUILDER],
    deniedLicenses: ["GPL-3.0-only", "GPL-2.0-only", "AGPL-3.0-only"],
    maxAgeMs: 24 * 3_600_000,
    now: NOW,
  };
  return { trusted, untrusted, sbom, statement, envelope, policy };
}

describe("supply-chain-attestor", () => {
  it("allows a valid signed artifact with clean SPDX-2.3 SBOM", () => {
    const { envelope, sbom, policy } = makeFixture();
    const res = verifyDeployment({ artifactBytes: ARTIFACT, artifactName: "service", envelope, sbom }, policy);
    assert.equal(res.allowed, true);
    assert.deepEqual(res.reasons, []);
    assert.equal(res.digest, DIGEST);
    assert.equal(res.builderId, BUILDER);
    assert.ok(res.keyid);
  });

  it("blocks tampered artifact bytes", () => {
    const { envelope, sbom, policy } = makeFixture();
    const res = verifyDeployment(
      { artifactBytes: Buffer.from("service-bundle-TAMPERED"), artifactName: "service", envelope, sbom },
      policy,
    );
    assert.equal(res.allowed, false);
    assert.match(res.reasons.join("; "), /digest mismatch/i);
  });

  it("blocks unsigned or missing envelope", () => {
    const { envelope, sbom, policy } = makeFixture();
    const missing = verifyDeployment({ artifactBytes: ARTIFACT, envelope: null, sbom }, policy);
    assert.equal(missing.allowed, false);
    assert.match(missing.reasons.join("; "), /missing/i);

    const unsigned = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope: { ...envelope, signatures: [] }, sbom },
      policy,
    );
    assert.equal(unsigned.allowed, false);
    assert.match(unsigned.reasons.join("; "), /unsigned/i);
  });

  it("blocks artifact signed by an untrusted key", () => {
    const { untrusted, statement, sbom, policy } = makeFixture();
    const rogue = signStatement(statement, untrusted.privateKeyPem, untrusted.publicKeyPem);
    const res = verifyDeployment({ artifactBytes: ARTIFACT, envelope: rogue, sbom }, policy);
    assert.equal(res.allowed, false);
    assert.match(res.reasons.join("; "), /untrusted key/i);
  });

  it("blocks tampered provenance statement inside DSSE payload", () => {
    const { envelope, statement, sbom, policy } = makeFixture();
    const tampered: ProvenanceStatement = {
      ...statement,
      predicate: {
        ...statement.predicate,
        builder: { id: "https://evil.invalid/builder" },
      },
    };
    const forgedPayload = Buffer.from(canonicalJson(tampered), "utf8").toString("base64");
    const res = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope: { ...envelope, payload: forgedPayload }, sbom },
      policy,
    );
    assert.equal(res.allowed, false);
    assert.match(res.reasons.join("; "), /signature verification failed/i);
  });

  it("blocks missing SBOM and denied licenses (including compound SPDX expressions)", () => {
    const { envelope, policy } = makeFixture();
    const missingSbom = verifyDeployment({ artifactBytes: ARTIFACT, envelope, sbom: null }, policy);
    assert.equal(missingSbom.allowed, false);
    assert.match(missingSbom.reasons.join("; "), /missing or invalid/i);

    const makeDepSbom = (license: string) =>
      generateSbom(
        { name: "service", version: "1.0.0", sha256: DIGEST, license: "MIT" },
        [{ name: "risky-dep", version: "1.0.0", sha256: sha256Hex("risky"), license }],
        { created: new Date(NOW).toISOString() },
      );

    // Conjunctive AND requires every branch -> blocked
    const andDenied = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope, sbom: makeDepSbom("MIT AND GPL-3.0-only") },
      policy,
    );
    assert.equal(andDenied.allowed, false);
    assert.match(andDenied.reasons.join("; "), /denied license.*risky-dep.*GPL-3\.0-ONLY/i);

    // Disjunctive OR with a clean alternative -> allowed
    const dualAllowed = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope, sbom: makeDepSbom("MIT OR GPL-3.0-only") },
      policy,
    );
    assert.equal(dualAllowed.allowed, true);

    // Disjunctive OR where every branch is denied -> blocked
    const allOrDenied = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope, sbom: makeDepSbom("GPL-2.0-only OR GPL-3.0-only") },
      policy,
    );
    assert.equal(allOrDenied.allowed, false);
    assert.match(allOrDenied.reasons.join("; "), /GPL-2\.0-ONLY.*GPL-3\.0-ONLY/i);

    // Grouped expressions obey precedence (AND binds tighter than OR)
    const groupedDenied = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope, sbom: makeDepSbom("(MIT OR Apache-2.0) AND GPL-3.0-only") },
      policy,
    );
    assert.equal(groupedDenied.allowed, false);

    const groupedAllowed = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope, sbom: makeDepSbom("(MIT AND GPL-3.0-only) OR Apache-2.0") },
      policy,
    );
    assert.equal(groupedAllowed.allowed, true);

    // Malformed expression fails closed
    const malformedDenied = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope, sbom: makeDepSbom("(MIT OR GPL-3.0-only") },
      policy,
    );
    assert.equal(malformedDenied.allowed, false);

    // LGPL-2.1-only must not falsely match denied GPL-2.0-only
    const allowed = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope, sbom: makeDepSbom("LGPL-2.1-only") },
      policy,
    );
    assert.equal(allowed.allowed, true);
  });

  it("blocks disallowed builder.id", () => {
    const { trusted, sbom, policy } = makeFixture();
    const stmt = createProvenanceStatement({
      subjects: [{ name: "service", digest: { sha256: DIGEST } }],
      builderId: "https://ci.example.invalid/builders/unapproved",
      finishedOn: new Date(NOW - 1000).toISOString(),
    });
    const env = signStatement(stmt, trusted.privateKeyPem, trusted.publicKeyPem);
    const res = verifyDeployment({ artifactBytes: ARTIFACT, envelope: env, sbom }, policy);
    assert.equal(res.allowed, false);
    assert.match(res.reasons.join("; "), /disallowed builder\.id/i);
  });

  it("blocks stale attestation and allows exact maxAgeMs boundary", () => {
    const { trusted, sbom, policy } = makeFixture();
    const staleStmt = createProvenanceStatement({
      subjects: [{ name: "service", digest: { sha256: DIGEST } }],
      builderId: BUILDER,
      finishedOn: new Date(NOW - policy.maxAgeMs - 1).toISOString(),
    });
    const staleEnv = signStatement(staleStmt, trusted.privateKeyPem, trusted.publicKeyPem);
    const staleRes = verifyDeployment({ artifactBytes: ARTIFACT, envelope: staleEnv, sbom }, policy);
    assert.equal(staleRes.allowed, false);
    assert.match(staleRes.reasons.join("; "), /stale attestation/i);

    const boundaryStmt = createProvenanceStatement({
      subjects: [{ name: "service", digest: { sha256: DIGEST } }],
      builderId: BUILDER,
      finishedOn: new Date(NOW - policy.maxAgeMs).toISOString(),
    });
    const boundaryEnv = signStatement(boundaryStmt, trusted.privateKeyPem, trusted.publicKeyPem);
    const boundaryRes = verifyDeployment({ artifactBytes: ARTIFACT, envelope: boundaryEnv, sbom }, policy);
    assert.equal(boundaryRes.allowed, true);
  });

  it("blocks future-dated attestation beyond maxFutureSkewMs", () => {
    const { trusted, sbom, policy } = makeFixture();
    const defaultSkewMs = 5 * 60_000;

    const withinSkewStmt = createProvenanceStatement({
      subjects: [{ name: "service", digest: { sha256: DIGEST } }],
      builderId: BUILDER,
      finishedOn: new Date(NOW + defaultSkewMs).toISOString(),
    });
    const withinSkewEnv = signStatement(withinSkewStmt, trusted.privateKeyPem, trusted.publicKeyPem);
    assert.equal(verifyDeployment({ artifactBytes: ARTIFACT, envelope: withinSkewEnv, sbom }, policy).allowed, true);

    const beyondSkewStmt = createProvenanceStatement({
      subjects: [{ name: "service", digest: { sha256: DIGEST } }],
      builderId: BUILDER,
      finishedOn: new Date(NOW + defaultSkewMs + 1).toISOString(),
    });
    const beyondSkewEnv = signStatement(beyondSkewStmt, trusted.privateKeyPem, trusted.publicKeyPem);
    const beyondSkewRes = verifyDeployment({ artifactBytes: ARTIFACT, envelope: beyondSkewEnv, sbom }, policy);
    assert.equal(beyondSkewRes.allowed, false);
    assert.match(beyondSkewRes.reasons.join("; "), /future-dated attestation/i);

    const strictStmt = createProvenanceStatement({
      subjects: [{ name: "service", digest: { sha256: DIGEST } }],
      builderId: BUILDER,
      finishedOn: new Date(NOW + 1).toISOString(),
    });
    const strictEnv = signStatement(strictStmt, trusted.privateKeyPem, trusted.publicKeyPem);
    const strictRes = verifyDeployment(
      { artifactBytes: ARTIFACT, envelope: strictEnv, sbom },
      { ...policy, maxFutureSkewMs: 0 },
    );
    assert.equal(strictRes.allowed, false);
    assert.match(strictRes.reasons.join("; "), /future-dated attestation/i);

    assert.throws(
      () => verifyDeployment({ artifactBytes: ARTIFACT, envelope: withinSkewEnv, sbom }, { ...policy, maxFutureSkewMs: -1 }),
      /Invalid policy maxFutureSkewMs/i,
    );
  });

  it("canonical JSON is invariant to object key order and yields identical signatures", () => {
    const key = generateSigningKeyPair();
    const a = { z: 1, a: { d: true, b: [2, { y: "y", x: "x" }] }, skip: undefined };
    const b = { a: { b: [2, { x: "x", y: "y" }], d: true }, z: 1 };
    assert.equal(canonicalJson(a), canonicalJson(b));

    const stmtA = createProvenanceStatement({
      subjects: [{ name: "app", digest: { sha256: DIGEST } }],
      builderId: BUILDER,
      buildConfig: { env: "prod", arch: "arm64" },
      finishedOn: new Date(NOW).toISOString(),
    });
    const stmtB: ProvenanceStatement = {
      predicate: {
        finishedOn: new Date(NOW).toISOString(),
        materials: [],
        buildConfig: { arch: "arm64", env: "prod" },
        builder: { id: BUILDER },
      },
      predicateType: stmtA.predicateType,
      subject: [{ digest: { sha256: DIGEST }, name: "app" }],
      _type: stmtA._type,
    };
    const envA = signStatement(stmtA, key.privateKeyPem, key.publicKeyPem);
    const envB = signStatement(stmtB, key.privateKeyPem, key.publicKeyPem);
    assert.equal(envA.payload, envB.payload);
    assert.deepEqual(envA.signatures, envB.signatures);
  });

  it("generates deterministic SPDX-2.3 SBOM and rejects invalid package inputs", () => {
    const depA = { name: "alpha", version: "1.0.0", sha256: sha256Hex("alpha"), license: "MIT" };
    const depB = { name: "beta", version: "2.0.0", sha256: sha256Hex("beta"), license: "ISC" };
    const opts = { created: "2027-01-01T00:00:00.000Z" };

    const sbom1 = generateSbom({ name: "app", version: "1.0.0", sha256: DIGEST, license: "MIT" }, [depB, depA], opts);
    const sbom2 = generateSbom({ name: "app", version: "1.0.0", sha256: DIGEST, license: "MIT" }, [depA, depB], opts);
    assert.equal(JSON.stringify(sbom1), JSON.stringify(sbom2));
    assert.equal(sbom1.spdxVersion, "SPDX-2.3");
    assert.equal(sbom1.packages.length, 3);
    assert.equal(sbom1.relationships[0].relationshipType, "DESCRIBES");
    assert.equal(sbom1.relationships[1].relationshipType, "DEPENDS_ON");

    assert.throws(() => generateSbom({ name: "", version: "1.0.0", sha256: DIGEST }), /missing required name/i);
    assert.throws(() => generateSbom({ name: "app", version: " ", sha256: DIGEST }), /missing required version/i);
    assert.throws(() => generateSbom({ name: "app", version: "1.0.0", sha256: "not-a-sha" }), /invalid or missing sha256/i);
  });
});
