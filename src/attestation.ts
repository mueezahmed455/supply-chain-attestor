import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from "node:crypto";

export const IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const SLSA_PROVENANCE_TYPE = "https://slsa.dev/provenance/v1";
export const DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json";

export interface DigestSet {
  sha256: string;
}

export interface Subject {
  name: string;
  digest: DigestSet;
}

export interface Material {
  uri: string;
  digest: DigestSet;
}

export interface ProvenanceStatement {
  _type: typeof IN_TOTO_STATEMENT_TYPE;
  subject: Subject[];
  predicateType: typeof SLSA_PROVENANCE_TYPE;
  predicate: {
    builder: { id: string };
    buildConfig: Record<string, unknown>;
    materials: Material[];
    finishedOn: string;
  };
}

export interface DsseSignature {
  keyid: string;
  sig: string;
}

export interface DsseEnvelope {
  payloadType: string;
  payload: string;
  signatures: DsseSignature[];
}

export interface SigningKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyid: string;
}

export interface ProvenanceInput {
  subjects: Subject[];
  builderId: string;
  buildConfig?: Record<string, unknown>;
  materials?: Material[];
  finishedOn?: string;
}

export type VerifyEnvelopeResult =
  | { valid: true; statement: ProvenanceStatement; keyid: string }
  | { valid: false; reason: string };

const SHA256_RE = /^[0-9a-f]{64}$/i;

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error(`Non-finite number is not allowed in canonical JSON: ${value}`);
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : canonicalize(item)));
  }
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (obj[key] !== undefined) {
      sorted[key] = canonicalize(obj[key]);
    }
  }
  return sorted;
}

export function canonicalJson(value: unknown): string {
  const serialized = JSON.stringify(canonicalize(value));
  if (serialized === undefined) {
    throw new Error("Value cannot be canonically serialized to JSON");
  }
  return serialized;
}

export function keyIdFromPublicKey(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  return sha256Hex(der).slice(0, 16);
}

export function generateSigningKeyPair(): SigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return {
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    keyid: keyIdFromPublicKey(publicKey),
  };
}

function dssePae(payloadType: string, payloadBytes: Buffer): Buffer {
  const typeBytes = Buffer.from(payloadType, "utf8");
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} `, "utf8"),
    typeBytes,
    Buffer.from(` ${payloadBytes.length} `, "utf8"),
    payloadBytes,
  ]);
}

function assertValidDigest(digest: string, label: string): string {
  const normalized = digest?.trim().toLowerCase();
  if (!normalized || !SHA256_RE.test(normalized)) {
    throw new Error(`${label}: invalid sha256 digest`);
  }
  return normalized;
}

export function createProvenanceStatement(input: ProvenanceInput): ProvenanceStatement {
  if (!input.subjects.length) {
    throw new Error("Provenance statement requires at least one subject");
  }
  const builderId = input.builderId?.trim();
  if (!builderId) {
    throw new Error("Provenance statement requires a non-empty builderId");
  }
  const finishedOn = input.finishedOn ?? new Date().toISOString();
  if (!Number.isFinite(Date.parse(finishedOn))) {
    throw new Error(`Invalid finishedOn timestamp: ${finishedOn}`);
  }

  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: input.subjects.map((s, idx) => {
      const name = s.name?.trim();
      if (!name) throw new Error(`subject[${idx}]: missing name`);
      return {
        name,
        digest: { sha256: assertValidDigest(s.digest?.sha256, `subject[${idx}]`) },
      };
    }),
    predicateType: SLSA_PROVENANCE_TYPE,
    predicate: {
      builder: { id: builderId },
      buildConfig: input.buildConfig ?? {},
      materials: (input.materials ?? []).map((m, idx) => {
        const uri = m.uri?.trim();
        if (!uri) throw new Error(`material[${idx}]: missing uri`);
        return {
          uri,
          digest: { sha256: assertValidDigest(m.digest?.sha256, `material[${idx}]`) },
        };
      }),
      finishedOn,
    },
  };
}

export function signStatement(
  statement: ProvenanceStatement,
  privateKeyPem: string,
  publicKeyPem?: string,
): DsseEnvelope {
  const privateKey = createPrivateKey(privateKeyPem);
  const derivedPubPem =
    publicKeyPem ??
    createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString();
  const payloadBytes = Buffer.from(canonicalJson(statement), "utf8");
  const sig = sign(null, dssePae(DSSE_PAYLOAD_TYPE, payloadBytes), privateKey);

  return {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: payloadBytes.toString("base64"),
    signatures: [
      {
        keyid: keyIdFromPublicKey(derivedPubPem),
        sig: sig.toString("base64"),
      },
    ],
  };
}

export function verifyEnvelope(
  envelope: DsseEnvelope | null | undefined,
  trustedPublicKeys: string[],
): VerifyEnvelopeResult {
  if (!envelope || typeof envelope !== "object") {
    return { valid: false, reason: "missing attestation envelope" };
  }
  if (envelope.payloadType !== DSSE_PAYLOAD_TYPE) {
    return { valid: false, reason: `unsupported payloadType: ${String(envelope.payloadType)}` };
  }
  if (typeof envelope.payload !== "string" || !envelope.payload.length) {
    return { valid: false, reason: "empty attestation payload" };
  }
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    return { valid: false, reason: "unsigned attestation envelope" };
  }
  if (!trustedPublicKeys.length) {
    return { valid: false, reason: "no trusted public keys configured" };
  }

  const payloadBytes = Buffer.from(envelope.payload, "base64");
  const pae = dssePae(envelope.payloadType, payloadBytes);

  const keyMap = new Map<string, ReturnType<typeof createPublicKey>>();
  for (const pem of trustedPublicKeys) {
    const pub = createPublicKey(pem);
    const id = keyIdFromPublicKey(pem);
    keyMap.set(id, pub);
  }

  let sawTrustedKey = false;
  for (const entry of envelope.signatures) {
    if (!entry || typeof entry.sig !== "string" || !entry.sig.length) continue;
    const pub = keyMap.get(entry.keyid);
    if (!pub) continue;
    sawTrustedKey = true;

    const sigBytes = Buffer.from(entry.sig, "base64");
    const ok = verify(null, pae, pub, sigBytes);
    if (!ok) continue;

    let parsed: ProvenanceStatement;
    try {
      parsed = JSON.parse(payloadBytes.toString("utf8")) as ProvenanceStatement;
    } catch {
      return { valid: false, reason: "attestation payload is not valid JSON" };
    }
    return { valid: true, statement: parsed, keyid: entry.keyid };
  }

  return {
    valid: false,
    reason: sawTrustedKey
      ? "signature verification failed (payload or signature tampered)"
      : "signed by an untrusted key",
  };
}
