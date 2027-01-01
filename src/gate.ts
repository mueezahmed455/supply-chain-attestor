import { sha256Hex, verifyEnvelope } from "./attestation.ts";
import type { DsseEnvelope } from "./attestation.ts";
import type { SpdxDocument } from "./sbom.ts";

export interface DeploymentPolicy {
  trustedPublicKeys: string[];
  allowedBuilders: string[];
  deniedLicenses: string[];
  maxAgeMs: number;
  maxFutureSkewMs?: number;
  now?: number;
}

export interface DeploymentInput {
  artifactBytes: Buffer | Uint8Array;
  artifactName?: string;
  envelope: DsseEnvelope | null | undefined;
  sbom: SpdxDocument | null | undefined;
}

export interface GateResult {
  allowed: boolean;
  reasons: string[];
  digest: string;
  builderId?: string;
  keyid?: string;
}

const LICENSE_OPERATORS = new Set(["AND", "OR", "WITH"]);

function extractLicenseTokens(expr: string): string[] {
  return expr
    .split(/[\s()]+/)
    .map((t) => t.trim().toUpperCase())
    .filter((t) => t.length > 0 && !LICENSE_OPERATORS.has(t));
}

function findUnavoidableDeniedLicenses(expr: string, denied: Set<string>): string[] {
  const tokens = expr.match(/\(|\)|[^\s()]+/g)?.map((t) => t.toUpperCase()) ?? [];
  if (tokens.length === 0) return [];
  let pos = 0;

  const parseOr = (): string[] | null => {
    const first = parseAnd();
    if (first === null) return null;
    const branches = [first];
    while (tokens[pos] === "OR") {
      pos += 1;
      const next = parseAnd();
      if (next === null) return null;
      branches.push(next);
    }
    return branches.some((b) => b.length === 0) ? [] : [...new Set(branches.flat())];
  };

  const parseAnd = (): string[] | null => {
    const first = parseAtom();
    if (first === null) return null;
    const acc = new Set(first);
    while (tokens[pos] === "AND") {
      pos += 1;
      const next = parseAtom();
      if (next === null) return null;
      for (const item of next) acc.add(item);
    }
    return [...acc];
  };

  const parseAtom = (): string[] | null => {
    const tok = tokens[pos];
    if (!tok || tok === ")" || LICENSE_OPERATORS.has(tok)) return null;
    if (tok === "(") {
      pos += 1;
      const inner = parseOr();
      if (inner === null || tokens[pos] !== ")") return null;
      pos += 1;
      return inner;
    }
    pos += 1;
    if (tokens[pos] === "WITH") {
      const exc = tokens[pos + 1];
      if (!exc || exc === "(" || exc === ")" || LICENSE_OPERATORS.has(exc)) return null;
      pos += 2;
      const compound = `${tok} WITH ${exc}`;
      if (denied.has(compound)) return [compound];
      return denied.has(tok) ? [tok] : [];
    }
    return denied.has(tok) ? [tok] : [];
  };

  const parsed = parseOr();
  if (parsed !== null && pos === tokens.length) return parsed;
  // Fail closed on malformed SPDX expressions by checking every raw token.
  return [...new Set(extractLicenseTokens(expr).filter((t) => denied.has(t)))];
}

export function verifyDeployment(
  input: DeploymentInput,
  policy: DeploymentPolicy,
): GateResult {
  if (!Number.isFinite(policy.maxAgeMs) || policy.maxAgeMs <= 0) {
    throw new Error(`Invalid policy maxAgeMs: ${policy.maxAgeMs}`);
  }
  const maxFutureSkewMs = policy.maxFutureSkewMs ?? 5 * 60_000;
  if (!Number.isFinite(maxFutureSkewMs) || maxFutureSkewMs < 0) {
    throw new Error(`Invalid policy maxFutureSkewMs: ${maxFutureSkewMs}`);
  }

  const now = policy.now ?? Date.now();
  const digest = sha256Hex(input.artifactBytes);
  const reasons: string[] = [];
  let builderId: string | undefined;
  let keyid: string | undefined;

  const envCheck = verifyEnvelope(input.envelope, policy.trustedPublicKeys);
  if (!envCheck.valid) {
    reasons.push(envCheck.reason);
  } else {
    keyid = envCheck.keyid;
    const { statement } = envCheck;

    const subjects = Array.isArray(statement.subject) ? statement.subject : [];
    const matchedSubject = subjects.some(
      (s) =>
        s?.digest?.sha256?.toLowerCase() === digest &&
        (input.artifactName === undefined || s.name === input.artifactName),
    );
    if (!matchedSubject) {
      reasons.push(`artifact digest mismatch (actual sha256:${digest.slice(0, 12)}...)`);
    }

    builderId = statement.predicate?.builder?.id;
    if (!builderId || !policy.allowedBuilders.includes(builderId)) {
      reasons.push(`disallowed builder.id: ${builderId ?? "<missing>"}`);
    }

    const finishedOn = statement.predicate?.finishedOn;
    const finishedAt = typeof finishedOn === "string" ? Date.parse(finishedOn) : NaN;
    if (!Number.isFinite(finishedAt)) {
      reasons.push(`invalid attestation finishedOn timestamp: ${String(finishedOn)}`);
    } else if (finishedAt > now + maxFutureSkewMs) {
      reasons.push(
        `future-dated attestation (finishedOn=${finishedOn}, maxFutureSkewMs=${maxFutureSkewMs})`,
      );
    } else if (now - finishedAt > policy.maxAgeMs) {
      reasons.push(`stale attestation (finishedOn=${finishedOn}, maxAgeMs=${policy.maxAgeMs})`);
    }
  }

  const sbom = input.sbom;
  if (
    !sbom ||
    sbom.spdxVersion !== "SPDX-2.3" ||
    !Array.isArray(sbom.packages) ||
    sbom.packages.length === 0
  ) {
    reasons.push("missing or invalid SPDX-2.3 SBOM");
  } else {
    const denied = new Set(policy.deniedLicenses.map((l) => l.trim().toUpperCase()));
    for (const pkg of sbom.packages) {
      const fields = [pkg.licenseConcluded, pkg.licenseDeclared].filter(
        (v): v is string => typeof v === "string" && v.trim().length > 0,
      );
      const flagged = new Set<string>();
      for (const expr of fields) {
        for (const token of findUnavoidableDeniedLicenses(expr, denied)) {
          flagged.add(token);
        }
      }
      if (flagged.size > 0) {
        reasons.push(`denied license in SBOM: ${pkg.name} (${[...flagged].join(", ")})`);
      }
    }
  }

  return {
    allowed: reasons.length === 0,
    reasons,
    digest,
    ...(builderId !== undefined ? { builderId } : {}),
    ...(keyid !== undefined ? { keyid } : {}),
  };
}
