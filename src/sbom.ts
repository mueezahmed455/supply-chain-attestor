export interface PackageInput {
  name: string;
  version: string;
  sha256: string;
  license?: string;
  downloadLocation?: string;
}

export interface SpdxChecksum {
  algorithm: "SHA256";
  checksumValue: string;
}

export interface SpdxPackage {
  SPDXID: string;
  name: string;
  versionInfo: string;
  downloadLocation: string;
  filesAnalyzed: false;
  licenseConcluded: string;
  licenseDeclared: string;
  checksums: SpdxChecksum[];
}

export interface SpdxRelationship {
  spdxElementId: string;
  relationshipType: "DESCRIBES" | "DEPENDS_ON";
  relatedSpdxElement: string;
}

export interface SpdxDocument {
  spdxVersion: "SPDX-2.3";
  dataLicense: "CC0-1.0";
  SPDXID: "SPDXRef-DOCUMENT";
  name: string;
  documentNamespace: string;
  creationInfo: {
    created: string;
    creators: string[];
  };
  packages: SpdxPackage[];
  relationships: SpdxRelationship[];
}

export interface SbomOptions {
  created?: string;
  creator?: string;
}

const SHA256_RE = /^[0-9a-f]{64}$/i;

function normalizePackage(input: PackageInput, label: string): SpdxPackage {
  const name = input?.name?.trim();
  const version = input?.version?.trim();
  const sha256 = input?.sha256?.trim().toLowerCase();

  if (!name) throw new Error(`${label}: missing required name`);
  if (!version) throw new Error(`${label}: missing required version`);
  if (!sha256 || !SHA256_RE.test(sha256)) {
    throw new Error(`${label}: invalid or missing sha256 digest`);
  }

  const license = input.license?.trim() || "NOASSERTION";
  const slug = `${name}-${version}`.replace(/[^A-Za-z0-9.-]/g, "-");

  return {
    SPDXID: `SPDXRef-Package-${slug}-${sha256.slice(0, 8)}`,
    name,
    versionInfo: version,
    downloadLocation: input.downloadLocation?.trim() || "NOASSERTION",
    filesAnalyzed: false,
    licenseConcluded: license,
    licenseDeclared: license,
    checksums: [{ algorithm: "SHA256", checksumValue: sha256 }],
  };
}

export function generateSbom(
  manifest: PackageInput,
  dependencies: PackageInput[] = [],
  options: SbomOptions = {},
): SpdxDocument {
  const created = options.created ?? new Date().toISOString();
  if (!Number.isFinite(Date.parse(created))) {
    throw new Error(`Invalid SBOM creation timestamp: ${created}`);
  }

  const root = normalizePackage(manifest, "manifest");
  const deps = dependencies
    .map((dep, idx) => normalizePackage(dep, `dependency[${idx}]`))
    .sort(
      (a, b) =>
        a.name.localeCompare(b.name) ||
        a.versionInfo.localeCompare(b.versionInfo) ||
        a.SPDXID.localeCompare(b.SPDXID),
    );

  const rootDigest = root.checksums[0].checksumValue;
  const nsSlug = `${root.name}-${root.versionInfo}`.replace(/[^A-Za-z0-9.-]/g, "-");

  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: `${root.name}@${root.versionInfo}`,
    documentNamespace: `https://example.invalid/spdx/${nsSlug}/${rootDigest.slice(0, 16)}`,
    creationInfo: {
      created,
      creators: [options.creator ?? "Tool: supply-chain-attestor-0.1.0"],
    },
    packages: [root, ...deps],
    relationships: [
      {
        spdxElementId: "SPDXRef-DOCUMENT",
        relationshipType: "DESCRIBES",
        relatedSpdxElement: root.SPDXID,
      },
      ...deps.map((dep) => ({
        spdxElementId: root.SPDXID,
        relationshipType: "DEPENDS_ON" as const,
        relatedSpdxElement: dep.SPDXID,
      })),
    ],
  };
}
