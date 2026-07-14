import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

export type CoverageStatus = "collected" | "unavailable" | "unsupported" | "omitted";

export interface Provenance {
  readonly accountId: string;
  readonly region: string;
  readonly sourceApi: string;
  readonly observedAt: string;
}

export interface CoverageEntry {
  readonly source: "iam" | "lambda";
  readonly status: CoverageStatus;
  readonly reason?: string;
}

export interface ManifestRecord {
  readonly type: "manifest";
  readonly schemaVersion: "1.0";
  readonly environmentId: string;
  readonly collectedAt: string;
  readonly coverage: readonly CoverageEntry[];
}

export interface PolicyStatement {
  readonly Sid?: string;
  readonly Effect: "Allow" | "Deny";
  readonly Action?: string | readonly string[];
  readonly NotAction?: string | readonly string[];
  readonly Resource?: string | readonly string[];
  readonly NotResource?: string | readonly string[];
  readonly Principal?: string | Record<string, string | readonly string[]>;
  readonly Condition?: Readonly<Record<string, Readonly<Record<string, string | readonly string[]>>>>;
}

export interface PolicyDocument {
  readonly Version?: string;
  readonly Statement: PolicyStatement | readonly PolicyStatement[];
}

export interface PolicyAttachment {
  readonly id: string;
  readonly source: "inline" | "managed" | "boundary" | "scp";
  readonly document: PolicyDocument;
}

export interface PrincipalRecord {
  readonly type: "principal";
  readonly arn: string;
  readonly kind: "user" | "role";
  readonly policies: readonly PolicyAttachment[];
  readonly boundary?: PolicyAttachment;
  readonly provenance: Provenance;
}

export interface RoleRecord {
  readonly type: "role";
  readonly arn: string;
  readonly trustPolicy?: PolicyDocument;
  readonly administrationWithinScope: boolean;
  readonly provenance: Provenance;
}

export interface LambdaFunctionRecord {
  readonly type: "lambda-function";
  readonly arn: string;
  readonly executionRoleArn: string;
  readonly attackerControlsCode: boolean;
  readonly provenance: Provenance;
}

export type SnapshotRecord = ManifestRecord | PrincipalRecord | RoleRecord | LambdaFunctionRecord;

export interface AuthorizationSnapshot {
  readonly manifest: ManifestRecord;
  readonly principals: readonly PrincipalRecord[];
  readonly roles: readonly RoleRecord[];
  readonly functions: readonly LambdaFunctionRecord[];
  readonly contentHash: string;
}

export class SnapshotValidationError extends Error {}

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.entries(value)
      .filter(([, item]) => item !== undefined)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertString(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    throw new SnapshotValidationError(`${field} must be a non-empty string`);
  }
}

function validateRecord(value: unknown, line: number): SnapshotRecord {
  if (!isObject(value)) throw new SnapshotValidationError(`line ${line}: record must be an object`);
  assertString(value.type, `line ${line}: type`);
  if (value.type === "manifest") {
    if (value.schemaVersion !== "1.0") throw new SnapshotValidationError(`line ${line}: unsupported schema version`);
    assertString(value.environmentId, `line ${line}: environmentId`);
    assertString(value.collectedAt, `line ${line}: collectedAt`);
    if (!Array.isArray(value.coverage)) throw new SnapshotValidationError(`line ${line}: coverage must be an array`);
    return value as unknown as ManifestRecord;
  }
  assertString(value.arn, `line ${line}: arn`);
  if (!isObject(value.provenance)) throw new SnapshotValidationError(`line ${line}: provenance is required`);
  if (value.type === "principal") {
    if (value.kind !== "user" && value.kind !== "role") throw new SnapshotValidationError(`line ${line}: invalid principal kind`);
    if (!Array.isArray(value.policies)) throw new SnapshotValidationError(`line ${line}: policies must be an array`);
    return value as unknown as PrincipalRecord;
  }
  if (value.type === "role") {
    if (typeof value.administrationWithinScope !== "boolean") throw new SnapshotValidationError(`line ${line}: administrationWithinScope must be boolean`);
    return value as unknown as RoleRecord;
  }
  if (value.type === "lambda-function") {
    assertString(value.executionRoleArn, `line ${line}: executionRoleArn`);
    if (typeof value.attackerControlsCode !== "boolean") throw new SnapshotValidationError(`line ${line}: attackerControlsCode must be boolean`);
    return value as unknown as LambdaFunctionRecord;
  }
  throw new SnapshotValidationError(`line ${line}: unknown record type ${value.type}`);
}

export function parseSnapshotJsonl(input: string): AuthorizationSnapshot {
  const normalized = input.replace(/\r\n/g, "\n").trimEnd();
  if (!normalized) throw new SnapshotValidationError("snapshot is empty");
  const lines = normalized.split("\n");
  if (lines.length > 1_000_001) throw new SnapshotValidationError("snapshot exceeds the 1,000,001 record limit");
  const records = lines.map((text, index) => {
    if (Buffer.byteLength(text, "utf8") > 10 * 1024 * 1024) throw new SnapshotValidationError(`line ${index + 1}: record exceeds the 10 MiB limit`);
    try {
      return validateRecord(JSON.parse(text), index + 1);
    } catch (error) {
      if (error instanceof SnapshotValidationError) throw error;
      throw new SnapshotValidationError(`line ${index + 1}: invalid JSON`);
    }
  });
  const manifest = records[0];
  if (manifest?.type !== "manifest") throw new SnapshotValidationError("manifest must be the first record");
  if (records.slice(1).some((record) => record.type === "manifest")) throw new SnapshotValidationError("snapshot contains multiple manifests");
  return {
    manifest,
    principals: records.filter((record): record is PrincipalRecord => record.type === "principal"),
    roles: records.filter((record): record is RoleRecord => record.type === "role"),
    functions: records.filter((record): record is LambdaFunctionRecord => record.type === "lambda-function"),
    contentHash: createHash("sha256").update(`${records.map(canonicalJson).join("\n")}\n`).digest("hex")
  };
}

export async function readSnapshot(path: string): Promise<AuthorizationSnapshot> {
  return parseSnapshotJsonl(await readFile(path, "utf8"));
}

export function coverageFor(snapshot: AuthorizationSnapshot, source: CoverageEntry["source"]): CoverageEntry | undefined {
  return snapshot.manifest.coverage.find((entry) => entry.source === source);
}
