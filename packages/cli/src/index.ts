#!/usr/bin/env node
import { chmod, writeFile } from "node:fs/promises";
import { analyzeSnapshot, serializeAssessment } from "../../assessment/src/index.ts";
import { readSnapshot, SnapshotValidationError } from "../../snapshot/src/index.ts";

function usage(): string {
  return `AWS IAM Attack-Path Explorer (vertical-slice prototype)

Usage:
  npm run analyze -- <snapshot.jsonl> [--output <assessment.json>]

The analyzer is offline: it reads a plaintext JSONL snapshot and makes no AWS or
network calls. Artifact encryption and live collection are not implemented yet.
`;
}

async function main(args: readonly string[]): Promise<void> {
  const [command, snapshotPath, ...rest] = args;
  if (command === "--help" || command === "-h" || command === undefined || (command === "analyze" && (snapshotPath === "--help" || snapshotPath === "-h"))) {
    process.stdout.write(usage());
    return;
  }
  if (command !== "analyze" || !snapshotPath) throw new Error(`invalid arguments\n\n${usage()}`);
  const outputIndex = rest.indexOf("--output");
  if (rest.length > 0 && (outputIndex === -1 || !rest[outputIndex + 1] || rest.length !== 2)) throw new Error(`invalid arguments\n\n${usage()}`);
  const snapshot = await readSnapshot(snapshotPath);
  const serialized = serializeAssessment(analyzeSnapshot(snapshot));
  const output = outputIndex === -1 ? undefined : rest[outputIndex + 1];
  if (output) {
    await writeFile(output, serialized, { encoding: "utf8", mode: 0o600 });
    await chmod(output, 0o600);
    process.stderr.write(`Wrote plaintext assessment to ${output} with owner-only permissions.\n`);
  } else {
    process.stdout.write(serialized);
  }
}

main(process.argv.slice(2)).catch((error: unknown) => {
  const message = error instanceof SnapshotValidationError || error instanceof Error ? error.message : String(error);
  process.stderr.write(`error: ${message}\n`);
  process.exitCode = 1;
});
