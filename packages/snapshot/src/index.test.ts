import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseSnapshotJsonl, SnapshotValidationError } from "./index.ts";

const manifest = { type: "manifest", schemaVersion: "1.0", environmentId: "test", collectedAt: "2026-01-01T00:00:00Z", coverage: [] };

describe("snapshot JSON Lines", () => {
  it("hashes canonical content rather than JSON formatting", () => {
    const compact = parseSnapshotJsonl(JSON.stringify(manifest));
    const formatted = parseSnapshotJsonl(JSON.stringify(manifest, null, 0).replace("{", "{ "));
    assert.equal(compact.contentHash, formatted.contentHash);
  });

  it("requires the manifest to be first", () => {
    const principal = { type: "principal", arn: "arn:aws:iam::111122223333:user/x", kind: "user", policies: [], provenance: {} };
    assert.throws(() => parseSnapshotJsonl(`${JSON.stringify(principal)}\n${JSON.stringify(manifest)}`), SnapshotValidationError);
  });
});
