import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeSnapshot, serializeAssessment } from "./index.ts";
import { parseSnapshotJsonl } from "../../snapshot/src/index.ts";

const provenance = { accountId: "111122223333", region: "us-east-1", sourceApi: "fixture", observedAt: "2026-01-01T00:00:00Z" };

function fixture(effect: "Allow" | "Deny" = "Allow") {
  return parseSnapshotJsonl([
    { type: "manifest", schemaVersion: "1.0", environmentId: "example", collectedAt: "2026-01-01T00:00:00Z", coverage: [{ source: "iam", status: "collected" }, { source: "lambda", status: "collected" }] },
    { type: "principal", arn: "arn:aws:iam::111122223333:user/developer", kind: "user", policies: [{ id: "developer-escalation", source: "inline", document: { Version: "2012-10-17", Statement: [
      { Sid: "PassAdminRole", Effect: effect, Action: "iam:PassRole", Resource: "arn:aws:iam::111122223333:role/AdminExecutionRole", Condition: { StringEquals: { "iam:PassedToService": "lambda.amazonaws.com" } } },
      { Sid: "CreateFunction", Effect: "Allow", Action: "lambda:CreateFunction", Resource: "arn:aws:lambda:us-east-1:111122223333:function:attack-path-proof" },
      { Sid: "InvokeFunction", Effect: "Allow", Action: "lambda:InvokeFunction", Resource: "arn:aws:lambda:us-east-1:111122223333:function:attack-path-proof" }
    ] } }], provenance },
    { type: "role", arn: "arn:aws:iam::111122223333:role/AdminExecutionRole", trustPolicy: { Version: "2012-10-17", Statement: { Sid: "LambdaTrust", Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" } }, administrationWithinScope: true, provenance },
    { type: "lambda-function", arn: "arn:aws:lambda:us-east-1:111122223333:function:attack-path-proof", executionRoleArn: "arn:aws:iam::111122223333:role/AdminExecutionRole", attackerControlsCode: true, provenance }
  ].map((record) => JSON.stringify(record)).join("\n"));
}

describe("Lambda composed technique", () => {
  it("produces a confirmed finding with evidence and verified cuts", () => {
    const result = analyzeSnapshot(fixture());
    assert.equal(result.findings.length, 1);
    const finding = result.findings[0]!;
    assert.equal(finding.feasibility, "Confirmed");
    assert.equal(finding.paths[0].transitions[0].requiredRequests.length, 4);
    assert.equal(finding.remediationCuts.length, 2);
    assert.ok(finding.remediationCuts.every((cut) => cut.effect === "Blocks all known paths in the finding"));
  });

  it("rejects a candidate when a jointly required request is denied", () => {
    assert.equal(analyzeSnapshot(fixture("Deny")).findings.length, 0);
  });

  it("is byte deterministic for identical input", () => {
    assert.equal(serializeAssessment(analyzeSnapshot(fixture())), serializeAssessment(analyzeSnapshot(fixture())));
  });
});
