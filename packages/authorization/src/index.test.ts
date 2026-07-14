import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { evaluateIdentityRequest, wildcardMatch } from "./index.ts";
import { parseSnapshotJsonl } from "../../snapshot/src/index.ts";

function snapshotWithPolicy(statement: object, coverage = "collected") {
  return parseSnapshotJsonl([
    JSON.stringify({ type: "manifest", schemaVersion: "1.0", environmentId: "test", collectedAt: "2026-01-01T00:00:00Z", coverage: [{ source: "iam", status: coverage }, { source: "lambda", status: "collected" }] }),
    JSON.stringify({ type: "principal", arn: "arn:aws:iam::111122223333:user/dev", kind: "user", policies: [{ id: "dev", source: "inline", document: { Statement: statement } }], provenance: { accountId: "111122223333", region: "aws-global", sourceApi: "fixture", observedAt: "2026-01-01T00:00:00Z" } })
  ].join("\n"));
}

describe("IAM wildcard matching", () => {
  it("supports stars and question marks without regular expressions", () => {
    assert.equal(wildcardMatch("arn:aws:lambda:*:1111:function:prod-*", "arn:aws:lambda:us-east-1:1111:function:prod-api"), true);
    assert.equal(wildcardMatch("iam:PassRole", "IAM:passrole", true), true);
    assert.equal(wildcardMatch("prod-?", "prod-api"), false);
  });
});

describe("identity authorization", () => {
  it("gives an explicit deny precedence over an allow", () => {
    const snapshot = snapshotWithPolicy([
      { Effect: "Allow", Action: "lambda:*", Resource: "*" },
      { Effect: "Deny", Action: "lambda:InvokeFunction", Resource: "*" }
    ]);
    const decision = evaluateIdentityRequest(snapshot, snapshot.principals[0]!, { principalArn: snapshot.principals[0]!.arn, action: "lambda:InvokeFunction", resourceArn: "arn:aws:lambda:us-east-1:111122223333:function:x" });
    assert.equal(decision.outcome, "Denied");
    assert.equal(decision.evidence[0]?.effect, "Deny");
  });

  it("turns an unresolved supported condition into a precondition", () => {
    const snapshot = snapshotWithPolicy({ Effect: "Allow", Action: "iam:PassRole", Resource: "*", Condition: { StringEquals: { "iam:PassedToService": "lambda.amazonaws.com" } } });
    const decision = evaluateIdentityRequest(snapshot, snapshot.principals[0]!, { principalArn: snapshot.principals[0]!.arn, action: "iam:PassRole", resourceArn: "arn:aws:iam::111122223333:role/admin" });
    assert.equal(decision.outcome, "Conditional");
    assert.equal(decision.preconditions[0]?.key, "iam:PassedToService");
  });

  it("uses Indeterminate when IAM evidence is unavailable", () => {
    const snapshot = snapshotWithPolicy({ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }, "unavailable");
    const decision = evaluateIdentityRequest(snapshot, snapshot.principals[0]!, { principalArn: snapshot.principals[0]!.arn, action: "iam:PassRole", resourceArn: "arn:aws:iam::111122223333:role/admin" });
    assert.equal(decision.outcome, "Indeterminate");
  });
});
