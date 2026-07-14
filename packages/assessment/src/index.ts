import { createHash } from "node:crypto";
import {
  aggregateFeasibility,
  evaluateIdentityRequest,
  evaluateLambdaTrust,
  type AuthorizationDecision,
  type AuthorizationOutcome,
  type EvidenceStatement,
  type PathPrecondition
} from "../../authorization/src/index.ts";
import type {
  AuthorizationSnapshot,
  LambdaFunctionRecord,
  PolicyAttachment,
  PolicyDocument,
  PrincipalRecord,
  RoleRecord
} from "../../snapshot/src/index.ts";
import { canonicalJson } from "../../snapshot/src/index.ts";

export const ENGINE_VERSION = "0.1.0";
export const CATALOG_VERSION = "2026-07-13";

export interface CapabilityTransition {
  readonly techniqueId: "lambda-create-invoke-as-role/v1";
  readonly description: string;
  readonly requiredRequests: readonly AuthorizationDecision[];
  readonly preconditions: readonly PathPrecondition[];
  readonly simulatedMutations: readonly string[];
  readonly feasibility: "Confirmed" | "Conditional" | "Indeterminate";
}

export interface RemediationCut {
  readonly description: string;
  readonly policyId: string;
  readonly statementIndex: number;
  readonly breaksTransitions: readonly string[];
  readonly effect: "Blocks all known paths in the finding" | "Indeterminate";
}

export interface Finding {
  readonly fingerprint: string;
  readonly footholdArn: string;
  readonly targetArn: string;
  readonly primaryImpact: "administration-within-assessed-scope";
  readonly attainedImpacts: readonly ["code-execution-as-role", "administration-within-assessed-scope"];
  readonly feasibility: "Confirmed" | "Conditional" | "Indeterminate";
  readonly paths: readonly [{ readonly transitions: readonly [CapabilityTransition] }];
  readonly remediationCuts: readonly RemediationCut[];
}

export interface AssessmentResult {
  readonly schemaVersion: "1.0";
  readonly snapshotHash: string;
  readonly engineVersion: string;
  readonly catalogVersion: string;
  readonly findings: readonly Finding[];
  readonly semanticHash: string;
}

function feasibility(outcome: Exclude<AuthorizationOutcome, "Denied">): Finding["feasibility"] {
  return outcome === "Allowed" ? "Confirmed" : outcome;
}

function fingerprint(principal: PrincipalRecord, role: RoleRecord): string {
  const material = `${principal.arn}\n${role.arn}\nadministration-within-assessed-scope\nlambda-create-invoke-as-role/v1`;
  return createHash("sha256").update(material).digest("hex");
}

function requiredDecisions(snapshot: AuthorizationSnapshot, principal: PrincipalRecord, role: RoleRecord, fn: LambdaFunctionRecord): AuthorizationDecision[] {
  return [
    evaluateIdentityRequest(snapshot, principal, { principalArn: principal.arn, action: "iam:PassRole", resourceArn: role.arn, context: { "iam:PassedToService": "lambda.amazonaws.com" } }),
    evaluateIdentityRequest(snapshot, principal, { principalArn: principal.arn, action: "lambda:CreateFunction", resourceArn: fn.arn }),
    evaluateIdentityRequest(snapshot, principal, { principalArn: principal.arn, action: "lambda:InvokeFunction", resourceArn: fn.arn }),
    evaluateLambdaTrust(snapshot, role)
  ];
}

function buildFinding(snapshot: AuthorizationSnapshot, principal: PrincipalRecord, role: RoleRecord, fn: LambdaFunctionRecord): Finding | undefined {
  if (!fn.attackerControlsCode || fn.executionRoleArn !== role.arn || !role.administrationWithinScope) return undefined;
  const decisions = requiredDecisions(snapshot, principal, role, fn);
  const aggregate = aggregateFeasibility(decisions);
  if (aggregate === "Denied") return undefined;
  const transition: CapabilityTransition = {
    techniqueId: "lambda-create-invoke-as-role/v1",
    description: `create and invoke attacker-controlled Lambda with ${role.arn}`,
    requiredRequests: decisions,
    preconditions: decisions.flatMap((decision) => decision.preconditions),
    simulatedMutations: [`Create ${fn.arn} with attacker-controlled code and execution role ${role.arn}`],
    feasibility: feasibility(aggregate)
  };
  return {
    fingerprint: fingerprint(principal, role),
    footholdArn: principal.arn,
    targetArn: role.arn,
    primaryImpact: "administration-within-assessed-scope",
    attainedImpacts: ["code-execution-as-role", "administration-within-assessed-scope"],
    feasibility: transition.feasibility,
    paths: [{ transitions: [transition] }],
    remediationCuts: []
  };
}

function withoutStatement(snapshot: AuthorizationSnapshot, principalArn: string, evidence: EvidenceStatement): AuthorizationSnapshot {
  const principals = snapshot.principals.map((principal) => {
    if (principal.arn !== principalArn) return principal;
    const remove = (policy: PolicyAttachment): PolicyAttachment => {
      if (policy.id !== evidence.policyId) return policy;
      const statements = Array.isArray(policy.document.Statement) ? policy.document.Statement : [policy.document.Statement];
      const document: PolicyDocument = { ...policy.document, Statement: statements.filter((_, index) => index !== evidence.statementIndex) };
      return { ...policy, document };
    };
    return {
      ...principal,
      policies: principal.policies.map(remove),
      ...(principal.boundary === undefined ? {} : { boundary: remove(principal.boundary) })
    };
  });
  return { ...snapshot, principals };
}

function remediationCuts(snapshot: AuthorizationSnapshot, finding: Finding): RemediationCut[] {
  const transition = finding.paths[0].transitions[0];
  const candidates = transition.requiredRequests.flatMap((decision) => decision.evidence
    .filter((item) => item.effect === "Allow" && item.policySource !== "trust")
    .map((item) => ({ decision, evidence: item })));
  const unique = candidates.filter((candidate, index, all) => all.findIndex((item) => item.evidence.policyId === candidate.evidence.policyId && item.evidence.statementIndex === candidate.evidence.statementIndex) === index);
  return unique.slice(0, 2).map(({ decision, evidence }) => {
    const counterfactual = withoutStatement(snapshot, finding.footholdArn, evidence);
    const remains = analyzeFindings(counterfactual, false).some((item) => item.fingerprint === finding.fingerprint);
    return {
      description: `Remove or narrow ${evidence.policyId} statement ${evidence.sid ?? evidence.statementIndex} so it no longer grants ${decision.request.action} on ${decision.request.resourceArn}`,
      policyId: evidence.policyId,
      statementIndex: evidence.statementIndex,
      breaksTransitions: ["lambda-create-invoke-as-role/v1"],
      effect: remains ? "Indeterminate" : "Blocks all known paths in the finding"
    };
  });
}

function analyzeFindings(snapshot: AuthorizationSnapshot, includeRemediation: boolean): Finding[] {
  const findings: Finding[] = [];
  for (const principal of [...snapshot.principals].sort((a, b) => a.arn.localeCompare(b.arn))) {
    for (const fn of [...snapshot.functions].sort((a, b) => a.arn.localeCompare(b.arn))) {
      const role = snapshot.roles.find((candidate) => candidate.arn === fn.executionRoleArn);
      if (!role) continue;
      const finding = buildFinding(snapshot, principal, role, fn);
      if (!finding) continue;
      findings.push(includeRemediation ? { ...finding, remediationCuts: remediationCuts(snapshot, finding) } : finding);
    }
  }
  return findings;
}

export function analyzeSnapshot(snapshot: AuthorizationSnapshot): AssessmentResult {
  const semantic = {
    schemaVersion: "1.0" as const,
    snapshotHash: snapshot.contentHash,
    engineVersion: ENGINE_VERSION,
    catalogVersion: CATALOG_VERSION,
    findings: analyzeFindings(snapshot, true)
  };
  return { ...semantic, semanticHash: createHash("sha256").update(canonicalJson(semantic)).digest("hex") };
}

export function serializeAssessment(result: AssessmentResult): string {
  return `${canonicalJson(result)}\n`;
}
