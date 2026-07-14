import type {
  AuthorizationSnapshot,
  PolicyAttachment,
  PolicyDocument,
  PolicyStatement,
  PrincipalRecord,
  RoleRecord
} from "../../snapshot/src/index.ts";
import { coverageFor } from "../../snapshot/src/index.ts";

export type AuthorizationOutcome = "Allowed" | "Conditional" | "Indeterminate" | "Denied";

export interface RequestContext {
  readonly [key: string]: string | readonly string[] | undefined;
}

export interface AuthorizationRequest {
  readonly principalArn: string;
  readonly action: string;
  readonly resourceArn: string;
  readonly context?: RequestContext;
}

export interface EvidenceStatement {
  readonly policyId: string;
  readonly policySource: PolicyAttachment["source"] | "trust";
  readonly statementIndex: number;
  readonly sid?: string;
  readonly effect: "Allow" | "Deny";
  readonly statement: PolicyStatement;
}

export interface PathPrecondition {
  readonly key: string;
  readonly constraint: string;
  readonly controller: "attacker" | "environment";
}

export interface AuthorizationDecision {
  readonly request: AuthorizationRequest;
  readonly outcome: AuthorizationOutcome;
  readonly evidence: readonly EvidenceStatement[];
  readonly preconditions: readonly PathPrecondition[];
  readonly reasons: readonly string[];
}

function values(value: string | readonly string[] | undefined): readonly string[] {
  return value === undefined ? [] : typeof value === "string" ? [value] : value;
}

/** IAM-style case-insensitive action matching without compiling input into a RegExp. */
export function wildcardMatch(pattern: string, candidate: string, caseInsensitive = false): boolean {
  const p = caseInsensitive ? pattern.toLowerCase() : pattern;
  const c = caseInsensitive ? candidate.toLowerCase() : candidate;
  const reachable = new Uint8Array(c.length + 1);
  reachable[0] = 1;
  for (const token of p) {
    const next = new Uint8Array(c.length + 1);
    if (token === "*") {
      let seen = false;
      for (let index = 0; index <= c.length; index += 1) {
        seen ||= reachable[index] === 1;
        if (seen) next[index] = 1;
      }
    } else if (token === "?") {
      for (let index = 0; index < c.length; index += 1) if (reachable[index] === 1) next[index + 1] = 1;
    } else {
      for (let index = 0; index < c.length; index += 1) {
        if (reachable[index] === 1 && c[index] === token) next[index + 1] = 1;
      }
    }
    reachable.set(next);
  }
  return reachable[c.length] === 1;
}

function matchesPositiveOrNegative(
  positive: string | readonly string[] | undefined,
  negative: string | readonly string[] | undefined,
  candidate: string,
  caseInsensitive = false
): boolean {
  if (positive !== undefined) return values(positive).some((pattern) => wildcardMatch(pattern, candidate, caseInsensitive));
  if (negative !== undefined) return !values(negative).some((pattern) => wildcardMatch(pattern, candidate, caseInsensitive));
  return true;
}

type ConditionResult = { outcome: "match" | "conditional" | "indeterminate" | "no-match"; preconditions: PathPrecondition[] };

function evaluateConditions(statement: PolicyStatement, context: RequestContext): ConditionResult {
  if (!statement.Condition) return { outcome: "match", preconditions: [] };
  const preconditions: PathPrecondition[] = [];
  let result: ConditionResult["outcome"] = "match";
  for (const [operator, clauses] of Object.entries(statement.Condition)) {
    if (operator !== "StringEquals" && operator !== "StringLike") return { outcome: "indeterminate", preconditions };
    for (const [key, expectedValue] of Object.entries(clauses)) {
      const actual = values(context[key]);
      const expected = values(expectedValue);
      if (actual.length === 0) {
        result = "conditional";
        preconditions.push({ key, constraint: `${operator} ${expected.join(" or ")}`, controller: key.startsWith("aws:RequestTag/") ? "attacker" : "environment" });
        continue;
      }
      const matches = actual.some((item) => expected.some((wanted) => operator === "StringEquals" ? item === wanted : wildcardMatch(wanted, item)));
      if (!matches) return { outcome: "no-match", preconditions };
    }
  }
  return { outcome: result, preconditions };
}

interface StatementMatch {
  readonly statement: PolicyStatement;
  readonly statementIndex: number;
  readonly condition: ConditionResult;
}

function matchingStatements(document: PolicyDocument, request: AuthorizationRequest): StatementMatch[] {
  const statements = Array.isArray(document.Statement) ? document.Statement : [document.Statement];
  return statements.flatMap((statement, statementIndex) => {
    if (!matchesPositiveOrNegative(statement.Action, statement.NotAction, request.action, true)) return [];
    if (!matchesPositiveOrNegative(statement.Resource, statement.NotResource, request.resourceArn)) return [];
    const condition = evaluateConditions(statement, request.context ?? {});
    return condition.outcome === "no-match" ? [] : [{ statement, statementIndex, condition }];
  });
}

function evidence(policy: PolicyAttachment, match: StatementMatch): EvidenceStatement {
  return {
    policyId: policy.id,
    policySource: policy.source,
    statementIndex: match.statementIndex,
    ...(match.statement.Sid === undefined ? {} : { sid: match.statement.Sid }),
    effect: match.statement.Effect,
    statement: match.statement
  };
}

function layerAllows(policy: PolicyAttachment, request: AuthorizationRequest): AuthorizationDecision {
  const matches = matchingStatements(policy.document, request);
  const denies = matches.filter((match) => match.statement.Effect === "Deny");
  const definiteDeny = denies.find((match) => match.condition.outcome === "match");
  if (definiteDeny) return { request, outcome: "Denied", evidence: [evidence(policy, definiteDeny)], preconditions: [], reasons: ["explicit deny"] };
  const allows = matches.filter((match) => match.statement.Effect === "Allow");
  const definiteAllow = allows.find((match) => match.condition.outcome === "match");
  const allEvidence = [...denies, ...allows].map((match) => evidence(policy, match));
  const preconditions = matches.flatMap((match) => match.condition.preconditions);
  if (denies.some((match) => match.condition.outcome === "indeterminate")) return { request, outcome: "Indeterminate", evidence: allEvidence, preconditions, reasons: ["unsupported condition on an applicable deny"] };
  if (definiteAllow && denies.length === 0) return { request, outcome: "Allowed", evidence: allEvidence, preconditions, reasons: [] };
  if (allows.some((match) => match.condition.outcome === "indeterminate")) return { request, outcome: "Indeterminate", evidence: allEvidence, preconditions, reasons: ["unsupported condition on an applicable allow"] };
  if (allows.length > 0 || denies.length > 0) return { request, outcome: "Conditional", evidence: allEvidence, preconditions, reasons: denies.length > 0 ? ["an explicit deny must not apply"] : [] };
  return { request, outcome: "Denied", evidence: [], preconditions: [], reasons: ["no matching allow"] };
}

function combineLayers(request: AuthorizationRequest, layers: readonly AuthorizationDecision[]): AuthorizationDecision {
  const outcomes = layers.map((layer) => layer.outcome);
  const outcome: AuthorizationOutcome = outcomes.includes("Denied") ? "Denied"
    : outcomes.includes("Indeterminate") ? "Indeterminate"
    : outcomes.includes("Conditional") ? "Conditional" : "Allowed";
  return {
    request,
    outcome,
    evidence: layers.flatMap((layer) => layer.evidence),
    preconditions: layers.flatMap((layer) => layer.preconditions),
    reasons: layers.flatMap((layer) => layer.reasons)
  };
}

export function evaluateIdentityRequest(snapshot: AuthorizationSnapshot, principal: PrincipalRecord, request: AuthorizationRequest): AuthorizationDecision {
  const identityLayers = principal.policies.map((policy) => layerAllows(policy, request));
  const explicitDeny = identityLayers.find((layer) => layer.outcome === "Denied" && layer.evidence.some((item) => item.effect === "Deny"));
  if (explicitDeny) return explicitDeny;
  const allows = identityLayers.filter((layer) => layer.outcome !== "Denied");
  if (allows.length === 0) {
    const coverage = coverageFor(snapshot, "iam");
    return {
      request,
      outcome: coverage?.status === "collected" ? "Denied" : "Indeterminate",
      evidence: [],
      preconditions: [],
      reasons: [coverage?.status === "collected" ? "no identity policy allows the request" : "IAM evidence is incomplete"]
    };
  }
  const identityUnion: AuthorizationDecision = {
    request,
    outcome: allows.some((item) => item.outcome === "Allowed") ? "Allowed" : allows.some((item) => item.outcome === "Conditional") ? "Conditional" : "Indeterminate",
    evidence: allows.flatMap((item) => item.evidence),
    preconditions: allows.flatMap((item) => item.preconditions),
    reasons: allows.flatMap((item) => item.reasons)
  };
  return principal.boundary ? combineLayers(request, [identityUnion, layerAllows(principal.boundary, request)]) : identityUnion;
}

export function evaluateLambdaTrust(snapshot: AuthorizationSnapshot, role: RoleRecord): AuthorizationDecision {
  const request: AuthorizationRequest = { principalArn: "lambda.amazonaws.com", action: "sts:AssumeRole", resourceArn: role.arn };
  if (!role.trustPolicy) return { request, outcome: "Indeterminate", evidence: [], preconditions: [], reasons: ["role trust policy is unavailable"] };
  const synthetic: PolicyAttachment = { id: `${role.arn}#trust`, source: "managed", document: role.trustPolicy };
  const statements = matchingStatements(role.trustPolicy, request).filter((match) => {
    const service = isServicePrincipal(match.statement.Principal, "lambda.amazonaws.com");
    return service;
  });
  const deny = statements.find((match) => match.statement.Effect === "Deny" && match.condition.outcome === "match");
  if (deny) return { request, outcome: "Denied", evidence: [{ ...evidence(synthetic, deny), policySource: "trust" }], preconditions: [], reasons: ["trust policy explicitly denies Lambda"] };
  const allow = statements.find((match) => match.statement.Effect === "Allow");
  if (!allow) return { request, outcome: "Denied", evidence: [], preconditions: [], reasons: ["trust policy does not allow Lambda"] };
  const outcome: AuthorizationOutcome = allow.condition.outcome === "match" ? "Allowed" : allow.condition.outcome === "conditional" ? "Conditional" : "Indeterminate";
  return { request, outcome, evidence: [{ ...evidence(synthetic, allow), policySource: "trust" }], preconditions: allow.condition.preconditions, reasons: [] };
}

function isServicePrincipal(principal: PolicyStatement["Principal"], service: string): boolean {
  if (principal === "*") return true;
  if (!principal || typeof principal === "string") return false;
  return values(principal.Service).some((value) => wildcardMatch(value, service));
}

export function aggregateFeasibility(decisions: readonly AuthorizationDecision[]): Exclude<AuthorizationOutcome, "Denied"> | "Denied" {
  if (decisions.some((decision) => decision.outcome === "Denied")) return "Denied";
  if (decisions.some((decision) => decision.outcome === "Indeterminate")) return "Indeterminate";
  if (decisions.some((decision) => decision.outcome === "Conditional")) return "Conditional";
  return "Allowed";
}
