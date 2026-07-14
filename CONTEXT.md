# IAM Attack-Path Analysis

This context describes evidence about AWS authorization and the privilege-escalation possibilities derived from it.

## Language

**AWS environment**:
The one or more AWS accounts included in an assessment, including authorization relationships that cross their account boundaries.
_Avoid_: Account

**AWS authorization snapshot**:
A point-in-time, offline representation of the identities, authorization controls, account relationships, and resource configurations in an AWS environment needed to evaluate possible actions. Unavailable evidence is represented explicitly as unknown.
_Avoid_: Policy bundle, IAM dump

**Coverage manifest**:
The account-, region-, and source-specific record of which evidence was collected, unavailable, unsupported, stale, or intentionally omitted from an AWS authorization snapshot.
_Avoid_: Collection log, completeness flag

**Feasibility**:
The degree to which the snapshot supports the conclusion that an attack path can be completed. Its values are Confirmed, Conditional, and Indeterminate.
_Avoid_: Confidence, likelihood

**Confirmed**:
A feasibility state in which the snapshot establishes that every step in an attack path is authorized, including applicable restrictions and explicit denies.

**Conditional**:
A feasibility state in which an attack path can be completed only when its stated runtime conditions hold.

**Indeterminate**:
A feasibility state in which unavailable evidence prevents a defensible conclusion about whether an attack path can be completed.

**Attack path**:
An ordered sequence of capability transitions through which a principal can reach a security-relevant objective.
_Avoid_: Permission chain

**Capability transition**:
A step in an attack path that changes what a principal can effectively do or which identity it can act as. A transition may require multiple permissions, resources, and conditions jointly.
_Avoid_: Permission edge

**Assessment**:
The analysis of an AWS authorization snapshot to identify and explain attack paths in an existing AWS environment for a cloud security engineer.
_Avoid_: Scan, policy review

**Impact objective**:
A security-relevant outcome at which an attack path terminates. The recognized objectives are administration within assessed scope, control of another principal, code execution as a more privileged role, persistent privileged access, and access to a designated sensitive resource.
_Avoid_: Admin policy, terminal node

**Administration within assessed scope**:
Effectively unrestricted access within the AWS services and actions covered by an assessment, whether held directly or obtainable through control of the authorization plane. It is not a claim of unrestricted account-wide access.
_Avoid_: Account administrator, AdministratorAccess

**Code execution as a role**:
The capability to cause attacker-controlled code to run with credentials issued for a particular role. Merely assigning a role to a compute resource does not establish this capability.
_Avoid_: Pass role, privileged compute

**Designated sensitive resource**:
A resource the operator has identified as having business-sensitive impact if accessed or controlled.
_Avoid_: High-value resource, critical resource

**Sensitivity designation**:
An operator-provided classification that identifies which resources count as designated sensitive resources, which actions on them constitute impact, and why they match.
_Avoid_: Sensitivity inference, criticality guess

**Sensitive-resource access**:
Effective authorization to perform an action identified by a sensitivity designation on a matching resource.
_Avoid_: Resource access, data exposure

**Persistent privileged access**:
A privileged access mechanism established by an attack path that remains usable after the original assumed foothold expires or is revoked.
_Avoid_: Durable mutation, policy change

**Attained impact**:
An impact objective reached along an attack path before or in addition to the finding's primary impact objective.
_Avoid_: Secondary finding, intermediate node

**Assumed foothold**:
A principal the assessment treats as already controlled for the purpose of determining what an attacker could reach from it. An assumed foothold is an analysis premise, not a claim that the principal is compromised.
_Avoid_: Compromised principal, entry role

**Principal control**:
The capability to make authorized AWS requests using credentials or a session for a principal. The ability to edit a principal's metadata does not by itself establish control.
_Avoid_: Role ownership, principal access

**Boundary principal**:
A principal referenced by the assessed AWS environment whose authorization evidence lies partly or wholly outside the snapshot. Its presence does not imply attacker control.
_Avoid_: External attacker, untrusted principal

**Technique**:
A versioned description of how authorized AWS actions and environmental preconditions produce a capability transition or impact objective.
_Avoid_: Rule, check, exploit

**Effective authorization**:
The result of evaluating an AWS request against every applicable authorization control and the known request context. Missing controls or unsupported semantics prevent a confirmed result.
_Avoid_: Allowed permission, policy match

**Authorization evidence trace**:
The policy statements, request-context facts, authorization controls, provenance, and simulated facts that justify an effective-authorization conclusion for a required AWS request.
_Avoid_: Relevant policies, matched statements

**Path precondition**:
A satisfiable condition that must hold for an attack path to complete, including the evidence for it and the actor or environmental state that controls it.
_Avoid_: Assumption, caveat

**Finding**:
The assessment result that an assumed foothold can reach a particular impact objective on a particular target. A finding groups the alternative attack paths that establish that reachability.
_Avoid_: Attack path, alert

**Finding fingerprint**:
A stable identity for the same material reachability across assessments, based on its foothold, target, primary impact objective, and material technique structure.
_Avoid_: Finding ID, path hash

**Finding disposition**:
An auditor's lifecycle classification of a finding as Open, Accepted Risk, False Positive, Resolved, or Not Reproduced, accompanied by its decision history. Not Reproduced means changed analysis inputs prevent the prior reachability from being established but do not prove remediation.
_Avoid_: Finding status, suppression

**Non-dominated attack path**:
An attack path for which no alternative reaches the same impact objective with both no more capability transitions and no stronger path preconditions.
_Avoid_: Shortest path

**Simulated mutation**:
A hypothetical, ordered change to the AWS environment produced by a technique during analysis. It exists only within an attack path and is never performed against the assessed environment.
_Avoid_: Remediation, live change

**Remediation cut**:
A proposed authorization or configuration change whose effect on one or more attack paths has been evaluated by counterfactual analysis. It does not imply that the change is operationally safe to apply.
_Avoid_: Fix, policy patch

**Foothold exposure**:
Evidence about how an assumed foothold can be reached or used, kept separate from what an attacker could accomplish after controlling it.
_Avoid_: Likelihood, exploitability

**Priority**:
An explainable ordering tier derived from a finding's impact, feasibility, and foothold exposure.
_Avoid_: Risk score, confidence score
