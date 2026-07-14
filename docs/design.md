# Product and Technical Design

## Product intent

AWS IAM Attack-Path Explorer helps cloud security engineers audit existing AWS environments for privilege-escalation paths. It answers a conditional defensive question: if an attacker controls a selected principal or session, which security-relevant outcomes can they reach under the collected authorization state?

The first release is local-first. It has no hosted backend, account mutation, telemetry, or LLM-generated security conclusions.

## User workflow

```text
AWS environment
    -> collect
encrypted AWS authorization snapshot
    -> analyze + assessment configuration
encrypted assessment result
    -> view / compare
local graph, evidence, remediation, and lifecycle decisions
```

The CLI-led workflow has four primary operations:

- `collect` assumes read-only audit roles and writes a snapshot.
- `analyze` deterministically evaluates a snapshot without AWS access.
- `view` starts a network-silent loopback UI for findings, paths, and triage.
- `compare` explains lifecycle changes between comparable assessments.

## Security outcomes

An attack path may terminate at:

1. Administration within assessed scope
2. Control of another principal
3. Code execution as a more privileged role
4. Persistent privileged access
5. Sensitive-resource access

The first objective is deliberately not called account administration. Initial service coverage cannot prove unrestricted access across all AWS services. A path may record earlier attained impacts while using the highest configured impact as its primary objective.

Sensitive resources are never inferred from resource type alone. Operators designate targets with exact ARNs or selectors over account, region, service, resource type, ARN/name pattern, and tags, and specify the actions that constitute impact.

## Attacker model

- Every collected IAM user and role may be evaluated as an independent assumed foothold.
- Operators may restrict the set or add explicit external footholds.
- Treating a principal as a foothold is not a claim that it is compromised.
- Role assumption produces a controlled role session; a role and its sessions remain distinct in the proof model.
- Root is modeled where AWS semantics require it but is never an automatic foothold.
- Boundary principals outside the snapshot are preserved without assuming attacker control.
- Anonymous, public-access, external-IdP compromise, and general internet exposure analysis are initial non-goals.

Federation metadata, IAM Identity Center permission sets, and account assignments enrich foothold exposure and valid role-assumption paths. They do not imply compromise of an external identity provider.

## Collection boundary

### Environment scope

- One or more AWS accounts, including cross-account authorization relationships
- Every enabled region by default, with explicit include/exclude controls
- Partition-aware identifiers and semantics from the start
- Validated initial collection only for the commercial `aws` partition
- GovCloud and China reported as Unsupported until separately validated

Regional exclusions, failed calls, denied APIs, unsupported resource types, stale evidence, and intentionally omitted sources are recorded in the coverage manifest. Absence is never inferred from an uncollected scope.

### Entry model

The collector starts from operator-supplied credentials, discovers organization accounts when authorized or accepts an explicit account list, and assumes a dedicated read-only audit role in each account. A versioned least-privilege role policy ships with the collector. Per-account and per-region failures do not abort unrelated collection.

The tool never stores long-lived AWS credentials, access-key secrets, session credentials, or console passwords.

### Collected evidence

Initial evidence includes:

- IAM users, roles, groups, managed and inline policies, policy versions, trust policies, permissions boundaries, tags, credential status/last-use metadata, and role last-use metadata
- Known session policies and session context when an explicit foothold supplies them
- IAM SAML/OIDC providers and relevant federation relationships
- IAM Identity Center permission sets and account assignments when accessible
- Organizations hierarchy, SCPs, RCPs, attachments, and delegated relationships needed by supported semantics
- Lambda functions, code/configuration controls, execution roles, resource policies, tags, and supported invocation paths
- ECS clusters, services, task definitions, task roles, execution roles, tags, and supported task-run paths
- S3 bucket configuration, policies, and tags needed by sensitive-target analysis
- KMS keys, key policies, grants, aliases, and tags needed by sensitive-target analysis
- Secrets Manager secret metadata, resource policies, and tags needed by sensitive-target analysis

CloudTrail event ingestion is excluded initially. Lightweight last-used metadata affects foothold exposure only and never proves that unused authorization is safe.

### Provenance and consistency

Every artifact records collection time, account, region, source API, collector version, and status. The manifest summarizes successful, failed, denied, unsupported, stale, and omitted evidence. Evidence age thresholds are configurable and affect only paths that depend on stale records.

Collection is not assumed atomic. Each record carries its own observation time, and the UI exposes the collection window.

## Artifact contracts

### Snapshot

The snapshot is a canonical, versioned JSON Lines stream inside an age v1 envelope:

- A manifest record appears first.
- Subsequent records are typed and schema validated.
- Stable ordering and canonical field encoding make hashes deterministic.
- Collection, encryption, decryption, validation, and indexing are streaming.
- Explicit plaintext export uses `.jsonl` and owner-only permissions.

### Assessment result

The assessment result references its snapshot by content hash rather than embedding it. It retains:

- Finding and reachability summaries
- Selected non-dominated proofs
- Attained impacts and feasibility
- Remediation counterfactuals
- Evidence extracts needed to review the included findings
- Engine, catalog, reference-dataset, configuration, and snapshot versions/hashes

The wider environment explorer may rebuild indexes from the associated snapshot. A shareable report contains selected findings and their evidence, not unrelated environment records. Automatic redaction is deferred because altering ARNs, principals, tags, or condition values can invalidate a proof; exports require explicit selection and warn about sensitivity.

### Artifact protection

Snapshots, assessment results, workspace state, and report bundles are age v1 encrypted by default. Initial modes are native age recipients, multiple recipients, and passphrases. SSH recipients and hardware plugins are deferred. Plaintext output requires an explicit option, warning, and owner-only file permissions.

Passphrases are read interactively rather than accepted as command-line arguments. Identity material is supplied explicitly and is never copied into the workspace. Decrypted payloads are streamed or held in process memory; normal operation does not write plaintext temporary files.

age provides artifact confidentiality and tamper detection, not proof of which collector produced an artifact. Content hashes establish input identity but are not signatures. Sender-authenticity and organizational signing are deferred rather than implied.

### Schema evolution

- Every record carries a schema version understood through the manifest.
- Readers reject unknown future major versions.
- Deterministic, explicit migrations may upgrade supported older versions.
- Migration records the original artifact hash, migration version, and resulting hash.
- No migration silently supplies previously absent evidence; new required fields become Unknown or Unsupported as appropriate.

## Effective authorization

The evaluator decides a concrete or symbolic AWS request using all applicable known controls:

- Identity-based policies
- Resource and trust policies
- Permissions boundaries
- Session policies
- SCPs
- RCPs
- Principal kind and same-account/cross-account rules
- Request context, policy variables, tags, and service-specific semantics

It supports explicit deny, `NotAction`, `NotResource`, wildcard matching, principal matching, and validated condition operators. It uses a pinned dataset generated from the official AWS Service Authorization Reference for actions, resource types, condition keys, access levels, and dependent actions. The dataset version and generation date are assessment inputs; no reference data is fetched during analysis.

An authorization request has one of four internal outcomes:

- Allowed: every required known authorization layer proves access.
- Conditional: access is satisfiable only under explicit runtime preconditions.
- Indeterminate: missing evidence or unsupported semantics prevents a conclusion.
- Denied: the known request cannot be authorized.

Unsupported actions, condition operators, principal behavior, or service semantics never silently become Allowed.

### Symbolic conditions

Conditions are reduced to constraints over known, attacker-controlled, or environment-controlled values:

- Known true constraints support Allowed.
- Satisfiable attacker-controlled constraints become path preconditions.
- Unsatisfiable conjunctions deny the transition.
- Snapshot facts resolve environment-dependent constraints when available.
- Unsupported operators or unavailable required facts produce Indeterminate.

Each precondition identifies the value, constraint, evidence, and who or what controls it. Candidate tag values are derived from policies and configuration rather than enumerated arbitrarily.

### Evidence trace

Every required AWS request retains:

- Original policy document identity and attachment source
- Original statement, `Sid` when present, and stable statement index
- Matching allows
- Applicable resource, trust, boundary, session, SCP, and RCP statements
- Known, assumed, and unknown request-context values
- Explicit denies relevant to rejected candidates
- Snapshot provenance and simulated facts

Normalization supports evaluation, but the UI presents the original statements as the authoritative evidence.

## Technique catalog

Techniques are deterministic, built in, independently versioned, and compiled with the application. Declarative metadata describes required requests, preconditions, effects, impacts, remediation templates, references, and fixtures. Narrow typed TypeScript predicates handle service semantics that cannot safely be expressed as data. All conclusions pass through engine-owned authorization, feasibility, and evidence APIs.

Arbitrary local or third-party executable techniques are excluded until there is a validation, compatibility, namespacing, and trust-signing model. An LLM may later explain a proven finding but cannot establish feasibility or invent remediation claims.

### Initial escalation coverage

IAM and STS:

- Role assumption and session constraints
- Credential creation or replacement
- User, role, and group inline/managed policy mutation
- Customer-managed policy version creation and default-version changes
- Group membership mutation
- Trust-policy mutation
- Permissions-boundary attachment, replacement, and removal
- Principal/policy creation when it yields usable access
- MFA-related mutation only where effective authorization changes
- Principal tagging and tag-on-create ABAC paths

Lambda:

- Function creation with attacker-controlled code
- Code and configuration update
- Execution-role passing and compatible service trust
- Direct invocation and explicitly supported triggers
- Resource-policy mutation that enables invocation

Lambda code execution requires control of code, a proven or Conditional execution mechanism, compatible trust, and effective `iam:PassRole` where applicable. Creation alone is insufficient.

ECS:

- Task-definition creation or revision with attacker-controlled container behavior
- Task-role passing and compatible trust
- Task execution through supported run paths
- Supported tag mutations

The ECS task role is the application-code privilege. The task execution role is not treated as container-accessible credentials.

Narrow authorization-control extensions:

- Organizations SCP/RCP mutation and attachment changes
- S3 bucket-policy mutation
- KMS key-policy and grant mutation
- Secrets Manager resource-policy mutation

Initial sensitive-target adapters evaluate configured security-relevant actions on S3, KMS, and Secrets Manager resources. General escalation techniques for those services remain outside scope except for the policy/grant mutations above.

## Graph and search semantics

The analyzer uses a purpose-built indexed in-memory model, not an external graph database.

- State facts describe controlled principals/sessions, capabilities, resource relationships, simulated mutations, and attained impacts.
- A capability transition is a hyperedge: several permissions and preconditions may be jointly required.
- Techniques add bounded security-relevant facts through ordered simulated mutations.
- A worklist reaches a fixed point over canonical facts and rejects repeated equivalent state.
- Techniques may derive candidate values only from collected/configured facts and policy constraints.
- Search never performs AWS actions and never invents unrestricted resource configurations.
- Reachability is computed before proof enumeration.
- Proofs are materialized lazily and cycles are removed.
- The UI defaults to a small set of shortest non-dominated paths.

A shorter uncertain path does not dominate a longer Confirmed path. Dominance considers transition count and the strength of path preconditions.

### Feasibility aggregation

For a single path:

- Any denied required transition removes the candidate.
- Any Indeterminate transition makes the path Indeterminate.
- Otherwise any Conditional transition makes the path Conditional.
- Only all-Allowed transitions make the path Confirmed.

For a finding with alternatives:

- Confirmed if any path is Confirmed.
- Otherwise Conditional if any path is Conditional.
- Otherwise Indeterminate.

Every alternative preserves its own feasibility even when the finding displays a stronger summary.

## Findings

A finding groups reachability with the same assumed foothold, target, and primary impact objective. It includes:

- Required permissions grouped by capability transition
- Ordered simulated mutations
- Path preconditions and their controllers
- Finding and per-path feasibility
- Impact objective, target, scope, and attained impacts
- Foothold exposure evidence
- Explainable priority tier and contributing rules
- Authorization evidence traces
- Alternative non-dominated paths
- Counterfactually verified remediation cuts
- Collection gaps and unsupported semantics relevant to the conclusion

Confidence is not a finding field. Feasibility states replace it because a numeric score would conflate runtime conditions, missing evidence, and detection quality.

### Grouping and fingerprints

The stable finding fingerprint uses the foothold, target, primary objective, and material technique structure. It excludes statement order, formatting, timestamps, and incidental path enumeration. Material impact, feasibility, target, or path-structure changes can reopen or re-fingerprint a finding.

The primary objective is selected through configurable impact tiers, then feasibility. This allows a production signing key to outrank generic administration in a sandbox. Each result records the exact impact and priority rules used.

### Priority

Priority is a transparent tier derived from:

- Configured impact tier
- Feasibility
- Foothold exposure facts

The tool ships an editable default rule matrix and shows every matching rule. It has no opaque numeric risk score, and path length is not used as a severity proxy.

### Lifecycle

Disposition is stored outside immutable snapshots/results with owner, reason, history, and optional expiry:

- Open
- Accepted Risk
- False Positive
- Resolved
- Not Reproduced

Resolved requires comparable evidence that an environmental change removed all known paths. A finding that disappears because coverage, configuration, engine, catalog, or reference data changed is Not Reproduced until causality is established. Comparison displays the authorization/configuration change that caused a resolution when known.

## Remediation

Remediation is expressed as proposed path cuts, such as narrowing a resource, principal, service, tag, or condition; changing trust; or removing a specific authorization grant. Broad permission removal is not automatically preferred.

Every claimed cut is applied to an abstract copy of the relevant state and re-analyzed. Results distinguish:

- Blocks this path
- Blocks all displayed paths
- Blocks all known paths in the finding
- Indeterminate because missing or unsupported evidence could preserve a route

The tool shows which transitions each cut breaks and never claims operational safety without evidence. It does not apply changes to AWS in the first release.

## Interface

The default finding path view shows one proof at a time:

```text
DeveloperRole
  -> [create and invoke attacker-controlled Lambda with AdminExecutionRole]
  -> code execution as AdminExecutionRole
  -> administration within assessed scope
```

Each transition expands into required permissions, resources, preconditions, evidence, mutations, feasibility, and remediation. Raw IAM actions are supporting detail rather than graph nodes.

An environment explorer provides filtered broader reachability by account, region, principal, target, objective, feasibility, technique, and disposition. Account/region groups, equivalent resources, sessions, and dominated alternatives are collapsed by default. The full raw graph is queryable but never the initial screen.

The viewer:

- Binds only to loopback
- Uses a random per-launch session token and strict origin checks
- Enables restrictive CSP, disables CORS, and prevents caching decrypted responses
- Bundles scripts, fonts, graph assets, and help content
- Makes no telemetry, CDN, update, font, or preview requests
- Opens external documentation only after explicit user action and never appends assessment data

## Application threat model

The application treats AWS names, tags, policy documents, snapshot records, assessment configuration, and imported workspace state as untrusted input.

Required controls include:

- Bounded record sizes, collection counts, path depth, proof count, and condition complexity
- Streaming schema validation before records enter indexes
- Dedicated IAM wildcard/glob matching rather than compiling attacker-controlled patterns into regular expressions
- Safe rendering of policy text and resource names with no HTML interpretation
- No shell interpolation of AWS identifiers, paths, passphrases, or policy content
- Redaction of credentials, policy bodies, and sensitive identifiers from routine logs and crash output
- Explicit diagnostic export that previews exactly what will be included
- Dependency lockfiles, automated vulnerability review, generated software bills of materials, and signed release artifacts
- Loopback request authentication, origin validation, CSRF protection for lifecycle writes, restrictive CSP, and no decrypted browser caching
- Resource limits that turn adversarial or pathological inputs into a bounded failure rather than process exhaustion

The collector's AWS credentials and decrypted artifacts are the highest-value local assets. The application does not claim to protect them from an already-compromised host.

## Implementation boundaries

The Node.js/TypeScript workspace contains packages for:

- Snapshot schemas and streaming codecs
- AWS collection
- IAM authorization
- Built-in techniques
- Graph reachability and proofs
- Assessment findings, remediation, comparison, and lifecycle
- CLI and loopback server
- React UI

Only the collector imports AWS SDK clients that query live environments. Security conclusions live outside the UI. Exact package manager, schema library, graph renderer, and local server framework remain replaceable implementation choices and do not require ADRs yet.

Assessment inputs are immutable for one run. Identical snapshot, configuration, engine, technique catalog, and reference dataset must produce byte-equivalent semantic results; volatile presentation metadata is excluded from the deterministic hash.

## Validation and release gates

Every authorization feature and technique requires:

- Unit fixtures derived from official AWS documentation
- Positive, denied, Conditional, and Indeterminate golden snapshots
- Multi-permission composition cases
- Negative tests for missing evidence and unsupported semantics
- Counterfactual remediation tests
- Live integration tests in disposable project-owned AWS sandbox accounts when static policy fixtures cannot establish behavior
- Documentation references and a last-validation date

No validation mutates a customer's assessed environment. Unknown or changed behavior remains Indeterminate until validated.

The initial scale target is:

- 500 accounts
- 50,000 IAM principals
- 250,000 relevant resource/configuration records
- 1,000,000 policy statements
- Analysis within 10 minutes on a modern 8-core workstation
- Interactive path expansion within 500 ms after result loading

Collection latency is measured separately. Benchmarks determine whether Node.js worker threads or a bounded spill-to-disk index are needed; neither is assumed prematurely.

## Initial non-goals

- Executing attack paths or remediation
- Hosted storage or analysis
- General public/external-access scanning
- CloudTrail event-lake analysis
- External identity-provider compromise
- Arbitrary third-party technique plugins
- LLM-derived feasibility
- GovCloud or China support claims
- General escalation coverage for EC2, SSM, CloudFormation, Glue, SageMaker, CodeBuild, and other service-role mechanisms
- Automatic report redaction that could invalidate evidence
- Proving remediation is operationally safe

## First vertical milestone

The first end-to-end milestone should prove one composed path rather than broad collection:

1. Collect one account's IAM identities/policies, one privileged Lambda role, and relevant Lambda configuration.
2. Evaluate identity policy, trust, boundary, and explicit-deny semantics.
3. Detect `iam:PassRole` plus Lambda create/control plus invocation as one capability transition.
4. Produce a Confirmed, Conditional, or Indeterminate proof with original policy statements.
5. Render the finding-first graph locally.
6. Counterfactually verify at least two remediation cuts.
7. Re-run from the same encrypted snapshot and produce the same semantic result hash.

After that vertical slice, expand IAM mutation families, ECS, Organizations guardrail mutation, sensitive-target adapters, multi-account collection, and lifecycle comparison in that order.

## Authoritative starting references

Technique records must cite narrower operation-specific sources. The engine design starts from:

- [AWS policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [AWS request-context and applicable policy types](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-reqcontext.html)
- [AWS enforcement deny/allow behavior](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
- [AWS Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html)
- [IAM PassRole behavior](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [Lambda CreateFunction semantics](https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunction.html)
- [Lambda execution roles](https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html)
- [ECS task roles](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)
- [ECS task execution roles](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html)
- [age format and implementation](https://github.com/FiloSottile/age)
- [Typage interoperable TypeScript implementation](https://github.com/FiloSottile/typage)
