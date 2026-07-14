# AWS IAM Attack-Path Explorer

A local-first defensive graph-analysis tool for cloud security engineers auditing existing AWS environments. It collects a multi-account authorization snapshot, deterministically composes privilege-escalation techniques, and explains how an assumed foothold can reach a security-relevant impact.

The project has an executable first vertical-slice prototype. The full product remains under development. See:

- [Domain language](./CONTEXT.md)
- [Product and technical design](./docs/design.md)
- [Architecture decisions](./docs/adr/)

## Intended workflow

```text
collect  -> encrypted authorization snapshot
analyze  -> encrypted assessment result
view     -> local finding and graph interface
compare  -> lifecycle and remediation changes across assessments
```

The analyzer never calls AWS and never executes a discovered attack path or proposed remediation.

## Current prototype

The TypeScript workspace currently implements the offline core of the first vertical milestone:

- Versioned JSON Lines snapshot parsing, validation, canonical content hashing, and coverage status
- IAM identity-policy evaluation for `Action`, `NotAction`, `Resource`, `NotResource`, explicit denies, permissions boundaries, and `StringEquals`/`StringLike` conditions
- Evidence-preserving Lambda role trust evaluation
- A deterministic `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` technique
- Confirmed, Conditional, and Indeterminate feasibility aggregation
- Stable finding fingerprints and byte-deterministic semantic result hashes
- Two statement-level remediation candidates verified by counterfactual re-analysis
- A CLI, golden example snapshot, strict type checking, and tests

It does not yet collect from AWS, encrypt artifacts, implement the loopback viewer, or claim general IAM semantic coverage. Unsupported or missing evidence is kept separate from an allowed result.

## Run it

Node.js 24 or newer is required.

```sh
npm install
npm test
npm run typecheck
npm run analyze -- examples/lambda-escalation.snapshot.jsonl
```

To write the canonical assessment result instead of printing it:

```sh
npm run analyze -- examples/lambda-escalation.snapshot.jsonl --output assessment.json
```

The current CLI accepts plaintext artifacts only and creates output files with owner-only permissions. Encryption is a documented but unimplemented release requirement.
