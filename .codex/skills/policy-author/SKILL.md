---
name: policy-author
description: Author and validate AegisFlow Cedar authorization policies and cedarpy adapters with default deny, forbid precedence, typed context, and offline regression evidence.
---

# Policy author

Read root and applicable nested AGENTS.md, docs/threat-model.md,
docs/lifecycle/01-understand.md and docs/plan.md from the repository root.
Honor the active lifecycle stage: a planning request produces policy design only.
Enter Plan Mode before policy logic changes, as required by the root contract.

1. State the requested principal/action/resource/context decision and package
   ownership. Map trusted fields to verified passports, resource registry,
   provenance, manifest pins and approval store. Reject caller-set trust flags.
2. Specify a decision table: benign permit, no matching permit, matching forbid,
   simultaneous permit/forbid, missing field, wrong type and evaluation error.
   For a security fix, add and run the failing regression before editing policy;
   include the expected ledger receipt and proof that no denied call dispatches.
3. Author a minimal immutable policy bundle and matching Cedar schema. Keep
   action/resource scopes explicit. Preserve default deny and forbid precedence.
   Validate policy, entities and typed context using the installed cedarpy API;
   inspect its supported API rather than inventing function names. If native
   schema validation is unavailable, require the documented typed validation gate.
4. Treat every parse/validation/evaluation diagnostic as DENY even when Cedar
   returns Allow from another policy. Never catch errors and return allow.
   Keep passport signature/expiry separate from scope/policy verdict fields.
5. For customer-ack-v1, permit only the trusted fixed acknowledgement transform,
   same task/tenant/customer/destination, PUBLIC output and verified provenance
   receipt. Preserve low integrity and lineage. Put the narrow exception inside
   the low-integrity forbid condition; a permit cannot override a forbid.
   Test arbitrary text, destination changes and RESTRICTED parents all deny.
6. Evaluate locally with deterministic clock/fixtures. Cover unknown actions,
   empty scopes, cross-tenant/task values and malformed context. If the optional
   subset evaluator is used, document supported predicates and compare its
   decisions against cedarpy; unsupported syntax denies. Engine unavailability
   may select a configured fallback; invalid policies never trigger fallback.
7. Run focused pytest cases, then applicable root checks. Assert receipt reason,
   separate check states and policy hash. Inspect the diff for accidental grants.
   Report changed decisions, validation results and any unavailable check.

UI experiments operate only on ephemeral copies with isolated keys, replay
state, memory, ledger and mock targets. Never mutate global policy through UI or
agent tools. This skill grants no authority to deploy or publish policy.
Keep runtime offline and private keys/vault credentials outside policy fixtures.
