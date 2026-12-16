# Policy Change Investigation -- design brief (PO, 2026-12-16)

Status: BRIEF for external design consultation (Fable 5.2 design, Carbon review). Not a contract.
Source: Product Owner prompt of 2026-12-16, sanitized: real policy/target names and the administrator's name are
replaced by synthetic labels (POLICY-A, POLICY-B, ADMIN-X) per the AIView masking law.

You are working in the Overwatch repository.

Objective
---------
Design a reliable Policy Change Investigation capability. An authorized user should be able to select a date and
time range, an administrator identity, and optionally a policy, management source, target, or layer, then obtain an
evidence-based report of rule changes with before/after source, destination, service and action.

This movement is READ_ONLY_AUDIT + ARCHITECTURE. Do not implement code, run device commands, modify production data,
create a parallel network path, or change project state during this design investigation. Do not use Graphify.

Read the repository's role and cold-start instructions first. Inspect the current main baseline and working tree. Use
project/QUEUE.md and the existing project authorities for current state; do not rely on a stale handover. Locate the
actual implementation, tests and applicable FROZEN contracts before making claims. Follow the repository's privacy,
AIView, host and device command boundaries. Enterprise account status does not itself change product RBAC, masking or
repository privacy rules.

Real example to investigate
---------------------------
In an authorized read-only investigation of changes dated 2026-12-15 in Europe/Istanbul, the operator requested a
report for a named administrator (ADMIN-X) and two Check Point policy targets (POLICY-A, POLICY-B).

The investigation encountered these practical issues:

1. Policy names, layer names and installation targets did not have a simple one-to-one textual match. The correct
   policy had to be located through metadata, target and layer relationships.
2. Rules collected after midnight could have last-modified timestamps on the preceding day. Filtering only on
   collected_at misses relevant changes.
3. policy_rule_history contains added, removed and modified rows and JSON before/after field differences. For
   modified rules, unchanged source, destination or service context may need to be obtained from a snapshot.
4. The rule's last-modifier value is not necessarily an audit trail proving that the named person made every
   difference between two collections. Multiple edits between snapshots and removed rules require special care.
5. Changes that split one broad rule into multiple narrow rules are difficult to understand from individual rows. A
   reviewer wants to see what traffic was removed, retained or newly permitted, but object resolution, rule ordering
   and overlapping rules affect that conclusion.
6. A service object name such as ssl_v2 does not establish its actual protocol or port. Object names resembling IP
   addresses do not themselves prove object membership or network semantics.
7. A management snapshot proves configured intent at collection time; it does not establish installation success or
   actual gateway enforcement.
8. Snapshot comparison may skip ambiguous identities and incomplete collections; report completeness must not be
   assumed.

Treat this example as a requirements test, not as authorization to reproduce real environment names, addresses,
identities or rule content in repository artifacts. Use synthetic fixtures only.

Investigation
-------------
Inspect only the necessary code, tests, migrations and current contracts to answer:

- How are policy snapshots, rule history, baselines, object details, policy target metadata and actor evidence stored
  and related today?
- For each supported vendor, which timestamps and actor fields actually exist, what do they mean, and how are
  timezone and precision represented?
- Does rule history retain enough information to reconstruct complete source/destination/service/action before and
  after for added, modified and removed rules? Identify exact gaps, including object membership changes, deleted
  objects, rule moves and history retention.
- Can the actor be established from an audit event, or only from a rule's last-modifier metadata? Are events linked to
  a unique rule and revision? Distinguish MATCHED, AMBIGUOUS, UNKNOWN and last-modifier-only evidence.
- How are policies, layers and installation targets identified without joining on display labels or normalizing
  opaque identifiers?
- What existing report, search, export, masking, RBAC and audit mechanisms can be reused?
- Which conclusions can current data actually support, and which require separately authorized future collection,
  storage or contracts?

Product design
--------------
Produce a concise feature draft covering:

1. User workflow and filters: explicit start/end timestamp and IANA timezone; administrator, vendor, management
   source, policy/layer and target; change type and evidence status; search behavior for exact and ambiguous
   identities. Use a half-open time interval [start, end). Define behavior when a timestamp is missing, timezone is
   unknown, or event and collection times disagree.
2. Report content: policy, target, layer, rule identity and rule position as evidenced; change type; event/last-
   modified time and collection time separately; actor and explicit attribution evidence grade; before and after
   source, destination, service, action, enabled state and relevant ordering; identify changed and unchanged fields;
   object resolution status and protocol/port only where evidenced; configuration, installation and enforcement
   evidence as independent statuses; coverage, collection failures, gaps, ambiguity and retention limits. A removed
   rule or absent prior snapshot must never be silently presented as a complete before/after result.
3. An optional "related changes" view for possible rule splits or merges: specify an explainable matching approach,
   confidence and false-positive handling. It must be labelled a hypothesis, never actor attribution or proven
   effective traffic impact. Do not imply that a global access delta is proven without accounting for order,
   overlapping rules, object membership and relevant policy semantics.
4. Authorization and privacy: reuse the existing roles, field-level masking and approved evidence pathways; keep raw
   and masked access separate according to current authority; audit report access and export as required by existing
   rules; do not introduce arbitrary browser-supplied SQL or commands. Identify any unresolved authorization decision
   rather than inventing one.
5. A vendor-by-vendor coverage matrix and examples using synthetic data: a rule split into two narrower rules; a
   removed rule with no reliable actor; multiple edits between snapshots; an unknown or unresolved service object; a
   change made before midnight and collected after midnight; a missing or incomplete snapshot.
6. A bounded delivery plan: identify the smallest useful first slice based on data already retained. Separate
   existing capabilities, required engineering, FROZEN-contract or schema decisions, and future device-command/
   collection approvals. No new vendor command or semantics may be assumed approved.
7. Acceptance and validation: define focused tests for timestamp boundaries, attribution ambiguity, added/removed/
   modified rules, unchanged context, object resolution, permissions and masking, partial collections, retention and
   report completeness. Separate automated validation from real-environment evidence.

Output
------
Provide in English:
- A short evidence table: claim, exact source path and location, and confidence/limitation.
- The proposed feature draft and a sample synthetic report.
- A prioritized gap list with explicit UNKNOWNs and decisions needed from the Product Owner.
- A smallest-first implementation proposal, including affected modules and focused tests.
- A SESSION CLOSE appropriate to the repository's rules, stating what was inspected and whether any source, project
  state, Git, deployment, device or production data changed.

Do not claim the feature can produce complete or attributable reports unless the current implementation and retained
data prove it.
