# Palo Alto policy object inventory and object-scope contract

Status: FROZEN -- 2026-11-30, PO decision 2026-11-30 22:10 (freeze after an external review); review
`FABLE_FREEZE_REVIEW_PAN_INVENTORY_ACI_2A_2026_11_30.md` (verdict FREEZE_WITH_EDITS), its four defect edits and wording
edits applied in this revision.

Scope: plan step 2c of `POLICY_COLLECTION_COMPLETENESS_PLAN.md` (gap G10) and the two decided items that depend on it,
B20 (storage contract and preview-database dry-run plan) and B21 (Policy Insights I11 / I12 for Palo Alto). Backlog:
`policy_collection_gaps__pan_object_inventory_contract`, build children `policy_collection_gaps__pan_inventory_storage`
and `policy_collection_gaps__pan_insights_i11_i12`. This document adds no device command, no gate row and no state
word. Names in examples are synthetic (`DG-ALPHA`, `DG-ALPHA-CHILD`, `DG-BRAVO`, `FW-TANGO-04`).

Parents read for this draft (pointers only; none is changed by it): `POLICY_COLLECTION_COMPLETENESS_PLAN.md` (APPROVED
for its seven commands; steps are plan), `POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN),
`CAPABILITY_STATE_VOCABULARY_AND_PRESENTATION.md` (FROZEN).

## 1. Verified repository facts

Paths are under `ui2/` unless they start with `docs/`. Line numbers are as of main `17c22029`, re-checked at the freeze commit (drift of one to three lines in
`PolicyInsights.java`, `PolicyDomainIndex.java` and `PolicyPrivacy.java` only).

### 1.1 What the Panorama collector reads

- F1. The collector issues exactly four Panorama requests per run: `show devicegroups`, `show dg-hierarchy`, one
  `type=config&action=show&xpath=/config/shared`, and one
  `.../device-group/entry[@name='<DG>']` per device group
  (`worker/.../policy/PanoramaPolicyCollector.java:72-80`, `:158`, `:168`, `:174`, `:198`; the two config reads are
  `job-engine/.../jobs/policy/PanPolicyGates.java:11-13`). A fifth, optional read is the predefined-application
  catalogue (`PanPolicyGates.java:29`). The contract stays inside these five signed-off gate rows (`pan_policy_shared`, `pan_policy_device_group`,
  `pan_policy_devicegroups`, `pan_policy_hierarchy`, `pan_policy_predefined_applications`).
- F2. At most 200 device groups (`PanoramaPolicyCollector.java:27`); the hierarchy must equal the device-group list or the
  run fails (`:171`). Parent-first order; an ancestor's XML is kept in memory only while a later group needs it
  (`:262-270`). `ancestorOnly` runs read only Shared plus the target group's ancestor chain (`:286-299`).
- F3. `collectedAt` is taken once per run, before the device-group loop, and every device-group snapshot of the run
  carries the same value (`PanoramaPolicyCollector.java:185`, `:219-220`).
- F4. A device group whose snapshot exceeds 50,000 security rules, 50,000 other rules or 200,000 objects fails with
  `SIZE_LIMIT`; siblings continue (`PanoramaPolicyCollector.java:229-235`, `:251-261`).

### 1.2 What the mapper keeps for objects

- F5. Object types read from Shared and from each device group: `address`, `address-group`, `service`,
  `service-group`, `application`, `application-filter`, `application-group`, `external-list`, `region`,
  `dynamic-user-group`, `profile-group`, `tag`, `schedule` (`platform-core/.../policy/PanoramaPolicyMapper.java:16-18`;
  the last six of plan step 2b are covered by `worker/.../policy/PanoramaNatAndObjectsTest.java:127`, `:156`, `:170`).
- F6. Scope chain of one device-group snapshot: Shared, then each ancestor top-down, then the group itself; at most 32
  levels; a sibling's or a descendant's objects are never visible (`PanoramaPolicyMapper.java:37-52`;
  `PanoramaObjectScopeTest.java:79`, `:117`).
- F7. Definitions are keyed by `family:name`, where `address-group` folds into `address`, `service-group` into
  `service`, `application-group` and `application-filter` into `application` (`PanoramaPolicyMapper.java:74`, `:442-447`).
  Name strings are used byte-exact; no case or numeric normalization.
- F8. Same name in several scopes: descendant-wins (`put`) or ancestor-wins (`putIfAbsent`); because the approved reads
  do not carry the precedence setting, `mapUnverifiedPrecedence` maps both orders and marks every object they disagree
  on `UNKNOWN` (`PanoramaPolicyMapper.java:71-79`, `:99-106`; `PanoramaObjectScopeTest.java:95`, `:107`).
- F9. **Every** definition visible to the group is written into the snapshot, not only rule-referenced ones: the loop at
  `PanoramaPolicyMapper.java:82-86` calls `object(...)` for each entry of `definitions`. Only the winning definition per
  `family:name` survives; the scope it came from is not stored (`PolicySnapshot.PolicyObject` has no scope field,
  `platform-core/.../policy/PolicySnapshot.java:205-211`), and overridden copies are dropped.
- F10. Object ids are `ref(snapshotId, family, name)`, a length-prefixed UUIDv3 (`PanoramaPolicyMapper.java:403`,
  `PolicySnapshot.java:213-217`). The id is per snapshot, so the same Shared object has a different id in every
  device-group snapshot.
- F11. Values stored per type (`PanoramaPolicyMapper.java:452-490`): address/service scalars, application fields,
  application-filter criteria, external-list type/URL/recurring (URL reduced to scheme, host, port, path; `auth/*` and
  `certificate-profile` never read, `:448-451`, `:497-509`), region addresses and geo-location, dynamic-user-group filter,
  profile-group members, tag color. Group members are stored as member object ids (`:418-423`). Status words:
  `RESOLVED`, `UNRESOLVED`, `DYNAMIC` (dynamic filter, application-filter, external-list, dynamic-user-group),
  `UNKNOWN` (precedence collision) (`:401-428`, `:104`).
- F12. Rule references stored as object ids: security and NAT cells `source`, `destination`, `service`, `application`
  (`:201-204`, `:277-280`), `schedule` (`:192-193`), NAT `translated-source`, `translated-source-fallback`,
  `translated-destination`, `translated-destination-dynamic` (`:238-266`). Stored as plain names, **not** object ids:
  rule `tag`, `profile-setting/group`, `log-setting`, `target` tags (`:188`, `:228`, `:338-372`).
- F13. Rulebases parsed: `pre-rulebase` / `post-rulebase` `security`, `nat`, `default-security-rules`
  (`PanoramaPolicyMapper.java:87-95`). Decryption, application override, policy-based forwarding, QoS, DoS,
  authentication and other rulebases present in the same response are not parsed.

### 1.3 What a Palo Alto snapshot stores per device group

- F14. One `policy_snapshot` row per device group (`policy_id` PK, `collected_at`, `metadata` JSONB, `snapshot` JSONB;
  `service/src/main/resources/db/migration/V115__management_policy_snapshot.sql:2-8`). The row is replaced only by a
  strictly newer `collected_at` (`persistence/.../policy/PolicySnapshotRepository.java:168-177`). Objects are inline in
  `snapshot->'objects'` (F9), so Shared and every ancestor's objects are copied into every descendant's row: the plan's
  G10 figure is 1.83 M inline object rows for 54 device groups (`docs/design/POLICY_COLLECTION_COMPLETENESS_PLAN.md:206`).
- F15. A resumable per-unit checkpoint of each device-group snapshot is written as chunks to `policy_unit_checkpoint`
  (`persistence/.../policy/PolicyCollectionRepository.java:126-145`).
- F16. The rule-history trigger reads `snapshot->'objects'` only to look up `name` for the ids in rule cells and in the
  extras `time`, `schedule`, `install-on`, `vpn`, `content`, `inline-layer`
  (`V120__policy_rule_history.sql:35-53`; current trigger body `V150__policy_history_initial_capture_and_renumbering.sql:54-55`, `:79-80`).

### 1.4 How Check Point stores, chunks, joins and garbage-collects its inventory

- F17. `cp_policy_object_inventory` (PK `source_id, domain_ref, object_type`; `collected_at`; JSONB metadata;
  `V124__cp_policy_object_inventory.sql:56-63`) plus `chunk_generation`, `chunk_count` and the paired-null CHECK
  (`V126__cp_policy_domain_chunks.sql:15-21`). Chunks: `cp_policy_json_chunk` (PK `generation, ordinal`; `kind` in
  `INVENTORY`/`DOMAIN`; payload at most 1 MiB; `V126__cp_policy_domain_chunks.sql:2-13`).
- F18. `PolicyChunkStore` writes an immutable generation chunk by chunk and publishes the manifest row only afterwards
  (`persistence/.../policy/PolicyChunkStore.java:9-12`); `PolicyCollectionRepository.saveInventory` upserts the manifest
  only for a newer `collected_at` (`PolicyCollectionRepository.java:256-267`).
- F19. `PolicyChunkGarbageCollector` (V262) clears/stamps/deletes generations that no manifest row
  (`cp_policy_object_inventory`, `cp_policy_domain_run`, `policy_unit_checkpoint`) names; deletion only after a safety
  age of at least 24 h and re-checked in the same DELETE (`PolicyChunkGarbageCollector.java:9-23`, `:28`, `:49-60`;
  `V262__policy_chunk_gc_and_telemetry_audit.sql:14-22`; tests `PolicyChunkGarbageCollectorTest`,
  `PolicyChunkGarbageCollectorSequenceOracleTest`).
- F20. `PolicyQueryService.domainIndex` builds one `PolicyDomainIndex` per (source, domain) from the inventory chunks
  plus the stored snapshots of that container, cached by a revision hash (`service/.../policy/PolicyQueryService.java:191-217`).
  `inventoryIndex` returns `null` for every vendor but `CP` (`PolicyQueryService.java:1403-1404`).

### 1.5 What Policy Insights needs and why Palo Alto I11 / I12 are NOT_EVALUABLE

- F21. I11 and I12 are produced only from a `PolicyDomainIndex` (`service/.../policy/PolicyInsights.java:281`,
  `:529-552`). Because `inventoryIndex` is `null` for `PAN` (F20), a Palo Alto package gets no I11/I12 insight; instead
  two package-level `NotEvaluable` rows with `I11_NOT_COLLECTED` (raise to `INDICATED`) and `I12_NOT_COMPARABLE`
  (raise to `PROVEN`), both `NEW_COLLECTION` (`PolicyInsights.java:39-40`, `:86-88`, `:311-315`;
  `PolicyInsightsPanTest.java:303-310`).
- F22. Check Point I11: `PROVEN` only when the management's unused-object report lists the object and no stored
  reference contradicts it; otherwise `INDICATED` when it has no stored rule or group reference, is `RESOLVED`, is not
  of type `any`/`unresolved`/`tag`/`dynamic-object` and management does not report it in use (`PolicyInsights.java:534-544`).
  I12: every duplicate set of the index is `PROVEN` (`:546-551`).

### 1.6 Existing where-used and duplicate-set paths for Palo Alto objects

- F23. The domain objects, where-used and duplicate views already run for Palo Alto: `PolicyDomainIndex` adds
  snapshot-only objects under their snapshot id (`service/.../policy/PolicyDomainIndex.java:81-87`), walks rule cells
  and the extras listed at `:99-101` (this list contains `translated-source`, `translated-destination`,
  `translated-service`, but not `translated-source-fallback` nor `translated-destination-dynamic`), and adds the
  domain-wide reasons `PAN_RULEBASES` and `PAN_OTHER_GROUPS` for any `PAN` snapshot (`:21-22`, `:128`;
  `PolicyObjectUsageTest.java:85-86`).
- F24. Duplicate sets: only `RESOLVED` objects, equal `normalized(...)` value (familiar shapes only: lone
  `ip-netmask`/`ip-range`, tcp/udp ports, group member sets) and at least two distinct names
  (`PolicyDomainIndex.java:131-147`, `:224-272`). For Palo Alto a domain is one device group (`containerId`), so the
  set is computed over one snapshot whose objects are the whole visible chain (F9) without scope.
- F25. Frontend: `ui2/frontend/src/screens/PolicyDuplicateSets.tsx` shows a set's members and states UNKNOWN when a set
  cannot be read (`:11`, `:37`) and the oldest evidence age (`:53-58`).
- F26. AIView: `PolicyPrivacy.mask` passes opaque keys (`id`, `uid`, `duplicateId`, `containerId`, ... `PolicyPrivacy.java:10`),
  masks `containerName` with `maskDomainName` (`:223`), passes fixed `source` words including `Shared` and masks any
  other section source as a domain name (`:226-228`), passes usage reasons only from `PolicyDomainIndex.REASONS`
  (`:107`), and masks every other string by `maskPolicyName(key, text)` (`:236`).

### 1.7 Repository statements this contract finds inaccurate (reported, not edited)

- `PolicyInsights.java:87` (`I11_NOT_COLLECTED`) says "the snapshot holds only the objects its rules reference";
  F9 shows the snapshot holds every visible definition of the chain, collapsed by name and without scope.
- `PolicyDomainIndex.java:21` (`PAN_RULEBASES`) says "NAT ... not collected"; NAT is parsed (F12, F13) and three of its
  five reference fields are counted (F23).
- `POLICY_COLLECTION_COMPLETENESS_PLAN.md:260-261` says referencing "removes most of the 1.83 M duplicated rows"; the
  fraction depends on how many visible objects rules reference, which is not measured (U1).

### 1.8 UNKNOWN in the repository

- U1. Real object counts per scope (Shared, each device group), the share of visible objects that rules reference, and
  the bytes per device-group snapshot spent on objects. Only the plan's 1.83 M / 54 figure exists.
- U2. Whether any estate device group uses dynamic address groups, application filters or object tags at scale.
- U3. The real XML shape of rulebases other than security, NAT and default-security-rules in the approved responses.

## 2. Object-scope semantics for Palo Alto

Sources (all read 2026-11-30 on docs.paloaltonetworks.com; page dates as shown on the page):

- [DG] Device Groups overview, Panorama 11.1 admin guide (updated 2026-09-28):
  `https://docs.paloaltonetworks.com/panorama/11-1/panorama-admin/panorama-overview/centralized-firewall-configuration-and-update-management/device-groups/device-group-hierarchy`
- [HIER] Create a Device Group Hierarchy:
  `https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls/manage-device-groups/create-a-device-group-hierarchy.html`
- [REVERT] Revert to Inherited Object Values: `.../manage-device-groups/revert-to-inherited-object-values.html`
- [PREC] Manage Precedence of Inherited Objects: `.../manage-device-groups/manage-precedence-of-inherited-objects.html`
- [UNUSED] Manage Unused Shared Objects: `.../manage-device-groups/manage-unused-shared-objects.html`
- [CREATE] Create Objects for Use in Shared or Device Group Policy:
  `.../manage-device-groups/create-objects-for-use-in-shared-or-device-group-policy.html`
- [RULES] Manage the Rule Hierarchy: `.../manage-device-groups/manage-the-rule-hierarchy.html`
- [VSYS] Device Group Push to a Multi-VSYS Firewall: `.../manage-device-groups/device-group-push-to-a-multi-vsys-firewall.html`

(`...` = `https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls`; these pages were updated
2026-10-14.) Each claim below is either sourced or UNKNOWN with the state the engine returns.

| # | Semantic | Finding | Source | Engine consequence |
| --- | --- | --- | --- | --- |
| S1 | Scopes | Shared is "a container at the top of the hierarchy for configurations that are common to all device groups"; device groups nest "in a tree hierarchy of up to four levels". Whether Shared counts as a level: UNKNOWN. | [DG] | Inventory scopes are `SHARED` and `DEVICE_GROUP`; depth bound stays the code's 32 (F6), never the documented 4. |
| S2 | Inheritance | Lower groups inherit "the settings (policy rules and objects) of higher-level groups"; descendants "inherit read-only instances of the objects". | [DG], [HIER] | Visibility set of an object in scope S = S and every descendant of S (all groups when S is Shared). |
| S3 | Who may reference | "only the rules in that device group and its descendant device groups can reference that device group object"; a rule may use an object "in the Shared location, or in the same device group as the object". | [DG], [CREATE] | A reference from a sibling or an ancestor never resolves to a device-group object. |
| S4 | Resolution order when a name exists in several scopes of the chain | No official page read states a lookup order. Default precedence: "policy rules in a descendant device group use the object values in that descendant"; the setting "Objects defined in ancestors will take higher precedence" reverses it; default off. | [PREC] | The setting is not in the approved reads: keep F8 (both orders; disagreement `UNKNOWN`). For usage counting see 4.1 rule R2. |
| S5 | Override: same object or separate | An override is made with the Override action on an inherited object; the name cannot be edited; Revert returns the object to "inherits all values from an ancestor device group". [HIER] says "you can never override shared or predefined (default) objects"; [VSYS] says "If a Panorama Shared object is overridden in a device group, a new object with the same name" carries the overridden value. The two official pages disagree for Shared. Whether a device-group entry in the XML is an override or an independently created same-name object: UNKNOWN (no page names the XML difference). | [HIER], [REVERT], [VSYS] | Every (scope, type, name) is its own inventory row; rows of the same name in different scopes are never merged and never declared equal or distinct by name. Shared/DG same-name collisions are handled exactly like DG/DG ones (F8). |
| S6 | Disable Override | "The Disable Override option is cleared by default"; on Shared it blocks overrides in all groups, on a group in its descendants. | [CREATE] | Not read (not parsed today); no conclusion is drawn from its absence. |
| S7 | Pre / post | Rule order on the firewall: shared pre, device-group pre (highest to lowest level), local firewall rules, device-group post (lowest to highest), shared post, default rules; rules are evaluated top to bottom. Which rulebases have pre/post: UNKNOWN (not stated on the pages read). | [DG], [RULES] | Objects are not phase-specific; pre and post rules of every scope in the visibility set are reference sources alike. An unparsed rulebase element is a named gap (4.1 K7). |
| S8 | Panorama-pushed vs firewall-local objects | A firewall local object with the same name as a pushed Shared or device-group object causes "a commit failure". Whether firewall-local rules can reference pushed objects: UNKNOWN (not confirmed on the pages read). | [PREC], [DG] | Firewall-local objects are out of this inventory. Because local rules might reference pushed objects, a Panorama object can never be proven unused from Panorama reads alone (4.1). |
| S9 | Unused objects pushed | "By default, Panorama pushes all shared and device-group-specific objects to firewalls"; an option limits the push to referenced objects. | [UNUSED] | Push behaviour does not change Panorama intent; the inventory stores every defined object regardless. |
| S10 | Virtual systems | A firewall or vsys belongs to exactly one device group; on a multi-vsys firewall "shared configuration objects ... are pushed to the Panorama Shared location", which "is available to all vsys of the firewall"; some kinds (for example external dynamic lists, security profile groups) cannot go to that location and are replicated per vsys. | [HIER], [VSYS] | The inventory is per Panorama scope, never per vsys. Vsys placement stays in `Metadata.targets` (`PanoramaPolicyCollector.java:219-220`). No per-vsys object claim is made. |
| S11 | Group members across scopes | Whether a group may hold members from an ancestor or Shared, and in which scope a member name resolves: UNKNOWN (not found). Whether a Shared object may reference a device-group object: UNKNOWN. | -- | Member names are stored as names; usage is counted conservatively (4.1 R3). |
| S12 | Name namespace and case | Whether `address` and `address-group` (or `service` and `service-group`) may share a name in one scope, and whether names are case-sensitive: UNKNOWN (not found). | -- | Names are opaque and byte-exact; no case folding. Two definitions of the same `family:name` in one scope are both `UNKNOWN` status (`AMBIGUOUS` relationship) and excluded from I11/I12 (PANINV-3). |

## 3. Storage contract

### 3.1 Tables (one additive migration; number from `reserve-migration.sh` at build time)

`pan_policy_object_inventory` -- manifest, one row per Panorama source and scope (latest generation):

| Column | Type | Rule |
| --- | --- | --- |
| `source_id` | TEXT NOT NULL | opaque Panorama source id, as `Metadata.sourceId` |
| `scope_ref` | TEXT NOT NULL | opaque: `ref(sourceId, "shared")` for Shared; the existing container ref `ref(sourceId, "device-group", name)` for a group (equals `Metadata.containerId`) |
| `scope_kind` | TEXT NOT NULL | CHECK `IN ('SHARED', 'DEVICE_GROUP')` |
| `parent_scope_ref` | TEXT | Shared: NULL; top-level group: the Shared `scope_ref`; CHECK `(scope_kind = 'SHARED') = (parent_scope_ref IS NULL)` |
| `depth` | SMALLINT NOT NULL | CHECK `depth BETWEEN 0 AND 32`; Shared = 0 |
| `scope_name` | TEXT NOT NULL | presentation only (`Shared` or the group name); never a join key; masked in AIView; registered in `audit_redaction_policy` (tier 2, 'device-group name') |
| `collected_at` | TIMESTAMPTZ NOT NULL | run `collectedAt` (F3) of the stored generation: the age of this evidence |
| `attempted_at` | TIMESTAMPTZ NOT NULL | run time of the latest attempt |
| `attempt_status` | TEXT NOT NULL | CHECK `IN ('RESOLVED', 'COLLECTION_FAILED')` |
| `attempt_reason` | TEXT | fixed failure code (`PolicyCollectionTrace` code), CHECK `(attempt_status = 'RESOLVED') = (attempt_reason IS NULL)` |
| `content_hash` | TEXT NOT NULL | SHA-256 hex of the canonical parsed item list (never of raw XML); CHECK `content_hash ~ '^[0-9a-f]{64}$'` |
| `object_count` | INTEGER NOT NULL | CHECK `>= 0` |
| `chunk_generation` | TEXT NOT NULL | generation in `pan_policy_json_chunk` |
| `chunk_count` | INTEGER NOT NULL | CHECK `>= 0` |
| | | PRIMARY KEY `(source_id, scope_ref)` |

`pan_policy_json_chunk` -- same shape as `cp_policy_json_chunk` (F17) without `kind`: `generation` TEXT, `source_id`
TEXT, `scope_ref` TEXT, `ordinal` INTEGER CHECK `>= 0`, `payload` BYTEA CHECK `octet_length(payload) <= 1048576`,
`plain_bytes` INTEGER CHECK `BETWEEN 0 AND 1048576`, `unreferenced_since` TIMESTAMPTZ NULL; PRIMARY KEY
`(generation, ordinal)`. A separate table, not `cp_policy_json_chunk`: an older image's `PolicyChunkGarbageCollector`
deletes any `cp_policy_json_chunk` generation its three manifests do not name (F19), so sharing that table would delete
Palo Alto generations 24 h after an image rollback.

`pan_policy_snapshot_scope` -- the reference from a device-group snapshot to the generations it was mapped with:
`policy_id` TEXT NOT NULL REFERENCES `policy_snapshot(policy_id)` ON DELETE CASCADE; `depth` SMALLINT NOT NULL CHECK
`BETWEEN 0 AND 32`; `scope_ref` TEXT NOT NULL; `chunk_generation` TEXT NOT NULL; `content_hash` TEXT NOT NULL (same
CHECK); PRIMARY KEY `(policy_id, depth)`; UNIQUE `(policy_id, scope_ref)`.

Grants and audit context follow the newest policy-table migration at build time (module roles of V242/V261); writes
run through `AuditedTransactionBoundary` like `saveInventory` (F18). No existing table or trigger is altered.
`scope_name` is registered in `audit_redaction_policy` (tier 2, 'device-group name'); no other column carries operator
or device names. `attempt_status` is a storage column, never emitted as `capability_state`; readers map it to the
capability vocabulary at the boundary (`CAPABILITY_STATE_VOCABULARY_AND_PRESENTATION.md` section 4.4).

### 3.2 Chunk item (one per definition in the scope)

`id` = `ref(sourceId, scopeRef, objectType, name)` (opaque, scope-qualified, never equal across scopes); `name` (byte
exact); `type` (the vendor element: `address`, `address-group`, ...); `family` (F7); `members` as **names** with their
family (resolution depends on the referencing chain, S11); `values` exactly as `objectValues` produces them (F11);
`status` `RESOLVED` / `DYNAMIC` / `UNKNOWN` (S12 ambiguity); `schedule` as today. Canonical order: by `type`, then
`name` code point order; `content_hash` is over this canonical JSON.

Never stored: raw XML or any part of the response not listed above; external-list `auth/*` and `certificate-profile`;
URL user information, query or fragment (`safeUrl`, F11); description or comment text; credentials, API keys,
serials, management addresses.

### 3.3 How a device-group snapshot references the inventory

- R-S1. The snapshot's `objects` map keeps only the **rule closure**: every object id referenced by a rule cell or a
  ref-valued extra (F12), their group members transitively, the `UNRESOLVED` and literal objects among them, and the
  `predefined-application` objects the mapper derived for those application names
  (`PanoramaPolicyMapper.withPredefinedApplications`). Ids, values and statuses stay exactly as the mapper produces them
  today (F10), so rule evaluation, the history trigger (F16) and every per-rule reader see identical input.
- R-S2. The visible but unreferenced definitions are no longer copied; they are read from the inventory of the chain
  scopes named in `pan_policy_snapshot_scope`.
- R-S3. Read reconstruction: the service rebuilds the old full `objects` map on demand by applying the mapper's own
  two-order resolution (F8) to the linked generations, with ids `ref(snapshotId, family, name)`. Equality with the
  mapper's full output is the build's correctness gate (PANINV-4) and the dry-run's measurement (3.6).
- R-S4. Links are written in the same transaction as the `policy_snapshot` upsert and only when that upsert wrote a
  row (F14); otherwise nothing changes.

### 3.4 Generations

- G-1. Per scope and run: map the scope's items in memory right after its read (Shared once, each group once), hash,
  and compare with the manifest. Equal hash: no new generation; `collected_at`, `attempted_at`, `attempt_status`
  are updated. Different: write a new generation with `PolicyChunkStore`-style immutable chunks, then publish the
  manifest (F18 order).
- G-2. A failed scope read updates only `attempted_at`, `attempt_status = 'COLLECTION_FAILED'` and `attempt_reason`;
  the previous generation and its `collected_at` stay (retained evidence keeps its own age, capability vocabulary
  `COLLECTION_FAILED`).
- G-3. A snapshot that did not refresh keeps its links to the generations it was mapped with, so it stays exactly
  reconstructable.
- G-4. Resume (F15): a checkpoint carries its links; a resumed unit whose linked generation no longer exists is
  re-mapped from the current run, never published with a dangling link.

### 3.5 Retention and garbage collection

A second instance of the `PolicyChunkGarbageCollector` algorithm (clear, stamp, delete with the same-statement
re-check; safety age at least `MIN_SAFETY_AGE` = 24 h; batch and pause settings as `Settings.defaults()`; skipped
while a policy collection job is claimed or executing) runs over `pan_policy_json_chunk`, with "unreferenced" meaning
no `pan_policy_object_inventory` row, no `pan_policy_snapshot_scope` row and no `policy_unit_checkpoint` row whose
links name the generation (F19 parity with the Check Point collector). The build either
parameterises the existing class by table and predicate or adds a sibling class; the Check Point instance and its
SQL constants stay byte-identical. A manifest row of a scope that disappears from Panorama is kept with its age
growing (the same as stored device-group snapshots today); deleting it is outside this contract.

### 3.6 Dry-run plan (before shipping; counts and hashes only)

Run by a session authorized for HOST-A (lanes never reach it), on a copy of the preview database:

1. Before: count `policy_snapshot` rows with `metadata->>'vendor' = 'PAN'`; sum of `snapshot->'objects'` key counts
   over them; `pg_total_relation_size` of `policy_snapshot`, `cp_policy_json_chunk`.
2. Apply the migration to the copy: duration, lock waits, and that the relfilenode of `policy_snapshot` and
   `cp_policy_json_chunk` is unchanged (no rewrite).
3. On preview with the build deployed, one full Palo Alto policy collection. The collector computes, per group and in
   memory, the hash of the full mapper `objects` map and of the R-S3 reconstruction, and writes only
   `MATCH`/`MISMATCH` counts and the inline/visible object counts to the job transcript (no names, no values).
4. Stored round trip for a sample of 10 device groups chosen by opaque ref whose lineage version is unchanged between
   the last pre-deploy run and the new run: SHA-256 of the canonical service read of rules and of the reconstructed
   object map, before versus after; report `MATCH`/`MISMATCH` per opaque ref.
5. After: the step-1 counts again, inventory rows and chunk bytes, and the PAN GC's stamp candidate count (no deletion
   is forced).

Pass: zero `MISMATCH` in 3 and 4; no rewrite in 2. Any `MISMATCH` stops the ship and is reported by opaque ref.

### 3.7 Rollback

- Image rollback: an older image ignores the three new tables; its GC does not touch `pan_policy_json_chunk`. Its
  readers see pruned snapshots: rule evaluation and history are unchanged (R-S1); the domain objects view shows only
  the rule closure until the older image's next full collection rewrites full snapshots (newer `collected_at`, F14).
- Schema: the migration is additive; dropping the tables is a later migration and a deleting action (ask first).

### 3.8 Effect on the viewer join and on AIView

- `PolicyQueryService.inventoryIndex` gains a `PAN` branch: the domain index of a device group is built from the
  inventory of its chain scopes plus its snapshot (F20); `object()`/`expand` resolve a non-inline id through R-S3.
- Every new response key is explicit in `PolicyPrivacy`: `scopeRef` opaque; `scopeKind` passes only `SHARED` /
  `DEVICE_GROUP`; `scopeName` masked with `maskDomainName` except the fixed word `Shared`. Object names and values keep
  today's masking (F26). Usage reasons stay limited to `PolicyDomainIndex.REASONS`.

## 4. Evaluation semantics for I11 and I12 on Palo Alto

Grades are the closed set of `POLICY_INSIGHTS_DESIGN_2026_11_24.md` section 3.1 (`PROVEN`, `SUPPORTED`, `INDICATED`,
`NOT_ESTABLISHED`, `NOT_EVALUABLE`); retained-evidence states use `CAPABILITY_STATE_VOCABULARY_AND_PRESENTATION.md`
(`COLLECTION_FAILED`, `UNKNOWN`). Nothing is added to either vocabulary. Every insight is about stored Panorama intent.

### 4.1 I11 "unused object"

Subject: one inventory row R defined in scope S. Visibility set V(S) = S and all descendants of S (S2, S3).

Reference kinds:

- K1 security pre/post rule cells `source`, `destination`, `service`, `application` (negated cells count);
- K2 security rule `schedule`, `tag`, `profile-setting/group`, rule `target` tags (today stored as names, F12; counted
  by name under R2);
- K3 NAT pre/post `source`, `destination`, `service`, `translated-source`, `translated-source-fallback`,
  `translated-destination`, `translated-destination-dynamic`, `tag`;
- K4 overridden default security rules `tag`, `profile-setting/group`;
- K5 static group membership (`address-group` static, `service-group`, `application-group`, `profile-group` members);
- K6 object-to-object references outside groups (object tags; dynamic address group filters);
- K7 other rulebases in the same responses (decryption, application override, policy-based forwarding, QoS, DoS,
  authentication, and any other element under `pre-rulebase`/`post-rulebase`);
- K8 references outside the approved reads: templates and template stacks, Panorama-level settings, firewall-local
  rules (S8).

Resolution rules for counting:

- R1. Rules of scopes in V(S) can reference R (S3). Group members of S's ancestors are additionally counted as
  references because S11 is UNKNOWN; this is deliberate over-counting, not a resolution claim.
- R2. A reference to `family:name` from a rule in group D counts as a use of **every** definition of that
  `family:name` in D's chain. Over-counting is safe; a false "unused" is not.
- R3. A group member name in scope G counts as a use of every definition of that `family:name` in G's chain and in
  the chain of every descendant of G (S11).

States:

- `PROVEN`: never in this contract. The frozen design (row I11) requires the management's own unused-object report,
  which the approved reads do not carry, and K8 cannot be read. `needs` stays `VENDOR_REPORT`.
- `INDICATED` (lower bound) when all hold: R `status` is `RESOLVED` and its type is not `tag`; for every scope in
  V(S) the inventory `attempt_status` is `RESOLVED` and every group in V(S) has a stored snapshot without collection
  failures, all with the same run `collectedAt` as R's generation (F3); no K1-K5 reference under R1-R3; V(S), S and every
  ancestor of S hold no dynamic address group when R is in the `address` family (DAG membership semantics are UNKNOWN in the sources read).
  `usageReasons` name every uncounted kind present (K6 object tags, K7 elements found, K8 always).
- `NOT_EVALUABLE`, with a named reason, otherwise: a scope of V(S) failed or is from another run; a group of V(S) has
  no snapshot or a snapshot with failures (including `SIZE_LIMIT`, F4); R is `UNKNOWN` (precedence collision or S12
  ambiguity) or `DYNAMIC`; an address-family R with a dynamic address group in V(S), S or an ancestor of S; no inventory for S (snapshots
  stored before the build: keep today's `I11_NOT_COLLECTED` row).
- A device group the run did not cover (an `ancestorOnly` run, F2) makes every object whose V(S) contains it
  `NOT_EVALUABLE`; it is never read as "no references".

### 4.2 I12 "duplicate objects"

- `PROVEN` when two or more rows of the **same scope** have the same `type` (not family: an `address` and an
  `address-group` are never duplicates), all `RESOLVED`, at least two distinct names, and equal
  `PolicyDomainIndex.normalized` value (familiar shapes only, F24); for groups the member names resolve, in the scope's
  chain, to the same definitions with no `UNKNOWN` member.
- Different scopes: equal values in two scopes are never I12 in this contract (open question Q3). Siblings cannot see
  each other's objects (S3), so no consolidation claim is made between them.
- Unfamiliar value shapes give no I12 and are not counted as "not duplicate" (parity with Check Point).
- `NOT_EVALUABLE` for the package (today's `I12_NOT_COMPARABLE` row) when a chain scope has no `RESOLVED` inventory.

### 4.3 Package presentation

Insight ids for Palo Alto I11/I12 derive from the inventory row ids (scope-qualified), not from the package, so one
object has one id in every package that shows it. Which objects a package lists: open question Q2 (recommended: the
package's whole chain). Every list states what it counts ("objects defined in Shared, DG-ALPHA and DG-ALPHA-CHILD"),
capped lists print "+N more", and the evidence age is the oldest `collected_at` used.

## 5. Acceptance criteria

### Child A -- `policy_collection_gaps__pan_inventory_storage` (reasoning tier: high, storage migration)

- PANINV-1 One additive migration creates the three tables of 3.1 with exactly the listed CHECKs and keys; no existing
  table, trigger or function changes. Test: PostgreSQL integration schema test (columns, constraints) plus Flyway
  migrate from main.
- PANINV-2 Per-scope mapping on synthetic Shared, `DG-ALPHA`, `DG-ALPHA-CHILD`, `DG-BRAVO`: same-name objects in two
  scopes give two rows with different ids; names differing only in case stay two rows; external-list credentials
  absent. Test: platform-core mapper unit test.
- PANINV-3 Two definitions of one `family:name` in one scope are both `UNKNOWN`. Test: same unit test.
- PANINV-4 For every fixture (both precedence orders, a collision, unresolved names, literals, predefined applications)
  the R-S3 reconstruction equals the full mapper `objects` map by hash, and the pruned map equals the rule closure.
  Test: round-trip unit test.
- PANINV-5 Generation reuse and retention: equal hash writes no generation; a change writes one; a non-refreshed
  snapshot keeps its old links and stays reconstructable. Test: PostgreSQL integration test.
- PANINV-6 The PAN GC never deletes a generation named by a manifest or a link, deletes an unnamed one only after the
  safety age, and the Check Point GC constants are byte-identical. Test: integration and sequence-oracle tests modelled
  on `PolicyChunkGarbageCollectorTest`.
- PANINV-7 Snapshot upsert and links are one transaction; a not-newer upsert writes no link. Test: integration test.
- PANINV-8 `policy_rule_history` rows are identical for a fixture saved full versus pruned. Test: integration test.
- PANINV-9 Every reader of `PolicySnapshot.objects()` for `PAN` (at least PolicyHygiene, the shadow, union-cover,
  partial-shadow, merge and reorder engines, PolicyEffectSignature, HopPaloAltoEvaluator, PolicyLookup,
  PolicyNormalization, PolicyDomainIndex, PolicyQueryService object/domain/duplicate views, global IP search) returns
  the same result for full versus pruned-plus-inventory. Test: parameterised service test over `SyntheticPolicies`.
- PANINV-10 AIView: `scopeRef`, `scopeKind`, `scopeName` mask as 3.8; no synthetic group name appears in masked
  output. Test: `PolicyPrivacyTest`, `PolicyPrivacyTreeOracleTest`.
- PANINV-11 Resume publishes the same links; a dangling link forces re-mapping. Test: `PolicyUnitResumeTest`.
- PANINV-12 No new device request: the collector issues only the request indexes of F1. Test: `PanoramaPolicyCollectorTest`
  request-count assertion; gate registry fixture unchanged.
- PANINV-13 The 3.6 dry-run record (counts and `MATCH`/`MISMATCH` by opaque ref only) is attached before shipping.

### Child B -- `policy_collection_gaps__pan_insights_i11_i12` (reasoning tier: standard)

- PANINV-14 I11 `INDICATED` for an unreferenced `RESOLVED` object of `DG-ALPHA` when every scope of V(S) is from one
  run; `usageReasons` name K7/K8 gaps. Test: `PolicyInsightsPanTest`.
- PANINV-15 I11 `NOT_EVALUABLE` with its reason for: a failed or older-run descendant, a missing descendant snapshot,
  precedence `UNKNOWN`, S12 ambiguity, an address object with a dynamic address group in V(S), S or an ancestor of S. Test: same.
- PANINV-16 R2/R3: a reference from `DG-ALPHA-CHILD` to a name defined in Shared and in `DG-ALPHA` marks both used; a
  member of a group in Shared marks same-name definitions in descendants used. Test: same.
- PANINV-17 An object referenced only by a NAT `translated-source-fallback`, only as a group member, or only by a rule
  `profile-setting/group` name is not unused; a `DG-BRAVO` reference never marks a `DG-ALPHA` object used. Test: same.
- PANINV-18 I12 `PROVEN` in one scope with equal values and distinct names; equal values across scopes give none; an
  `address` and an `address-group` are never a set. Test: same.
- PANINV-19 No Palo Alto I11 is ever `PROVEN`; `GRADES`, `NEEDS` and the capability words are unchanged. Test: same
  plus the existing vocabulary tests.
- PANINV-20 Insight ids are scope-derived and equal across packages. Test: same.
- PANINV-21 `PAN_RULEBASES` is replaced by a sentence that matches what is counted; any new reason is in
  `PolicyDomainIndex.REASONS` and passes `PolicyPrivacy`. Test: `PolicyObjectUsageTest`.
- PANINV-22 The Insights tab shows the scope (masked in AIView), what each count counts, "+N more" and the evidence
  age. Test: vitest on synthetic fixtures; `npx tsc --noEmit -p .`.

## 6. Open questions for the PO

None needs a new or changed device command unless marked **[NEW COMMAND]**; every recommended option stays inside the
approved reads (parse-scope extension only).

- Q1 Snapshot object storage. **Recommended: A, rule closure inline plus inventory (3.3).** Pros: rule evaluation and
  history untouched; small reader change. Cons: Shared objects that rules reference are still copied per group, so the
  saving is less than "most" (U1). B: no inline objects, every reader joins. Pros: largest saving. Cons: history
  trigger and every per-rule reader change; higher risk. C: keep full copies and add the inventory. Pros: no reader
  change. Cons: no storage saving; G10 stays open.
- Q2 Which objects a package's I11/I12 list. **Recommended: the package's whole chain (Shared, ancestors, own), with
  scope-derived ids (4.3).** Pros: an operator sees every object the group can use. Cons: Shared objects repeat in every
  package list (never double-counted in package numbers, which count rules). Own scope only: no repetition, but Shared
  objects appear nowhere. A Panorama-level Shared view: clean, but a new surface.
- Q3 Equal values across scopes. **Recommended: not reported in this build.** Report as I12 when one scope is an
  ancestor of the other: more findings, but consolidation across scopes changes what descendants resolve (S4). Count
  only: visible but not actionable.
- Q4 Dynamic address groups. **Recommended: fail closed now (4.1), and read the official dynamic-address-group
  documentation before a later narrowing.** Alternative: parse object tags (parse-scope extension) and count tag
  matches once the membership semantics are sourced. Alternative: treat as the Check Point `DYNAMIC` reason and still
  emit INDICATED; more findings, but an object that is a DAG member could be called unused.
- Q5 Other rulebases (K7). **Recommended: parse their object references from the same responses in a third child**
  (parse-scope extension). Keep as a named gap: no work, but I11 stays a weaker lower bound wherever they exist.
- Q6 Precedence setting and vendor unused report. **Recommended: neither; keep F8 and R2.** Reading the Panorama
  precedence setting or an unused-object report would each be **[NEW COMMAND]** and need the network-device command
  gate; whether Panorama offers such a report is UNKNOWN.
- Q7 Firewall-local references (S8, G13). **Recommended: named gap now.** Later, count local rules from stored
  effective-running artefacts (`LocalFirewallPolicyService`): no new command, but local-rule coverage is itself
  incomplete (G13).
