# Policy Change Investigation — contract, slice 1 (retained data) and slice 2 (schema)

Status: `FROZEN -- PO APPROVED 2026-12-16` (PO answers to PCI-Q1..PCI-Q8 applied; "Evet, dondur ve geliştir").
Implementation corrections found while freezing are listed in section 17; none changes a PO decision.

Decisions: `docs/design/PO_DECISION_RECORD_2026_12_16_POLICY_CHANGE_INVESTIGATION.md` (RATIFIED: PCI-1, PCI-2, PCI-3;
second round PCI-Q1..PCI-Q8).
Inputs (unaltered external consultation output; evidence only, not authority): `POLICY_CHANGE_INVESTIGATION_BRIEF_2026_12_16.md`,
`POLICY_CHANGE_INVESTIGATION_CARBON_REVIEW_BRIEF_2026_12_16.md`, `POLICY_CHANGE_INVESTIGATION_DESIGN_FABLE_2026_12_16.md`,
`POLICY_CHANGE_INVESTIGATION_REVIEW_CARBON_2026_12_16.md`.
Related FROZEN/RATIFIED authority: `REPORTS_R1_CONTRACT.md` (FROZEN), `UI2_0_B1_02A_AUDIT_REDACTION_CONTRACT.md`,
`OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md` (FROZEN),
`PO_DECISION_RECORD_2026_11_12_PAN_CHANGE_ACTOR_FROM_CONFIG_LOG.md` (RATIFIED, D4/D6).

All names in this document are synthetic (`POLICY-A`, `ADMIN-X`, `FW-TANGO-04`, `192.0.2.0/24`).

## 1. Source verification: where Fable and Carbon disagree

Re-checked against main at `d84cd93b32` (2026-12-16). Several modules moved since both consultations read the tree
(`ui2/persistence` → `ui2/persistence-policy`, `ui2/worker` → `ui2/worker-policy`, the controller into
`ui2/service/.../service/changes/`, the tab into `ui2/frontend/src/product-modules/policy/`); line numbers below
are for the current files.

| Claim | Fable said | Carbon said | Code supports | Evidence (current tree) |
|---|---|---|---|---|
| E3 | Failed publications skip history silently; whether advisory failures reach the stored row is UNKNOWN | Advisory failures and the NAT UNKNOWN part do reach `policy_snapshot`; the trigger still skips them; incomplete runs are recorded per container | **Carbon.** One caveat: a Palo Alto inventory-write failure goes to a run-level list, and whether it lands in the snapshot's `failures` was not traced; the slice 1 engineer verifies this | `PolicySnapshotRepository.java:291-311` (`gap()` admits `POLICY_HITS_UNAVAILABLE`, `POLICY_DB_INVENTORY_WRITE_FAILED`, NAT `VENDOR_NAME_NOT_UNIQUE`); `V150:51` returns on any non-empty `failures`; `CheckPointPolicyCollector.java:617,631`; `policy_revision` `V163:91-118` |
| E9 | Check Point time and modifier, stored as a UTC instant | Access rules only; a zone-less value is stored as a date | **Carbon**, plus one more case: posix and ISO more than 60 s apart leave the time absent | `CheckPointPolicyMapper.java:124-153` (`nat()` never reads `meta-info`), `:198-200`, `:220-234` |
| E13 | Layer context is section source, section name, parent rule; layer id missing | `container` is a fixed vendor string; the layer name is `extras.layer-name`; modified rows store only changed top-level fields | **Carbon.** `extras` is diffed as one field, so `layer-name` appears on a modified row only when some extra changed | `V132:13-23`, `V150:84-87`, `V121:12-29`, `CheckPointPolicyMapper.java:131,178-196` |
| E20 | Masking is fail-closed; unknown fields withheld | Unknown Boolean/Number keys pass; unknown String keys mint an `OBJ-*` pseudonym | **Carbon** | `PolicyPrivacy.java:79` (Boolean/Number pass), `:347` (default `maskPolicyName(key, text)`) |
| E21 | No access audit; a generic request audit is UNKNOWN | `GateChain` writes `authz_decisions` per gated request, not per route | **Carbon.** All three routes map to the same `policy_read`, so list, CSV and candidates are indistinguishable there | `PolicyRoutes.java:139-141`; `GateChain.java`; `V2` `authz_decisions` |
| E24 | Whether V262 deletes snapshots is UNKNOWN | V262 deletes only unreferenced chunks | **Carbon.** No main code deletes `policy_snapshot`; history goes only by cascade | `V262:10-19`; `PolicyChunkGarbageCollector.java`; search for snapshot deletes found tests only |
| D1 | Schema V273 | Schema V274 | **Neither**: the ceiling is now **V393** | `ui2/service/src/main/resources/db/migration/V393__…` |
| D2 | Queue has no related item | `pan_change_actor_submitted_join_gap`, `policy_collection_gaps`, … | **Carbon**; also `policy_change_event_trigger*` and `change_ticket_matching` | `project/QUEUE.md` |
| D5 | Coverage reports the 500-row bound | Only `recent()` stops at 500; list and CSV paginate | **Carbon** | `PolicyChangesService.java:222,246,267` |
| D8 | aiview actor shows as `USR-*` | `maskPolicyName("last-modifier")` gives `OBJ-*` | **Carbon** | `PolicyPrivacy.java:194-196,310`; `TopologyNamePseudonymizer.java:422-436` |
| D10 | Update `tests/fixtures/uitest/` | The path is retired | **Carbon** (the tab path Carbon cites has moved too) | `tests/fixtures/uitest` absent; `ui2/frontend/src/product-modules/policy/PolicyChangesTab.tsx` |
| D11 | A template needs an R1 amendment (closed list at `V190:28`) | Replaced by V270 | **Carbon in substance**; the current list is `V353:21` (adds `POL-01` etc.; no `RPT-07`) | `V353__report_pol01_policy_proposal.sql:21` |

Facts that **both** missed, found in this pass:

- `POLICY_READ_ROLES` is now `security_admin`, `policy_engineer`, `compliance_admin`, `viewer`, `replay_viewer`
  (`ActionRegistry.java:491-492`). Carbon's role list (`security_admin`, `onboarding_admin`, `replay_viewer`) is
  stale. This makes PCI-1 a real narrowing: today four non-aiview roles can read raw actor names on the existing
  Policy Changes tab and CSV (see PCI-Q2).
- `PolicyChangesService` already projects `attributionState` (`VENDOR_STAMPED`, `MATCHED`, `AMBIGUOUS`, `UNKNOWN`,
  `UNSUPPORTED`), a closed `actorReason` list including `REMOVED_RULE_NO_VENDOR_STAMP` and
  `VENDOR_STAMP_PREDATES_WINDOW`, and `changedAtBasis` (`VENDOR_STAMP`, `OBSERVED_AT_COLLECTION`)
  (`PolicyChangesService.java:72-107`). The investigation **extends** these vocabularies (section 5). It does not
  invent a parallel set.
- `policy_rule_history_baseline` has no collection-time column (`V120:18-21`), and the stored snapshot document
  keeps its metadata, including `collectedAt`, in the separate `policy_snapshot.metadata` column. Slice 1 therefore
  cannot know the exact time of the previous baseline (section 6.3). Slice 2's ledger provides it.

## 2. Scope

In: rule changes stored in `policy_rule_history` for **Check Point management** and **Palo Alto Panorama** policies,
with their actor links (`policy_change_actor_link`), the current snapshot and baseline, collection state
(`policy_revision`, latest collection status), and P1 install monitoring as read-only context.

Out: ASA, FortiGate and local Palo Alto policy (derived on read, never in history: `LocalFirewallPolicyService`).
These show in the coverage panel as `UNSUPPORTED`, never as "no changes". Also out: any new device command
(Check Point `show-changes` measurement and Palo Alto config-log rollout need their own approvals), rule-level
traffic simulation, and a Reports template (section 11, later).

Invariants this contract must not break: opaque identifiers (no casting, trimming or case folding of rule keys,
policy ids or actor values); configuration ≠ installation ≠ enforcement; last modifier ≠ author; `UNKNOWN` over a
guess; masked projection for `replay_viewer`; no browser-supplied SQL, command or path; existing Policy Changes
routes and `PolicyRuleHistorySchemaTest`, `PolicyChangeReportSchemaTest`, `PolicyChangeActorLinkSchemaTest` stay
green.

## 3. Request model and time interval

A run is one typed `GET` (and a CSV twin) with these parameters only:

| Parameter | Type and rule |
|---|---|
| `start`, `end` | Local date-time without offset (`YYYY-MM-DDTHH:MM`) or with an explicit offset. Interpreted in `zone`. |
| `zone` | IANA region id, validated by `ZoneId.of` against the server's tzdata. Fixed offsets (`+03:00`) and abbreviations are rejected. `UTC` is allowed. |
| `policy` | 1..20 opaque policy ids (PCI-Q6), repeated parameter. Chosen in a picker (section 3.2), never matched by label. |
| `actor` | 0..50 exact actor values from the actor picker (section 5.3), repeated parameter. Exact, case-sensitive equality. |
| `vendor`, `changeType`, `grade`, `field`, `timeStatus` | Closed enums; any other value is `400 INVALID_INVESTIGATION_FILTERS`. |
| `includeInitial` | Default `false`. |

### 3.1 Interval rules

- The interval is half-open: `[start, end)`. Both bounds are converted once to instants. `start < end` is required.
  The maximum span is 31 days (PCI-Q6).
- **DST gap** (a local time that does not exist in `zone`): rejected with `400 LOCAL_TIME_NOT_IN_ZONE`; never
  shifted silently.
- **DST overlap** (a local time that occurs twice): rejected with `400 LOCAL_TIME_AMBIGUOUS` unless the parameter
  carries an explicit offset that picks one of the two.
- Every time in the response is an ISO instant with the offset of `zone` at that instant, plus the UTC instant. The
  range header prints `[start, end) <zone>`.

### 3.2 Scope picker

Policies are chosen by identity: management source → container (domain or device group) → policy, or target device
→ policies whose snapshot metadata lists that `deviceId`. Text search over labels returns a candidate list showing
the source and container next to each label. Two candidates with the same label are never merged; the user picks.
An unenrolled target (a scoped management-target token instead of an enrolled `devices.device_id`,
`PolicySnapshot.java:165`) is a valid pick, labelled "not enrolled". Panorama rule-level `target-selectors` narrow a
rule's targets; a device pick never assumes every rule of a device-group policy reaches that device (section 7,
installation).

## 4. Authorization (PCI-1) and audit (PCI-2)

### 4.1 Actions

| Action id | Route (all `GET`) | Roles | Job-registry submittable |
|---|---|---|---|
| `policy_change_investigation_read` | `/api/v2/policy/change-investigation` | `security_admin` (raw); `replay_viewer` (masked; PCI-Q1 = yes) | no |
| `policy_change_investigation_export` | `/api/v2/policy/change-investigation.csv` | `security_admin`; a session that is `replay_viewer` is refused `403 WITHHELD_IN_AIVIEW` in the controller too | no |
| `policy_change_investigation_actor_candidates` | `/api/v2/policy/change-investigation/actor-candidates?revision=` | `security_admin`; `replay_viewer` always `403 WITHHELD_IN_AIVIEW` | no |

Every other role (`policy_engineer`, `compliance_admin`, `viewer`, `onboarding_admin`, and roles without the policy
module) is refused by `GateChain`. The `ActionDescriptor.consoleSubmittable` flag of all three is `true`: it is the
gate's admissibility flag, and `false` would make `GateChain` E3 refuse every call (section 17, item 1). None of the
three is a job type; the operator console's job registry does not know them.

- All three are registered in `ActionRegistry` and mapped in `PolicyRoutes`. None reuses `policy_read`.
- The actor picker values come from the run response, not from a separate route (section 5.3).
- The existing Policy Changes routes (`/api/v2/policy/changes`, `.csv`, `/actor-candidates`) are unchanged by this
  contract: PCI-Q2 was answered "no narrowing".

### 4.2 AIView (PCI-Q1 and PCI-Q2, answered 2026-12-16)

PCI-Q1 = yes ("Evet, sadece maskeli"): `replay_viewer` gets the run route with the masked projection (section 8),
never the CSV and never the candidates. Inspections and the real-environment sign-off of this feature therefore run
under `aiview`, as AGENTS.md requires.

PCI-Q2 ("İsim görmekte sorun yok ipler maskeli olarak aiview da açılabilir. Security admin herşeyi açık görür."):
administrator names are **not** masked in this feature, for `aiview` too; addresses and every other device identity
stay masked for `aiview`; `security_admin` sees everything raw. This settles PCI-Q3: no actor pseudonym is used here.

The AGENTS.md "Sensitive identity reporting law" governs chat, docs, Git metadata, shareable screenshots and support
reports, not what the product displays to a signed-in role. The PO made this product-display decision knowingly
(decision record, second round, scope note). Engineering artifacts of this feature still carry synthetic names only.

### 4.3 Access audit

Every admitted call writes exactly one row to `policy_change_investigation_access_log` (DDL sketch, section 9)
**before** the first response byte. If the insert fails, the call fails closed (`503 ACCESS_AUDIT_UNAVAILABLE`) and
nothing is served. A refusal (`403`) happens in `GateChain` and is already in `authz_decisions` under the new
action id. The access row holds sanitized metadata only.

## 5. Attribution

### 5.1 Grades

Grades extend the existing `attributionState` and `actorReason` vocabularies. The existing Policy Changes fields
keep their meaning.

| Grade | Rule (all conditions) | Shown wording | Actor shown |
|---|---|---|---|
| `AUDIT_MATCHED` | Palo Alto link `MATCHED`, actor not a pending-outcome value | "Matched rule-entry config-log record(s) in the commit window; field-subpath and object edits are not linked" | yes |
| `AUDIT_SUBMITTED_PENDING` | Link `MATCHED` and `PolicyChangeActorRepository.isPendingOutcomeActor` | "Submitted; commit outcome not yet seen" | the extracted admin (`extractPendingOutcomeAdmin`) |
| `AUDIT_AMBIGUOUS` | Link `AMBIGUOUS` | "N administrators before the commit" | count only; names only via the candidates route |
| `LAST_MODIFIER_ONLY` | Check Point access rule, `changed_by` present, time status not `STALE_VENDOR_STAMP` | "Last modifier at collection, not proof of authorship" | yes |
| `NOT_ATTRIBUTABLE` | Check Point access rule with `STALE_VENDOR_STAMP` (reason `VENDOR_STAMP_PREDATES_WINDOW`), or Check Point removed rule (reason `REMOVED_RULE_NO_VENDOR_STAMP`) | "A modifier value exists but does not describe this change" / "Rule removed; remover not recorded" | no (slice 2: see 10.2) |
| `UNKNOWN` | Everything else, always with an `actorReason` from the closed list | reason text | no |

*Status (2026-12-17): slice 2 part 2 delivered (V405; a removed Check Point rule whose row recorded a last modifier is `LAST_MODIFIER_BEFORE_REMOVAL`, an attributed grade shown with the fixed wording "Last modifier before removal; not who removed it"), automated tests only, not real-environment validated.*

Fixed rules:

- **Palo Alto until G2550 lands.** Panorama config-log entries currently never carry `rule_ref_hmac` or
  `admin_name` (`PanoramaConfigLogReader.java:296-301`). As a result, every Palo Alto row is `UNKNOWN`
  (`RULE_REF_UNAVAILABLE`, `NO_ENTRY` or `READER_OFF_FOR_SOURCE`). Slice 1 must not hard-code an expectation of
  `AUDIT_*` grades for Palo Alto. Tests build those grades only from synthetic link rows. Real-environment
  acceptance of Palo Alto grades waits for G2550 and its own validation.
- **Check Point NAT rules** carry no modifier and no time (`CheckPointPolicyMapper.java:124-153`). They are always
  `UNKNOWN`/`NO_LINK_RECORDED` with an observed-window time (section 6).
- **Check Point wording** stays exactly as in the table until official vendor documentation research on
  `meta-info.last-modifier` and `last-modify-time` is recorded (follow-up F1, section 12). The research may make the
  wording stricter. It cannot make it looser without a PO decision.
- **Several edits between two collections** produce one modified row with the net diff. It shows
  "net of all edits since the previous baseline"; the grade still describes the rule object, not each edit.
- **Indirect diffs** are rows whose changes alter only object display names, with identical ref id sets, `negated`
  flags and scalars (for example an object rename). They are marked `INDIRECT_DIFF`. Their vendor stamp is the
  rule's old stamp, so they are graded `NOT_ATTRIBUTABLE` (section 6.2).

### 5.2 Coverage line beside an actor filter

A run filtered to an actor set always prints, for the same scope and range, a count of the rows **not** attributed
to anyone, broken down by grade (`AUDIT_AMBIGUOUS`, `AUDIT_SUBMITTED_PENDING`, `NOT_ATTRIBUTABLE`, `UNKNOWN` by
reason). Without this line, an absent row reads as completeness.

### 5.3 Actor picker

- The picker values are the distinct actor values of rows graded `AUDIT_MATCHED`, `AUDIT_SUBMITTED_PENDING`
  (extracted admin) or `LAST_MODIFIER_ONLY` in the chosen scope and range.
- `AUDIT_AMBIGUOUS` candidate names are **never** picker values (PO 2026-11-12 D4/D6).
- Free text narrows the picker list; it never filters rows directly. Several values are never merged. The same
  person seen as a Check Point modifier and as a Panorama admin is two values. The report prints the exact selected
  set.
- For `replay_viewer` the picker values are the administrator values as stored (PCI-Q2: names are not masked in
  this feature). Ambiguous candidate names stay out of every picker and every masked response.

## 6. Time basis

### 6.1 Per-row time fields

| Field | Meaning |
|---|---|
| `changedAt` | The vendor instant, only when `fn_policy_change_time(changed_on)` parses a zoned instant (`V145:2-11`) |
| `timeBasis` | `VENDOR_STAMP` / `OBSERVED_AT_COLLECTION` (existing words) |
| `timeStatus` | `OK`, `TIME_UNCERTAIN`, `TIME_INCONSISTENT`, `STALE_VENDOR_STAMP`, `VENDOR_DATE_ONLY` |
| `eventWindow` | `{after, notAfter}`: the evidenced interval in which the change happened |
| `observedAt` | The row's `collected_at` |

### 6.2 Placement rules

| Case | Rule | Inclusion in `[start, end)` |
|---|---|---|
| Vendor instant present and trusted | `timeBasis = VENDOR_STAMP`, `timeStatus = OK`, `eventWindow = {changedAt, changedAt}` | `changedAt ∈ [start, end)` |
| Change before midnight, collected after | Same as above: placed by vendor stamp; `observedAt` shown separately | By `changedAt` |
| No vendor time (removed rule, NAT, Palo Alto) | `OBSERVED_AT_COLLECTION`, `TIME_UNCERTAIN`, `eventWindow = {L, collected_at}` (6.3) | Window overlaps: `collected_at > start` **and** (`L` unknown **or** `L < end`) |
| Zone-less vendor date (`YYYY-MM-DD`) | Shown as text, never used as an instant; `VENDOR_DATE_ONLY`; placed as the row above | As above |
| Vendor instant later than `collected_at` | `TIME_INCONSISTENT`; both shown; placed as the no-vendor-time row | As above |
| Stale vendor stamp | `STALE_VENDOR_STAMP` when **(a)** the row is an indirect diff (5.1), or **(b)** `changedAt` is not later than the previous recorded `changed_on` of the **same `(policy_id, rule_key)`**; placed as the no-vendor-time row; grade `NOT_ATTRIBUTABLE` | As above |

Not a stale stamp: a stamp older than **another** rule's earlier batch. A draft edited at 23:40 and published after
a 00:05 collection keeps its 23:40 stamp and its grade (Carbon 1.3.1). Fable's batch-wide rule is rejected.

### 6.3 Lower bound `L` of an observed window

- **Slice 1:** `L` is the `collected_at` of the previous history batch of the same policy, marked
  `LOWER_BOUND_CONSERVATIVE`. A baseline write without diffs leaves no history row, so the true lower bound can only
  be later. The window is therefore never too narrow, only possibly too wide. If there is no previous batch, `L` is
  `UNKNOWN`, and the row is included only when `collected_at ∈ (start, end + H]`, with the fallback horizon `H`
  shown on the row (PCI-Q7: `H` = 24 h).
- **Slice 2:** `L` is the exact previous baseline time from the capture ledger (10.1), marked `LOWER_BOUND_EXACT`.
  *Status (2026-12-16): slice 2 part 1 delivered (V403; `L` = the ledger's `previous_baseline_at` when every `DIFFED` row of the capture has one, else slice 1 unchanged), automated tests only, not real-environment validated.*
- A row whose `collected_at ≥ end` but whose window overlaps the range shows "observed after the range end; the
  change may lie inside the range".

Device-local Palo Alto times exist only in `policy_change_evidence`; slice 1 does not read or show them.

## 7. Report row fields

Per row (one rule revision). The masking column applies to the `replay_viewer` projection; `security_admin` sees
raw values. "Opaque" means passed unchanged in both projections, as `PolicyPrivacy.OPAQUE` does today.

| Field | Content | Masked projection |
|---|---|---|
| `revisionId` | History row id | opaque |
| `policyId`, `sourceId`, `containerId` | Opaque ids | opaque |
| `policyName`, `sourceName`, `containerName` | Labels | `POL-*` / `OBJ-*` pseudonyms (existing namespaces) |
| `vendor` | `check_point` / `palo_alto` | as is |
| `targets[]` | `{deviceId, label, enrolled}` | `deviceId` opaque; `label` → the device pseudonym (e.g. `FW-TANGO-04`), same as other policy screens |
| `layerName`, `sectionName`, `container` | As recorded at the revision, or from replay with `contextStatus` (7.1) | layer → `maskPolicyName("layer-name")`; section → existing `sectionName` rule (fixed names pass); container is a fixed vendor string and passes |
| `layerId` | Slice 1: `null` with `LAYER_ID_NOT_RECORDED`; slice 2: from the capture context | opaque |
| `ruleKey`, `identityFallback` | `uuid:<id>` or `name:` fallback; flag | `uuid:` passes; `name:` → `RULE-*` (existing rule) |
| `ruleId` | Vendor rule id | opaque |
| `ruleName` | Name | `RULE-*` |
| `position`, `positionBasis`, `moved` | Number as last recorded or replayed (`RECORDED_AT_REVISION`, `FROM_REPLAY`, `UNKNOWN`); `moved` = `SECTION_CHANGED`, `ORDER_CHANGED`, `NONE`, `UNKNOWN` from evidenced `container`, `section`, `parentRuleId` and `number` diffs | as is |
| `changeType`, `initialCapture`, `indirectDiff`, `netOfEdits` | Closed values and booleans | as is |
| `changedAt`, `timeBasis`, `timeStatus`, `eventWindow`, `observedAt`, `lowerBoundBasis` | Section 6 | as is |
| `actor`, `grade`, `actorReason`, `ambiguousCount` | Section 5 | `actor` shown as stored (PCI-Q2/PCI-Q3: administrator names are not masked in this feature); `grade`, `actorReason` closed words; `ambiguousCount` a number. Candidate names never appear in any row |
| `cells[]` | One entry per field: `source`, `destination`, `service`, `application`, `fromZones`, `toZones` (Palo Alto `extras.from`/`to`), `action`, `enabled`, `installOn` / `targetSelectors`, `time`/`schedule`, NAT `translated-*` | see 8 |
| per cell | `before`, `after` (each `{negated, refs[]}` or a scalar), `fieldStatus` (`CHANGED`, `UNCHANGED`, `UNAVAILABLE`), `contextStatus` (7.1) | see 8 |
| per ref | `id`, `nameAtCapture`, `resolution` (`NAME_AT_CAPTURE`, `DEFINITION_NOW`, `GONE_NOW`, `UNRESOLVED_AT_CAPTURE`; slice 2 adds `DEFINITION_AT_CHANGE`), `definition` (type, protocol/port, values) only when that resolution evidences it | see 8 |
| `comment` | Rule comment | withheld |
| `configurationStatus` | `MANAGEMENT_CONFIGURED_AT_COLLECTION` (published management package / committed Panorama config) | as is |
| `installation[]` | Per target gateway and virtual context: P1 monitoring state **now**, `atChange: UNKNOWN`, and the disclosure "matched by package display name and install time, not package UID or rule revision" | target label masked as above; state as is |
| `enforcementStatus` | Always `NOT_EVALUATED` | as is |
| `sharedRule` | `{shared: true, policies: N}` when the same `rule_key` changed in N policies in the same batch (Check Point shared layer, Panorama `Shared` or ancestor device group). Counted per policy; the summary also carries the "count once" total for the screen's toggle (PCI-Q8) | as is |

Display rules (Estate/standard UI): `UNKNOWN` and `UNAVAILABLE` never render as OK or as an empty cell. Every count
names what it counts. Capped lists print "+N more". Every age is the age of the evidence (`observedAt`), not of the
page.

A **removed** row shows its before-state and "after: rule absent". A row whose first history row is an initial
capture shows "before: not captured". An `identity_fallback` rule that was renamed or moved shows as one `removed`
row plus one `added` row. Both carry "identity is name-based; a rename or move breaks continuity", and replay stops
at the break.

### 7.1 Unchanged context (replay)

- **Forward:** start from the rule's `added` or initial-capture row and apply later diffs up to this revision.
- **Backward:** start from an anchor and undo diffs newer than this revision. The anchor is a later `removed` row of
  the same rule if one exists; otherwise `policy_rule_history_baseline`. It is **never** `policy_snapshot`, which
  can differ from the baseline (section 1, E3).
- **Comparison:** refs are sorted by `id`. Equality of ids and drift of names are judged separately. A name drift
  alone is not `INCONSISTENT`.
- **`contextStatus`** values:
  - `REPLAYED`: the forward and backward results agree.
  - `FROM_BASELINE`: no forward start exists (the rule predates history); backward from the baseline only.
  - `INCONSISTENT`: forward and backward disagree; both are shown.
  - `UNAVAILABLE`: the chain is broken.
  - `NOT_EVALUATED_BUDGET`: the replay budget was exceeded.
- **Reads:** one per `(policy_id, rule_key)` over the existing `policy_changes_rule_revision` index (`V145:16-17`).
- **Budget:** PCI-Q6 sets the caps: 20 policies and 2,000 rule chains per run (31 days maximum span), sized to the
  20 s client timeout; the CSV uses the same caps. Rows beyond the budget still list, with `NOT_EVALUATED_BUDGET`. Nothing is truncated
  silently.
- **Layer filter on a modified row** uses the replayed `layerName`. A row with no replayed layer is listed under
  "layer UNKNOWN", never dropped.

### 7.2 Object facts

- An object name never proves type, protocol, port or membership. An address-like name proves no address.
- `DEFINITION_NOW` is shown only when the current snapshot or inventory resolves the **same id**, and it is always
  labelled "definition now, not at change".
- On Panorama, object ids are name-derived (`PanoramaPolicyMapper.java:403`), and a deleted IP-named object becomes
  a synthesized literal (`:415-420`). Such refs get `UNRESOLVED_AT_CAPTURE` with no definition.

*Status (2026-12-17): slice 2 part 3 delivered (a revision that has object rows gives each ref of a changed cell `resolution` `DEFINITION_AT_CHANGE` with the stored `definition` (type, `values`, `members`, `protocol`, `ports`) and `definitionStatus` `RECORDED`, `UNRESOLVED` or `CAP_REACHED`; the row carries `objectCoverage` with the reason `OBJECT_CAP_REACHED` and the count not stored; `DEFINITION_NOW` and `GONE_NOW` are not emitted), automated tests only, not real-environment validated.*

## 8. Masking (field level)

- The investigation response is built by its **own closed projector**, `PolicyChangeInvestigationPrivacy`. It does
  not fall through `PolicyPrivacy`'s default branch, because that branch passes unknown Boolean/Number values and
  mints pseudonyms for unknown strings (section 1, E20).
- Every key in the response is in a registered key → rule table. An unregistered key is **withheld** (dropped). A
  test asserts this, and asserts that no enum, warning or composite text ever reaches `maskPolicyName` (no
  `pseudonym_registry` claim for non-identity text).
- **One pseudonym per object id per response.** When the current snapshot gives an object's type, the typed
  namespace (`address`, `service`, `group`, `application`) masks both `nameAtCapture` and the definition. When the
  type is unknown, the `name` namespace is used and no definition is shown. The same unchanged object therefore
  never shows two different pseudonyms.
- **Definition values in the masked view:**
  - Protocol/port: shown when they match the closed port pattern already used by `PolicyPrivacy.java:342`.
  - IPv4 prefixes and ranges: subnet-preserving masked (`SubnetPreservingIpMasker`).
  - IPv6, FQDN, URL, EDL and anything else: "Withheld in AIView".
- `comment` is always withheld. Ambiguous candidate names are never in any masked response.
- **Administrator values** (`actor`, the actor picker values, the selected actor set echoed back) pass unmasked in
  the masked projection (PCI-Q2). They are the only free-text identity values that do; a pending-outcome actor keeps
  its fixed wording around the stored name.
- The response is a self-projected type (`PolicyChangeInvestigationResponse`, `masked` flag). The privacy response
  advice passes it through and refuses an unmasked body for `aiview`, as for `CutoverResponse`; the generic advice
  masking never runs over it, so it cannot re-mask names the PO decided to show.
- The CSV export reuses the existing formula guard (`PolicyChangesService.csvCell`) and is `security_admin` only,
  so it carries the raw projection. PCI-Q1 admits no aiview export.

## 9. Access table (PCI-2) — DDL sketch

Implemented as `V395__policy_change_investigation_access_log.sql` (number from `reserve-migration.sh`, 2026-12-16).
Pattern: `zone_matrix_access_log` (`V216:108-133`, `V228`); the `ui2_service` grant is in the migration itself and the
table has its row in `ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv` (rule of V363
for tables created after it).

```sql
CREATE TABLE policy_change_investigation_access_log (
    access_id            BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor                TEXT        NOT NULL CHECK (length(actor) BETWEEN 1 AND 512),   -- actor fingerprint, as everywhere
    occurred_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind                 TEXT        NOT NULL CHECK (kind IN ('RUN', 'EXPORT_CSV', 'ACTOR_CANDIDATES')),
    projection_mode      TEXT        NOT NULL CHECK (projection_mode IN ('MASKED', 'RAW')),
    range_start          TIMESTAMPTZ,                                                    -- NULL only for ACTOR_CANDIDATES
    range_end            TIMESTAMPTZ,
    zone_id              TEXT        CHECK (zone_id IS NULL OR zone_id ~ '^[A-Za-z][A-Za-z0-9_+/-]{0,63}$'),
    policy_ids           TEXT[]      CHECK (policy_ids IS NULL OR cardinality(policy_ids) <= 50),  -- opaque ids only
    policy_count         INTEGER     CHECK (policy_count IS NULL OR policy_count >= 0),
    actor_selection_count INTEGER    CHECK (actor_selection_count IS NULL OR actor_selection_count >= 0),
    actor_selection_hmac TEXT        CHECK (actor_selection_hmac IS NULL OR actor_selection_hmac ~ '^[0-9a-f]{64}$'),
    revision_id          BIGINT,                                                         -- ACTOR_CANDIDATES only
    filters              JSONB       NOT NULL DEFAULT '{}'::jsonb
                         CHECK (jsonb_typeof(filters) = 'object'
                                AND filters - ARRAY['vendor', 'changeType', 'grade', 'field', 'timeStatus', 'includeInitial'] = '{}'::jsonb),
    row_count            INTEGER     CHECK (row_count IS NULL OR row_count >= 0),
    CONSTRAINT pcial_range CHECK ((kind = 'ACTOR_CANDIDATES') = (range_start IS NULL AND range_end IS NULL)
                                  AND (range_start IS NULL OR range_start < range_end)),
    CONSTRAINT pcial_revision CHECK ((kind = 'ACTOR_CANDIDATES') = (revision_id IS NOT NULL))
);
-- append-only: BEFORE UPDATE OR DELETE trigger raising, as fn_zone_matrix_append_only
-- AFTER INSERT SECURITY DEFINER trigger -> audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, after_state)
--   action_id by kind: policy_change_investigation_read | _export | _actor_candidates; after_state = the row's sanitized columns
-- GRANT SELECT, INSERT TO ui2_app; module grant ('policy_change_investigation_access_log', 'service', 'SI') as V363
```

- `actor_selection_hmac` is the HMAC-SHA256, under the service's privacy HMAC key (`HmacKeyProvider`), of the
  sorted, exact selected actor values. It is never a name and never an unkeyed digest; an unkeyed digest over a
  small set of administrators can be brute-forced (`UI2_0_B1_02A` section 2).
- `filters` holds closed enum values only. No label, name, address or free text is stored.
- `policy_ids` are the opaque ids already passed unmasked by `PolicyPrivacy.OPAQUE`.
- The audit trigger is the named trigger `tr_audit_policy_change_investigation_access_log` (as
  `tr_audit_zone_matrix_access_log`), registered in `AuditCoverageCompletenessTest.AUDITED_BY_NAMED_TRIGGER`.
  `AuditPresentationAllowlist` classifies only `trg_audit_*` tables, so it needs **no** entry (section 17, item 2).

## 10. Slice 2 — schema sketches (PCI-3)

All slice 2 changes are additive migrations. Each number comes from `reserve-migration.sh` at implementation.
`fn_capture_policy_rule_history()` is replaced with `CREATE OR REPLACE`, keeping its `V261` `SECURITY DEFINER`
setup and `work_mem` bounds, and `PolicyRuleHistorySchemaTest` is extended. Each migration is dry-run in
`BEGIN/ROLLBACK` before deploy (engineer step).

### 10.1 Capture ledger

*Status (2026-12-16): slice 2 part 1 delivered as `V403__policy_capture_ledger.sql` (ledger, baseline `collected_at`, gap-only skip; while either document has the NAT part `UNKNOWN` the NAT rules are left out of the comparison and the row records `NAT_PART_NOT_COMPARED`; coverage adds per-policy `completeness`/`completenessReasons`, the ledger facts in `skipsAndAmbiguousKeys`, and the statements `NO_CHANGES_COMPLETE`/`RECORDED_CHANGES_COMPLETE`), automated tests only, not real-environment validated.*

One row per trigger invocation, so completeness can be stated:

```sql
CREATE TABLE policy_capture_ledger (
    capture_id            BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_id             TEXT        NOT NULL,                -- no FK: ledger outlives a snapshot row (V344 precedent)
    collected_at          TIMESTAMPTZ NOT NULL,                -- NEW.collected_at
    previous_baseline_at  TIMESTAMPTZ,                         -- collected_at of the baseline diffed against; NULL on first capture
    outcome               TEXT        NOT NULL CHECK (outcome IN ('DIFFED', 'FIRST_CAPTURE', 'SKIPPED_FAILURES')),
    failure_reasons       TEXT[]      CHECK (failure_reasons IS NULL OR cardinality(failure_reasons) <= 32),  -- closed reason codes only
    rows_written          INTEGER     NOT NULL CHECK (rows_written >= 0),
    ambiguous_keys_before INTEGER     NOT NULL DEFAULT 0 CHECK (ambiguous_keys_before >= 0),  -- keys with occurrences > 1
    ambiguous_keys_after  INTEGER     NOT NULL DEFAULT 0 CHECK (ambiguous_keys_after >= 0),
    ambiguous_uuid_keys   TEXT[]      CHECK (ambiguous_uuid_keys IS NULL OR cardinality(ambiguous_uuid_keys) <= 50)  -- 'uuid:' keys only; 'name:' keys counted, never stored
);
CREATE INDEX policy_capture_ledger_policy_time ON policy_capture_ledger (policy_id, collected_at DESC);
```

- `policy_rule_history_baseline` gains `collected_at TIMESTAMPTZ` (nullable; backfilled from `policy_snapshot` only
  where the two documents are equal, otherwise left `NULL` = UNKNOWN). This gives `previous_baseline_at` and
  section 6.3's exact lower bound.
- A `policy_snapshot` write that `save()` refuses never fires the trigger, and so is not a capture. It stays visible
  through `policy_revision` and the collection status, and the coverage panel reads both (section 11).
- **Completeness statement:** a policy's range is `COMPLETE` only when the ledger has an unbroken chain of `DIFFED`
  rows (`previous_baseline_at` equal to the prior row's `collected_at`) spanning the range, with zero ambiguous keys
  and no `SKIPPED_FAILURES`. Otherwise it is `INCOMPLETE` with the reason. Ranges before the ledger existed are
  `NOT_PROVEN`.
- **PCI-Q4 (answered yes, 2026-12-16):** the trigger skips only on real gaps (the `gap()` / `ruleComplete()` rule)
  instead of on any failure. Today a Check Point package whose NAT part is `UNKNOWN` updates its snapshot but never
  records access-rule history (Carbon 1.1.1); slice 2 changes that.

### 10.2 Removed-rule last modifier

`policy_rule_history` gains `before_changed_on TEXT` and `before_changed_by TEXT`. They are filled from
`before_rule.extras.last-modified/last-modifier` on `removed` **and** `modified` rows. On `modified` rows they make
the section 6.2(b) stale-stamp test exact, without a lookup.

- For a removed row the grade is `LAST_MODIFIER_BEFORE_REMOVAL`, shown as **"last modifier before removal"**. It
  names who last touched the rule before it disappeared, never who removed it. The removal time stays the observed
  window: `before_changed_on` is not the removal time.
- Columns are stored as the vendor gave them, with no normalization. Masked like `actor`.

*Status (2026-12-17): slice 2 part 2 delivered (V405: `before_changed_on` / `before_changed_by` on removed and modified rows; the 6.2(b) stale test uses the recorded before-stamp when it parses as an instant), automated tests only, not real-environment validated.*

### 10.3 Object definitions at change time (with privacy review)

```sql
CREATE TABLE policy_rule_history_object (
    revision_id  BIGINT  NOT NULL REFERENCES policy_rule_history(revision_id) ON DELETE CASCADE,
    side         TEXT    NOT NULL CHECK (side IN ('before', 'after')),
    object_id    TEXT    NOT NULL,                         -- opaque, as stored in the cell ref
    object_type  TEXT,                                     -- closed vendor type word or NULL
    definition   JSONB   NOT NULL CHECK (jsonb_typeof(definition) = 'object'
                         AND definition - ARRAY['values', 'members', 'protocol', 'ports', 'negated'] = '{}'::jsonb),
    resolution   TEXT    NOT NULL CHECK (resolution IN ('RESOLVED', 'UNRESOLVED', 'NOT_EXPANDED', 'CAP_REACHED')),
    PRIMARY KEY (revision_id, side, object_id)
);
```

- **What is stored:** only objects referenced by cells that **changed** in that revision. They come from the same
  `before_objects` / `after_objects` maps the trigger already reads. Group members are stored as one level of opaque
  ids (`NOT_EXPANDED` beyond). There is a per-revision cap of 200 objects (PCI-Q5), then `CAP_REACHED`. If the
  snapshot document does not carry an object's definition (Check Point inventory-only objects), the row is
  `UNRESOLVED`. There is no service-side lookup at capture time.
- **Privacy review:**
  - The data class is the same as `policy_snapshot.objects` and `cp_policy_object_inventory`: object values,
    addresses and ports. No new class is created and no raw vendor response is stored; parsed fields only
    (Raw-evidence law).
  - `object_type` and the `definition` keys are a closed set. Values are addresses, ranges, protocol and ports, and
    member ids, never comments or names.
  - The masked projection is section 8: IPv4 subnet-preserving; IPv6, FQDN and URL withheld; names via the typed
    namespace.
  - Retention follows `policy_rule_history` (no pruning; cascade with the snapshot), PCI-Q5; revisited after the
    growth measurement.
  - Storage growth is unknown. One PO-attended measurement of rows per day on the live estate (counts only) is
    taken before the cap is frozen.
- `DEFINITION_AT_CHANGE` replaces `DEFINITION_NOW` for revisions that have rows. Older revisions keep slice 1
  behaviour.

*Status (2026-12-17): slice 2 part 3 delivered (V409: `policy_rule_history_object` as sketched; `fn_policy_history_write_objects` writes the rows outside `fn_policy_history_fields`; the cap is the operator setting `policy_schedule_settings.history_object_cap`, default 200, 1 to 2000, read by the trigger at each capture; the rows of a policy's first capture get no object rows; `CAP_REACHED` markers are bounded at 2000 per revision), automated tests only, not real-environment validated.*

### 10.4 Layer id and context in capture

`policy_rule_history` gains context columns that are **always** filled, not only when changed: `layer_ref TEXT`
(the section's layer uid / Panorama rulebase ref), `container TEXT`, `section_name TEXT`, `parent_rule_id TEXT` and
`layer_name TEXT`.

- These are written **outside** `fn_policy_history_fields`. Adding them to the diffed rule JSON would create a
  spurious `modified` row for every rule on the first capture after deploy. A test pins that the first post-migration
  capture writes zero rows for an unchanged policy.
- Existing rows stay `NULL` (= "not recorded"). The layer filter then uses `layer_ref` when present and replay
  otherwise (7.1).

*Status (2026-12-17): slice 2 part 2 delivered (V405: the five columns on every history row, written outside `fn_policy_history_fields`; rows return `layerId` from `layer_ref` with `layerIdStatus` `RECORDED`, and the row context from the recorded columns with `contextSource` `RECORDED`; `layer_ref` is the stored document's section reference `sections[].id`, NULL when the document carries none; the request has no layer filter yet), automated tests only, not real-environment validated.*

## 11. Coverage panel

Per policy in scope:

| Item | Source | Rule |
|---|---|---|
| History start | Earliest history row (initial capture included) | Changes before it: `NOT_RECORDED` |
| Last snapshot | `policy_snapshot.collected_at`, rule-complete flag (`gap()`), failure reason codes | Age shown |
| History capture blocked | Snapshot `failures` non-empty (any reason; `V150:51`) | `HISTORY_NOT_CAPTURED` since the last history batch |
| Incomplete runs in range | `policy_revision` rows of the policy's container with `complete = false` or `change_state = 'UNKNOWN'`, and latest collection status gap codes | `COLLECTION_INCOMPLETE` with count; the container→policy link is the container ref, so the item reads "container had incomplete runs" |
| Skips and ambiguous keys | Slice 1: not retained → `NOT_PROVEN`; slice 2: ledger (10.1) | — |
| Rows hidden or flagged | Counts of initial captures hidden, name-fallback rows, shared-rule duplicates, indirect diffs, budget-limited rows | Each count names what it counts |
| Vendor limits | Fixed text per vendor: Check Point NAT has no time/actor; Palo Alto actor `UNKNOWN` until G2550; object-content changes not detected before slice 2 | — |
| Unsupported | ASA, FortiGate, local Palo Alto targets in scope | `UNSUPPORTED`, never "no changes" |

**"No changes" statement.** Slice 1 never states that a range had no changes. It prints "No recorded changes;
completeness NOT_PROVEN". Slice 2 may print "No changes (complete)" only under the 10.1 `COMPLETE` rule, and only
when the snapshot is rule-complete.

## 12. Related changes — hypothesis view (split and merge)

A separate panel. It never merges rows, changes counts or grades an actor.

- **Candidates:** within one policy, one batch (`collected_at` equal), and one replayed
  `container`/`section`/`parentRuleId` group.
- **Split:** one rule `R` (removed, or modified so that it narrowed) and added rules `A1..An`. For each of source,
  destination, service and application, `A.refs ⊆ R.before.refs` by exact id.
- **Merge:** rules `R1..Rn` (removed, or narrowed) and one rule `A` (added, or modified so that it widened). For
  each cell, `Ri.before.refs ⊆ A.after.refs`.
- **Compatibility, required for both:**
  - Equal: action, enabled, `fromZones`/`toZones` and `installOn`/`targetSelectors`, as exact id sets.
  - `negated = false` on every compared cell.
  - No `any` cell, no name-fallback rule and no Panorama synthesized literal. Any of these gives `NOT_EVALUABLE`.
- **Confidence:**
  - `HIGH`: the subset rule holds on every cell **and** the union reconstructs the other side exactly (split: the
    union of the `Ai` refs equals the `R` before-refs per cell; merge: the union of the `Ri` refs equals the `A`
    refs).
  - `MEDIUM`: the subset rule holds but the union drops or introduces refs. Shown per cell as `REFS_RETAINED`,
    `REFS_DROPPED`, `REFS_INTRODUCED`.
  - Otherwise nothing is shown.
  - Rule position is **not** used: a recorded number is stale after renumber-only suppression (`V150:83`).
- **False-positive handling:**
  - A cell match counts only if at least one matched id is discriminating, meaning it occurs in at most 3 candidate
    rules of the batch. Ids shared by many rules, such as common infrastructure groups, cannot carry a hypothesis
    alone.
  - When one rule fits several hypotheses, all of them are shown with "competing hypotheses: N"; none is picked.
  - Palo Alto object ids are name-derived, so a Palo Alto hypothesis carries "object identity is name-derived".
- **Budget:** at most 200 candidate rows per batch; beyond that, `NOT_EVALUATED`.
- **Label, always shown:** "Possible split/merge: a reference-level hypothesis. Not attribution. Not a traffic delta:
  rule order, overlapping rules and object contents are not evaluated."

*Status: slice 3 delivered: API; the screen renders it in lane G2563; automated tests only, not real-environment validated (section 17 item 12).*

## 13. Synthetic examples (acceptance cases)

| Case | Expected |
|---|---|
| `POLICY-A` rule split into two narrower rules, Check Point, same batch | Row 1 modified, rows 2–3 added; each graded on its own (`LAST_MODIFIER_ONLY`); hypothesis panel `HIGH` split |
| Removed rule, Check Point | Before-state; "after: rule absent"; `NOT_ATTRIBUTABLE`/`REMOVED_RULE_NO_VENDOR_STAMP` (slice 2: `LAST_MODIFIER_BEFORE_REMOVAL`); `TIME_UNCERTAIN` window |
| Three edits between snapshots | One modified row, net diff, "net of all edits since the previous baseline" |
| Service object `svc_syn_a` unresolved | Name at capture; protocol/port `UNKNOWN`; `UNRESOLVED_AT_CAPTURE` |
| Edited 23:50 (vendor stamp), collected 00:10, zone `Europe/Istanbul` | In the range of the first day; `observedAt` shown separately |
| Draft edited 23:40, published after a 00:05 batch of another rule | Stays at 23:40 with its grade (not stale) |
| Object rename only (`NET-SYN-10` → `NET-SYN-11`, same id) | `indirectDiff`, `STALE_VENDOR_STAMP`, `NOT_ATTRIBUTABLE`, placed in observed window |
| `POLICY-B` snapshot carries NAT `VENDOR_NAME_NOT_UNIQUE` | Coverage: `HISTORY_NOT_CAPTURED`; no "no changes" statement |
| Panorama rule modified, before G2550 | `UNKNOWN` with reason; observed window |
| `ADMIN-X` selected; two ambiguous rows in scope | Two attributed rows listed; "not attributable in the same scope: 2 (AUDIT_AMBIGUOUS 2)" |
| Range start `2026-03-29T02:30` in `Europe/Berlin` | `400 LOCAL_TIME_NOT_IN_ZONE` |

## 14. Slice plan, modules and focused tests

Live suites only: `ui2/service`, `ui2/integration-tests`, `ui2/frontend` (`tests/fixtures/uitest` is retired). DST
tests use a DST-observing zone (`Europe/Berlin`); `Europe/Istanbul` has no DST under current tzdata. Each lane runs
`hosta_test_run.py` with `--java scoped` (+ `--integration` for migrations, `--tsc --vitest` for UI).

| Slice | Content | Modules | Focused tests |
|---|---|---|---|
| **1a** RBAC + access table | 3 actions, routes, access table migration (reserved number), allowlist + audit coverage entries | `ui2/service` (`ActionRegistry`, `routes/PolicyRoutes`, `audit/AuditPresentationAllowlist`), migration in `ui2/service/src/main/resources/db/migration` | `ui2/integration-tests` `PolicyChangeInvestigationAccessLogSchemaTest` (append-only, one `audit_log` row per insert with the right action id, kind/filters checks reject free text); `AuditCoverageCompletenessTest` entry; `ui2/service` route/role matrix test (`security_admin` 200; `policy_engineer`, `compliance_admin`, `viewer`, `onboarding_admin` 403; `replay_viewer` 403 unless PCI-Q1) |
| **1b** read model + API | `PolicyChangeInvestigationService`, `PolicyChangeInvestigationPrivacy`, `PolicyChangeInvestigationController`; repository reads (time window, replay by rule key, previous batch time, coverage reads) | `ui2/service/.../service/policy`, `.../service/changes`; `ui2/persistence-policy` (`PolicyChangeRepository` or a new `PolicyChangeInvestigationRepository`) | `ui2/service`: `…TimeTest` (start/end boundaries; DST gap and overlap; after-midnight; vendor after collection; stale via same rule key; draft example not stale; date-only stamp; observed window with and without `L`), `…AttributionTest` (pending outcome separate; ambiguous never in picker; exact selection never merges; CP NAT `UNKNOWN`; CP removed `NOT_ATTRIBUTABLE`; PAN rows `UNKNOWN` without synthetic links), `…ReplayTest` (forward=backward; later-removed anchor; baseline anchor not snapshot; ref order; name drift not `INCONSISTENT`; fallback rename break; budget), `…CoverageTest` (NAT unknown part → `HISTORY_NOT_CAPTURED`; refused gapped write; never "no changes"), `…PrivacyTest` (unregistered key withheld; no pseudonym for enum text; one pseudonym per object id; IPv6/FQDN/URL withheld; comment withheld), CSV formula guard, access row written before first byte and failure refuses. `ui2/integration-tests`: repository test on PostgreSQL for the half-open SQL and replay read; Aiview sweep entry (`AiviewRawVersusMaskedSweepTest` or a new `AiviewPolicyChangeInvestigationSweepTest`) |
| **1c** screen | Investigation tab beside Policy Changes; scope picker, range + zone, actor picker, rows, coverage panel; standard view for actions (`standard=1`) | `ui2/frontend/src/product-modules/policy/` | vitest: zone/DST input errors shown, UNKNOWN never OK, "+N more", coverage line beside actor filter, tab hidden for non-`security_admin`; `--tsc` |
| **2** schema | 10.1–10.4 (one or more migrations, reserved numbers) + read model switches to ledger/exact bounds/`DEFINITION_AT_CHANGE` | migrations; `ui2/service`; `ui2/persistence-policy` | `ui2/integration-tests`: `PolicyRuleHistorySchemaTest` extended (ledger row per invocation incl. skip; ambiguous counts; `before_changed_*` on removed and modified; context columns always set; first post-migration capture writes zero rows), `PolicyRuleHistoryObjectSchemaTest` (changed cells only; cap; closed keys), privacy test on the masked projection of definitions |
| **3** hypothesis view | Section 12 | `ui2/service`, `ui2/frontend` | split/merge HIGH/MEDIUM; non-discriminating ids; competing hypotheses; `any`/negated/fallback `NOT_EVALUABLE`; budget |

**Slice 2 part 3 status (2026-12-17):** delivered (section 10.3: V409, the history object cap setting with screen and CLI, the read model and masking of definitions, the one rendering of them), automated tests only, not real-environment validated.

**Slice 3 status (2026-12-16):** slice 3 delivered: API; the screen renders it in lane G2563; automated tests only, not real-environment validated. Interpretation choices: section 17 item 12.

Later and out of this contract: a Reports template (needs a `report_run.template_id` migration widening `V353:21`
and an R1/R2 amendment); Check Point `show-changes` measurement; Palo Alto config-log rollout beyond the trial
source and its zone source.

**Follow-ups (not slices):**

- **F1:** official Check Point documentation research on `meta-info.last-modifier` and `last-modify-time`, before
  the `LAST_MODIFIER_ONLY` wording is frozen.
- **F2:** G2550 Palo Alto `rule_ref_hmac`/`admin_name` fix on main, plus its validation.
- **F3:** the trigger's advisory-failure behaviour (PCI-Q4).

**Validation gates.** Automated tests prove the logic on synthetic fixtures only. Real-environment evidence is a
separate gate: one PO-attended run on a known change day under `aiview` (PCI-Q1), reporting counts and grades only
(no names in the report, although the screen shows them). No status beyond `AUTOMATED_VALIDATED` without it.

## 15. Open PO questions (with recommendations)

| ID | Question | Recommendation | PO answer 2026-12-16 |
|---|---|---|---|
| **PCI-Q1** | AIView law vs PCI-1: may `replay_viewer` open the investigation (masked) so inspections and sign-off can run under aiview? | **Yes, run route only, masked**: no CSV and no candidates for aiview. Otherwise the AGENTS.md sign-off rule cannot be met for this feature. | "Evet, sadece maskeli" -- **yes**, as recommended |
| **PCI-Q2** | The existing Policy Changes list and CSV show raw last-modifier names to `policy_engineer`, `compliance_admin` and `viewer` (`policy_read`), and its candidates route is `policy_read`. Narrow these too? | Narrow `/api/v2/policy/changes/actor-candidates` to `security_admin` (same data as the new candidates action). Leave the list unchanged and record that it still shows last-modifier values to `policy_read` roles; decide that separately. | "İsim görmekte sorun yok ipler maskeli olarak aiview da açılabilir. Security admin herşeyi açık görür." -- **no narrowing** of any existing route; administrator names unmasked (aiview too), addresses masked for aiview, `security_admin` raw |
| **PCI-Q3** | Actor pseudonym namespace: `OBJ-*` (Policy Changes tab) or `USR-*` (change feed)? | Keep the Policy Changes namespace now so the two policy screens agree; align all screens in a separate item. | Settled by PCI-Q2: **no actor pseudonym** in this feature |
| **PCI-Q4** | Slice 2: should the history trigger skip only on real gaps (advisory failures and the NAT UNKNOWN part no longer block access-rule history)? | **Yes.** | "Evet, dondur ve geliştir" -- yes |
| **PCI-Q5** | Object definitions: cap per revision and retention | 200 objects per revision; same retention as history; revisit after the growth measurement. | accepted as recommended |
| **PCI-Q6** | Run budget: max span, policies, replay chains | 31 days, 20 policies, 2,000 chains; CSV uses the same caps. | accepted as recommended |
| **PCI-Q7** | Observed-window fallback horizon when no previous batch exists (slice 1) | 24 h, shown on the row. | accepted as recommended |
| **PCI-Q8** | Shared-rule duplicates (one edit, N policies): count per policy or once? | Count per policy, with a visible shared flag and a "count once" toggle. | accepted as recommended |

## 16. Project state

Queue items for this work, to be added with `tools/delivery/project_queue.py add` (category `policy`):

- `policy_change_investigation` (P1, target this contract)
- children: `__contract_freeze` ([PO] freeze + PCI-Q1..Q8), `__s1a_access`, `__s1b_read_model`, `__s1c_screen`,
  `__s2_schema`, `__s3_hypothesis`, `__f1_cp_vendor_docs`, `__real_env`

**Not added on 2026-12-16.** `project/backlog.json` is at 40,864 of its 40,960-byte GOV.ORCH.9 active-set budget
(`tools/tests/test_project_files_budget.py`). The parent item alone took it to 41,189 bytes, so the add was reverted
rather than break the governance gate. The items above are ready to add once the PO or orchestrator frees
active-set room (deferring or closing items) or raises the budget. Each new id also needs a
`project/java_product_plan.json` `backlog_classifications` entry (`java_feature`).

## 17. Freeze record: implementation corrections and slice 1 bounds (2026-12-16)

Found while implementing slice 1 (s1a + s1b) against the frozen text. None changes a PO decision; each either corrects a
statement the code disproves or fixes a bound the text left to implementation.

1. **`consoleSubmittable`.** Section 4.1 first listed the three actions as "console-submittable: false". In
   `ActionDescriptor` that flag is the gate's admissibility flag: `false` makes `GateChain` E3 refuse every call with
   `recovery_write_not_console_submittable` (`GateChain.java:211`). The actions register with `true`, like every gated
   read route. None of them is a job type.
2. **No allowlist change.** The audit trigger is the named trigger `tr_audit_policy_change_investigation_access_log`
   (as `tr_audit_zone_matrix_access_log`). `AuditPresentationAllowlist` and its live-schema test cover `trg_audit_*`
   tables only, so no `*Allowlist.java` file changes and the branch is not held for that reason.
3. **Migration.** `V395__policy_change_investigation_access_log.sql` (reserved 2026-12-16). Beyond the section 9 sketch it
   adds two stricter CHECKs: a candidate read and a CSV export are always `projection_mode = 'RAW'`.
4. **Object evidence in slice 1.** References carry `NAME_AT_CAPTURE` or `UNRESOLVED_AT_CAPTURE` only (the trigger's
   "Unresolved object" name, or a Panorama synthesized address literal). No definition is shown, so `DEFINITION_NOW` and
   `GONE_NOW` are not emitted before slice 2; section 7.2 allows definitions "only when" evidenced.
5. **Installation context.** `installation[]` (P1 monitoring state now) is not read by the slice 1 backend: every row
   carries `installationStatus: NOT_EVALUATED` and `installationAtChange: UNKNOWN`. Reading the P1 state belongs to the
   s1c lane or a follow-up; it is never shown as OK. `targets[].enrolled` is `UNKNOWN` in slice 1 for the same reason.
   **Delivered (s1d, 2026-12-17):** `PolicyChangeInvestigationInstallation` fills `installationStatus` (the weakest P1 word of the
   row's targets, `UNKNOWN` when none is readable), `installation[]` (`{deviceId, label, context, enrolled, state, atChange: UNKNOWN,
   basis, disclosure}`) and `targets[].enrolled` (`true`/`false`, `UNKNOWN` when the device catalog cannot be read); the run carries
   `installationAsOf`. One P1 read and one catalog read per run; an id that is not a `devices.device_id` is never shown as installed.
6. **Run bounds** (in addition to PCI-Q6): at most 5,000 listed rows (`rowsNotListed` counts the rest), 20,000 candidate
   rows read per run (`coverage.counts.candidatesNotRead` counts the rest), 200 actor-picker values (`more` counts the
   rest), 50 selected actor values. `policy` and `actor` are repeated query parameters read exactly as given (a comma
   inside a value never splits it).
7. **Replay details.** Forward and backward are compared on the cells and the rule context (name, section, container,
   parent rule); the position number is left out because renumber-only changes are not recorded (`V150`). A chain with
   a forward start but no backward anchor is `UNAVAILABLE` (the chain is broken), never "replayed".
8. **Shared rule.** "Same batch" is exact `collected_at` equality. Check Point policies of one management are written
   with their own collection times, so shared-layer duplicates of Check Point may not group in slice 1; Panorama rows of
   one device-group batch do. Recorded as a slice 1 limit; the "count once" total uses the same key.
9. **Refusal codes** of the run and CSV routes (`400`): `INVALID_INVESTIGATION_FILTERS`, `LOCAL_TIME_NOT_IN_ZONE`,
   `LOCAL_TIME_AMBIGUOUS`, `RANGE_EXCEEDS_BUDGET`, `POLICY_SCOPE_EXCEEDS_BUDGET`; `403 WITHHELD_IN_AIVIEW` for aiview on
   the CSV and the candidates; `503 ACCESS_AUDIT_UNAVAILABLE` when the access row cannot be written.
10. **CLI parity.** `policy-investigation`, `policy-investigation-csv` and `policy-investigation-actors` send exactly
    these routes (`PolicyOpsCli`, `PolicyOpsCliParityTest`).
11. **Observed outside this contract.** `PolicyChangesService.putAttribution` (existing Policy Changes tab) compares the
    snapshot vendor with `check_point`, while stored snapshot metadata carries `CP`/`PAN`; its
    `REMOVED_RULE_NO_VENDOR_STAMP` branch therefore never fires today. The investigation maps `CP`/`PAN` itself and is
    not affected. Left unchanged here (existing routes are out of scope); listed as a follow-up.
    **Fixed 2026-12-17** (`policy_change_investigation__f4_vendor_token_attribution`): `putAttribution` now compares the stored
    tokens `CP`, `ASA`, `FGT` (the long vendor words are never written to snapshot metadata).
12. **Slice 3 interpretation (2026-12-16).** Where section 12 is silent: a split needs at least two pieces (the added rules plus a
    narrowed rule's remaining part) and a merge at least two contributors (the removed or narrowed rules plus a widened rule's
    former part), so a 1:1 replacement is never a hypothesis. The union test of a modified rule includes its other side
    (`R.after` for a narrowed split source, `A.before` for a widened merge target). The subset rule must hold on every cell and a
    part or contributor joins a hypothesis only if at least one matched id is discriminating (at most 3 rules of the policy's
    batch carry it, on either side, in that cell). `REFS_RETAINED` is reserved in the vocabulary: a split's inexact cell reads
    `REFS_DROPPED`, a merge's `REFS_INTRODUCED`. A `NOT_EVALUABLE` item is listed for a connected set of rules in which at least one
    rule is blocked and the rules share a discriminating non-`any` id across a possible split or merge. The `hypotheses.counts`
    object carries one additive number beside the shared shape, `rowsNotEvaluated` (rows of batches over the 200-row budget).

## 18. Slice 1 payload of `GET /api/v2/policy/change-investigation` (for the s1c screen)

Request: `start`, `end` (local `YYYY-MM-DDTHH:MM[:SS]` or with an explicit offset), `zone` (IANA region id or `UTC`),
`policy` (repeated, 1..20 opaque ids), `actor` (repeated, 0..50 exact values), optional `vendor`
(`check_point`/`palo_alto`), `changeType`, `grade`, `field`, `timeStatus` (closed words), `includeInitial` (default
`false`). The CSV twin takes the same parameters.

Response (raw for `security_admin`; the same keys through `PolicyChangeInvestigationPrivacy` for `aiview`, header
`X-Nexus-Masked: true`):

| Key | Content |
|---|---|
| `contract`, `projection` | contract id; `RAW` or `MASKED` |
| `range` | `start`, `end` (UTC instants), `startLocal`, `endLocal` (offset date-times in `zone`), `zone`, `halfOpen: true` |
| `selection` | `policies[]`, `actors[]` (exact values as selected), `filters{}` (closed words) |
| `summary` | `rows`, `rowsCountOnce` (PCI-Q8 toggle), `byChangeType{}`, `byGrade{}`, `byTimeStatus{}` -- each count names what it counts |
| `rows[]` | one per rule revision: `revisionId`, `policyId`, `policyName`, `sourceId`, `sourceName`, `containerId`, `containerName`, `vendor`, `targets[{deviceId,label,enrolled}]`, `ruleKey`, `identityFallback`, `ruleId`, `ruleName`, `position`, `positionBasis`, `moved`, `sectionName`, `container`, `layerName`, `layerId` (null), `layerIdStatus`, `changeType`, `initialCapture`, `indirectDiff`, `netOfEdits`, `beforeState`, `afterState`, `changedAt`, `changedAtLocal`, `vendorDate`, `timeBasis`, `timeStatus`, `eventWindow{after,afterLocal,notAfter,notAfterLocal}`, `observedAt`, `observedAtLocal`, `lowerBoundBasis`, `fallbackHorizonHours`, `observedAfterRangeEnd`, `actor`, `grade`, `actorReason`, `ambiguousCount`, `changedFields[]`, `contextStatus`, `cells[{cell,before,after,fieldStatus,contextStatus,beforeAlt,afterAlt}]`, `comment`, `configurationStatus`, `installationStatus`, `installationAtChange`, `enforcementStatus`, `sharedRule{shared,policies}` |
| `rowsNotListed` | rows beyond the 5,000 listed ("+N more") |
| `actorPicker` | `values[]` (attributed actors in scope; never ambiguous candidates), `more` |
| `coverageLine` | only with an actor filter: `selectedActors`, `notAttributedInScope`, `byGrade{}`, `unknownByReason{}` (section 5.2) |
| `coverage` | `completeness: NOT_PROVEN`, `statement` (never "no changes"), `policies[]` (per policy: `status` `READ`/`UNSUPPORTED`, `historyStart`, `beforeHistoryStart`, `lastSnapshotAt`, `snapshotRuleComplete`, `failureReasons[]`, `historyCapture`, `historyNotCapturedSince`, `incompleteRunsInRange`, `collection`, `skipsAndAmbiguousKeys: NOT_PROVEN`, `vendorLimits[]`), `counts{}` (initial captures hidden, candidates not read, name-fallback rows, indirect diffs, budget-limited rows, shared-rule duplicates), `budget{}` |

Cell values: `source`, `destination`, `service`, `application`, `time`, `schedule`, `installOn` are
`{negated, refs[{id,name,resolution}]}` or a list of references; `action` a closed word; `enabled` a boolean;
`fromZones`/`toZones` zone names; `targetSelectors` firewall serials (aiview: serial tokens); `translated*` reference
lists. Masked: ids that are UUIDs pass, address literals are subnet-masked, other ids and every name are pseudonyms,
`comment` reads "Withheld in AIView", administrator values pass (PCI-Q2).

Candidates route: `{revision, candidates[]}`, `security_admin` only.
