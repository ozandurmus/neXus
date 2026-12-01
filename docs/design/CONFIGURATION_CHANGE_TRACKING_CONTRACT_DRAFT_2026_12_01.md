# Configuration change tracking: count-only section deltas between stored configuration runs

Status: DRAFT -- DO NOT FREEZE. 2026-12-01. Guides the build lane only; it authorises nothing (no route, no action
name, no migration, no screen) until the Product Owner or a council freezes it. Every UNKNOWN below stays UNKNOWN
until the named counts-only measurement settles it.

Scope: PO priority 4 (firewall change tracking), PO decision 2026-12-01 08:25, Group B item 5 = A ("a design lane
first, count-only section deltas, no raw text, no migration before ratification"). Backlog:
`change_tracking__config_section_delta_design` (this document) and its build child
`change_tracking__config_section_delta_build` (planned; briefed only after a freeze). This document adds no device
command, no gate row, no frequency and no command context. Names in examples are synthetic (`FW-TANGO-04`,
`CLS-ROMEO-01`, `vsys-alpha`).

Paths are under `ui2/` unless they start with `docs/`. Line numbers are as of main `a96a1bf4`.

## 1. Purpose and non-goals

The operator question is "what changed on this device between two collections?". Today the Overview counts devices
whose newest configuration run differs from the one before, and the device configuration screen's "Changes" tab lists
the sections whose entry count moved in the newest run. Nobody has written down which sections each vendor counts,
what an equal count does and does not prove, or what a failed collection between two runs means. This contract
defines the smallest read-only feature that answers part of the question from data already stored, gives every row a
closed, honest result word, and names what it cannot answer.

Purpose:

- P-1. For one device, one read kind and one context, show the newest two stored runs side by side, section by
  section: entry count before, entry count after, signed difference, and one closed result word (section 3).
- P-2. Say per vendor which part of the configuration the counts cover at all, and print the uncovered part as
  "not counted", never as "unchanged".
- P-3. Give the Overview's configuration-change count a drill-down target that says what it counted.

Non-goals (each is a hard boundary for the build lane):

- N-1. No raw configuration text, no sanitized text, no line, value, address, name or comment leaves the server in
  this feature. The read touches `device_configuration_index` counts and `device_configuration_run` metadata only;
  it never reads `sanitized_text`, the artefact store or a backup artefact.
- N-2. No object-level or rule-level diff ("which address object was edited"). Rule revisions already have their own
  surface (2.6); object-level diffs are future work (2.7, 6 Q4).
- N-3. No device command, no new gate row, no change of collection frequency or of any collector.
- N-4. No migration and no new table in the first build. Section 6 Q3 asks whether a later additive column is wanted.
- N-5. No alternative Estate view screen in the first build; the standard device configuration tab is the only new
  presentation (section 4). An Estate lens is a later, separate brief.
- N-6. No new interpretation of causality, no "who changed it" (the change feed owns actors, 2.5), and no change to the
  existing V22 deviation summary, the Backups "Active major deviations" read, or the Overview tile's own number unless
  the PO answers section 6 Q2 that way.

## 2. Evidence inventory

### 2.1 Stored shapes

- E-1. `device_configuration_run` (`service/src/main/resources/db/migration/V16__device_configuration.sql:48-71`):
  one row per (device, job, read kind); columns `run_id`, `device_id`, `job_id`, `collected_at`, `vendor`,
  `read_kind`, `is_primary`, `canonical_hash`, `raw_hash`, `raw_bytes`, `artefact_ref`, `withheld_line_count`,
  `sanitized_text`, `change_state` (`changed` / `unchanged` / `first_run`), `created_at`. Index
  `(device_id, read_kind, collected_at)` (V16:73-74); partial indexes on primary runs (`V52__cluster_member_diff.sql:19`,
  `V176__configuration_deviation_modified_kind.sql:17-18`). The vendor CHECK was widened to the V64 vocabulary
  (`V86__configuration_vendor_check.sql:7-8`). **No column records a run's status, a parser version or an index
  schema version.**
- E-2. `read_kind` CHECK is still V16's `('show_configuration', 'active', 'effective_running', 'merged')`
  (V16:56); no later migration widens it (searched every `V*.sql`). The Java vocabulary is
  `persistence/.../device/configuration/ConfigurationReadKind.java:10-19`.
- E-3. `device_configuration_index` (V16:84-91): `index_id`, `run_id`, `context` TEXT NOT NULL, `section` TEXT NOT
  NULL, `source` TEXT NULL with CHECK `IN ('tpl', 'dg', 'shared', 'local')`, `entry_count` INTEGER NOT NULL. Java
  record `ConfigurationIndexEntry(context, section, Optional<String> source, int entryCount)`
  (`persistence/.../device/configuration/ConfigurationIndexEntry.java`). `context` is registered as tier 2 "device
  virtual-context name" (`V153__audit_classification_of_later_columns.sql:67`).
- E-4. The V22 deviation summary (`V22__configuration_deviation_summary.sql:20-46`): `configuration_run_deviation_summary`
  (one row per **changed** run, status `COMPUTED` / `NOT_COMPUTABLE`) and `configuration_run_deviation_entry`
  (`context`, `section`, `source`, `kind`, `old_count`, `new_count`); `kind` widened to
  `ADDED` / `REMOVED` / `RECOUNTED` / `MODIFIED` by V176 (`V176...sql:9-13`). This is already a stored, count-only
  comparison of each changed run with its predecessor (2.3).

### 2.2 How runs are written and read

- W-1. Only a completed collection writes runs: `ConfigurationJobExecutor` returns `Failed` and writes no run when the
  result is not `ConfigurationResult.Completed` (`worker/.../configuration/ConfigurationJobExecutor.java:150-155`).
  A failed or refused collection leaves no `device_configuration_run` row; its only trace is the job row and its
  attempt (`jobs`, job type `configuration_collect`).
- W-2. Per run kind the executor looks up the newest earlier run of the same (device, read kind)
  (`ConfigurationJobExecutor.java:185-189`, `findLatestRun`), sets `change_state` by `canonical_hash` equality, and
  for `changed` only computes the V22 summary (`:195-203`).
- W-3. Each run is written in its own transaction (`JooqDeviceConfigurationRepository.recordRun`,
  `persistence/.../JooqDeviceConfigurationRepository.java:34-87`): artefact row, run row, index rows (`:59-64`),
  override rows, summary rows (`:73-85`). A Palo Alto job writes three runs in a loop
  (`ConfigurationJobExecutor.java:183-226`); when the second or third write fails, the job ends `FAILED`
  (`:215-219`) while the earlier runs of that job stay stored. **Such a run is partial evidence**: stored, but from a
  job that did not complete.
- W-4. Only the newest run of each (device, read kind) keeps `sanitized_text` (`JooqDeviceConfigurationRepository.java:52-57`,
  `V50__drop_redundant_sanitized_text.sql`). Index rows are kept for every run. This feature never needs the text.
- W-5. Readers: `findLatestRun` (`:91-98`), `findLatestRuns` (fleet list, primary only, `:101-141`), `findRunView`
  (newest primary plus newest supplementary per kind, `:144-160`), `findPrimaryRunHeadsSince` (Backups deviation read,
  `:163-206`). **No reader returns the second-newest run of a read kind today**; the build lane needs one new
  repository read (section 7 step 2), not a new table.
- W-6. Retention. No code path deletes a `device_configuration_run` or `device_configuration_index` row except
  device removal (`persistence/.../device/JooqDeviceRepository.java:258-269`). The 30-day configuration retention
  (`V164__configuration_archive_retention.sql`, `worker/.../backup/retention/RetentionPruningService.java:18-26`)
  prunes the encrypted configuration **archive** (`backup_artefact` class `configuration`, ledgered as removed) and
  keeps each device's newest one; it does not touch run or index rows. Consequence: index history is kept
  indefinitely today; the delta read never depends on the artefact store, so archive pruning cannot make a delta
  NOT_COMPARABLE.

### 2.3 What the existing V22 summary already gives, and its limits

- D-1. `IndexDeviationComputer.compute` (`worker/.../configuration/IndexDeviationComputer.java`) aggregates by
  `(context, section, source)` and emits `ADDED` (key only in the new run), `REMOVED` (only in the old run),
  `RECOUNTED` (both, count differs). For Check Point only, when both sanitized texts exist, it also emits
  `MODIFIED` for a section whose count is equal but whose sanitized `set` lines differ (interface `comments` lines
  excluded); only section names and counts are stored (V176 header; `BACKUP_MAJOR_DEVIATIONS_2026_10_23.md`, DRAFT).
- D-2. Limits: the summary exists only for `changed` runs; equal sections are not listed; `ADDED` / `REMOVED` treat
  an absent row as count 0, although the index never writes a zero row (every vendor builder only emits keys it
  counted at least once, 2.4), so "absent" cannot be told apart from "not parsed"; it carries no statement of vendor
  coverage; it says nothing about failed collections in between.
- D-3. It is shown today: `GET /devices/{id}/configuration` returns `change_deviation_summary` of the newest primary
  run (`service/.../api/ConfigurationController.java:90-153`, `:136-139`), and the device configuration screen's
  "Changes" tab renders it (`frontend/src/screens/ConfigurationPanels.tsx:371-372`, `DeviationPanel` `:430-480`).

### 2.4 Read kinds and section coverage per vendor

What the index counts is decided by each vendor's builder. "Entry" means a different thing per vendor; the screen
must say which (section 4, S-4).

| Vendor (`vendor`) | Read kind(s) written | Primary | `context` values | `section` = | `entry_count` counts | `source` | Firewall policy / objects counted? |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Check Point (`check_point`) | `show_configuration` only (`worker/.../ConfigurationCapabilityExecutor.java:194`) | yes | `physical` only (`cp/CheckPointGaiaConfigProcessor.java:35`, `:46-52`); no per-VS context: the Gaia read is host-level, measured identical inside `vsenv` (V16 gate seed note) | first token after `set`, or one of eight measured two-token names (`cp/CheckPointGaiaConfigParser.java:98-113`) | `set` lines per section (`CheckPointGaiaConfigParser.java:206-209`) | always NULL | **No.** Gaia OS configuration only (interfaces, routes, users, services); the security policy lives on the management server and is covered by rule revisions (2.6) |
| Palo Alto (`palo_alto`) | `active`, `effective_running`, `merged` per job (`ConfigurationCapabilityExecutor.java:396-405`) | `effective_running` | each `vsys/entry/@name` (opaque vsys name, masked in AIView), or the top-level `shared`, `deviceconfig`, `network`, `mgt-config` (`pan/PaloAltoConfigStreamProcessor.java:51`, `:98-118`) | immediate child element name of the context (`address`, `address-group`, `zone`, ...) | `entry` elements that are **direct** children of the category element (`PaloAltoConfigStreamProcessor.java:114-118`) | `tpl` / `dg` / `shared` / `local` (missing `src` = `shared`) | Objects: yes for categories whose `entry` children are direct (e.g. address, address-group). Rulebase: **UNKNOWN** (see U-2). `active` / `merged` runs store **no index rows** (`ConfigurationCapabilityExecutor.java:464-477`, `List.of()`) |
| FortiGate (`fortinet`) | `show_configuration` (`ConfigurationCapabilityExecutor.java:268`) | yes | `global` or the VDOM name from `config vdom / edit <name>` (`fortinet/FortiGateConfigProcessor.java:133-170`) | outermost `config` block name, e.g. `system interface` (`:194-209`) | `set` / `unset` lines in that block (`:172-181`), **after** the allowlist filter | always NULL | **No.** The allowlist keeps system, DNS, NTP, management, authentication, HA, logging, interfaces/zones and four routing blocks only (`platform-core/.../configuration/FortiGateConfigurationAllowlist.java:18-29`); `firewall policy` / `firewall address` never reach the index |
| Cisco ASA (`cisco_asa`) | `show_configuration` (`ConfigurationCapabilityExecutor.java:304`) | yes | `single` only (single-context ASA; `asa/AsaConfigProcessor.java:15`, `:102`) | a fixed family name (`System`, `DNS`, `NTP`, `Management access`, `SNMP`, `Logging`, `Failover`, `Interfaces`, `Routing`) from a prefix map (`:19-34`) | top-level commands without children plus child lines, per family (`:59-99`) | always NULL | **No.** `access-list`, `object`, `object-group`, `nat` are not in the family map and are dropped |
| Blue Coat ProxySG (`bluecoat`) | `show_configuration` (`ConfigurationCapabilityExecutor.java:140`) | yes | `single` (`bluecoat/ProxySgConfigProcessor.java:105`) | builder-defined | builder-defined | NULL | Out of scope of PO priority 4; listed for completeness, rows shown with the same words |

UNKNOWNs in the table, each with the counts-only measurement that settles it (an aiview read or a `kubectl -n ui2`
SQL count run by an authorised lane; returns numbers only, never a section's content, never a context name):

- U-1. Which section names actually occur per vendor in stored data. Measure:
  `select r.vendor, count(distinct i.section) from device_configuration_index i join device_configuration_run r using (run_id) where r.is_primary group by r.vendor`
  and, per vendor, the number of runs containing each section name from the build's fixed vendor list (section
  names are vendor keywords, not identities; the masked projection still prints counts only).
- U-2. Palo Alto rulebase coverage. The class comment says a category's deeper structure "is flattened into that one
  category's count" (`PaloAltoConfigStreamProcessor.java:42-45`), but the code counts only `entry` elements that are
  direct children of the category (`:114`); `rulebase`'s direct children are `security`, `nat`, ... not `entry`, so
  by reading the code `rulebase` produces no row. **Contradiction between comment and code, reported here, not
  resolved.** Measure: number of stored `effective_running` runs with at least one row whose section is `rulebase`,
  versus all stored `effective_running` runs.
- U-3. Whether Palo Alto `effective_running` hashes differ between reads of an unchanged device (its canonical hash
  is the plaintext hash, `ConfigurationRun.java` javadoc). Measure: count of `effective_running` runs with
  `change_state = 'changed'` whose V22 summary is `COMPUTED` with zero entries, versus all changed runs, last 7 days.
  A high share means the run-level "changed" is mostly hash noise and the Overview number overstates changes.
- U-4. Whether Check Point VSX virtual-system device rows ever get their own configuration runs. Measure: count of
  devices with a virtual-system reference that have at least one `device_configuration_run` row.
- U-5. Whether any stored run came from a partial job (W-3). Measure: count of runs whose `job_id` names a job not in
  the completed state.
- U-6. FortiGate full-section merge (`FortiGateConfigProcessor.replaceFullSection`, `:47-80`) inserts a marker line
  but does not count it; whether a merge failure between two runs shifts counts of `system global` /
  `system interface` / `system ha` is UNKNOWN. Measure: count of FortiGate run pairs where only those three sections
  differ, versus all FortiGate changed pairs.

### 2.5 The change feed

`service/.../changes/ChangeFeedService.java` (javadoc `:6-30`) merges seven sources: `policy_rule_history`,
`pan_config` (Palo Alto config log, `PanConfigEvents`), `device_policy_install`, `policy_change_evidence` (V163,
readers off by default), `jobs`, `cp_cpwd_elg` (`CpwdEvents`, process restart/termination lines, not configuration),
and `device_crash_alert`. It **does not read** `device_configuration_run` or the deviation summary. `PanConfigEvents`
(`PanConfigEvents.java:5-17`) gives the device's own config-log lines (admin, cmd, result, path and before/after
previews up to 600 characters): this is "who did what" from the device's log, a different evidence grade from a
count delta of our own reads, and it carries text. This contract does not join the two (N-6); section 6 Q5 asks
whether a feed line "configuration section counts changed" is wanted later.

### 2.6 Rule revisions (policy history)

`policy_rule_history` (`V120__policy_rule_history.sql:2-14`): per stored policy snapshot, rule-level `added` /
`removed` / `modified` revisions with field diffs, `changed_on` / `changed_by` where the vendor provides them, Check
Point and Palo Alto, served through `PolicyChangesService`. This already answers "which rule changed" for the
management-plane policy and is the right surface for it; this contract neither duplicates nor links into it beyond a
"Rule changes" link on the device tab (S-6).

### 2.7 Future sources for object-level diffs

- Check Point object dictionary: `cp_policy_object_inventory` with immutable chunk generations in
  `cp_policy_json_chunk` (`V124__cp_policy_object_inventory.sql`, `V126__cp_policy_domain_chunks.sql`,
  garbage-collected by `PolicyChunkGarbageCollector`). Shipped; a per-generation object diff is possible later, per
  management domain, not per gateway.
- Palo Alto policy object inventory: described only from `docs/design/PAN_POLICY_OBJECT_INVENTORY_CONTRACT_2026_11_30.md`
  (FROZEN 2026-11-30): manifest `pan_policy_object_inventory` per Panorama scope with `content_hash`,
  `object_count`, `collected_at`, `attempt_status`, and immutable generations in `pan_policy_json_chunk` (its
  section 3.1, 3.4). **Pending ship**: no migration on main creates these tables (searched); the storage child is
  `policy_collection_gaps__pan_inventory_storage`. Once shipped, two generations of one scope give an object-level
  diff by `(type, name)` per Panorama scope; that is a separate contract (section 6 Q4).

### 2.8 The Overview configuration-change count

`service/.../overview/OverviewService.java:338-365`: for every active device, the newest primary run; the tile
`config_changed` = number of those whose `change_state = 'changed'`, "of" = devices with any primary run; the
exception list `config_changes` holds up to five such devices with the newest run's index row count
(`sections_latest`). So the number means "devices whose newest primary read's canonical hash differs from the read
before it", whenever those reads were; it is not a time window, it carries no section, and for Palo Alto it inherits
U-3. The tile links to the inventory list filtered by `change_state=changed`
(`frontend/src/screens/OverviewScreen.tsx:681`).

### 2.9 HA, clusters and members

`service/.../device/inventory/ClusterMemberDiffService.java:12-40` already compares members side by side
(`configuration_sections`, `configuration_hash`) and says member differences are expected. That is member vs member;
this contract is run vs run of one member. The two never mix (3.6).

## 3. The delta read

### 3.1 Run selection

- R-1. Input: one `device_id` and one `read_kind`; default read kind = the device's primary read kind (the `read_kind`
  of its newest `is_primary` run).
- R-2. `after` = the newest stored run of (device, read kind) by `collected_at`, ties broken by `run_id` (opaque,
  ordering only). `before` = the newest stored run of the same (device, read kind) strictly older than `after` under
  the same order. Both must have the same `vendor`; otherwise the whole result is `NOT_COMPARABLE`
  (reason `VENDOR_DIFFERS`).
- R-3. "Successful" = a stored run (W-1) whose job reached the completed state. A run whose job did not complete
  (W-3) is **partial**: it is never skipped silently; if `after` or `before` is partial the whole result is
  `UNKNOWN` (reason `PARTIAL_RUN`) and both run headers are still shown.
- R-4. Fewer than two stored runs: the whole result is `UNKNOWN` (reason `NO_EARLIER_RUN`); the one run's sections
  are listed with "after" counts only.
- R-5. A read kind that stores no index rows (Palo Alto `active` and `merged`, 2.4) is answered with
  `NOT_COMPARABLE` (reason `READ_KIND_HAS_NO_INDEX`), never with an empty table that could read as "nothing changed".
- R-6. Comparing two arbitrary older runs (a run picker) is out of the first build (section 6 Q1).

### 3.2 Comparison key and identity

- K-1. Row key = `(context, section, source)`, compared as exact stored strings; `source` NULL on both sides is equal
  (representation-only: both sides are read by the same repository code from the same column). No case folding,
  trimming, numeric reading, prefix matching or renaming (AGENTS.md identity law). `context` is an opaque vendor
  identifier (vsys name, VDOM name); it is never matched by similarity, and a renamed vsys/VDOM is two different
  contexts.
- K-2. `device_id`, `run_id`, `job_id` are opaque; they are never parsed, and only `device_id` is used as a lookup key.
- K-3. Sums: if a run holds more than one row with the same key (not expected; the builders aggregate), counts are
  summed exactly as `IndexDeviationComputer.aggregate` does, so this read and the stored V22 summary agree.

### 3.3 Per-row result words (closed vocabulary)

For each key present on either side:

| Word | When | Shown as |
| --- | --- | --- |
| `COUNT_CHANGED` | key on both sides, context comparable, both counts known, counts differ | before, after, signed difference (`+3`, `-1`) |
| `COUNT_UNCHANGED_CONTENT_NOT_COMPARED` | key on both sides, context comparable, counts equal | before, after, `0`, and the words "count unchanged -- content not compared" |
| `NOT_COMPARABLE` | key on one side only (reason `SECTION_ONLY_ONE_SIDE`); or its context exists on one side only (reason `CONTEXT_ONLY_ONE_SIDE`); or the whole pair is not comparable (3.1 R-2, R-5) | the known side's count, `--` on the other, no difference |
| `UNKNOWN` | the whole pair is UNKNOWN (3.1 R-3, R-4) | counts where stored, no difference, the reason |

Soundness rules:

- S-1. Equal counts never prove "no change": a rule replaced by another, an address edited, an interface renamed keep
  the count. The product never prints "no change", "unchanged" or "same" for a row or a device without the qualifier
  "content not compared". A device whose rows are all `COUNT_UNCHANGED_CONTENT_NOT_COMPARED` is summarised as
  "section counts unchanged; content not compared", never as "no change".
- S-2. A key present on one side only is `NOT_COMPARABLE`, not "added" / "removed": the index writes no zero rows,
  so absence is not count 0 (2.3 D-2). This is deliberately weaker than V22's `ADDED` / `REMOVED`; section 6 Q6 asks
  the PO whether to adopt V22's reading instead.
- S-3. Parser or index-shape changes between the two runs cannot be detected from stored data (E-1: no version
  column). Every result therefore carries `index_version: NOT_RECORDED`; a count difference that coincides with a
  product update is indistinguishable from a device change. The screen says so once per result (section 4, S-5).
  Section 6 Q3 asks whether to add a version column later.
- S-4. The run-level `change_state` of `after` (hash equality with `before`) is shown verbatim as run metadata, with
  its meaning: `unchanged` = the canonical text hashes are equal (for Palo Alto, subject to U-3); it is not derived
  from, and never overrides, the row words.
- S-5. The stored V22 `MODIFIED` entry (Check Point only) is **not** mixed into the row words in the first build; it
  stays on the existing "Changes" view. Section 6 Q7 asks whether a fifth word should carry it.
- S-6. Vendor coverage: every result names the coverage of its vendor from the 2.4 table as a fixed sentence
  ("Counts cover Gaia OS configuration sections; the security policy is not counted here"), and any coverage cell
  still UNKNOWN in 2.4 is printed as UNKNOWN, never as covered.

### 3.4 Collections between and after the two runs

- C-1. The delta compares two stored runs; anything that happened between them and was then undone is invisible.
  The screen says "compares two snapshots; changes made and reverted between them are not seen".
- C-2. Failed, refused or cancelled `configuration_collect` jobs for the device whose time falls between
  `before.collected_at` and `after.collected_at` are counted and shown as "N collections between these runs did not
  complete" (count only, no failure text). They do not change any row word: a collection failure is not a known-bad
  state and not a change.
- C-3. If the device's newest `configuration_collect` job is newer than `after` and did not complete, the header says
  "newest collection attempt did not complete (age)"; the delta still describes the last two stored runs, and every
  age printed is the age of that evidence (`after.collected_at`), never the attempt time.
- C-4. No stored run is ever treated as stale-equals-wrong; age is shown, not judged.

### 3.5 Contexts (VSX, VDOM, vsys, Panorama)

- X-1. Check Point: one `physical` context per device (2.4); a VSX virtual system has no separate Gaia configuration
  context; whether VS device rows have runs at all is U-4. The delta for a VS device row, if any run exists, is
  computed for that row alone.
- X-2. Palo Alto: contexts are vsys names and the four top-level contexts; `source` (template / device group /
  shared / local) is part of the key, so an entry moving from `tpl` to `local` shows as two `NOT_COMPARABLE` rows (one
  per side), never as an unchanged row. Panorama template / device-group names are not in the index (only the
  `source` class is), so the read has no Panorama-template context of its own.
- X-3. FortiGate: `global` plus one context per VDOM. ASA: `single` only; multi-context ASA is not collected.

### 3.6 HA pairs and clusters

- H-1. The delta is per device (per member). It never compares a member's run with its peer's run.
- H-2. Two members both showing `COUNT_CHANGED` for the same section is two facts, not a cluster-level conclusion;
  one member showing `COUNT_CHANGED` and the peer not is not drift: member differences are `MEMBER_SPECIFIC` unless
  expected-state evidence proves otherwise (AGENTS.md Check Point rule). The cluster comparison stays on
  `ClusterMemberDiffService`.
- H-3. A cluster label on the screen is presentation only, never a join key.

### 3.7 Output shape (read model, not a stored table)

```
device_id, vendor, read_kind,
before: {run_id, collected_at, change_state, partial: bool} | null,
after:  {run_id, collected_at, change_state, partial: bool},
result: COUNT_CHANGED | COUNT_UNCHANGED_CONTENT_NOT_COMPARED | NOT_COMPARABLE | UNKNOWN   (whole-pair word),
result_reason: null | NO_EARLIER_RUN | PARTIAL_RUN | VENDOR_DIFFERS | READ_KIND_HAS_NO_INDEX,
index_version: NOT_RECORDED,
coverage: {sentence_key, unknown_cells: [...]},
collections_between: {not_completed: int},
newest_attempt_not_completed_at: timestamp | null,
rows: [{context, section, source, before_count|null, after_count|null, difference|null, word, reason|null}],
counts: {count_changed, count_unchanged_content_not_compared, not_comparable, unknown}
```

The whole-pair `result` is `UNKNOWN` or `NOT_COMPARABLE` when 3.1 says so; otherwise `COUNT_CHANGED` if any row is
`COUNT_CHANGED`, else `NOT_COMPARABLE` if any row is, else `COUNT_UNCHANGED_CONTENT_NOT_COMPARED`. Rows are ordered by
word (`COUNT_CHANGED` first), then context, section, source (code-point order). A row list is capped at 200 with
"+N more" and the `counts` object always counts all rows.

## 4. Surfaces

- S-1. Route: `GET /devices/{deviceId}/configuration/delta?read_kind=<kind>` (read kind optional). Read-only, no
  body, `Cache-Control: no-store` like the existing configuration read.
- S-2. Rights: map the route to the **existing** `ActionRegistry.DEVICE_READ`, the same action that guards
  `GET /devices/*/configuration` (`service/.../security/SecurityWebMvcConfig.java:340`). Section names and counts are
  already served under `DEVICE_READ` by that route (index), so no new right is needed. The route-to-action map entry
  in `SecurityWebMvcConfig` is a security-configuration edit and must go through its owner's review in the build
  lane. **A new action name is not proposed**; if the PO prefers one (section 6 Q8), it needs the gate/registry
  owner (`ActionRegistry`, and the route map) and is a separate approval.
- S-3. AIView (masked) projection: counts, closed words, reasons, timestamps and opaque ids only. `context` passes
  through `ConfigurationController.maskContext` (structural contexts `physical`, `single`, `global`, `shared`, ...
  stay, vsys/VDOM names are pseudonymised); `section` passes only if it matches the existing `SAFE_CATEGORY` rule
  (`ConfigurationController.java:59`) or the vendor's fixed section list, otherwise it is replaced by a stable masked
  token; `source` is a closed four-value enum. No hostname, serial, address, path or text appears in either
  projection.
- S-4. "Entry" per vendor is printed in the column header: Check Point "set lines", Palo Alto "entries",
  FortiGate "settings", ASA "lines" (2.4).
- S-5. Fixed caveat lines (always shown): "Counts only; content not compared." "Product parser version is not
  recorded; a count change after a product update may come from the update." The vendor coverage sentence (3.3 S-6).
- S-6. Where the operator meets it: the device configuration tab, as a new "Section counts" view beside the
  existing "Changes" view (`ConfigurationPanels.tsx:371`), which stays as it is. The Overview `config_changed` tile
  and its exception rows drill down to this view for the named device (today they link to the inventory list,
  `OverviewScreen.tsx:681`); the tile's own number is unchanged unless section 6 Q2 decides otherwise. A "Rule
  changes" link opens the existing policy history for the device's policy. No Estate view screen in this build.
- S-7. CLI parity (`cli_parity_for_every_ui_action`): `config-delta --device <deviceId> [--read-kind <kind>] [--csv]`
  in the `ui2/cli` module, calling the same route through `NexusSessionCli` like `AdminAccountsCli`; same words, same
  caveats, same masking for an aiview session.

Screen sketch in words (device FW-TANGO-04, Configuration tab, "Section counts"):

> Header: "Section counts: run of 2026-11-30 22:10 compared with run of 2026-11-29 22:09 (read kind
> show_configuration). Evidence age: 9 h." Line below: "1 collection between these runs did not complete." Caveat
> band: the three fixed caveat lines. Summary chips: "3 COUNT_CHANGED · 41 count unchanged -- content not compared
> · 2 NOT_COMPARABLE · 0 UNKNOWN". Table: Context | Section | Source | Before | After | Difference | Result; first
> rows `physical | static-route | -- | 12 | 14 | +2 | COUNT_CHANGED`, then the unchanged rows collapsed under "41
> sections with unchanged counts (content not compared)" with an expander, then `NOT_COMPARABLE` rows with "only in
> the newer run" / "only in the older run". Footer links: "Changes (newest run)", "Rule changes", "Collection jobs".
> UNKNOWN is grey with its reason; nothing is green.

## 5. Tests the build lane must write

| Row | Test |
| --- | --- |
| CCT-1 | Two runs, one section count differs: that row is `COUNT_CHANGED` with the signed difference; the pair result is `COUNT_CHANGED`. |
| CCT-2 | Two runs, all counts equal but `canonical_hash` differs: every row is `COUNT_UNCHANGED_CONTENT_NOT_COMPARED`; no response field, CLI line or UI string contains "no change", "unchanged" or "same" without "content not compared" (string scan of the response, CLI output and rendered screen). |
| CCT-3 | Section present in one run only: `NOT_COMPARABLE` / `SECTION_ONLY_ONE_SIDE`, missing side null, no difference; never `ADDED` / `REMOVED` / 0. |
| CCT-4 | Context (vsys / VDOM) present in one run only: all its rows `NOT_COMPARABLE` / `CONTEXT_ONLY_ONE_SIDE`. |
| CCT-5 | Same section, different `source` (Palo Alto `tpl` vs `local`): two keys, two `NOT_COMPARABLE` rows, never merged. |
| CCT-6 | Keys compared byte-exact: contexts differing only in case or a leading zero are different keys (identity law). |
| CCT-7 | One stored run only: pair `UNKNOWN` / `NO_EARLIER_RUN`, rows carry after counts only. |
| CCT-8 | `after` from a job that did not complete (partial Palo Alto job): pair `UNKNOWN` / `PARTIAL_RUN`; same for `before`. |
| CCT-9 | Palo Alto `active` / `merged` read kind: `NOT_COMPARABLE` / `READ_KIND_HAS_NO_INDEX`, never an empty "nothing changed" table. |
| CCT-10 | Failed and cancelled `configuration_collect` jobs between the two runs: counted in `collections_between.not_completed`; no row word changes; a failed newest attempt sets `newest_attempt_not_completed_at` and the evidence age stays `after.collected_at`. |
| CCT-11 | Run selection uses the two newest runs of the same (device, read kind) by `collected_at` then `run_id`; runs of another read kind or another device (including the HA peer) are never chosen. |
| CCT-12 | For every pair whose `after` has a stored V22 `COMPUTED` summary, the `COUNT_CHANGED` rows equal its `RECOUNTED` entries exactly (consistency oracle, 3.2 K-3). |
| CCT-13 | Vendor coverage: each vendor returns its fixed coverage sentence; a coverage cell marked UNKNOWN in 2.4 (Palo Alto rulebase, U-2) is returned as UNKNOWN, never as covered. |
| CCT-14 | AIView projection: for a replay-viewer session the response contains no unmasked vsys/VDOM name, no hostname, serial, address or path; structural contexts stay; counts and words are identical to the unmasked projection. Uses `TopologyNamePseudonymizer` like `ConfigurationControllerMaskingTest`. |
| CCT-15 | No raw text anywhere: the service method and repository read never select `sanitized_text`, never open the artefact store; an architecture or repository test asserts the SQL column list. |
| CCT-16 | No new table and no migration: the build's diff adds no `V*.sql` file and the schema table list is unchanged (count of tables in the test schema before and after). |
| CCT-17 | Route gate: `GET /devices/*/configuration/delta` resolves to `DEVICE_READ` in the route-action map; an unauthenticated call is refused; no write verb exists on the path. |
| CCT-18 | CLI parity: `config-delta` prints the same words, caveat lines and counts as the route for a fixture pair; `--csv` emits one row per key. |
| CCT-19 | Row cap: 250 keys return 200 rows plus "+50 more"; `counts` covers all 250. |
| CCT-20 | UI: the "Section counts" view renders `UNKNOWN` and `NOT_COMPARABLE` never in an OK colour; every count has its unit label (S-4); the caveat band is always present; the Overview tile row links to the device's view. |

Fixtures are synthetic (`FW-TANGO-04`, `vsys-alpha`, 192.0.2.x where an address is unavoidable) and built in code.

## 6. Open questions for the Product Owner

Q1. How many runs does the comparison use?
- A (recommended). The newest two only. Pros: smallest read, no picker, matches the operator question. Cons: a
  change two runs ago is visible only on the existing "Changes" history of that run.
- B. A run picker over all stored runs. Pros: any pair. Cons: more UI and tests; index history grows without limit
  (W-6) so the picker needs paging.
- C. A fixed window (last 7 days, first vs last). Pros: matches a weekly review. Cons: hides intermediate runs and
  needs window rules for gaps.

Q2. Must the Overview number switch to this count?
- A (recommended). No; keep the tile's meaning (newest run's hash differs) and make it drill down here, with its
  label saying "configuration hash changed since the previous collection". Pros: no behaviour change, honest label.
  Cons: Palo Alto hash noise (U-3) keeps inflating it until measured.
- B. Count devices with at least one `COUNT_CHANGED` row. Pros: closer to "something countable changed". Cons: misses
  same-count edits that the hash does see; under-reports.
- C. Show both numbers. Pros: complete. Cons: two numbers for one question confuse the tile.

Q3. Record a parser / index version on new runs?
- A (recommended). Not in the first build (decision 2026-12-01: no migration before ratification); every result
  carries `index_version: NOT_RECORDED`. Revisit after the first build is in use. Pros: zero schema risk. Cons: a
  product update can create false `COUNT_CHANGED` rows.
- B. One additive nullable column on `device_configuration_run`, written from now on, number from
  `reserve-migration.sh`; pairs with different known versions become `NOT_COMPARABLE` / `INDEX_VERSION_DIFFERS`.
  Pros: removes the false-change class going forward. Cons: a migration; older runs stay NOT_RECORDED.

Q4. Object-level diffs for Palo Alto: when?
- A (recommended). A separate contract after `policy_collection_gaps__pan_inventory_storage` ships and has stored
  at least two generations per scope; diff by `(type, name)` per Panorama scope from `content_hash` and chunk items,
  names masked in AIView. Pros: builds on a frozen storage contract. Cons: per Panorama scope, not per firewall.
- B. Fold it into this build. Pros: one feature. Cons: depends on unshipped storage; mixes per-device counts and
  per-scope objects.
- C. Never; rule revisions are enough. Cons: object edits that change no rule stay invisible.

Q5. Should the change feed show a "configuration section counts changed" line per run?
- A (recommended). Later, after the first build, as a count-only line linking to this view. Pros: one timeline.
  Cons: one more source in the feed.
- B. Now. Cons: widens this build into `ChangeFeedService`.
- C. Never.

Q6. A section present in one run only: `NOT_COMPARABLE` or added/removed?
- A (recommended). `NOT_COMPARABLE` (S-2), because the index writes no zero rows and absence cannot be told from
  "not parsed". Pros: never a false "removed". Cons: a section whose entries were all deleted shows as
  NOT_COMPARABLE, not as a removal.
- B. Read absence as 0 (V22's `ADDED` / `REMOVED`). Pros: matches the existing "Changes" tab. Cons: a parser change
  or a skipped block reads as a removal.

Q7. Surface Check Point's stored `MODIFIED` (same count, sanitized lines differ) in this view?
- A (recommended). Yes, as a fifth closed word `CONTENT_CHANGED_COUNT_EQUAL`, Check Point only, read from the stored
  V22/V176 entry of `after` (never recomputed, never any line). Pros: the one vendor where equal count is not the
  end of the story says more. Cons: vendor-uneven; secret-bearing (withheld) lines stay invisible, which the caveat
  must say.
- B. No; leave it on the "Changes" view. Pros: the four words stay uniform. Cons: the operator sees "content not
  compared" for a section the product did compare.

Q8. Rights: existing `DEVICE_READ` or a new action?
- A (recommended). `DEVICE_READ`, as the existing configuration index read. Pros: no registry change; same data
  already visible. Cons: none known.
- B. A new `device_configuration_delta_read` action. Pros: separate auditability. Cons: needs the gate/registry
  owner and a role decision for aiview.

## 7. Build steps after ratification

Neutral tier names from `docs/reference/MODEL_TIER_MAP.md`.

1. Settle the UNKNOWNs U-1..U-6 with the counts-only measurements (aiview / authorised counts lane) and amend 2.4 --
   Main engineer; depends on the freeze only.
2. Repository read `findLatestTwoRuns(deviceId, readKind)` returning run heads plus index rows (no text) and the
   completion state of each run's job, plus the count of non-completed `configuration_collect` jobs between two
   instants -- Main engineer; depends on step 1 for nothing, on the freeze for the shape (3.1, 3.4).
3. Service `ConfigurationDeltaService` computing rows, words, reasons, counts and coverage (3.3-3.7), tests CCT-1..13,
   CCT-15, CCT-16, CCT-19 -- Strong implementation; depends on 2.
4. Route `GET /devices/{id}/configuration/delta`, route-map entry to `DEVICE_READ` (security-configuration owner
   review), AIView projection, tests CCT-14, CCT-17 -- Strong implementation; depends on 3.
5. CLI `config-delta`, test CCT-18 -- Main engineer; depends on 4.
6. Device configuration tab "Section counts" view, Overview tile drill-down, render-harness fixtures, test CCT-20 --
   Main engineer; depends on 4.
7. Answers to Q2, Q3, Q5, Q7 that the PO chooses beyond the recommended options are separate briefs (Q3 B needs a
   reserved migration number) -- tier set by that brief; depends on 6 being in use.
8. Palo Alto object-level diff contract (Q4) -- Architecture and feature design; depends on the PAN inventory
   storage shipping.
