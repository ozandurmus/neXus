Status: DRAFT -- DO NOT FREEZE

# Log detection layer B: HA role-change source and role segments - amendment draft (2026-12-10)

## Status

DRAFT -- DO NOT FREEZE, 2026-12-10. Not implementation authority (AGENTS.md "Contract-status law"). It proposes text
for `LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md` (FROZEN) section 6.4, second bullet ("HA role segments") and the fourth
window source of section 4.6 ("an HA role change (cluster state history)"). Until the Product Owner freezes it, the
frozen design stays as written: no role segment and no HA role-change window is built, and every layer B rate or silence
finding keeps `HA_ROLE_UNKNOWN`. This draft authorizes no device command, gate row, migration or code. Backlog child
`log_detection_p2__ha_role_history_source`. Every file reference below was read on `main` at commit `2a1c4862eb`.

## 1. What exists

### 1.1 The expected-window path and its three sources

- `LayerBEvaluator.ExpectedWindow.Kind` has three kinds, in precedence order: `FAILOVER_RUN`, `UPGRADE`,
  `POLICY_INSTALL` (`ui2/service/.../logdetect/LayerBEvaluator.java:116-150`). A finding is capped at INFO with label
  `EXPECTED_WINDOW` only when its whole observed span lies inside one window of the same device id; a marker template of
  S >= 0.8 is never capped (`expectedWindowKind`, `LayerBEvaluator.java:357-369`). The class Javadoc says: "The
  HA-role-change window is not built: no sourced role-change history exists" (`LayerBEvaluator.java:41-48`).
- `LogDetectionP2Service.expectedWindows` (`.../logdetect/LogDetectionP2Service.java:596-626`) feeds them from
  `LogDetectionRepository` (`ui2/persistence-diagnostics/.../logdetect/LogDetectionRepository.java:490-543`,
  `JooqLogDetectionRepository.java:762-830`):
  - `failoverWindows`: `failover_run` rows with `run_kind = 'FAILOVER'` and a `started_at`, one window per device id
    in `target_member_ids`, from `started_at` to `finished_at` (or now while open);
  - `eventWindows`: `device_policy_install.installed_at` (latest install only), 30 minutes after
    (`EXPECTED_WINDOW_AFTER_EVENT`, `LayerBEvaluator.java:89`, PO 2026-11-30);
  - `installEventWindows`: `device_install_event.installed_at_local` (V246, the Check Point install log read on the
    device's own clock), mapped to `UPGRADE`.
- **Precedent for an interval source.** The repository already refused an interval as a window for upgrades:
  "Software version history rows are not events: they only bound an upgrade between two observations, so they never
  open a window" (`LogDetectionRepository.java:530-533`; same reason in the SQL comment of
  `JooqLogDetectionRepository.eventWindows`).
- `HA_ROLE_UNKNOWN` is added to every finding whose kinds include `RATE_SPIKE` or `SILENCE` ("pooled baseline (6.4)",
  `LayerBEvaluator.java:334`). The label is admitted by `log_finding_labels_check` (V279 lines 7-9); a severity rule id
  is any `^[A-Z][A-Z0-9_]{1,63}$` (V272 line 115).

### 1.2 Baselines and segments today

- The per-device baseline is the rolling 28 usable days (hour buckets) when it has 7 usable days, else the frozen
  catalog's training-window row of `log_template_device_stat` (`LogDetectionP2Service.java:448-490`;
  `LogSeverity.MIN_BASELINE_DAYS = 7`).
- `log_template_device_stat` already has `segment TEXT NOT NULL DEFAULT 'ALL' CHECK (segment ~
  '^[A-Z][A-Z0-9_:-]{0,63}$')` in its primary key (V273 lines 89-108). Only `ALL` is written; the catalog manifest says
  `segments: ALL (version and HA-role segments of design 6.4 not yet built)` (`LogCatalogBuilder.java:394`).
- The version segment of 6.4 is computed at evaluation time from `device_software_version_history` (V243), not stored
  as a stat segment (`LogDetectionP2Service.java:525`, `:541-560`).

### 1.3 What the repository stores about a device's HA role

| Record | What it holds | A history with times? |
|---|---|---|
| `devices.observed_ha_role` (V12 line 31) | Latest value only. Overwritten by `refreshObservedFacts` (`coalesce`, `JooqDeviceRepository.java:160-176`) and by `recordConfirmSuccess` (`:375-390`). V243's version-history call has no HA-role counterpart | No |
| `device_inventory_ha` (V20 lines 29-37; sources widened in V209) | One row per (inventory run, context): `role`, `cluster_mode`, `source` (`cp_cphaprob_stat`, `cp_vsls_table`, `pan_high_availability_state`, `asa_show_failover`, `fgt_get_system_ha_status`), joined to `device_inventory_run(device_id, collected_at)` (V13 lines 20-30). The device summary reads the newest `physical` row (`JooqDeviceRepository.java:80-85`) | A series of point observations, one per inventory run. It gives the role **at** `collected_at`, never the time of a change. Rows are deleted only when the device is deleted (`JooqDeviceRepository.java:254-256`); no other pruning path was found on `main`, so the depth is an UNKNOWN (U5) |
| Role words as the parsers write them | Check Point: the `(local)` row of `cphaprob stat`, `ACTIVE`/`STANDBY`/`READY`/`DOWN`, else `unknown` (`CheckPointHaStateParser.java:32-47`); Palo Alto: `<local-info><state>` upper-cased, or `UNKNOWN`/`STANDALONE` (`PaloAltoHaStateParser.java:17-40`); ASA `active`/`standby`; FortiGate `primary`/`secondary` with mode `a-p`/`a-a` (`InventoryHaFact.java:18-21`, `FortinetParsersTest.java:56-73`). `FailoverVendor` already names `STANDBY` (Check Point, ASA, FortiGate) and `PASSIVE` (Palo Alto) as the standby word (`FailoverVendor.java:12-15`) | — |
| `failover_run` (V101 lines 17-33, `run_kind` V109) | Start and end of runs Overwatch ran, member device ids | Exact times, Overwatch-run failovers only |
| `failover_check_result` (V101 lines 38-48) | Per run, phase and `member_ref`: `derived` JSONB with `role`, `local_state`, `peer_state` (Check Point, `CpFailoverChecks.stateEvidence`, `:151-156`) or `role`, `peer_role` (Palo Alto, `PanFailoverChecks.java:466-473`), `observed_at` | Point observations during readiness and failover runs only (sparse). `peer_state`/`peer_role` is one member's claim about its peer |
| `devices.cluster_member_ref` | Cluster membership; `LogFindingPeer` resolves the peer by opaque device id only (`LogDetectionConfiguration.java:100-108`) | Membership, not role |

### 1.4 What the system-log pipeline stores that could carry a role change

- Chunks stay in the artefact store (V160 header items 3 and 5: "No table holds raw log text"). P2 evidence rows are
  `log_template_count`: device, source, template, hour bucket (`time_basis = 'DEVICE_LOCAL'`), count,
  `first_line_time`, `last_line_time`, up to 3 pointers (V273 lines 140-152).
- The marker list of design 3.2 (`markers-p1-2`) is closed and holds hardware, kernel and storage markers only. No HA
  marker exists. Template classes are closed to `MARKER`, `VENDOR_SEVERITY`, `UNCLASSED` (V273 line 63; V283
  `from_class`/`to_class`). `card.ha.flap` (design 5) needs "HA state-transition templates ... classed in the catalog,
  not by keyword"; that class does not exist and the card is not built (only named in `LogFindingPeer.java:15`).
- Fixtures: the only HA-looking text under the log detection tests is the synthetic template `ha state changed to <*>`
  in `LogFindingPeerTest.java:168`. It is a test placeholder, **not** a measured vendor line shape, and is not evidence.
- Measurements (counts only, evidence records, not authority):
  - Palo Alto `pan_system` carries a vendor enum field `subtype` with the value `ha`: 6 of 3,900 entries in the
    2026-10-17 sample (`DEVICE_SYSTEM_LOG_MEASUREMENT_FINDINGS_2026_10_17.md`, enum classes), 3,686 lines (0.2 %) in
    the funnel pool (`LOG_QUESTION_FUNNEL_MEASUREMENT_2026_11_10.md` 3.6). Which `eventid` values occur under it was
    not recorded.
  - The funnel's `ha_state` class is a keyword class: "Keyword classes are unverified. No message text was read"
    (same record, 2.5 and the limits list).
  - The 2026-11-11 backtest found a burst of HA-class lines on all six members of three Overwatch-run failovers
    (28 and 60 lines on the Check Point members) when line times are read as device-local wall time
    (`LOG_FUNNEL_BACKTEST_2026_11_11.md` section 0).
- **Conclusion.** Stored text very probably contains HA lines around a role change, but no line shape, no direction
  (to active or to standby), no member attribution and no vendor meaning is established. All of that is UNKNOWN (U1 to
  U3). This draft names no log line and no field meaning.

## 2. Options for the role-change event source

All three use records Overwatch already collects. None needs a new or changed device command.

### A (recommended for the window): exact event time from catalog-classed HA transition templates

A template of a FROZEN catalog version is classed as an HA transition template only after (1) a counts-only
measurement and (2) a vendor citation, the same order the install events followed (one-off read first, then the
production read, `PO_DECISION_RECORD_2026_11_17_CP_INSTALL_HISTORY_INVENTORY.md`). The window is derived at evaluation
time from `log_template_count` of that template on the same device: start = `first_line_time` of the row, end =
`last_line_time` + 30 minutes (the PO 2026-11-30 length), new kind `HA_ROLE_CHANGE`, rule
`B_EXPECTED_WINDOW_HA_ROLE_CHANGE`, precedence after `FAILOVER_RUN` and before `UPGRADE`.

- Measurement M1 (counts only, nothing but template ids and numbers leaves HOST-A): for each template of the frozen
  catalog, per source, the device count and line count inside `[started_at - 10 min, finished_at + 30 min]` of every
  `FAILOVER` run on its target members, against the same counts outside any run; for `pan_system`, the `eventid` words
  under `subtype = ha` with their counts. A template that is present on the members in most runs and rare outside is a
  candidate. M1 does not read new text from devices.
- Flap guard: when the device's classed transition rows reach the `card.ha.flap` threshold (>= 3 in 10 minutes or
  >= 6 in 1 hour), no window opens for that span. A flapping cluster is not an expected window; the card raises.
- Pros: an exact time; catches failovers Overwatch did not run (manual, peer-initiated, crash); deterministic (same
  chunks + same catalog version give the same windows, design 6.3); no new table if derived.
- Cons: depends on M1 and a vendor citation per vendor and source; a collection gap or a lost line gives no window
  (fail closed: findings stay uncapped, noisier, never quieter); the line probably does not say the new role, so A
  gives a time, not a role (segments come from B, section 3).
- Risk: a template classed wrongly opens windows that cap real layer B findings. Bounded by: vendor citation before
  classing, the flap guard, the 30-minute length, the window applying to the line's own device only, S >= 0.8 markers
  and layer C cards never capped, and the cap rule id visible on every capped finding.
- Migration: one, to widen the closed class vocabulary (`log_template.template_class`, V273 line 63, and
  `log_template_reclassification.from_class`/`to_class`, V283) by one word, for example `HA_TRANSITION`, with
  `DROP CONSTRAINT` / `ADD CONSTRAINT ... NOT VALID` / `VALIDATE` in the style of V279 (no existing row changes). No new
  audit trigger: the catalog row is already audited and the reclassification table already has its named trigger
  (V273 header, V283 header). A materialised event table (`device_ha_role_event`: identity id, `device_id` FK ON
  DELETE CASCADE, `event_at_local TIMESTAMP`, `catalog_version`, `template_id`, source CHECK) is **not** recommended:
  it duplicates `log_template_count` and would have to be re-derived per catalog version.

### B: a recorded observation of the role differing between two inventory reads

Two consecutive `device_inventory_ha` rows of the `physical` context of one device that map to different roles bound a
change to `(previous collected_at, this collected_at]`. That is an interval, not a time: the objection the design and the
repository already raise against version history ("word the window as a recorded observation";
`LogDetectionRepository.java:530-533`).

- As a window it would have to span the whole interval plus 30 minutes, because the change can lie anywhere in it. The
  interval is the inventory cadence, an UNKNOWN (U4) measured in hours, not minutes. Every layer B finding of the
  device in those hours would be capped at INFO, and an unplanned failover after a fault is exactly when layer B rate
  findings matter. A change and a change back between two reads are invisible. **B is not an expected-window source.**
- B is the right source for **segment labels** (section 3): which role a device held over a stretch of days. Read
  directly from `device_inventory_ha` joined to `device_inventory_run`, it needs no migration. If U5 shows the rows do
  not reach back 28 days, an optional history table in the style of V243 would be the migration: `device_ha_role_history`
  (`history_id` identity, `device_id` FK ON DELETE CASCADE, `context` CHECK `= 'physical'`, `role` CHECK IN
  (`ACTIVE`, `STANDBY`, `UNKNOWN`), `vendor_role` TEXT, `cluster_mode`, `first_seen_at`, `last_seen_at`,
  `previous_role`, `previous_last_seen_at`, `source` CHECK as `device_inventory_ha`, CHECKs on seen order and window
  order), written by a function in the same transaction as `device_inventory_ha`, no audit trigger on the V243
  rationale (product-written, no name, address or serial). Not needed unless U5 says so.

### C: Overwatch-run failovers only (today)

- Pros: exact, audited ledger (V101 triggers); already built and tested (`LayerBExpectedWindowGoldenTest`).
- Cons: a failover Overwatch did not run, or one caused by a crash, gets no window; the new active member's burst is
  reported as findings with no reason shown. It does nothing for segments.
- C stays in every option as the first-precedence window.

## 3. Role segments

- **Key.** `log_template_device_stat.segment` takes `ROLE:ACTIVE`, `ROLE:STANDBY` or `ALL` (pooled). All three fit the
  existing CHECK; no migration. The rolling baseline (`LogDetectionP2Service.java:448-479`) selects usable days of the
  same role segment as the evaluated day. Version segments keep their evaluation-time form (1.2); a version change day
  and a role change day are both excluded from segment baselines.
- **Closed role mapping** (PROVISIONAL, each cell needs the citation of U8 before freeze), physical context only:
  `ACTIVE` from Check Point `ACTIVE` (`cp_cphaprob_stat`, a high-availability mode), Palo Alto `ACTIVE` (mode
  active-passive), ASA `active`; `STANDBY` from Check Point `STANDBY`, Palo Alto `PASSIVE`, ASA `standby`. Every other
  word (`READY`, `DOWN`, `unknown`, `UNKNOWN`, `STANDALONE`, FortiGate `primary`/`secondary`, any load-sharing or
  active-active mode, any VSX host whose virtual systems carry their own roles via `cp_vsls_table`) maps to no
  segment.
- **Role of a device-day.** A day has role R only when the last physical observation at or before the day's start, the
  first at or after the day's end, and every observation between them map to R, and no `FAILOVER` run and no option A
  transition row of the device falls in the day. Otherwise the day has no role: it stays in the pooled `ALL` baseline
  and is excluded from both role segments. A day whose closing observation does not exist yet is evaluated pooled.
- **Day of change.** Excluded from both role segments (as the version change day is excluded, design 4.2). Its
  findings use the pooled baseline with `HA_ROLE_UNKNOWN`; inside a window (C, or A once built) they are capped.
- **Minimum.** 7 usable days per role segment within the 28-day window (`MIN_BASELINE_DAYS`, the 6.4 rule for version
  segments). Below that the day is evaluated pooled and keeps `HA_ROLE_UNKNOWN`. A catalog build writes a role row for
  a device only when the training window holds 7 usable days of that role.
- **Cluster member with no known role** (no mapped observation, an unmapped word, or no inventory row): pooled, keeps
  `HA_ROLE_UNKNOWN`. A device with no cluster membership keeps today's behaviour; dropping its label is not part of
  this draft.
- **Determinism (design 6.3, 6.5).** The role observations become an input like the failover ledger already is. The
  finding records the segment it used (`ROLE:ACTIVE`, `ROLE:STANDBY` or `ALL`) and the evaluator's `CONFIG_VERSION`
  (`p2-config-1` today, `LayerBEvaluator.java:61`) is bumped. The catalog manifest's `segments` value names the role
  source and mapping version; the catalog digest (template id and class only) is unchanged by segments. A frozen
  catalog's stat rows never change. Where the finding stores its segment (a new nullable `log_finding` column with a
  closed CHECK, or an existing layer B field) is a build-lane choice to be stated in the frozen text.

## 4. Fail-closed rules the build must keep

1. A missing, unread or unmapped role is UNKNOWN, never `ACTIVE`; it gives the pooled baseline and `HA_ROLE_UNKNOWN`.
2. Identity is the device id, and the peer is resolved through `cluster_member_ref` only; never a hostname, display
   label or `-1`/`-2` ordinal (AGENTS.md identity law; `LogFindingPeer`).
3. One member's role observation is not corroboration of the peer's role: `peer_state`/`peer_role` in
   `failover_check_result` and the peer column of a role table are never used to set the peer's segment (AGENTS.md
   evidence laws).
4. An interval (option B) never opens an expected window.
5. Layer A markers with S >= 0.8 and layer C cards are never capped by any window, this one included (design 4.6).
6. A window covers only the device whose evidence opened it, never the whole cluster by inference.
7. A collection gap is not a role change and not a stable role: a day overlapping a gap of the role source is not
   assigned a role.
8. No log text, role word outside the closed list, serial or address is stored by this work.

## 5. Tests the build lane must add, and the UNKNOWN list

Tests (list only):

- Evaluator: a `RATE_SPIKE` on a day of known role R uses the R baseline and carries no `HA_ROLE_UNKNOWN`; the same day
  with an unmapped role, a missing closing observation, a role change inside the day, or fewer than 7 R days uses the
  pooled baseline and keeps the label.
- Role-day assignment: mixed observations in a day give no role; a gap in inventory gives no role; a peer's claim never
  sets this device's role; a VSX host and a FortiGate member stay pooled.
- Window (A): a classed transition row opens a 30-minute window on its own device only; the peer member is not covered;
  the flap threshold suppresses the window and not the card; an S >= 0.8 marker and a layer C card inside the window
  stay uncapped; precedence `FAILOVER_RUN` > `HA_ROLE_CHANGE` > `UPGRADE` > `POLICY_INSTALL` is deterministic.
- Option B is never a window: two differing inventory observations around a finding leave it uncapped.
- Catalog: stat rows per role only above 7 days; the manifest `segments` value; the digest unchanged; re-indexing the
  same chunks with the same versions and role inputs gives identical findings.
- Migration (if A): the widened class CHECKs admit the new word and every existing row stays valid; the
  BEGIN/ROLLBACK dry run runs twice.
- Golden (synthetic data only): an Overwatch-run failover stays a `FAILOVER_RUN` window; an unplanned
  failover (FW-TANGO-04 / FW-JULIET-06 in CLS-ROMEO-01, 192.0.2.x) gets an `HA_ROLE_CHANGE` window only from a
  classed template.

| # | UNKNOWN | Settled by |
|---|---|---|
| U1 | Which stored templates, per source, are HA transition lines | M1 (section 2 A), counts only, on HOST-A |
| U2 | What such a line means: a transition, of which member, to which role | Official vendor documentation (Check Point ClusterXL, Palo Alto system log HA events), cited before freeze |
| U3 | Whether the transition line's time is device-local wall time for each source | The census time-basis count; the backtest's reading is suggestive for Palo Alto only |
| U4 | Inventory cadence: gap between consecutive `device_inventory_run.collected_at` per device | Counts-only query: p50, p90, max per vendor |
| U5 | Depth of `device_inventory_ha` history against the 28-day window | Counts-only query: oldest `collected_at` per device, devices under 28 days |
| U6 | Share of cluster members whose physical role maps to `ACTIVE`/`STANDBY` | Counts-only query by vendor and closed role word |
| U7 | How many role changes inventory sees per month, and how many fall inside an Overwatch `FAILOVER` run | Counts-only query of consecutive differing observations |
| U8 | Vendor meaning of each mapped role word and mode (incl. Check Point `READY`, FortiGate `primary` in a-p mode) | Vendor documentation |
| U9 | Whether active and standby members really differ in templates and rates on this estate (the premise of 6.4) | Counts-only comparison of role-assigned days once U4 to U6 are known |

## 6. Recommendation and questions for the Product Owner

Recommendation: keep C; build role segments from the existing inventory observations (B as labels, never as a window)
once U4 to U6 are measured; build the role-change window only from option A after M1 and the vendor citation, with
the flap guard. No device command, no new credential path, at most one CHECK-widening migration (A) and possibly one
history table (only if U5 requires it).

Questions the repository cannot answer:

1. A transition line will probably not say which role the device took. Is a 30-minute window on that device after
   any classed HA transition line acceptable, given it caps layer B findings there at INFO (layer A S >= 0.8 and
   layer C stay uncapped)? Recommendation: yes, with the flap guard.
2. Should a role change that Overwatch did not run be shown to the operator as its own INFO line (time and device),
   besides being the reason on capped findings? Recommendation: yes, as the window's reason only, no new finding kind.
