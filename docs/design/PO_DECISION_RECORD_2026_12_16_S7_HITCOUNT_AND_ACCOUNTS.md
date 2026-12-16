# PO decision record — Policy Insights S7 hit-count retention, silent-zero caveat, counter-samples freeze, and topology-source accounts (2026-12-16)

## Status

**RATIFIED — PRODUCT OWNER DECISION, 2026-12-16** (decided in chat after reviewing `docs/design/POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md`). Movement: `DOCS` / `CONTRACT`. Freezes `docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (D3), sets the Check Point Unused (`I10`) retention and silent-zero presentation rules (D1, D2), directs the network-device command gate proposal `docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md` (D1 — status `PROPOSED -- awaiting PO approval`, authorizing no device command yet), records confirmation of the F5 BIG-IP and Cisco APIC read-only account roles for `docs/design/TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` section 6 (D4), and records the `I10` grade-wording contradiction for Product Owner adjudication without editing `docs/design/POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (`FROZEN`).

**Inputs:**
- `docs/design/POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md` (`RESEARCH RECORD`, 2026-12-16)
- `docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (revised and `FROZEN` by D3)
- `docs/design/POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (`FROZEN`, untouched)
- `docs/design/POLICY_INSIGHTS_S2_REAL_ENV_RESULT_2026_12_15.md` (`RESULT RECORD`)
- `docs/design/TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` (`DRAFT -- DO NOT FREEZE`, stage P3 of `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md`)

**Provenance note on Product Owner quotes:** The Product Owner gave answers D1–D4 in Turkish in chat on 2026-12-16; the orchestrator brief handed to this lane conveyed the answers in English (`"read the setting"`, `"YES"`, `"accept the recommendations as corrected by the research section 4.2"`, and confirmation of the F5 and APIC section 6 roles) without attaching the raw Turkish chat strings. Per `AGENTS.md` ("Evidence over assumptions; explicit `UNKNOWN` over invented certainty"), the exact relayed phrases are quoted verbatim below and no Turkish string is reconstructed or fabricated. No real hostnames, IP addresses, serials, usernames, rule names, or credentials appear in this document (`AGENTS.md` masking and sensitive-identity laws; synthetic examples use `FW-TANGO-04` and `192.0.2.x` only).

## 1. Decisions (PO 2026-12-16)

| ID | Topic | Relayed PO answer (verbatim) | Ratified decision |
| --- | --- | --- | --- |
| **D1** | Check Point management hit-count retention vs the 180-day unused threshold (`POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md` §4.4 item 2) | `"read the setting"` | Overwatch will read the Check Point management server's hit-count settings (`show-global-properties`, parser-bounded strictly to `hit-count`: `enable-hit-count` and `keep-hit-count-data-up-to`) and account for the measured retention in the Unused (`I10`) threshold and presentation. Because this is a new network-device command, it enters as a command gate **PROPOSAL** (`docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md`, `PROPOSED -- awaiting PO approval`); its first real run is **one PO-approved measurement** (`AGENTS.md` PO Amendment 2026-09-26). Until approved, measured, and collected, Check Point `I10` / Unused states plainly that management hit-count retention is **not known**. |
| **D2** | Silent-zero caveat on Check Point Unused (`I10`) presentation (research §4.4 item 3) | `"YES"` | Add a standing caveat to the Check Point Unused (`I10`) presentation stating that a zero means no match on supported gateways with Hit Count enabled, and that gateways with Hit Count disabled, unsupported gateways, and documented vendor defects also yield zero. Implemented in a separate UI lane (`policy_insights_p3__i10_cp_caveat_ui`) using the exact wording in §1.2 below. |
| **D3** | The 12 open questions of `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (§§3, 9) | `"accept the recommendations as corrected by the research section 4.2"` | All 12 recommendations are accepted with the research §4.1–§4.2 corrections: Check Point marker wording describes a **retention-period total** (never `"no reset observed"`), `FIRST_HIT_FORWARD` is **not** a Check Point reset signal, `MAX_GAP` (72 h starting value) is measured in the first sampling month, retention is **120 days**, **Check Point first**, and sampling is **off at deploy and switched on by the Product Owner**. `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` is revised in sections 3 and 9 and set **`FROZEN`**. |
| **D4** | Read-only account roles for F5 BIG-IP and Cisco APIC (`TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` §6) | PO confirms the F5 (`Auditor`, all partitions) and APIC (`read-all`, domain `all`, `read`) accounts are in those roles | Recorded as confirmed estate prerequisite facts for topology-sources stage P3: the dedicated F5 BIG-IP account holds role **`Auditor`** across **all partitions** (`All`), and the dedicated Cisco APIC account holds security domain **`all`**, role **`read-all`**, privilege **`read`**. |

### 1.1 D1 detail — Check Point hit-count retention read and threshold interaction

1. **Why required.** Decision D3 of `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (`FROZEN`) and `PO_DECISION_RECORD_2026_12_07_POLICY_INSIGHTS_PART_R.md` (`Q-R1`) set the default Unused (`I10`) threshold to **180 days**, while Check Point's documented default for `keep-hit-count-data-up-to` is **3 months** (options: `3 months`, `6 months`, `1 year`, `2 years`; research finding 3.1, grade `HIGH`). A rule whose last match aged out of a 3-month management retention window is reported by the manager with zero hits and no `last-date` (research finding 3.2/5.4, grade `MEDIUM`) and would otherwise appear indistinguishable from a 180-day unused rule.
2. **Gate proposal and measurement gate.** `docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md` proposes the `CLASS_0_READ` Management API command `mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties` on `cp_multi_domain_server` (`expert`, `SSH_EXEC`), parsing **only** `hit-count.enable-hit-count` and `hit-count.keep-hit-count-data-up-to` in memory and discarding all other sections of `GlobalPropertiesReply` immediately (`AGENTS.md` "Raw-evidence law"). Its status is `PROPOSED -- awaiting PO approval`. No command is issued until the Product Owner reviews the exact code, literal command, target scope (one named domain), and sanitized output projection and approves **one measurement run** (`AGENTS.md` PO Amendment 2026-09-26).
3. **Warn, never refuse.** When the operator selects or views an unused threshold (e.g., 180 or 365 days) that exceeds the measured management retention period (or while retention is `UNKNOWN`), Overwatch displays the retention caveat alongside the threshold and **never refuses** the operator's threshold input (PO rule 2026-11-18).

### 1.2 D2 (with D1 interim/measured states) — Exact wording for the Check Point Unused (`I10`) UI lane

The separate UI lane (`policy_insights_p3__i10_cp_caveat_ui`) MUST render a non-dismissible informational notice (`data-cp-unused-caveat`) on Check Point packages (`vendor === "CP"`) directly below `UnusedThresholdPills` in the `Unused` queue of `Policy > Insights` (`PolicyInsightsTab.tsx`), and include the same text in the `I10` insight detail drawer, the `POL-01` unused-queue report header note (`PDF`, `CSV`, `XLSX`), and `nexus-cli` unused output. Palo Alto packages (`vendor === "PAN"`) are unaffected.

1. **Silent-zero sentence (always present on Check Point Unused / `I10`):**
   > `Check Point hit counts total only supported gateways with Hit Count enabled; a zero means no match on those gateways, and gateways with Hit Count disabled, unsupported gateways, or documented vendor hit-count defects also report zero.`

2. **Management retention sentence — interim and `UNKNOWN` state (active immediately, until the `show-global-properties` gate row is PO-approved, measured, signed off, and collected, and whenever the read was not collected or failed):**
   > `Management hit-count retention is not known (Check Point default is 3 months); hits older than the management retention period are not reported by the manager.`

3. **Management retention sentence — once measured and collected (for the later post-gate integration build):**
   - When `enable-hit-count` is `false`:
     > `Global Hit Count is disabled on the management server; reported hit counts do not reflect live gateway matches.`
   - When `enable-hit-count` is `true` and `keep-hit-count-data-up-to` resolves to `<PERIOD>` (`3 months` = 90 nominal days, `6 months` = 180 nominal days, `1 year` = 365 nominal days, `2 years` = 730 nominal days):
     - If `thresholdDays` <= nominal retained days:
       > `Management hit-count retention: <PERIOD>.`
     - If `thresholdDays` > nominal retained days:
       > `Management hit-count retention: <PERIOD>. The selected unused threshold (<N> days) exceeds management retention; hits older than <PERIOD> are removed by the management server and appear as zero hits with no last-hit date.`

`UNKNOWN` or uncollected retention MUST never be rendered as `OK`, clean, or omitted.

### 1.3 D3 detail — Ratified answers to Q1–Q12 of `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md`

| # | Question | Ratified decision (2026-12-16) |
| --- | --- | --- |
| **Q1** | Sample retention | **120 days** default (`ui2.policy-insights.counter-samples.retention-days=120`), configurable setting. First prune runs on day 121, after the one-month measurement window records real row size, cadence, and interaction with the estate's management hit-count retention (D1); length may be raised (e.g., to >= 180 days) before day 121 with zero data loss. |
| **Q2** | Palo Alto together with Check Point? | **No — Check Point first.** `policy_counter_sample.target_ref` already encodes per-target digests, so Palo Alto joins in a later lane with no schema migration. |
| **Q3** | Who may read samples? | **`POLICY_READ`**, exclusively through the Policy Insights detail read model; `aiview` (`role:replay_viewer`) receives only the masked allowlist projection (counts, closed marker/grade tokens, window days, evidence ages; never `rule_key`, `target_ref`, or unmasked `policy_id`). No separate samples route or export. |
| **Q4** | Switch-on at deploy or by the Product Owner? | **Off at deploy** (`ui2.policy-insights.counter-samples.enabled=false`). **Switched on explicitly by the Product Owner** to start the one-month measurement window deliberately. |
| **Q5** | Rule-key storage form | **SHA-256 digest** (`BYTEA`, 32 bytes) of the UTF-8 bytes of `fn_policy_history_rules`'s rule key (`V120__policy_rule_history.sql`), byte-exact with no case, whitespace, or numeric normalization (`AGENTS.md` "Identity law"). Zero rule text in sample columns. |
| **Q6** | Grade rule and Check Point marker vocabulary | **Check Point sample windows stay `INDICATED` and use retention-period total wording, never `"no reset observed"`.** Check Point `hits.value` is a management retention-period total (research 3.1, 3.2), so decreases or date shifts occur routinely as hits age out of retention, and cluster/member aggregation and reset triggers remain `UNKNOWN` (research 2.1, 2.5, 3.3; G4 unmet). **Palo Alto** (later lane) may reach `SUPPORTED` on `"no reset observed"` across all expected targets with the fixed unobserved-reset-and-regrowth caveat. |
| **Q7** | Extra sample columns (`first_hit`, Palo Alto `modifiedAt`) | **Store `first_hit` (`TIMESTAMPTZ`) now; defer `modifiedAt` to the Palo Alto lane (Q2).** For Check Point, `first-date` semantics are `UNKNOWN` (research 3.5) and `first-date` advances as older hits leave the retention period (research 3.2); therefore **`FIRST_HIT_FORWARD` is NOT a Check Point reset signal** and must never be labelled or counted as a counter reset on Check Point. |
| **Q8** | Window gap limit (`MAX_GAP`) | **72 hours** starting value (configurable setting, unmeasured because Check Point gateway-to-management hit-count push cadence is `UNKNOWN`, research 1.7); **measured and calibrated in the first sampling month**. |
| **Q9** | Foreign key from `policy_counter_collection` to `policy_snapshot`? | **None.** Append-only sample tables must not block `policy_snapshot` replacement or deletion; orphaned rows expire through retention pruning. |
| **Q10** | Daily cap of 24 `SAMPLED` collections per policy per UTC day? | **Yes** (`NOT_SAMPLED` with `reason = 'DAILY_CAP'` from the 25th collection in a UTC day), bounding manual-run storage growth without losing known management updates. |
| **Q11** | Thin old samples after 30 days? | **No for now.** Keep every sampled collection during the first month, then revisit only with measured row counts. |
| **Q12** | Partial Palo Alto collection (missing target)? | **Drop that rule's sample rows for that collection** (all expected targets or none per rule, matching `PolicyHitCounts.aggregate`). Not applicable to Check Point, whose `HitsReply` carries no per-target breakdown (research 4.4). |

### 1.4 D4 detail — Confirmed topology-source read-only account roles

For `docs/design/TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` section 6 (stage P3 of `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` and `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` Q2):

- **F5 BIG-IP:** Confirmed by the Product Owner — the dedicated read-only account is provisioned with role **`Auditor`** and partition access **`All`** (all partitions). Note from T1 draft §6 (`CT-3`): iControl REST token login (`loginProviderName: "tmos"` for local accounts) and `iControl_REST_API_User` permission sufficiency remain verified at the T3 measurement step (`M-F8`).
- **Cisco APIC:** Confirmed by the Product Owner — the dedicated read-only account is provisioned in security domain **`all`** with role **`read-all`** and **`read`** privilege. Sufficiency across `A1`–`A15` (including `vzAny`) remains verified at the T3 measurement step (`M-A1`).
- **Scope boundary:** Citrix ADC account role confirmation (built-in `read-only` command policy, default partition) was not part of D4 and stays open. Confirming account roles authorizes **no** network contact or REST request; exact request literals still require their T3 gate review and PO measurement approval. No account names, endpoints, or credentials are recorded (`AGENTS.md` "Sensitive identity reporting law").

## 2. Contradiction recorded for Product Owner adjudication — `I10` grade wording (`FROZEN` design NOT edited)

Per `AGENTS.md` ("Authority hierarchy": *never silently reconcile a disagreement between two authorities — report the contradiction and let the human or the higher authority resolve it*) and `POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md` §4.4 item 1, the following contradiction is recorded for the Product Owner without editing `docs/design/POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (`FROZEN`):

1. **Higher-ranking `FROZEN` authority (`POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` §9 item 2 and §9.2, ratified 2026-12-09 afternoon) and live code (`PolicyInsights.java` line 852):**
   - Section 9 item 2 rules: *"Hit counters are shown as the management server reports them ... a rule with zero hits and no last-hit date as reported is 'unused' under the installation threshold. The wording 'counter window unknown', 'not proven', 'INDICATED' and similar hedges are removed from the unused presentation ... The counter-samples work (D2) continues only as history for the trend."*
   - Section 9.2 records: *"I10 is SUPPORTED, needs nothing, and carries `thresholdDays`; the window fields and the 'counter window unknown' / 'INDICATED' / 'does not prove' wording are gone from the unused presentation."*
   - Live `PolicyInsights.unused(...)` emits every `I10` insight with grade `SUPPORTED`.
2. **Disagreeing texts (including earlier sections of the same `FROZEN` document and later result/contract records):**
   - `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (`FROZEN`) §1 item 3 (*"I10 (zero/old hits) can never exceed `INDICATED`"* ) and §4 row S7 (*"Operator result: I10 can reach `SUPPORTED`"* — written before the §9 afternoon amendment).
   - `POLICY_INSIGHTS_S2_REAL_ENV_RESULT_2026_12_15.md` (`RESULT RECORD`, line 39): *"I10 stays INDICATED and S7 counter samples remain the fix."*
   - `POLICY_INSIGHTS_P1_NOTES.md`: states that every `I10` is `INDICATED`.
   - `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` (`FROZEN` by D3) §3 / Q6: sample-derived windows for Check Point stay `INDICATED` while G4 (aggregation/reset measurement) is unmet.

**Current standing and question for the Product Owner:**
- Because `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` §9 item 2 is an explicit `FROZEN` PO amendment superseding earlier presentation clauses and matching live `PolicyInsights.java`, neither `PolicyInsights.java` nor `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` is altered here.
- The Product Owner may confirm at convenience which alignment applies across all downstream lanes:
  - **Option A (keep §9 item 2 `SUPPORTED` + D1/D2 caveats):** Live `I10` remains `SUPPORTED` ("as the manager reports it"), now qualified on Check Point by the D1 retention caveat and D2 silent-zero caveat; S7 counter samples provide observed retention-period history/window facts alongside the counter (without downgrading `I10`), and stale `"I10 stays INDICATED"` prose in `POLICY_INSIGHTS_P1_NOTES.md` / S2 follow-up notes is annotated as superseded by §9 item 2.
  - **Option B (amend §9 item 2 for Check Point retention gaps):** Amend `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` §9 item 2 so Check Point `I10` is `INDICATED` whenever management hit-count retention is `UNKNOWN` or shorter than `thresholdDays`, reaching `SUPPORTED` only when measured management retention (or an uninterrupted S7 zero-hit sample series) covers `thresholdDays`.

## 3. Authorization boundaries and queued P1 lanes

### What this record authorizes
1. **Freezing `docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md`** with the D3 revisions to sections 3 and 9, enabling the S7 Check Point counter-samples implementation lane (`policy_insights_p3__s7_sampling_build`, one migration reserved via `reserve-migration.sh`, sampling **off at deploy**).
2. **Implementing the Check Point Unused (`I10`) silent-zero and unknown-retention UI/report/CLI caveats** (`policy_insights_p3__i10_cp_caveat_ui`) with the exact wording in §1.2.
3. **Filing the network-device command gate proposal** `docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md` (`PROPOSED -- awaiting PO approval`) and queueing `policy_insights_p3__cp_retention_read_measurement` (held awaiting PO gate approval).
4. **Recording the confirmed F5 (`Auditor`, all partitions) and APIC (`read-all`, domain `all`, `read`) account roles** for topology-sources stage P3.

### What this record does NOT authorize
- **No device command execution or gate sign-off:** `show-global-properties` is **not** approved for execution or `SIGNED_OFF` in `gate_registry` by this record; its first execution requires explicit PO review of the exact code, command literal, target scope, and sanitized projection under `AGENTS.md` PO Amendment 2026-09-26.
- **No automatic sampling switch-on at deploy:** `ui2.policy-insights.counter-samples.enabled` MUST default to `false` at deploy until the Product Owner switches it on (D3 / Q4).
- **No topology-source REST/API request:** D4 confirms account role provisioning only, not live endpoint contact.
