# PO decision record 2026-12-18 — Policy Insights cleanup and consolidation workflows

Status: RATIFIED (PO 2026-12-18; poll in the PO session, 34 questions each presented with 3 pros and 3 cons).

Inputs:
`docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md` (FROZEN by this record),
`docs/design/POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` (Part R FROZEN; Part W DRAFT -- DO NOT FREEZE, not authority),
`docs/design/PO_DECISION_RECORD_2026_12_07_POLICY_INSIGHTS_PART_R.md` (RATIFIED),
`docs/design/POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (FROZEN),
`docs/design/PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md` (RATIFIED),
`docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md` (FROZEN).

## Context

On 2026-12-18, the Product Owner requested end-to-end Policy Insights rule and object cleanup, consolidation, timed-rule
handling, and sector NSPM parity workflows structured as multi-stage chained jobs
(`Scope > Selection > Action > Report > Action.n > Report.n`). All 34 open design questions in section 15 of
`docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md` were reviewed one by one with 3 pros and 3 cons per
question and answered by the Product Owner on 2026-12-18.

## Decisions (PO 2026-12-18)

| ID | Topic | PO answer (verbatim Turkish where modified/stated) | Ratified decision |
|---|---|---|---|
| **Q1 + Q21** | Write path & W1 promotion rule | `"Plan ve betik hazırlanır. Overwatchin yapacağı operasyon admin tarafından denenir sonuçlar başarılı ise aynı operasyon overwatch üzerinden tıklama onaylama ve normal seçim süreçlerince ben yap dediğimde o betikler kullanılarak yapılır ya da herhangi bir security admin"` | **W0 first:** Overwatch produces the plan (`POL-01`) and vendor script; an administrator runs the script manually as the trial; Overwatch verifies passively on the next complete collection. **W1 promotion rule:** once that manual trial is verified successful, the **same operation using those same scripts** becomes eligible for execution through Overwatch via click + approval in the normal selection flow by the PO or any `security_admin` — **only after** its own ratified PO decision record and Part W gates `W-G1..W-G10` (no device write authorized here). |
| **Q2** | Vendor-native W0 script export (amends 2026-11-24 Q7) | Yes | Approved for W0 (Step 12), one vendor at a time, each after an official vendor documentation research record closes syntax, positioning and field-limit `UNKNOWN`s; human-readable `POL-01` change list until then. Never executed by Overwatch in W0. |
| **Q3** | Cleanup run record | Yes | Add `policy_cleanup_run` and `policy_cleanup_run_step` (section 3; Flyway migration reserved at build time via `reserve-migration.sh`). |
| **Q4** | SHA-256 report chain | Yes | Every stage report opens with the previous stage's observed outcome and links to the previous report by id and SHA-256 digest; `Report.0` candidate report optional. |
| **Q5** | Inter-stage waiting period | Yes | Default **7 days** counted from the complete collection that observed the stage applied (not from approval); installation setting `1-90` days. |
| **Q6 + Q7** | Consolidation lifecycle & final deletion (amends S12 `"never delete"`) | `"Kademeli > Hatta şunu istiyorum 7 gün izle hit alıyor mu diye bak disable et. 7 gün sonra otomatik sil raporla"` | **Lifecycle B:** Stage 1 writes the merged rule directly above the top-most member while members stay enabled; watch old members **7 days** for hits; if zero new hits, Stage 2 disables them; **7 days later** Stage 3 deletes the members automatically and reports (`POL-01`). Final-stage member deletion is authorized. |
| **Q8** | Members per merge group | `"Önüme getirilir 4 kuralı birleştirebiliyorum diye ben onay verirsem olur. hata olmaması için test yapacağız zaten"` | **No fixed cap (`k >= 2`).** The proposal displays the exact group size (e.g. `"4 rules can merge"`) for operator approval; the manual administrator trial (Q1) tests the batch. |
| **Q9** | Differing dimension | Yes | Exactly one differing dimension among source, destination or service (see Q10 for user-based rules); `application` must be equal. |
| **Q10** | User-based rules in consolidation | `"Destination port ve destination IP aynıysa sourcede farklı AD gruplarının ya da kullanıcıların olmasının bir güvenlik zafiyetini görmüyorum"` | **User-based rules MAY merge with each other** when destination and service (plus application, action and settings) are equal and only the source users / AD groups (with sources, subject to exact-union soundness with zero cross-product widening) differ. A user-based rule **never** merges with a plain (no-user) rule. |
| **Q11** | Policy package boundary & non-adjacent rules | `"nasıl yan yana olanlar anlamadım. Kurallar aynı politika paketi içinde olmalı. Yoksa gereksiz izin yetki tanımlanır"` (and **yes** on non-adjacency example) | **Hard rule:** all members must belong to the **same policy package**. Within the same package, non-adjacent rules merge only when every intermediate enabled rule passes the `I7` crossed-rule proof; otherwise no proposal is offered. |
| **Q12** | Identical carried values | Yes | Exact-equal carried values (exact string equality, no other normalization) are written once, separated by a single space. |
| **Q13** | Device `"Merged from rules ..."` provenance line | **NO** *(differs from draft recommendation)* | **No `"Merged from rules ..."` line is written on the device** (neither Check Point `comments` nor Palo Alto `description`); merge provenance lives solely in the Overwatch record and `POL-01` report. |
| **Q14** | Palo Alto tags | Yes | Union of members' `tags` in rule order, each once (tags no longer block a merge); `target-tags` (gateway placement) must stay equal. |
| **Q15** | Merged rule name | Yes | Concatenated member names (single-space separated, exact duplicates once), collision-checked; operator may rename (warned, never refused). |
| **Q16** | Flow 4 unused objects (`I11`) | Yes | `PROVEN` objects pre-ticked; `INDICATED` objects listed with uncounted reference kinds and ticked only by the operator; multi-stage group-to-member cascade. |
| **Q17** | Flow 5 Splunk log findings (`I13`, CP ledger `I11`) | Yes | Keep `D1 = 90` covered days; add `REMOVE_MEMBER` and `REMOVE_OBJECT`; never propose removing the last member of a cell. |
| **Q18** | Flow 1 unused-rule default action | Yes | `Disable, then delete` (after waiting period + hit gate) by default; `Delete now` available with a warning. |
| **Q19** | Flow 1 minimum observation window & new devices/rules | `"90 gün zaten minimum yapacağımız temizlik. Ben kaç günlük bakacaksam oraya kadarki değerlendirilir. Cihaz yeni eklenmişse politika yeni toplanmaya başlamışsa, orada 90 gün beklenir"` | **90-day minimum** for the unused-rule cleanup window (`X >= 90`). A rule — or a newly onboarded device / policy package whose collection started recently — is evaluated and offered only once Overwatch has observed it for at least the chosen window (`>= 90` days); before that it is **not offered** (`UNDER_OBSERVATION`), not merely warned. |
| **Q20** | Flow 2 shadowed-but-hit anomaly | Yes | Show `"shadowed but hit"` and hold by default; operator may override with a reason. |
| **Q22** | Flow 6 timed rules & consolidation exclusion | Yes | Include Flow 6 (Check Point `time`/`time-group` and Palo Alto `schedule`) in W0 cleanup runs and `POL-01`; keep **all** timed rules (including expired ones) unconditionally excluded from Flow 3 consolidation. |
| **Q23** | Check Point one-time schedule with `hours-ranges` | Yes | Keep `PolicySchedule` expiry/status evaluation unchanged; classify Flow 6 sub-filters and badges by finite closing bound (**Bounded (one-time)** and **Bounded (daily/repeating hours)** with `end != null` vs **Open-ended recurring** with `end == null`); **closes `policy_insights_onetime_hours_range_schedule`**. |
| **Q24** | Flow 6 expired-rule default action | Yes | 2-stage `Disable, then delete` (7-day wait + hit check) by default; 1-stage `Delete now` selectable in one click. |
| **Q25** | Flow 6 expiring-within-`N`-days horizon | Yes | Default 14-day horizon (`expiring_horizon_days` setting `1-90`, overridable per run), `Report expiring (Report.0)`, and `"Behaviour changes"` warning on early disable/delete. |
| **Q26** | Flow 6 schedule extension (`EXTEND_SCHEDULE`) | `"Süreli kuralları şu an tufinle yazmaya çalışıyoruz. İleride bu özelliği buraya eklemek istiyorum. Süreli bir kuralla ilgili uzatma talebi gelirse bu güncellenebilecek altyapı ileride yapılacak diye bildirelim."` | **`EXTEND_SCHEDULE` is NOT built now** (timed rules are written with Tufin today). An extension request displays a plain notice that schedule-update capability will be built in a future release; tracked as deferred `P3` backlog item `policy_insights_schedule_extend_future`. |
| **Q27** | Flow 7 long-disabled rules (`I8`) | `"Evet bu özellik olabilsin. N günü seçebilelim ve bu özelliği açıp kapatabilelim."` | **Include Flow 7** (1-stage `DELETE_RULE` W0 run on disabled `I8` rules), with **`N` days selectable** (default 90 days) **and an on/off setting**. |
| **Q28** | Flow 8 duplicate object consolidation (`I12`) | Yes | Include 2-stage W0 run (`CONSOLIDATE_OBJECT` replace references -> verify 0 references -> `REMOVE_OBJECT`), defaulting survivor to the most-referenced object. |
| **Q29** | Flow 9a broad-rule risk ranking (`S8`) | Yes | Rank `I6` broad rules by closed reason badges and points (never a percentage). |
| **Q30** | Closed high-risk service table (`S8` / Flow 9a) | `"Kalanları dahil etme"` *(5 ports only)* | Exact closed high-risk service table: **`tcp/21` FTP, `tcp/23` Telnet, `tcp/80` HTTP, `tcp/8080` HTTP, `tcp/389` LDAP** — nothing else (no SSH, RDP, RPC/SMB, DB ports or SNMP). `"Any"` service stays in the `I6` selector-breadth reason, not as a risky-service port entry. |
| **Q31** | Flow 9b staged catch-all narrowing (`I14` `NARROW_RULE`) | Yes | Include 3-stage W0 run (write narrower rule above broad `I6` rule keeping broad rule enabled below as logged catch-all -> 0-hit gate -> disable -> delete), gated on `rule_recertification_campaigns__rou_ledger_l10_real_env`. |
| **Q32** | Flow 10 pre-change what-if check | Yes | Include read-only in-memory what-if check and `POL-01` report (`Report.0`) for a planned rule. |
| **Q33** | Flows 11, 12, 13 (NSPM gap items) | `"1'e gerek yok şu an için. 2 yapılabilir. Öneri sunulabilir hit count ya da iyi pratikte nasıl olmalı diye araştırıp getirebiliriz. 3 için ise toplu adlandırma niye ihtiyaç var anlamadım"` | **Flow 11 (App-ID migration):** deferred ("not now"). **Flow 12 (rule ordering):** **included as a read-only RECOMMENDATION only** (hit count + vendor best practice; first write an official vendor-guidance research record citing official vendor docs, then surface read-only recommendations; no automatic reorder — superseding 2026-12-09 `"should not do"` for the recommendation form only). **Flow 13 (bulk object renaming):** **dropped**. |
| **Q34** | Delivery order & engine | Yes | Deliver in section 16 order (`Steps 1-6` read-only, `Steps 7-11` W0 runs, `Step 12` W0 vendor scripts, `Step 13` W1 promotion last); **every step on Antigravity**. |

**Amendment 2026-12-26 to Q31 (Product Owner; decision 2026-12-25, answer (a), by poll):** an uploaded traffic log may also start
a Flow 9b narrowing run, also when it covers fewer than 90 days, on two conditions: the gaps of the log are shown on the screen,
and the user writes a reason before the run starts. The Q31 row above is unchanged and still holds for a run from `I14` and the
usage ledger. Source: branch `seat/ozan`, commits `03bf3d6bc` (decision) and `80ad495b1` (this amendment).

## What this record authorizes

- Freezing **`docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md`** (`FROZEN (PO 2026-12-18)`) as
  implementation authority for **Steps 1-12** of section 16 (delivered one step per lane on Antigravity):
  - **Steps 1-6 (read-only detection, recommendation & `POL-01` `Report.0`, zero migrations):** timed-rule bounded vs
    open-ended recurring classification (closing `policy_insights_onetime_hours_range_schedule`), plain future-release
    notice on timed-rule extend requests, Flow 1 `>= 90`-day minimum window and package/rule observation gate, S12
    `CREATED_OBSERVED` fix, Flow 9a `S8` broad-rule ranking with the 5-port risky-service table, Flow 3 `k`-rule
    consolidation discovery/preview, Flow 10 pre-change what-if check, and Flow 12 official vendor-guidance research
    record + read-only rule-ordering recommendations.
  - **Steps 7-11 (W0 multi-stage cleanup runs & SHA-256 chained `POL-01` reports):** `policy_cleanup_run` and
    `policy_cleanup_run_step`, Flow 7 on/off + selectable `N`-day settings, object-scope proposal pinning (`objectHash`,
    `REMOVE_OBJECT`, `CONSOLIDATE_OBJECT`, `REMOVE_MEMBER`, `NARROW_RULE`, `CREATED_OBSERVED`, `REPLACE_OBSERVED`), with
    Flyway migration numbers reserved at implementation time via `reserve-migration.sh` (Steps 7 and 10; Step 11 Flow 9b
    additionally gated on `rule_recertification_campaigns__rou_ledger_l10_real_env`).
  - **Step 12 (W0 human-executed vendor script export):** generating vendor-native scripts/batches alongside `POL-01`
    one vendor at a time **only after** a completed official vendor documentation research record for that vendor;
    executed by hand by an administrator as the Q1 operational trial, never by Overwatch.
- Adding backlog items `policy_insights_cleanup__s01_timed_and_unused_90d_gate` through
  `policy_insights_cleanup__s13_w1_trialed_script_promotion` (`P1`, category `product`) and
  `policy_insights_schedule_extend_future` (`P3`, `deferred`), and closing
  `policy_insights_onetime_hours_range_schedule` (`done`).

## What this record does NOT authorize

- **No device write (`CLASS_3_CONFIGURATION_WRITE` or `CLASS_4_POLICY_DEPLOYMENT`):** `Step 13` (W1 execution in
  `ui2-change`) is **NOT authorized** by this record. Under the Q1 + Q21 W1 promotion rule, even after an administrator
  manually trials an Overwatch-generated W0 vendor script and verifies success, enabling Overwatch to execute that
  script requires **its own ratified PO decision record** amending `AGENTS.md` and closing **all Part W prerequisite
  gates (`W-G1..W-G10`)**.
- **No new or changed network-device command, capability-gate row, collection frequency, or command context.**
- **No device write credential, SSH/HTTPS mutation transport, or runtime execution of vendor scripts against any
  firewall or management server.**
- **No `EXTEND_SCHEDULE` implementation now (`Q26`):** timed-rule schedule extension is deferred to
  `policy_insights_schedule_extend_future`; only the plain informational notice is authorized in this release.
- **No Flow 11 (Palo Alto port-to-App-ID migration, deferred), no Flow 13 (bulk object renaming, dropped), and no
  automatic or mutating rule reordering under Flow 12 (read-only recommendation only).**
