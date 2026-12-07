# PO decision record 2026-12-07 — Policy Insights Part R

Status: RATIFIED (PO 2026-12-07; poll in the PO session).

Inputs: `docs/design/POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md`,
`docs/design/POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN),
`docs/design/PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md` (RATIFIED),
`docs/design/PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (RATIFIED, M1–M4).

## Context

`docs/design/POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` defines how Policy Insights moves from a passive inspection drawer and browser-only `localStorage` list to an actionable daily workbench inside Overwatch Policy Manager, split into two strictly separated parts:

- **Part R (sections 2 and 4.1):** Read-only Action Queues, multi-select baskets, interactive subset reorder/merge previews, server-ledgered proposals with an Approve step pinned to rule/object hashes, one-click `POL-01` reports, passive post-collection observation, and Rule Recertification links — zero device contact and zero write credentials.
- **Part W (sections 3 and 4.2):** Future controlled device execution in reserved Overwatch Change (`ui2-change`), subject to prerequisite gates `W-G1`–`W-G10`, official vendor documentation research, an external decision council, and a separate PO decision record and frozen execution contract.

On 2026-12-07 (poll in the PO session), the Product Owner decided the Part R freeze and the open Part R design questions (`Q-R1`–`Q-R4`).

## Decisions (PO 2026-12-07)

| ID | Decision | Notes |
|---|---|---|
| **1 (Part R / Part W split)** | **Part R (`POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` section 2 and lanes `R-1`..`R-7` in section 4.1) is APPROVED for implementation and frozen.** **Part W (section 3 and section 4.2) stays `DRAFT` (`DO NOT FREEZE`) and prohibited.** | Part R runs strictly over stored database rows inside Policy Manager (`policy` and `report`). Part W remains blocked behind `W-G1`–`W-G10` and constitutional device-write controls (`AGENTS.md`). |
| **2 (`Q-R1`)** | **The `Unused N days` queue defaults to `180` days, with one-click pills `90 / 180 / 365 / Custom`.** | Aligns Policy Insights with `PO_DECISION_RECORD_2026_11_14_RULE_RECERTIFICATION_PRODUCT_ANSWERS.md` (Q4). |
| **3 (`Q-R2`)** | **`policy_proposal_write` = `security_admin` and `onboarding_admin` (plus the future `policy_engineer` role once it exists); `policy_proposal_approve` = `security_admin` alone, with one-click *Propose & Approve*.** | Two-person approval is not required (it stays an optional per-team setting under `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` M4, not part of Part R). Break-glass `root` and `replay_viewer` (`aiview`) are excluded (`403`). |
| **4 (`Q-R3`)** | **`POL-01` ships `PDF`, `CSV`, and a formatted `XLSX` (bold frozen header row, autofilter, column widths; same masking and CSV formula guard).** | Replaces the design's prior *"PDF and CSV only"* recommendation for Lane `R-6`. |
| **5 (`Q-R4`)** | **First vendor for a future Part W pilot remains open.** | Check Point MDS vs Palo Alto Panorama for future `W1` is deferred and does not block any Part R lane. |

## What this record authorizes

- Implementation of **Part R lanes `R-1`..`R-7`** per `docs/design/POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` (sections 2 and 4.1), with the `Q-R1`, `Q-R2`, and `Q-R3` specifications recorded above.
- Registration of **two new non-device `ActionRegistry` actions**: `policy_proposal_write` (`security_admin`, `onboarding_admin`, plus future `policy_engineer`) and `policy_proposal_approve` (`security_admin` alone).
- Reservation of **up to two new Flyway database migrations** via `reserve-migration.sh` (one in Lane `R-4` for the `policy_change_proposal`, `policy_change_proposal_item`, and `policy_change_proposal_event` ledger tables and immutability triggers; and up to one in Lane `R-6` if `report_run.template_id` check constraint widens).
- Addition of **`POL-01`** (`ReportTemplate.POL_01`) supporting **`PDF`, `CSV`, and formatted `XLSX`** (bold frozen header row, autofilter, column widths; same `ReportDocumentMasker` masking and CSV formula guard as `PDF` and `CSV`).

## What this record does NOT authorize

- **No Part W item:** No code, route, pod manifest, database role, capability-gate row, or execution workflow from `POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` section 3 or section 4.2 (`ui2-change`, `CLASS_3_CONFIGURATION_WRITE`, or `CLASS_4_POLICY_DEPLOYMENT`).
- **No device command or gate row:** No new or changed network-device command, capability-gate entry, collection frequency, or command context.
- **No write credential:** No device write credential, SSH/HTTPS mutation transport, or device contact of any kind.
