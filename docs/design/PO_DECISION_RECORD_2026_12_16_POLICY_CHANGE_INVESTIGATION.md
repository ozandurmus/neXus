# PO decision record 2026-12-16 — Policy Change Investigation

Status: RATIFIED (PO 2026-12-16, answers given in the PO chat; quoted verbatim in Turkish below).

Inputs:
`docs/design/POLICY_CHANGE_INVESTIGATION_BRIEF_2026_12_16.md` (brief),
`docs/design/POLICY_CHANGE_INVESTIGATION_DESIGN_FABLE_2026_12_16.md` (external design, Fable 5.2, DRAFT input),
`docs/design/POLICY_CHANGE_INVESTIGATION_REVIEW_CARBON_2026_12_16.md` (external review, Carbon, ACCEPT WITH CHANGES),
`docs/design/POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md` (contract, `DRAFT -- DO NOT FREEZE`; the PO freezes).

## Context

The PO asked for a reliable investigation of who changed which firewall rules in a time range: before/after
source, destination, service and action, an attribution grade instead of a guessed author, and an explicit
statement of coverage. The external design and review agree on the shape (configuration, installation and
enforcement kept apart; last modifier is not authorship; split/merge only as a labelled hypothesis) and disagree on
several source facts; the contract records which side the code supports. Three questions were put to the PO.

## Decisions (PO 2026-12-16)

| ID | Question | PO answer (verbatim) | Decision |
|---|---|---|---|
| **PCI-1** | Who may open the investigation, export it and read the candidate administrators of an ambiguous change? | "Yalnızca security_admin" | The investigation screen, its CSV export and its actor-candidate reads are **`security_admin` only**. Each gets its own `ActionRegistry` action (contract section 4); none rides on `policy_read`. |
| **PCI-2** | How is access to the investigation audited? | "Ayrı bir erişim tablosu" | A **separate, append-only access table** in the Reports R1 / zone-matrix pattern (`V190` audited RPC, `V216`/`V228` `zone_matrix_access_log` with an `AFTER INSERT` trigger into `audit_log`). One row per run, per export and per actor-candidate read, **sanitized metadata only**: no administrator name, rule name, policy name, address or free text. DDL sketch: contract section 9. |
| **PCI-3** | Write the slice 2 (schema) contract now, or after slice 1 ships? | "Evet, ikisi birlikte" | Slice 1 (retained data) and slice 2 (schema) are contracted **together** in one document. Slice 2 covers: a capture ledger (skipped and incomplete publications and ambiguous rule keys recorded so completeness can be stated); the before-rule's last modifier kept for removed rules, labelled **"last modifier before removal"**; definitions of the objects referenced by changed cells as of the change, with a privacy review section; the layer id in the capture context. |

## Constraints recorded with these decisions

- **AIView law (AGENTS.md, level 1) vs PCI-1.** AGENTS.md requires every UI inspection, validation and PO sign-off
  to run under `aiview` (`replay_viewer`) with the masked projection. Read literally, PCI-1 excludes `aiview` from
  the screen. This record does **not** resolve the two silently: the contract defines the full masked projection
  for every field and carries the conflict as open question **PCI-Q1** with a recommendation. Until the PO answers,
  the implementation fails closed (`security_admin` only, `403` for every other role including `replay_viewer`),
  and no real-environment sign-off of this feature can be claimed under `aiview`.
- **Palo Alto actor.** Lane G2550 is fixing a defect where Panorama config-log entries never carry `rule_ref_hmac`
  or `admin_name`, so every Palo Alto actor link is `UNKNOWN` today. The contract assumes no Palo Alto actor exists
  until that fix is on main and validated.
- **Check Point last modifier.** The wording stays fail-closed (`LAST_MODIFIER_ONLY`, "last modifier at collection,
  not proof of authorship") until official Check Point documentation research on `meta-info.last-modifier` and
  `last-modify-time` is done. That research is a listed follow-up, not part of this decision.

## What this record authorizes

- Freezing nothing by itself: the contract stays `DRAFT -- DO NOT FREEZE` until the PO freezes it.
- After the freeze: implementation of slice 1 and slice 2 as the frozen contract states, including three new
  non-device `ActionRegistry` actions (`security_admin` only) and the access table, each migration numbered by
  `reserve-migration.sh` at implementation time.

## What this record does NOT authorize

- No new or changed network-device command, gate row, collection frequency or command context (Check Point
  `show-changes` measurement and Palo Alto config-log rollout remain separate approvals).
- No change to the existing Policy Changes tab routes (`/api/v2/policy/changes`, `.csv`, `/actor-candidates`) or
  their `policy_read` role set; whether they narrow too is open question **PCI-Q2**.
- No raw vendor response retention; no browser-supplied query, command or path.

## Decisions, second round (PO 2026-12-16, PCI-Q1..PCI-Q8; appended, nothing above is rewritten)

The contract's open questions (section 15) were put to the PO in the same chat. Answers quoted verbatim in Turkish.

| ID | Question (short) | PO answer (verbatim) | Decision |
|---|---|---|---|
| **PCI-Q1** | May `replay_viewer` (aiview) open the investigation, masked? | "Evet, sadece maskeli" | **Yes, run route only, masked.** `replay_viewer` gets `GET /api/v2/policy/change-investigation` with the masked projection; never the CSV and never the actor candidates. The AIView-law constraint recorded above is resolved by this answer: inspections and the real-environment sign-off of this feature run under `aiview`. |
| **PCI-Q2** | Narrow the existing Policy Changes routes too? | "İsim görmekte sorun yok ipler maskeli olarak aiview da açılabilir. Security admin herşeyi açık görür." | **No narrowing.** Administrator names are **not masked** in this feature, for `aiview` too; addresses (IPs) and the other device identities stay masked for `aiview`; `security_admin` sees everything unmasked. The existing Policy Changes list, CSV and candidates routes stay exactly as they are (`policy_read`, aiview refused on candidates in the controller). |
| **PCI-Q3** | Actor pseudonym namespace (`OBJ-*` or `USR-*`)? | (settled by the PCI-Q2 answer) | **No actor pseudonym in this feature.** Because administrator names are shown to `aiview`, the investigation's masked projection carries the administrator value as stored; neither namespace applies. Aligning the other screens' actor masking is not part of this decision. |
| **PCI-Q4** | Slice 2: trigger skips only on real gaps? | "Evet, dondur ve geliştir" | Yes, as recommended: the history trigger skips only on real gaps (the `gap()` / `ruleComplete()` rule); advisory failures and the NAT UNKNOWN part no longer block access-rule history. |
| **PCI-Q5** | Object definitions: cap and retention | "Evet, dondur ve geliştir" | 200 objects per revision (`CAP_REACHED` beyond); retention as `policy_rule_history`; revisit after the growth measurement. |
| **PCI-Q6** | Run budget | "Evet, dondur ve geliştir" | Max span 31 days, max 20 policies, max 2,000 replay chains per run; the CSV uses the same caps. |
| **PCI-Q7** | Observed-window fallback horizon | "Evet, dondur ve geliştir" | 24 h, shown on the row. |
| **PCI-Q8** | Shared-rule duplicates | "Evet, dondur ve geliştir" | Count per policy, with a visible shared flag and a "count once" toggle. |

The PO also said, for the whole question set: "Evet, dondur ve geliştir" -- freeze and implement. The contract
`POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md` is therefore `FROZEN -- PO APPROVED 2026-12-16` with these answers
applied (sections 4.2, 5.3, 7, 8, 15).

### Scope note: administrator names and the AGENTS.md sensitive-identity law

AGENTS.md "Sensitive identity reporting law" lists usernames/principals among values not to reproduce
unnecessarily. That law governs what agents and people write into **chat, project docs, Git metadata, shareable
screenshots and support reports**. It does not decide what the product displays to a signed-in role; that is a
product-display decision the PO owns. The PO made it knowingly here: the investigation shows administrator names to
`security_admin` and to `aiview`, while addresses and device identities stay masked for `aiview`. The law still binds
every engineering artifact of this feature: tests use synthetic names only (`ADMIN-X` style), and validation reports
give counts and grades, never names.

### What the second round authorizes

- Freezing the contract with the answers above, and implementing slice 1 (s1a access table + actions + audit, s1b
  read model + routes) now; s1c (screen) and slice 2 follow in their own lanes under the same frozen contract.
- Still not authorized: any device command, gate row, frequency or command context; raw vendor response retention;
  any browser-supplied query, command or path; any change of the existing Policy Changes routes.
