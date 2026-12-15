# PO decision record — path analysis Tufin-parity plan (stage P0)

**Status: RATIFIED** (PO 2026-12-15, in chat). Movement: `DOCS`. Authorizes no code, migration, gate row, device
command, API request or credential; it records the answers to the 16 questions of
`PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` §5.

Source: the Product Owner answered the 16 questions with "Hepsini kabul et" ("accept all"). Every answer below is
therefore that question's Recommendation column of the plan.

## Decisions

| # | Question (one line) | Decision |
| --- | --- | --- |
| Q1 | Who owns the path engine, and what is Tufin's role? | Overwatch owns its path engine. Tufin is a validation oracle (second opinion), never the path authority. This supersedes the "consume Tufin paths" clause of `PRODUCT_DIRECTION_RECORD.md` DR-1 and keeps its "missing evidence stays `UNKNOWN`" clause. It closes contradiction C-1 and `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §10 item 1. |
| Q2 | Does "onboard into inventory" change the 2026-11-14 topology-sources decision? | No. F5, Citrix and APIC stay topology sources with no inventory (C-2 closed). Revisit only if the baseline shows an inventory fact (HA state, health) causes mismatches. |
| Q3 | Integration form of Cisco Nexus and routers | Enrolled read-only network devices on the existing SSH transport; inventory reads only (VRFs, interfaces, routes, FHRP state, ACL sections); no backup or compliance in the first step. No command is approved by this record: each literal still goes through the network-device command gate and PO approval. |
| Q4 | Tufin access (C-5) | A dedicated read-only SecureTrack account, bank-CA TLS, each exact request approved by the PO after measurement; the aiview persona may start masked comparison runs. This record authorizes the P1 work (security review and exact-request gate document), not any request yet. |
| Q5 | Is Tufin output ever an input to Trace? | Never: it never closes an `UNKNOWN` and never sets a next hop. |
| Q6 | Device correlation | Local comparison of proven identifiers plus `security_admin` confirmation; uncorrelated devices are `NOT_EVALUABLE`. |
| Q7 | Sample size, source, strata | 200 flows to start, about 40 per stratum, chosen by the PO with the network team; flows from cutover-assessment uploads may be candidates. |
| Q8 | Parity criteria (plan §3.5) | Starting thresholds accepted: zero untriaged mismatches, zero open confirmed defects, at least 95 % L5 agreement where both decide, decidability within 10 points of Tufin. Reviewed after P2. |
| Q9 | Store comparison outcomes? | In a table (outcomes only, like `path_validation`), so the standing checkpoint can detect regressions. |
| Q10 | Standing checkpoint cadence | Weekly re-run of the fixed sample and on every engine release. |
| Q11 | First F5 pair and APIC fabric | The pair and fabric crossed by the most baseline flows. |
| Q12 | ACI contract evaluation (P5b) in topology-source scope | Yes, as its own freeze after P5a. |
| Q13 | ACI endpoint reads (`fvCEp` / `fvIp`) | Not now; measure the share of mismatches caused by shared bridge domains in P2 first. |
| Q14 | Citrix ADC and Tufin | Keep Citrix in the plan without a Tufin oracle; ask the network team whether Tufin monitors Citrix at all. |
| Q15 | Priority | Raise `topology_sources_apic_citrix_f5` to P1; Phase B items by P2 triage counts. |
| Q16 | Pending answers from the 2026-11-14 Q12 | The PO asks the network team before P3 starts; until then the affected paths stay `UNKNOWN`. |

## Consequences

- C-1, C-2 and C-5 are closed by this record. The plan stays a plan, not a contract.
- P1 (Tufin oracle access: security review, official API reference, exact-request gate document) and P3
  (vendor-semantics freeze, topology-source registry) may start. P2 follows P1.
- Missing evidence stays `UNKNOWN` / `INSUFFICIENT_EVIDENCE`; no fallback authority is invented.
- Warn, do not refuse, operator input on policy grounds (PO 2026-11-18) is unchanged.
