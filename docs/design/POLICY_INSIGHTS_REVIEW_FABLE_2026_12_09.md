<!-- Fable consultation 2026-12-09T09:29:20Z, model claude-fable-5-2; unaltered output -->

# Policy Insights: independent review (Fable, 2026-12-09)

Status: `DRAFT` (consultation output; authorizes nothing). Masked names only.

Method limits: I read the repository with file and search tools only. I could not run `git log` or any test, so ship dates and test results are `UNKNOWN` beyond what documents and `project/backlog.json` record.

## 1. Executive summary

1. Policy Insights is far past the 2026-11-24 plan's P1/P2: 14 insight types, Check Point and Palo Alto, action queues, server-ledgered proposals with approval, the `POL-01` report, passive observation, and CLI parity are all in source.
2. Nothing is `REAL_ENV_VALIDATED`. Every grade, including `PROVEN`, rests on synthetic fixtures and differential oracles; the real-environment checklist is still `DRAFT` and already stale.
3. The weakest evidence stayed weak: I10 (zero hits) can never exceed `INDICATED`, because the service passes no counter window and the counter-samples contract is still `DRAFT -- DO NOT FREEZE` with 12 open questions.
4. Log intake was built by another route (the usage ledger, FROZEN 2026-11-30) and delivers I13/I14. The frozen 2026-11-24 design sections 5.4 and 6.4 (stored tuples, replay equivalence) were never amended and are now contradicted.
5. Project state lags source: Part R, I13/I14 and `POL-01` appear in no live `project/*.json` file or `CURRENT_STATE.md`.
6. Operator gaps: no fleet view, no trend, no risk ranking of broad rules, no link from a finding to the change that caused it, no ASA/FortiGate, and the recertification bridge is unwired.
7. Recommended order: fix state and documents, run the real-environment check, add a fleet overview with trend, decide counter samples, then a risk view and change attribution.
8. Part W (device writes) stays prohibited; nothing here changes that.

## 2. Current state

### 2.1 Insight catalogue on main

Source: `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyInsights.java` (`TYPES` line 53, `VENDORS` line 49). Vendors are CP and PAN; ASA and FortiGate answer `supported=false`.

| Type | Evidence | Grade today | State |
|---|---|---|---|
| I1/I2 full shadow, same/different action | Stored snapshot, `PolicyHygiene` | PROVEN; NOT_EVALUABLE on an incomplete PAN snapshot (`SHADOW_INCOMPLETE`) | Complete |
| I3 union cover | `PolicyUnionCover` | PROVEN, or NOT_EVALUABLE on budget | Complete |
| I4 partial shadow | `PolicyPartialShadow` | PROVEN (same action only) | Complete |
| I5 adjacent merge | `PolicyMerge` | PROVEN | Adjacent, one-cell pairs only |
| I6 overly broad | Stored permissiveness level `High` (lines 575-586) | PROVEN broad; narrowing needs logs | Complete; no risk context |
| I7 safe promote | `PolicyReorder`, `PolicyEffectSignature` | PROVEN (`SAFE` / `SAFE_INSPECTION_CHANGES`) | Complete |
| I8 disabled | Enabled flag plus rule history (`DisabledFact`, lines 208-210) | PROVEN | Complete, with disabled-since states |
| I9 schedule | Hygiene finding plus schedule join | PROVEN, or NOT_EVALUABLE (`SCHEDULE_UNKNOWN`) | Complete; split into three sub-kinds |
| I10 zero/old hits | Stored hit counters | INDICATED only | Partial: `PolicyQueryService.java:1350` passes `Map.of()` as the window |
| I11/I12 objects | CP domain index; PAN object inventory (`PanObjectInsights`) | CP PROVEN/INDICATED; PAN I11 at most INDICATED | Complete; no proposal action |
| I13 unused member | Usage ledger, 90 covered days (`PolicyInsightsUnusedMember.java:26`) | SUPPORTED | Built; depends on daily uploads |
| I14 observed narrower | Ledger observed value sets (`PolicyInsightsObservedNarrower.java`) | SUPPORTED | Built; not an option in proposals |

### 2.2 Surfaces

- **API (read):** `GET .../insights`, `insights.csv`, `insight`, `proposal`, and `POST .../proposals/preview` (`PolicyController.java:66-127`).
- **API (proposals):** list, create, propose-and-approve, get, update, submit, approve, reject, withdraw, clone (`PolicyProposalController.java:52-117`). Approval checks the digest, a complete snapshot and rule drift (`PolicyProposalService.java:226-256`).
- **Storage:** `V344__policy_change_proposal_ledger.sql`, `V353__report_pol01_policy_proposal.sql`.
- **Observation:** a 30-second poll in `ui2-service` compares approved proposals with newer complete snapshots (`PolicyProposalConfiguration.java:45-51`).
- **Screen:** `Policy > Insights`, per selected package only (`PolicyScreen.tsx:916-918`): overview bar, not-evaluated block, queues, basket, saved proposals, report buttons (`PolicyInsightsTab.tsx`).
- **CLI:** `policy-insights`, `policy-insight`, `policy-proposal`, and the `policy-proposal-*` set (`PolicyProposalCli.java:64-87`).

### 2.3 Built but not reachable or not effective

- **Recertification bridge.** `PolicyRecertificationBridge` has no implementing bean in `src/main`; both services default to `UNWIRED` (`PolicyQueryService.java:124`, `PolicyProposalService.java:82`). Recertification badges never render in production.
- **I10 window parameter.** It exists and is tested, but is never fed.
- **Upper-bound (legacy) hygiene mode.** `PolicyHygiene.analyzeLegacy` (line 169) is not wired; its design is `DRAFT`.
- **I13/I14.** They show "under observation" until an operator has uploaded enough covered days; ledger steps L1-L3, L10 and L11 are still `planned` in `project/QUEUE.md`.

## 3. Plan versus built

| Requirement (source) | State | Note |
|---|---|---|
| Policy-only insights, any package (brief §1) | PARTIAL | CP and PAN only; ASA/FortiGate `supported=false` |
| Grades, never percentages (design 3.1) | DONE | A counted share is shown after the counts (`PolicyInsightsTab.tsx:84-91`) |
| Package numbers (design 3.2) | DONE | See contradiction C3 |
| Q1 Check Point first, then Palo Alto | DONE | |
| Q2 inspection-change label | DONE | `I7_INSPECTION` |
| Q3 anchors | DONE | |
| Q4 counter samples at each collection | NOT STARTED | Contract `DRAFT -- DO NOT FREEZE` since 2026-11-26 |
| Q5 narrowed rule kept as logged catch-all | NOT STARTED | No narrowing option in proposals |
| Q6 log tuples kept 90 days, encrypted | CONTRADICTED | Ledger decision D15 narrows it to observed value sets; aggregates are kept longer |
| Q7 human-readable change list, no scripts | DONE | `POL-01`; no command text |
| Q8 interval boxes with budget; revisit after measurement | PARTIAL | Counters exist; no real package measured |
| Q9 no layer crossing; section by choice | DONE | `acrossSections` |
| Log attribution by rule identity (design 5.3) | DONE via the ledger | Decision D17 |
| Narrow rules from observed flows (design 6.2) | PARTIAL | I14 proposes cells; steps 4-6 (rule grouping, replacement) are not built |
| Replay equivalence with logs (design 6.4) | NOT STARTED | The ledger stores no tuples to replay |
| Real-environment validation P1/P2 (design §9) | NOT STARTED | Checklist is `DRAFT`; no result recorded |
| Part R lanes R-1..R-7 | Code present for all seven | No project-state record; see C6 |
| R-7 recertification link | PARTIAL | Seam only, unwired |
| Part W | NOT STARTED, prohibited | Correct |

### Contradictions to report (not reconciled)

- **C1.** `POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN) §5.4 and phases P4/P5 describe monthly stored tuple sets and replay. `RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md` (FROZEN) delivers daily aggregates instead. Two frozen documents disagree and the earlier one carries no supersession note.
- **C2.** The unused threshold has three values: 180 days in the Insights queue (`policyInsightActions.ts:574`), 90 days as the installation default (`policyScheduleSettingsApi.ts:13`, V364), and 90 covered days for I13. Whether the V364 setting overrides the Insights default is `UNKNOWN`. The same package can show two different "unused" counts on the Hygiene and Insights tabs.
- **C3.** `POLICY_INSIGHTS_P1_NOTES.md` says I3 is not counted as decided and calls it an open PO question; `PolicyInsights.java:331` counts it.
- **C4.** The real-environment checklist states that I5 and the proposal route are not on main. Both are.
- **C5.** CLI help says approval is "never the author" and items are "1 to 200" (`PolicyProposalCli.java:70,78`). The service allows 1000 items (`PolicyProposalService.java:43`) and shows no author check in `approve`; the repository layer was not read. The PO decided `security_admin` acts alone.
- **C6.** Live `project/*.json` and `CURRENT_STATE.md` contain no mention of Part R, `POL-01` or I14. `policy_insights_p2` is still `in_progress`, and the active build line is dated 2026-11-29.
- **C7.** The file name `..._LEDGER_AMENDMENT_DRAFT_...` carries a `FROZEN` status line.

## 4. Improvements

**Evidence semantics**

- "N of M rules decided" means "shadow status known", not "reviewed" or "clean". The headline needs that wording.
- I10 stays `INDICATED` indefinitely, yet the Unused queue offers disable and delete. The warning is present; the grade cannot improve until samples or ledger coverage exist.
- Every `PROVEN` carries `INSTALL_STATE_NOT_VERIFIED`. Policy install monitoring P1 is live; whether its data can be joined per package is `UNKNOWN` and worth checking.
- Observation concludes removal from an absent rule key. For name-fallback keys a rename looks like a removal; whether observation treats `identity_fallback` items differently is `UNKNOWN`.
- The observation baseline is an in-memory map (`PolicyProposalService.java:401`). Behaviour after a restart or with two replicas is not shown to be idempotent.
- Check Point cluster counter aggregation and the uncollected Check Point inspection setting remain `UNKNOWN`. "No behaviour change" on Check Point depends on the second.

**Usability**

- No fleet view: the tab needs a package selected first, and `policyInsightsTab.tsx` has no cross-package summary. A team with dozens of packages cannot see where to start.
- No trend. Insights are computed on read and never stored, so "are we improving" cannot be answered.
- Type codes (I1-I14) are operator-facing. Queues help; the list, CSV and report still use codes.
- Broad rules are a flat list with no ranking by exposure.

**Performance**

- Hygiene results are cached for 4 packages with 2 compute slots (`PolicyQueryService.java:1005,1045`); proposals for 4 (`PolicyProposalView.java:40`). Browsing a large estate recomputes constantly.
- A stacked proposal on one 10,000-rule layer costs 45-49 s CPU (P1 notes, P2c-2b). The preview allows 100 subjects inside one request.
- No measurement exists on a real package; real rule counts are `UNKNOWN`.

**Consistency**

- Zone matrix verdicts and Insights do not reference each other.
- Proposal items cap at 1000 on the server and 500 in the browser basket (`policyInsightActions.ts:520`).

**Validation gaps**

- No real-environment run for P1, P2, Part R, Palo Alto, I13/I14 or `POL-01`.
- Source-port families in `PolicyRegion` were flagged for review before I4 went to Palo Alto; whether that happened is `UNKNOWN`.

## 5. What the feature should do

| Capability | Fit | Verdict |
|---|---|---|
| Unused, shadowed, redundant, expired, disabled rules | SEE/VERIFY | Have; validate |
| Fleet overview and trend per package | SEE | Do next |
| Measured counter window for zero-hit rules | VERIFY | Do next (decision needed) |
| Risk ranking of broad rules (zone pair, exposed service, closed table) | VERIFY | Do next |
| "Finding introduced by change X" from the change feed | TRACE | Do next |
| Recertification input (findings feed campaigns, kept-with-reason feeds history) | OPERATE | Do next once the recertification contract freezes |
| Object cleanup actions in proposals | OPERATE | Do next (small) |
| Narrowing as a proposal option, with the Q5 catch-all stage | OPERATE | Could do later; needs ledger real-environment evidence |
| ASA/FortiGate policy-only insights | SEE | Could do later; depends on `asa_fortigate_policy_model` |
| What-if check for a planned rule (shadowed, redundant, zone violation) | VERIFY | Could do later |
| Replay equivalence against logs | VERIFY | Could do later; needs a storage decision |
| NAT rulebase, IPv6, application-aware analysis | VERIFY | Could do later; each needs vendor semantics |
| Controlled execution (Part W) | RECOVER/OPERATE | Only through gates W-G1..W-G10 |
| Probability of "unused", weighted risk percentages | none | Should not do |
| Generated vendor command scripts outside Part W | none | Should not do |
| Automatic approval, automatic cleanup, counter resets | none | Should not do |
| Reordering for throughput | none | Should not do; the design excludes it |

## 6. Roadmap

Each step ships alone with an operator-visible result.

| # | Step | Result | Gate |
|---|---|---|---|
| 1 | State and document repair: record Part R/I13/I14/`POL-01` in project state, add a supersession note to the 2026-11-24 design, refresh the checklist, fix CLI help | Documents match source | PO decision for the frozen-design note (D1) |
| 2 | Real-environment run on one CP package and one PAN device group, including proposals and `POL-01` | MATCH/MISMATCH counts; budget-hit share | REAL-ENV |
| 3 | Unify the unused threshold | One number across Hygiene, Insights and reports | PO decision (D3) |
| 4 | Fleet Insights overview: queue counts per package, sorted | "Where do I start" page | New storage of counts per collection needs a frozen contract |
| 5 | Trend from the same stored counts | Line per package over collections | Same contract |
| 6 | Counter samples, Check Point lane | I10 can reach SUPPORTED on Palo Alto; a measured window on Check Point | Contract freeze; one month of sampling; official documentation research for Check Point aggregation; no new device command |
| 7 | Broad-rule risk view (join with zone matrix and a closed service table) | Ranked broad-rule queue | PO decision (D5); zone matrix contract check |
| 8 | Change attribution on new findings | "Introduced by" on a finding | None beyond tests; aiview masking sweep |
| 9 | Object options in proposals (`REMOVE_OBJECT`, `CONSOLIDATE_OBJECT`) | Object cleanup in `POL-01` | Part R amendment; migration if a CHECK widens |
| 10 | Recertification bridge wired | Badges and campaign link | Blocked on recertification contract freeze |
| 11 | Narrowing option from I14 with staged catch-all | Narrowing in proposals | Contract amendment; ledger L10 REAL-ENV first |
| 12 | ASA/FortiGate policy-only insights | Two more vendors | `asa_fortigate_policy_model` REAL-ENV |

No step needs the network-device command gate. Step 6 would need it only if the Check Point aggregation question required a new read; that would be a separate PO decision.

## 7. Decisions for the PO

**D1. Resolve C1 (2026-11-24 design versus the ledger).**
Recommendation: mark design §5.4, §6.4 "with logs", and P4/P5 as superseded by the ledger amendment, and keep the rest frozen.
- Alternative: build tuple storage as designed. Pro: enables replay. Con: a second log store beside the ledger, at a volume the ledger was designed to avoid.

**D2. Counter samples.**
Recommendation: answer the 12 questions and freeze, Check Point first, sampling switched on by the PO.
- Alternative: drop samples and rely on ledger coverage. Pro: one evidence path. Con: I10 stays `INDICATED` for every rule that does not log, and ledger step L11 never arrives.

**D3. One unused threshold.**
Recommendation: the V364 installation setting is the single default (set it to 180 to keep Q-R1), with pills as a per-view override.
- Alternative: keep 180 in Insights and 90 in Hygiene. Con: two counts for one package.

**D4. Real-environment run now, or after more features.**
Recommendation: now, before step 4. A mismatch found later invalidates more work.
- Alternative: after the fleet view. Pro: nicer demo. Con: trust unproven for longer.

**D5. Risk ranking model.**
Recommendation: a closed, PO-approved points table (as the permissiveness table), shown as reasons, never a percentage.
- Alternative: no ranking. Con: broad rules stay an unordered list.

**D6. Store insight counts per collection (steps 4-5).**
Recommendation: yes, counts and closed words only, with retention matched to rule history.
- Alternative: compute the fleet view on demand. Con: the 4-package cache makes it unusably slow; no trend.

**D7. I3 in "decided" (C3).**
Recommendation: keep the code's behaviour and correct the notes; the checklist identity already accounts for it.
- Alternative: revert to shadow-engine-only counts. Pro: equals the Hygiene tab exactly. Con: hides a proven result.

**D8. Narrowing in proposals before ledger validation?**
Recommendation: no; wait for L10.
- Alternative: ship with a warning. Con: proposals built on unvalidated log attribution.

**D9. Replay equivalence.**
Recommendation: defer; decide only after L1 sizing shows what a tuple store would cost.

**D10. Q-R4 (first Part W vendor).**
Recommendation: leave open; nothing depends on it before W-G1.

## 8. Risks and open UNKNOWNs

- **Trust risk.** An approved proposal labelled "no behaviour change" has never been checked on a real package. One mismatch after a change-board approval would damage the feature more than a delay.
- **Check Point "no behaviour change".** It depends on whether an access rule carries an inspection or logging setting the mapper does not collect (P1 notes, P2c-1).
- **Check Point counters.** Cluster aggregation and reset behaviour are not established; official documentation research is required before any SUPPORTED claim.
- **Scale.** Real rule counts, layer shapes and budget-hit rates are unmeasured; the single-layer proposal cost is the known bad case.
- **Ledger dependency.** I13/I14 depend on a manual daily upload nobody has run in the real environment; export size is unmeasured.
- **Observation robustness.** Restart and multi-replica behaviour, and name-fallback identities, are unverified.
- **State drift.** Until step 1 is done, a cold session reading project state will not know Part R exists.
- **Not read in this pass:** `PolicyProposalObservation.java` body, `JooqPolicyProposalRepository`, `PolicyProposalReportBuilder`, the zone matrix and recertification contracts beyond status lines, most tests, and `project/build_history.json` entries. Claims above rest only on the files cited.


<!-- stderr -->
Warning: this sign-in ends between 2026-12-16 and 2026-12-19 (in 7 days at the earliest). Renewing it does not move those dates. Run claude auth login before then, or use claude setup-token for unattended jobs.
