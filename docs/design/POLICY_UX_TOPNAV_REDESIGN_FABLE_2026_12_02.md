<!-- RECOVERED PARTIAL 2026-12-07 from the Antigravity session transcript that read this file on 2026-12-03; the original lived only in the deleted worktree nexus-design-policy-ux. 143 of 372 lines recovered. -->
<!-- Fable consultation 2026-12-02T20:42:17Z, model claude-fable-5-2; unaltered output -->

# Changes Screen: All-Vendor Actor Attribution and Before/After Diff UX — Design

- **Status:** DRAFT — consultation output (Fable 5.2, reviewer role), 2026-12-02. Not implementation authority; nothing here approves a command, schema or vendor semantic.
- **Basis:** read-only code audit of this worktree. No test, build or live query was run, so every statement about the live system is an inference from code and the 2026-11-13 measurement record.
- **Examples:** synthetic only (`FW-TANGO-04`, `POLICY-ALPHA`, `admin-a`, `192.0.2.x`).

## 0. Verdict

1. **The three log sources are never joined to rule history in the feed.** `ChangeFeedService.feed` merges seven sources by time only (`ChangeFeedService.java:233-246`). The pills count events per source; they say nothing about attribution.
2. **The one join that exists is Palo Alto only, and narrow.** It covers one trial Panorama and matches only config-log paths that end exactly at a rule entry. Its only recorded measurement (2026-11-13) produced 0 matches.
3. **`UNKNOWN` reasons are computed but dropped before the API.** Stored reason codes never reach the screen, so every cause collapses into one string. That string also mixes two facts: who (actor unknown) and when (time observed at collection).
4. **The diff reader is better than the screenshot suggests, but it is used in only one of the two views.** `Policy -> Changes` and `Policy rule revisions` still render raw `Before: {JSON}` / `After: {JSON}` chips (`PolicyChangesTab.tsx:178-182`).

The first shippable step needs no collector, command or migration: surface the stored state and reason, split actor from time basis, and reuse one diff component. Raising the share of named actors is a separate track of per-vendor PO decisions.

---

## Part A — Actor and provenance architecture

### A1. Current state by vendor

| Vendor | Rule-level actor today | Other stored evidence | Result on screen |
|---|---|---|---|
| **Check Point** | `meta-info.last-modifier` / `last-modify-time` copied to rule extras (`CheckPointPolicyMapper.java:198-200`), then by the history trigger into `changed_by` / `changed_on` (`V150:94-95`). | `CpShowChangesReader` stores published-session counts with an admin HMAC only. It is off unless `UI2_POLICY_CP_SHOW_CHANGES_TRIAL_DOMAIN` is set; I found no such setting in `deploy/`. | A name on added/modified rules. **Removed rules are always UNKNOWN** because the trigger reads the actor from `after_rule`, which is null. |
| **Palo Alto / Panorama** | None in the rule. Resolved by `PolicyChangeActorResolver` from `policy_change_evidence` into `policy_change_actor_link` (V208). | `policy_change_evidence` (Panorama config log; names kept only for change-class entries with a rule reference). `pan_config` chunks (firewall-local config log, shown with the admin as a masked principal). | Almost all UNKNOWN; see A2. |
| **Cisco ASA** | None. Policy is parsed from stored configuration (`AsaConfigPolicyParser`, `AsaPolicyMapper`). | Event intake allowlists 111004/111005/111010 as a collection trigger only; the command text is discarded (`SyslogEventAllowlistParser.java:49,415`). `AsaSavedConfigDiff` holds keyword counts of running vs startup, not a change record. | UNKNOWN, with no source that could ever name anyone. |
| **FortiGate** | None. Policy is parsed from stored configuration; the config header is stripped before hashing (`FortiGateConfigProcessor.java:145`). | Event intake allowlists 44546/44547 as a trigger only. | Same as ASA. |

Not verified in this pass: whether ASA and FortiGate snapshots currently write `policy_rule_history` rows. The feed's own comment names only Check Point and Palo Alto.

Two cross-vendor facts:

- `device_policy_install` stores no actor and keeps one row per device, overwritten (`ChangeFeedService.java:452-457`). "Policy installs: 4" can never attribute anything.
- "Policy change evidence: 202" shows `admin ref` plus 8 hex characters of an HMAC (`ChangeFeedService.adminWords`, `:512-516`). That is not a name. It gives no join key to a rule row and no link from the event.

### A2. Why Palo Alto rows show UNKNOWN — ranked join gaps

| # | Gap | Evidence |
|---|---|---|
| G1 | **Reader and resolver run for one Panorama only.** Every other source returns `OFF` without a call. | `PolicyCompletenessSettings.panConfigLogTargets`; `PanoramaPolicyCollector.java:417`; `deploy/ui2/57-policy-deployment.yaml:159`. |
| G2 | **A rule-field path yields no rule reference.** `PanRuleRef.fromPath` uses a full `matches()` on a pattern that ends at the rule entry. The reader then stores no `admin_name`, because the name is kept only when a rule reference exists. | `PanRuleRef.java:28-31,63-72`; `PanoramaConfigLogReader.java:296-298`; test `aDeeperPathStillNamesNoRuleUnlessItEndsAtTheRuleEntry`. |
| G3 | **Design and code disagree on G2.** The DRAFT design §4.3 says a deeper path "still resolves to the rule entry"; the code and its test say the opposite. | Per AGENTS.md this is reported, not reconciled. It is vendor-semantic UNKNOWN #4 in the design. |
| G4 | **The only measurement found nothing joinable.** 24 change entries, 0 with a rule reference, 0 matched; commits were logged as `Submitted`. Whether the path-kind telemetry added afterwards has been read is not recorded in the repo. | Design §13. |
| G5 | **Deferred rows have no link row and no stored reason.** After 14 days they are never examined again and stay bare UNKNOWN. | `PolicyChangeActorResolver.java:51,86,127`. |
| G6 | **Stored reasons are dropped at the API.** `enrich` passes an UNKNOWN link through untouched; `project` emits `actorState` only for MATCHED/AMBIGUOUS; the frontend type has no third value. | `PolicyChangesService.java:64-68,136-137`; `adminApi.ts:2906`. |
| G7 | **Local and default sections can never be referenced.** `fromSnapshot` returns empty for any section other than the four Panorama pre/post sections. | `PanRuleRef.java:82-88`. |
| G8 | **Firewall config-log chunks (`pan_config`) are not joined at all.** Phase 2 of the design is unbuilt. The 2026-10-17 measurement saw `path` on 6 of 39 firewalls, and about 92% of entries were `commit-all` pushes, which name the pusher, not the rule editor. | Design §3, §5, §8. |

One structural smell to fix before extending the model: "outcome pending" is encoded inside the name text and detected with SQL `LIKE 'submitted by %, outcome pending'` (`PolicyChangeActorRepository.java:78,169`). State must not live inside a principal string.

### A3. Check Point: a correctness caveat

`changed_by` is the rule object's last modifier. The trigger copies it for any detected diff without checking that `last-modify-time` falls inside the collection window. If a diff can arise without the rule object being edited, the screen shows a stale name and time as the author of this change. Whether such diffs occur depends on whether `fn_policy_history_fields` expands referenced object content; it takes the object map as an argument, but I did not read it. Confirm this before building the guard in A4.

### A4. Evidence-safe attribution model

**Two different actors, never merged.**

- **Editor:** who changed the rule.
- **Activator:** who committed, pushed, published or installed.

The resolver already refuses to use the commit admin as the editor; keep that. The activator is shown only on the batch or commit header, labelled "Committed by" or "Installed by". It is never copied onto a rule row.


> **[Recovery gap: lines 66-294 of the original were not recovered.]**

[This policy | All]  Period: Last 30 d ▾   [added 41] [modified 96] [removed 7]   [ Rule name or number ]   More filters ▾   Export CSV
```

- **Period** has presets (24 h, 7 d, 30 d, Custom). Custom reveals the two existing date fields with their GMT+3 labels.
- **Change-type chips** are toggles carrying the counts from `summary.counts`. They replace three of the seven KPI cards.
- **More filters** holds Actor, Changed field, Device and `Include initial captures`. Any active one shows as a removable chip under the row.
- **Applying.** Chips and presets apply at once; text fields apply on Enter or after 250 ms. This removes the `Apply change filters` button (decision D5).

**Summary.** One compact strip replaces the seven cards: total, distinct rules, distinct actors, and initial captures (not shown or included). Keep the `Change summary` label, the skeleton while loading and hatched `UNKNOWN` on failure.

**Rows.**
- **Actor.** `UNKNOWN` becomes a hatched pill with the muted reason "observed by collection". `AMBIGUOUS` becomes an `attn` pill with `Show candidates`.
- **Time.** `Observed at collection` stays a visible caption. A collection time is never shown as a change time.
- **Before and after.** Replace the two chips of raw JSON with a field table: field, before, after. For set-valued fields (source, destination, service, application), show `+ added` and `− removed` members and hide unchanged members behind `Show n unchanged`. A missing side is a hatched `UNKNOWN`, never blank.
- **Reuse, do not rebuild.** `changeDiffModel.ts` already models refs, keys, text and log changes for the Changes screen. The sibling consultation (`CHANGES_ACTOR_AND_DIFF_UX_BRIEF_2026_12_02.md`) owns the shared diff component and its colours. This tab should adopt that component once it lands (decision D3).

### 3.7 aiview and privacy

- The scope bar and picker render only what the API returns, so masked names appear as they do today. `MaskChip` stays in the top bar.
- Keep the `Comment withheld` tag, `Withheld in AIView` for actor candidates, and the masked key of the insights change list.
- Recent policies store ids only.
- All fixtures and previews use the masked pseudonyms and `192.0.2.x`.
- Target tooltips include a serial when the API supplies one. Check that the masked projection omits it before reusing that tooltip in the new targets popover.

---

## 4. Evidence invariants the redesign must hold

Every slice's tests should assert these.

1. `UNKNOWN`, not provable, not evaluated and not collected are always hatched or carry the word. They are never green, never blank, never a bare 0.
2. A zero in a class or type tile is shown as "0" alone only when coverage for that question is complete.
3. `PROVEN`, `SUPPORTED`, `INDICATED`, `NOT_ESTABLISHED` and `NOT_EVALUABLE` have five distinct renderings.
4. `Not shadowed (proven)`, `No full shadow proven` and `UNKNOWN because …` have three distinct renderings.
5. Collapsing hides explanations only. The count, the hatch, the budget warning and the not-evaluated banner stay visible.
6. Management intent is stated in words on every tab; installation and runtime are never implied.
7. Every count names its scope (this policy, or all policies).
8. Red marks a fault or a HIGH finding only. Green marks a verified state only.

---

## 5. Delivery slices

Ordered by PO value against blast radius. Each is frontend only, independently shippable and revertible by one commit. No backend, schema or device-command change is involved.

| # | Slice | Files (`ui2/frontend/`) | Test impact | Risk |
|---|---|---|---|---|
| **S1** | **Changes scoping and one-row filter bar.** Scope toggle, scoped wording, compact summary, hatched actor pill. The before/after field table waits for the sibling diff component. | `src/screens/PolicyChangesTab.tsx`, `src/screens/PolicyScreen.tsx` (pass `selected`) | `tests/PolicyChangesTab.test.tsx` (new scope cases; `Apply change filters` if D5 is approved), `tests/PolicyTabs.test.tsx` | Low |
| **S2** | **Scope bar and picker; tree column removed.** Extract the tree verbatim, add the bar and popover, write `policy_id` to the address, reduce side padding, 40 px tabs. | New: `src/screens/PolicySourceTree.tsx`, `PolicyScopeBar.tsx`, `PolicyScopePicker.tsx`, `src/shell/ScopeBar.tsx`. Changed: `src/screens/PolicyScreen.tsx` | `e2e/screens.spec.ts` (see below), `browser-tests/policy.spec.ts` (container counts need the picker open), `tests/PolicyScreen.test.tsx`, `PolicyAsaFortiGateObjectsAndTree.test.tsx`, `PolicyRestructure.test.tsx`, `PolicyTabs.test.tsx` | Medium |
| **S3** | **Hygiene and Insights triage strips.** Meters, tiles, disclosures, hatched not-evaluated states; colour fixes from section 1.3. | New: `src/screens/PolicyEvidenceStrip.tsx` (meter, tile, disclosure). Changed: `PolicyHygieneTab.tsx`, `PolicyInsightsTab.tsx` | `tests/PolicyHygieneTab.test.tsx`, `PolicyHygieneExpiredWords.test.tsx`, `PolicyInsightsTab.test.tsx`, `PolicyInsightsMerge.test.tsx`, `PolicyInsightsPanWording.test.tsx` (lists now inside disclosures; the two removed selects) | Medium |
| **S4** | **Rules and Objects polish.** Merged toolbar, quick-filter chips, action pill, risk lane, permissiveness Low and UNKNOWN, Objects chips and where-used renderings. | `src/screens/PolicyRuleViewer.tsx`, `PolicyScreen.tsx`, `PolicyDomainTabs.tsx`, `PolicyObjectSearch.tsx` | `tests/PolicyRuleViewer.test.tsx`, `PolicyRuleViewerAsaFortiGate.test.tsx`, `PolicyAsaFortiGateUsageControls.test.tsx`, `PolicyDomainTabs.test.tsx` | Low to medium |
| **S5** | **Shell default.** `EXPANDED_BY_DEFAULT_PX` to 1600; remove the duplicated name and Sign out from the bar. Needs the navigation amendment first. | `src/shell/NavigationRail.tsx`, `TopAppBar.tsx`; `docs/design/NAVIGATION_REDESIGN_2026_11_12.md` (amendment) | `tests/NavigationRail.test.tsx`, `App.test.tsx` | Low in code, gated by D1 |

**S2 change to `e2e/screens.spec.ts` (policy case).** Three edits keep the rest of the walk valid:

1. Before looking for the tree, open the picker when the scope button exists (`getByRole("button", { name: /^Choose policy/ })`). Otherwise fall through to the `No policy snapshot` status as today.
2. Remember the policy button's accessible name before clicking it. The popover closes on selection, so the `aria-pressed` assertion on the button can no longer hold.
3. Replace that assertion with: the scope button's name contains the chosen policy, and `Policy content` > `Policy rulebase` is visible (unchanged).

The group names, the first-button-is-the-header rule and the `Policy <name>` button names all stay, so the walk itself is untouched.

**Every slice:** frontend unit suite, the Playwright specs it names, and the repository privacy gate. Sign-off screenshots are taken under `aiview`.

**Suggested tiers:** S1 and S5 Sonnet at low effort; S2 Sonnet at medium, because of the e2e contract and focus handling; S3 and S4 Sonnet at low to medium, with a reviewer pass on the section 4 invariants.

---

## 6. Decisions for the Product Owner

| # | Question | Recommendation |
|---|---|---|
| D1 | Amend the frozen navigation document so the rail starts folded below 1600 px (stored choice still wins)? | Yes. Without it, S2 still delivers +39 % at 1440 px and the viewer can fold by hand. |
| D2 | Stop drawing Deny in red and Low permissiveness in green? | Yes. It restores the role table: red for fault, green for verified. |
| D3 | Diff colours (green added, red removed): a scoped exception inside the diff component only? | Decide once, in the sibling Changes consultation, and reuse here. |
| D4 | Checkboxes in the picker stay batch-action only, with no multi-policy rule view? | Yes for now. A merged view needs a backend read that does not exist. |
| D5 | Remove `Apply change filters` in favour of immediate apply? | Yes. Keep Enter-to-apply for text fields. |

**Not verified:** nothing was rendered or run. The pixel widths are arithmetic from the source constants; the heights and the Option A bar width are estimates from `sx` values and label lengths. The action-clause values for the quick-filter chips and the current grade-colour mapping were not read and are marked for the implementer to confirm.
