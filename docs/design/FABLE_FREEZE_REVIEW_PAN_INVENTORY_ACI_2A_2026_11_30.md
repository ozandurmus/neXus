<!-- Fable consultation 2026-11-30T19:20:06Z, model claude-fable-5-1; unaltered output -->

Verification done. Writing the review now.

# Freeze review, 2026-11-30 (REVIEWER, read-only)

Repository facts cited by both documents were checked against the current worktree (HEAD `6d70f20d`). All load-bearing PAN facts (F1, F3, F7-F10, F20, F21, F23, F26, gate rows) hold; line numbers drift by one to three lines in `PolicyInsights.java`, `PolicyDomainIndex.java` and `PolicyPrivacy.java` only.

## 1. `PAN_POLICY_OBJECT_INVENTORY_CONTRACT_2026_11_30.md`

**Verdict: FREEZE_WITH_EDITS.** No new device command, no gate row needed (the collector's request set is unchanged and PANINV-12 pins it). Storage has retention (3.5), rollback (3.7) and a dry-run gate (3.6). Four defects must be fixed; the rest are wording.

Defects:

1. **Internal contradiction S3 vs R1** (`:172` vs `:334`). S3's engine consequence says a reference from an ancestor never resolves to a device-group object; R1 says rules and groups of S's ancestors can reference R. Fail-closed over-counting is fine, but it must be stated as a deliberate conservative rule under S11, not as a semantic claim that contradicts S3.
   Edit `:334`: "R1. Rules of scopes in V(S) can reference R (S3). Group members of S's ancestors are additionally counted as references because S11 is UNKNOWN; this is over-counting, not a resolution claim."

2. **UNKNOWN silently narrowed: dynamic address groups** (`:346-347`, `:351`). DAG membership semantics are declared UNKNOWN, yet the `INDICATED` guard only checks for a DAG inside V(S). A DAG in Shared or an ancestor is pushed to the same firewalls and may match R by tag. Under the UNKNOWN law the guard must cover the whole chain.
   Edit `:346-347`: "V(S), S and every ancestor of S hold no dynamic address group when R is in the `address` family". Same change at `:351` and PANINV-15 `:411`.

3. **GC "referenced" predicate omits checkpoint links** (`:267-268` vs `:260-261`). G-4 says a checkpoint carries generation links, but 3.5 defines unreferenced as "no manifest row and no `pan_policy_snapshot_scope` row". A generation named only by a `policy_unit_checkpoint` can be deleted after 24 h; G-4's re-map covers correctness but the contract should say so explicitly, or protect the link as the Check Point GC does (F19 names `policy_unit_checkpoint`).
   Edit `:268`: add "or no `policy_unit_checkpoint` row whose links name the generation (F19 parity)", or add "Checkpoint links are not protected; G-4 re-maps a dangling link."

4. **Name-bearing column without redaction registration** (`:196`, `:219-220`). `scope_name` is a device-group name. The repository convention (`V217__cutover_assessment.sql:131-144`) registers such columns in `audit_redaction_policy`; 3.1 says "grants and audit context follow the newest migration" but never names the registration.
   Edit `:219`: "`scope_name` is registered in `audit_redaction_policy` (tier 2, 'device-group name'); no other column carries operator or device names."

Wording edits (quotable):

- `:26` "These are the 'two approved Panorama reads'" misnames five signed-off gate rows (`gate_registry_fixture.yaml:3569-3652`). Replace with "The contract stays inside these five signed-off gate rows (`pan_policy_shared`, `pan_policy_device_group`, `pan_policy_devicegroups`, `pan_policy_hierarchy`, `pan_policy_predefined_applications`)."
- `:179` "(F14)" for `Metadata.targets` points at the storage fact; change to "(`PanoramaPolicyCollector.java:219-220`)".
- `:199` `attempt_status IN ('RESOLVED','COLLECTION_FAILED')` mixes an object-status word with a `CapabilityState` word. Add after the table: "`attempt_status` is a storage column, never emitted as `capability_state`; readers map it to the capability vocabulary at the boundary (`CAPABILITY_STATE_VOCABULARY_AND_PRESENTATION.md` §4.4)."
- `:376`, `:406` "(opus: migration)" and "(sonnet: engine and tab words)" are model-brand tier names. AGENTS.md "AI reasoning / movement routing" keeps those in `CLAUDE.md`. Replace with "(reasoning tier: high, storage migration)" and "(reasoning tier: standard)".
- `:17` "as of main `17c22029`" should be refreshed to the freeze commit, since three files have drifted.

Checked and not defects: identity handling (`ref` is length-prefixed UUIDv3, `PolicySnapshot.java:213-216`; names byte-exact; `scope_name` never a join key); raw-evidence law (hash over canonical parsed items, external-list `auth/*` excluded, `PanoramaPolicyMapper.java:448-451`); FROZEN parent agreement (I11 never `PROVEN` without the vendor report matches `POLICY_INSIGHTS_DESIGN_2026_11_24.md:136`; I12 same-scope rule is stricter than `:137`, which is allowed); S5 Shared-override disagreement kept UNKNOWN; §1.7 inaccuracies are reported, not edited.

## 2. `ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md`, step 2a only

**Verdict: DO_NOT_FREEZE as written for 2a.** The Q9 Trace caveat part of row 2a is already shipped (`:570-573`) and is not in question. The remaining 2a content (watch record, upload attribution, Packet Analysis link, state-handling setting) has no storage, rights, retention or audit definition, and one part treats an unmeasured vendor field as readable. These are additions the document must carry before a freeze, not new features.

Defects:

1. **Storage and migration undefined** (`:369-379`). The watch record stores operator-typed cutover time, window, target refs, linked case ids and "top one-sided tuples of the segment (from uploads)". No table, CHECK guard against raw rows, audit trigger, or `audit_redaction_policy` registration is specified, unlike step 1 (`:252-258`, `V217__cutover_assessment.sql:1-3`, `:131-144`). Tuples are address-bearing content.
   Edit, add to 5.4: "Storage: `cutover_watch` (opaque id, segment id and revision, operator-entered cutover time, window start/end, actor, audit as `cutover_segment`) and `cutover_watch_signal` (bounded tuples, at most 50,000, same no-raw CHECK as `cutover_assessment_flow`; tuple columns tier-2 in `audit_redaction_policy`). Uploads are read once in memory and discarded, as in step 1."

2. **Retention decided but not carried** (`:53-54`, `:638`; PO record `PO_DECISION_RECORD_2026_11_14_ACI_SEGMENTATION_SUPPORT.md:32`). The PO set 90 days for watch records. Section 0 defers it to "when watch records exist"; 2a creates them, so the rule must be in 2a.
   Edit, add to 5.4: "Retention: signal tuples of watches older than 90 days are removed by `CutoverFlowRetention` in the same bounded passes; the watch row, its states and counts are kept with the segment."

3. **Rights unspecified** (`:367-389`). Which action opens, refreshes or closes a watch, and whether `replay_viewer` may read it, is not stated. Step 1 names `cutover_assessment_read` / `cutover_assessment_write` (`:261-262`, `ActionRegistry.java:35-39`).
   Edit, add: "Watch open, upload and close require `cutover_assessment_write`; the view requires `cutover_assessment_read`, replay_viewer masked. No new action."

4. **Packet Analysis link crosses a rights boundary** (`:379`). A watch view that renders case detail would expose Packet Analysis findings to roles without `packet_analysis_read`; aiview holds the masked PA view only (`PO_DECISION_RECORD_2026_10_18_AIVIEW_PACKET_ANALYSIS_RUN.md:13-15`).
   Edit `:379`: "Linked Packet Analysis cases are stored as opaque case ids; the view shows the id and a link only, the case itself opens under its own `packet_analysis_read` check and masking; a deleted case shows 'case no longer available'."

5. **Unmeasured vendor field treated as readable** (`:359`, `:374`, `:564`). The Palo Alto zone-protection "Reject Non-SYN TCP" / "Asymmetric Path" values are per zone-protection profile with a `global` option that defers to a device-wide setting rated LOW (`:293`). The view shows the setting "per target". Also, the PAN configuration collector keeps per-category counts only (`PaloAltoConfigStreamProcessor.java:32-45`); no zone-protection value is parsed and no raw config is retained, so a parse-scope extension of the collector plus a measurement record is required before any `DROPS` / `PASSES_SILENTLY` is shown. Vendor semantics law applies.
   Edit `:374`: "Per target and arriving zone of the typed zone pair: `DROPS` / `PASSES_SILENTLY` / `UNKNOWN`. Until the Palo Alto field has a measurement record (configuration sample read through the masked path), and whenever a profile value is `global` or absent, the state is `UNKNOWN`. No other vendor's setting is read in 2a." Edit row 2a `:564`: replace "if it is a parse-scope extension" with "after its measurement record; parse-scope extension of the existing configuration read, no new command".

6. **Signal derivation must not use the generic action vocabulary** (`:38-40` vs `:356`). The closed generic `drop/deny` words (PO 2026-11-30) identify a dropped flow, not an out-of-state drop. `ONE_SIDED_SIGNAL_SEEN` (`:382`) needs the vendor's measurement record, as 2a-1 says.
   Edit `:381`: add "A generic `drop`/`deny` action never produces `ONE_SIDED_SIGNAL_SEEN`; without that vendor's measurement record the upload path is `NO_SIGNAL_SOURCE` for one-sided signals."

7. **Acceptance criteria gap** (`:654-656`). ACI-5 and ACI-6 cover assessments and APIC only.
   Edit ACI-5: append "and watch storage contains no raw row or file content"; ACI-6: append "including the watch view and its tuples".

Wording edits:

- `:679-680` "both on `main` (not on `main` yet)" is contradictory; keep one.
- `:5` status line should state which sections are frozen by this decision ("Sections 5.4 and row 2a FROZEN; sections 6 and 2b remain DRAFT"), otherwise the document's single status line governs everything.

No new device command is introduced by 2a (row 2a "New reads: None" holds, provided defect 5's edit is applied). Debugs stay out (`:313-314`). Watch states never use "healthy" or green (`:382`), consistent with ACI-1.

## Recommendation

Freeze the PAN contract after the four defect edits and the wording edits in one pass. Hold 2a of the ACI design until section 5.4 carries storage, rights, retention, Packet Analysis link rules and the measurement-record gate for the Palo Alto setting, then re-review that section only. Next movement: `DOCS` at standard reasoning for both edit passes.
