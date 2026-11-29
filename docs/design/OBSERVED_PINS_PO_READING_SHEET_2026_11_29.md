# Observed pins: one Product Owner reading sheet (2026-11-29)

## Status

DRAFT - 2026-11-29. A reading sheet for the Product Owner. It approves nothing, freezes nothing, changes no contract
text and must not be cited as authority. Every row states a fact about today's code (what a seeded oracle pinned as
`OBSERVED_`) next to the question the contract leaves open; the `Recommended` column is an engineering suggestion, not a
decision, and no row is settled until a Product Owner answer is recorded in its own record. Written from source and
tests only: no device was contacted, no configuration text was read, no command exists or is proposed. Anything the
repository does not prove is marked `UNKNOWN`. Every example is synthetic (`FW-TANGO-04`, `192.0.2.0/24`,
`198.51.100.0/24`); no real name, address or serial appears here.

Backlog items served: `script_execution_module`, `zone_matrix_delivery`, `aiview_masking_leak_audit`,
`asa_fortigate_policy_model`, `rule_recertification_campaigns` (their `docs/history/backlog/*.md` queue-truth lines of
2026-11-29 name these open wordings). A few pins belong to the policy collection and lookup items instead
(`policy_collection_gaps`, `aci_segmentation_step1`); they are in section 6 so that no pin is left out.

## 0. How to read this sheet

**Recount (origin/main `5f7677b9`).**

```
grep -rn 'OBSERVED_' ui2 --include='*Test.java' --include='*.test.ts' --include='*.test.tsx'
```

- 182 matching lines in 33 test files.
- 106 of them are pinned test methods (`grep -rhE 'void [A-Za-z_]*OBSERVED_|it\("OBSERVED_'` over the same files); the
  rest are comments, javadoc and assertion labels inside those tests.
- 130 distinct `OBSERVED_...` names in all (the 106 methods plus 24 labels and constants); every one is written out in
  a row below, so the sheet can be checked with `grep -c` per name.
- Not counted: the production-code hits of the same word in `ConfigurationJobExecutor`, `HttpsInventoryJobExecutor`,
  `InventoryJobExecutor`, `ViolationsTab.tsx` and `violationFilters.ts` ("observed" as a product field, no test pin of
  the same name).
- `@Disabled` pins with DEFECT or contract wording, still disabled on this commit: 6 (section 7, Q1-Q5).

**Columns.** `Silent clause` is the contract clause that does not decide the case (`none found` when no clause covers
it). `Today` is what the pinned test asserts, checked by opening the test. `Recommended` comes first, before the other
reading, as the PO-question practice asks (`107699f5`); `keep` means leave the behaviour and the pin as they are,
`change to ...` names the other behaviour. `If read the other way` is the consequence of the non-recommended reading.
A row marked `no decision needed` (ND) is a representation detail with no security or evidence meaning; the PO may
skip it. Rows whose change would touch a contract, a migration, masking or authorization are repeated as questions in
section 7.

**Coverage by section.**

| Section | Rows | Test files |
| --- | --- | --- |
| 1 Script execution (`S-`) | 18 | `ScriptSettingsVersionRunSnapshotOracleTest`, `ScriptKindNameBodyValidationOracleTest`, `ScriptRunDispatchSequenceOracleTest`, `ScriptRunNotifierDecisionOracleTest`, `ScriptEgressDeviceCorrelationOracleTest`, `ScriptRunEgressProtectionOracleTest` |
| 2 Zone matrix (`Z-`) | 30 | `ZoneMatrixDraftEditSequenceOracleTest`, `ZoneMatrixPublishGateOracleTest`, `ZoneMatrixSummaryViewProjectionOracleTest`, `ZoneMatrixEvidenceReportOracleTest`, `ZoneMatrixContentPartitionHashOracleTest`, `ZoneMatrixTemplateOracleTest`, `ZoneMatrixRunLifecycleSequenceOracleTest`, `ZoneMatrixNatBoundsSoundnessOracleTest`, `ZoneMatrixViolationFiltersOracle.test.ts` |
| 3 aiview masking (`M-`) | 20 | `PrivacyMaskingResponseBodyAdviceTreeOracleTest`, `TopologyNameTextMaskerLeakOracleTest`, `SubnetPreservingIpMaskerLeakOracleTest`, `LogMaskingLeakOracleTest`, `PolicyPrivacyTreeOracleTest`, `CutoverPrivacyTreeOracleTest`, `PseudonymRegistryPostgresOracleTest`, `OfflineAnalysisRawViewApiTest`, `ScriptExecutionControllerAiviewProjectionOracleTest` |
| 4 ASA and FortiGate (`A-`) | 8 | `HaPolicyPairingOracleTest`, `HopNatAsaFortiGateOracleTest`, `AsaConfigRelationOracleTest` |
| 5 Rule recertification (`R-`) | 8 | `PolicyScheduleOracleTest` (`RuleObjectUsageOracleTest` carries no pin of its own; it only points at M-18) |
| 6 Policy collection and lookup (`P-`) | 6 | `ZoneUniverseDecisionOracleTest`, `CheckPointPaloAltoLookupOracleTest`, `PanPredefinedApplicationsOracleTest`, `CpGatewayFieldPresenceOracleTest` |

## 1. Script execution (`script_execution_module`)

Controlling text: `SCRIPT_EXECUTION_CONTRACT.md` (FROZEN) with Amendment 2026-11-18 and Amendment 2026-11-18 (b);
`PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md` (the product rule: warn, do not refuse, except
technical impossibility).

| ID | Pin | Silent clause | Today | Recommended | If read the other way |
| --- | --- | --- | --- | --- | --- |
| S-01 | `ScriptSettingsVersionRunSnapshotOracleTest`: `OBSERVED_aDisabledScriptStillRunsOnRunNow` | 3.4 (`enabled=false` fires nothing; Run now submits the same job) | Run now of a disabled script is accepted and recorded as a MANUAL run; the schedule itself still fires nothing | **keep** - Run now is an explicit operator act; the 2026-11-18 record refuses only technical impossibility | Refused with a reason: the operator must enable the script first, which also arms its schedule |
| S-02 | same class: `OBSERVED_theNextFiresPreviewIgnoresEnabled` | 3.6 (next five fires), 3.4 | A disabled script still shows five next fires | **keep** and label the preview "disabled" in the screen - the preview is a property of the schedule field | Empty preview: the operator cannot check a cron expression before enabling |
| S-03 | same class: `OBSERVED_reorderedCredentialRefsAppendAVersion` | Amendment (b) item 10 ("changing `credential_refs`") | The same references in another order append a version (same body, same set); an equal list with a duplicate appends none | **keep** - an extra version is harmless and visible; whether the order matters to the runner's alias naming is `UNKNOWN` (not checked here) | Set comparison: one version fewer, but a reorder that does matter to the runner would go unrecorded |
| S-04 | same class: `OBSERVED_runAsIsCaseSensitive` | 3.3 (`run_as` role, default `role:operator`) | `ROLE:OPERATOR` is refused; surrounding spaces are stripped (`  role:viewer ` is accepted) | **keep** - fail-closed on a role token | Case-folding: a spelling variant would be accepted as a role |
| S-05 | same class: `OBSERVED_anEgressOnlyChangeLeavesTheVersionTargetsAndMovesTheRunSnapshot` | Amendment item 2 ("the version records `egress_device_targets`"); 3.1 ("every save is a new version") | A settings-only change of egress rewrites the script's device targets without a new version; the current version row keeps the targets of its creation; the next run records the new targets | **keep** - the run record, not the version row, shows which device path a run had; the test class calls it by design. A sentence in the contract would remove the doubt | Append a version per egress change: version history then shows device-path changes, at the price of a longer history and a contract amendment |
| S-06 | same class: `OBSERVED_aBlankNotifyInSettingsIsRefusedButBlankAtCreateIsNone` | 3.1 (`notify` values) | Blank `notify` at create means `none`; the same blank in a settings change is refused | **keep** - an empty form field cannot switch notifications off by accident | Blank accepted as `none` in settings: simpler, but a stray empty field silences notifications |
| S-07 | `ScriptKindNameBodyValidationOracleTest`: `OBSERVED_unknownFileExtensionIsRefusedEvenWithAValidExplicitKind` | Amendment item 3 (names only `.bat`/`.cmd` as refused; the record allows refusal only for technical impossibility); 3.1 `kind` | A file `run.v2` with explicit kind `sh` is refused `UNSUPPORTED_SCRIPT_KIND` | **change to** accept when an explicit valid kind is given - the script is runnable, so the refusal is not technical impossibility | Keep the refusal: the operator renames the file; extension and kind can never disagree silently |
| S-08 | same class: `OBSERVED_explicitNameSuffixTakesPartInKindResolution` | 3.1 (`name`, `kind`); Amendment item 3 | A kind-like name suffix picks the kind when there is no file, a mismatch is refused `KIND_EXTENSION_MISMATCH`, a name ending `.cmd` is refused with the batch-file reason although the body is `sh`, and a file extension wins over a name suffix | **keep** - a refusal here costs one rename and catches a mislabelled script | The name never takes part: kind comes only from file or explicit kind; a `.cmd`-named `sh` script becomes accepted |
| S-09 | same class (ND): `OBSERVED_leadingDotOnlyFileNameHasNoExtensionAndKeepsTheDotAsName`, `OBSERVED_trailingDotFileNameDropsTheDotFromTheName`, `OBSERVED_nameMadeOfDotsOnlyIsAccepted`, `OBSERVED_refusalPrecedenceKindBodyThenName` | 3.1 (name grammar not stated for these shapes) | `.sh` keeps the dot as its name; `a.` becomes `a`; names of dots only (`..`, `.`) are accepted (the test says no code uses a name as a path; not re-checked in production code); when several refusals apply the order is kind, empty body, size, UTF-8, name, exists | **no decision needed** - name shapes and which refusal shows first; keep | A stricter grammar would refuse names no run depends on |
| S-10 | `ScriptRunDispatchSequenceOracleTest`: `OBSERVED_secondMaskingLayerCannotMaskACredentialThatStoppedResolvingBeforeFinish` | 3.3 (output masked through the same masker); Amendment item 5 (the runner masks the released values) | The service re-resolves the declared credentials at finish; a credential deleted or rotated between start and finish is no longer known, so a value the broker failed to mask is stored as it is; only the broker's first layer protects it | **change to** withhold the output when a declared reference no longer resolves - see **Q6** | Keep: one masking layer fewer in a rare race |
| S-11 | same class (ND): `OBSERVED_abortAfterCloseAtTheDispatchEpochAnswersOkAndChangesNothing`, `OBSERVED_runClosedOutsideTheServiceKeepsItsSessionUntilAbortOrExpiry` | 3.3 (script session revoked when the run ends) | Abort after a close answers 200 and changes nothing; a run closed outside the service (no product path does this) keeps its session until abort or its lifetime | **no decision needed** - keep; 200 versus 409 is a status-code detail and the second case has no product path | 409 on abort-after-close: callers see an error for a harmless repeat |
| S-12 | `ScriptRunNotifierDecisionOracleTest`: `OBSERVED_aNotifyModeBeginningWithBothOrSmtpRequestsChannelsByPrefix` | 3.1 and 3.5 (`notify` is a closed set); an "unknown requests no channel" rule: `none found` | A spelling that merely begins with `both` or `smtp` requests channels; the database CHECK keeps such a value from being stored, so it is unreachable today | **change to** exact matching (no behaviour change today; removes a latent over-send if the CHECK is ever loosened) | Keep: a future looser CHECK would send mail or syslog for a typo |
| S-13 | same class: `OBSERVED_anOutcomeWordIsNotFlattenedBecauseTheStoredSetIsClosed` | 3.5 (message fields) | A CR, LF or quote in the outcome word would go unchanged into the syslog line and the mail subject; unreachable because the stored outcome set is closed (V258 CHECK) | **change to** flatten control characters in the outcome word (defence in depth, no visible change today) | Keep: header injection is blocked by the CHECK alone |
| S-14 | same class (ND): `OBSERVED_theFailureOnlySkipOutranksAnUnconfiguredRelayOnASuccessfulRun`, `OBSERVED_aLowercaseSuccessWordIsNotSuccess` | 3.5 ("on failure only"; reason order not stated) | A successful run of a failure-only script on an unconfigured relay is recorded `failure_only`, not `smtp_not_configured`; a lowercase `success` is an unknown word and is sent as a failure | **no decision needed** - keep; reason order is a label, and the second case is unreachable (closed set) and errs towards the louder alert | Other reason order: a different label on the run |
| S-15 | `ScriptEgressDeviceCorrelationOracleTest`: `OBSERVED_integerAndShortIpv4SpellingsAreReadAsTheAddressTheyDenote`, `OBSERVED_zeroPaddedOctetIsReadAsDecimalNotOctal`, `OBSERVED_hexAndOctalPrefixedOctetsAreNotLiteralsAndNeverCorrelate` | Amendment item 2 (warn when a declared egress host matches an enrolled device's management address) | The service reads spellings the way the broker's Java resolver does: an integer or three-part spelling is the address it denotes, `192.0.2.010` is `.10` (a C resolver reads `.8`), hex and octal-prefixed octets are not literals and never correlate | **keep** - the warning follows what the run pod can actually dial | Read as a C resolver: warn for spellings the pod cannot dial and miss ones it can |
| S-16 | same class: `OBSERVED_integerBeyondTheIpv4RangeIsNoAddress` | Amendment item 2 | `4294967296:22` is no address here (Java reads it as `0.0.0.0` by overflow), so a stored `0.0.0.0` device is not warned for that spelling | **keep** - an edge of an edge; both readings are fail-visible in the declared list | Warn for the overflow spelling too: one more warning for a spelling nobody types |
| S-17 | `ScriptRunEgressProtectionOracleTest`: `OBSERVED_ipv4Compatible_is_allowed`, `OBSERVED_nat64WellKnownPrefix_is_allowed`, `OBSERVED_sixToFour_is_allowed` | Amendment (b) item 3 (protected cluster, node and database addresses are blocked; IPv6 forms that embed an IPv4 address are not mentioned) | IPv6 forms that embed a protected IPv4 address (IPv4-compatible, NAT64 well-known prefix, 6to4) are allowed; they reach it only through a translating gateway | **change to** unwrap the embedded IPv4 and apply the IPv4 rules - see **Q14** | Keep: no translator is known to exist in the cluster (`UNKNOWN`, not checked) |
| S-18 | same class: `OBSERVED_siteLocal_is_allowed`, `OBSERVED_uniqueLocalOutsideClusterRanges_is_allowed` | Amendment (b) item 3 (decides the two cluster ranges and link-local only) | Site-local `fec0::/10` and unique-local `fc00::/7` outside the two cluster /32 ranges are allowed | **keep** - blocking unique-local would break legitimate internal targets; site-local is deprecated and unrouted | Block both: safer on paper, and refuses internal v6 targets operators may declare |

## 2. Zone matrix (`zone_matrix_delivery`)

Controlling text: `ZONE_MATRIX_CONTRACT.md` (FROZEN, revision 2) and its Amendment 2026-11-23; clause numbers below are
its sections. `ZM-n` are its acceptance criteria (10.2).

| ID | Pin | Silent clause | Today | Recommended | If read the other way |
| --- | --- | --- | --- | --- | --- |
| Z-01 | `ZoneMatrixDraftEditSequenceOracleTest`: `OBSERVED_deletingAZoneDropsItsCellsEvenConfirmedOnes` | 3.1 (zones), 3.4 and 6.1 (confirmed references) | Deleting a zone drops all its cells, confirmed ones included, with no refusal | **keep** and show the count of dropped confirmed cells before the edit - nothing is lost for good because full draft revisions go to the append-only revision table (3.5) | Refuse deleting a zone that holds a CONFIRMED cell: protects the compliance statement but blocks a legitimate clean-up; the product rule prefers a warning |
| Z-02 | same class: `OBSERVED_renamingOrReRolingAZoneKeepsItsConfirmedCells` | 3.4 and 6.1 ("a change to the cell" resets the reference; rename and role change not listed) | Renaming a zone or changing its role keeps the zone id, so its cells stay and their confirmations stay; role-seeded cells are not re-seeded | **keep** for a rename; **change to** reset to PROPOSED on a role change - see **Q11** | Role change keeps a confirmation given for another role pair |
| Z-03 | same class: `OBSERVED_aRationaleOnlyChangeKeepsTheConfirmation` | 3.4 (reset on statement, services or severity) | A rationale-only change keeps CONFIRMED | **keep** - matches the literal 3.4 list | Reset on rationale: compliance reconfirms for a wording fix |
| Z-04 | same class: `OBSERVED_aReferenceTextChangeResetsTheConfirmation` | 3.4 (reset list names three fields, not the reference text) | A change of the reference text resets CONFIRMED to PROPOSED and clears the confirmer | **keep** - fail-closed; compliance confirmed exactly that text (6.1: "exactly as entered"); add the field to the 3.4 list at the next amendment | Keep a confirmation across a changed reference text: the confirmation then covers text compliance never saw |
| Z-05 | same class: `OBSERVED_aDefaultChangeLeavesConfirmedCellsConfirmed` | 3.4 | A change of the version default touches no explicit cell, so confirmed cells stay confirmed | **keep** - cells are explicit | Reset every cell on a default change: unrelated confirmations lost |
| Z-06 | same class (ND): `OBSERVED_validationBeforeTheEditBeatsAStaleRevisionButValidationInsideLosesToIt` | 3.4 (`REQUEST_CHANGED`; no order against input errors) | For a stale and invalid request, input parsed before the edit wins, input checked inside the edit loses to `REQUEST_CHANGED` | **no decision needed** - keep; both refusals block the edit | Fixed order: a different error code first |
| Z-07 | same class and `ZoneMatrixContentPartitionHashOracleTest` (ND): `OBSERVED_zoneNamesRefuseOuterSpacesAndAreUniqueIgnoringCase`, `OBSERVED_serviceSetNamesAreUniqueIgnoringCaseButLookedUpExactly`, `OBSERVED_nameRulesBeyondTheContractText` | 3.1 (unique, 1-64, no control characters; presentation only, the zone id is the identity) | Outer spaces are refused, a no-break space at the edge is accepted, names are unique ignoring case, two Unicode-normalization forms count as different names, an upper-case hex zone id is refused, empty zone lists and block-less zones are accepted, a duplicate service collapses to one and a duplicate block is accepted; service set lookup is case-exact | **no decision needed** - keep; stricter than the text or harmless | Looser or stricter names change only what an operator can type |
| Z-08 | `ZoneMatrixDraftEditSequenceOracleTest`: `OBSERVED_aTemplateImportResetsTheVersionDefault` | 6.1 (the "any other pair" row is the version default) | Importing the template (replace) overwrites the editor's default with `DENY_ALL` / `MEDIUM` | **keep** - the statement can only tighten, and a lowered default severity is a loosening that 3.5 makes the publish diff flag | Import leaves the default alone: the template's last row then is not applied |
| Z-09 | `ZoneMatrixPublishGateOracleTest` (ND): `OBSERVED_PUBLISH_REFUSAL_ORDER`, `OBSERVED_CHECK_REASON_ORDER`, `OBSERVED_check_reason_differs_from_publish`, `OBSERVED_self_approval_before_name_refusal` | 3.4 (lists the refusals, fixes no order) | `publish` applies: aiview or root not eligible, stale request, self-approval, a refused spelling of a name, compliance role, nothing to publish, rationale; the draft view's check names `NOTHING_TO_PUBLISH` first, so for a draft equal to the active version it differs from `publish`; a participant's own refused spelling stays `SELF_APPROVAL` (pinned by ZM-22) | **no decision needed** - keep; every order refuses | A fixed order only changes which reason text shows first |
| Z-10 | same class: `OBSERVED_zm_stricter_same_person` (with the "canonicalization comparison" lines) | 3.4 ("the same canonicalization the failover approval uses") | The zone matrix's own canonical form also strips a leading non-ASCII space, so it calls two spellings one person where the failover form says different; the effect is a refusal (`SELF_APPROVAL`) | **keep** - it never calls one failover principal two people; the contract sentence could say "at least as strict as" | Use the failover form only: a leading em-space spelling becomes a way to look like a second person |
| Z-11 | same class: the "OBSERVED_ both 'different' for spellings of one synthetic name" line | 3.4 (two different people by canonical id) | A trailing no-break-space spelling of one name is a different person in both canonical forms | **change to** also normalize or refuse a trailing no-break space (fail-closed) - see **Q12** | Keep: whether an identity provider can emit such a spelling is `UNKNOWN` |
| Z-12 | same class: `OBSERVED_ZONE_WITHOUT_ADDRESSES_REMOVED`, `OBSERVED_ZONE_WITHOUT_ADDRESSES_ADDED_WITH_AN_ALLOW_ANY_CELL`, `OBSERVED_SERVICE_SET_RENAMED_WITH_THE_SAME_CONTENT` | 3.5 (loosening list) | Removing or adding a zone that has no addresses, or renaming a service set with unchanged content, is no loosening change | **keep** - a zone without addresses matches nothing; a rename changes no content | Flag them: extra rationale prompts for edits that change no verdict |
| Z-13 | same class: `OBSERVED_DEFAULT_TIGHTENED_ALLOW_LISTED_TO_DENY_ALL`, `OBSERVED_DEFAULT_SEVERITY_RAISED` | 3.5 ("the version default changed" is a loosening) | Tightening the default statement is flagged `DEFAULT_CHANGED` (an over-report); raising the default severity is not flagged | **keep** - matches the literal list and errs towards a rationale prompt | Flag only real loosening: fewer prompts, and the literal 3.5 reading is dropped |
| Z-14 | same class: `OBSERVED_ADDRESSES_LEAVE_UNASSIGNED_INTO_A_ZONE_AS_STRICT_BUT_WITH_A_LOWER_SEVERITY`, `OBSERVED_UNASSIGNED_SHRUNK_LOOSER_ONLY_TOWARDS_A_ZONE_WITHOUT_ADDRESSES`, `OBSERVED_unassigned_shrunk_without_grown_flow`, `OBSERVED_DENY_ALL_TO_ALLOW_LISTED_WITH_NO_SERVICES` | 3.5 (severity downgraded, addresses moved between zones, `UNASSIGNED` shrunk, statement relaxed) | Addresses leaving `UNASSIGNED` into a zone with a lower severity is not flagged; a shrink that is looser only towards a zone without addresses is flagged `UNASSIGNED_SHRUNK`; `DENY_ALL` to `ALLOW_LISTED` with no services is flagged `STATEMENT_RELAXED`; in seeded pairs where the contract-only model requires no rationale the code flags `UNASSIGNED_SHRUNK` alone (over-report, counted as `OBSERVED_unassigned_shrunk_without_grown_flow`) | **change to** flag the lower-severity case (3.5 lists a severity downgrade); keep the over-reports - see **Q12** | Keep: a severity drop through address moves needs no rationale |
| Z-15 | `ZoneMatrixSummaryViewProjectionOracleTest` (ND): `OBSERVED_zeroPaddedLimitIsAcceptedUpToSevenDigitsAndRefusedBeyond`, `OBSERVED_policiesNotEvaluatedAndByVersionKeepTheStoredOrderAndAreNotSorted` | 7.1 (screen; query limit and Coverage order not stated) | `0000007` reads as 7, eight digits are refused `INVALID_LIMIT`; policies, not-evaluated and by-version keep the stored (catalog) order | **no decision needed** - keep; refusals are fail-closed and order is display | Sorted lists: a different display order |
| Z-16 | same class: `OBSERVED_notEvaluatedPoliciesDoNotMakeTheHeadlineALowerBound` | 7.2 ("never 0 or green unless every covered policy is CURRENT and COMPLETE and nothing is NOT_EVALUABLE or UNKNOWN"); ZM-35 speaks of covered policies only | When every covered policy is CURRENT and COMPLETE and an ASA-class policy is not evaluated, the headline stays exact (`0 rules violate ...`); the row shows the not-evaluated count beside it | **change to** a lower bound ("at least N" / "no proven violations in evaluated rules") whenever any in-scope policy is not evaluated - see **Q13** | Keep: the headline counts covered policies exactly and the same row lists what is not covered |
| Z-17 | `ZoneMatrixEvidenceReportOracleTest`: `OBSERVED_reversedAndEqualPeriodsAreJudgedLikeAnInstantTodayAndNotAsAnEmptyInterval` | 7.3 (period-based: findings open at any time in the period, resolved within it) | A reversed or equal period is judged like an instant, not as an empty interval; undecidable rows stay `UNDECIDABLE` | **change to** refuse a reversed period (`from` after `to`) and keep an equal period as an instant query - see **Q15** | Keep: a reversed period returns a non-empty report that reads like data |
| Z-18 | same class: `OBSERVED_rowsThatTieOnEverySortKeyFollowTheSuppliedOrder` | 7.3 (findings table; no last sort key) | Rows tying on all five sort keys keep the caller's order, so the printed order depends on the input order | **change to** add the finding identity as the last sort key (a deterministic report; the stored file's sha256 is audited, 7.3) | Keep: ties need two same-named rules in one policy with the same cells, so it is rare |
| Z-19 | same class: `OBSERVED_anOpenFindingCarryingResolvedAtIsJudgedOnItsFirstObservedDateUnlessResolvedAtIsInsideThePeriod` | 7.3 | A finding not RESOLVED yet carrying a `resolvedAt` is judged as open unless `resolvedAt` is inside the period (then a member as resolved-within) | **change to** `UNDECIDABLE` for such inconsistent data - the report already has that class | Keep: inconsistent data decides inclusion |
| Z-20 | same class (ND): `OBSERVED_aCellListedTwiceInOneRowIsCountedTwice` | 7.3 (per-cell counts) | A row listing the same cell text twice counts it twice; rows of one evaluation never repeat a cell | **no decision needed** - keep; unreachable | Dedupe: same totals for real data |
| Z-21 | `ZoneMatrixContentPartitionHashOracleTest` (ND): `OBSERVED_unknownOrMissingSchemaAndUnreadableTextAreRefusedAsIllegalState` | 3.5 (canonical JSON, sha256), 8.1 | Stored content with an unknown or missing schema or unreadable text is refused as an illegal state; a stored non-canonical block is refused, never rewritten | **no decision needed** - keep (fail-closed) | Rewriting stored content: silent change under a published hash |
| Z-22 | same class: `OBSERVED_aLoneSurrogateHashesLikeAQuestionMark` | 3.5 (version content hash), 3.1 (no control characters; surrogates not mentioned) | A lone surrogate in a name hashes like `?`: two different names give the same sha256, and `validate()` passes | **change to** refuse a lone surrogate at validation (it cannot be stored as UTF-8 faithfully, so this is technical impossibility, not a policy refusal) | Keep: two contents with one hash; practically unreachable from the screen |
| Z-23 | same class (ND): the comment in `blocksAreRefusedNotCorrected` (an `OBSERVED_` question on `ZoneBlock`) | 3.1 (canonical CIDR) | The record constructor checks host bits and prefix but not that the start lies inside the address family; the two production call sites in `ZoneBlock.java` build blocks from parsed text | **no decision needed** - keep; reachable only by direct construction | A constructor range check: more code for an unreachable case |
| Z-24 | `ZoneMatrixTemplateOracleTest`: `OBSERVED_managementCountsAsAProductionRoleForNonProduction` | 6.1 uses "production roles" without listing them | `MANAGEMENT` counts as a production role, so `MANAGEMENT -> NON_PRODUCTION` is `DENY_ALL` / `HIGH` (stricter than `MANAGEMENT -> any role`, `ALLOW_LISTED`) | **keep** and list the production roles in the next amendment | `MANAGEMENT` not production: the cell becomes `ALLOW_LISTED` / `MEDIUM`, looser |
| Z-25 | `ZoneMatrixRunLifecycleSequenceOracleTest`: `OBSERVED_collectionTriggerDoesNotRetrySaturatedOrInterruptedRunOfTheSameSnapshot` | 5.1 (own bounded pool; a refused or killed run ends FAILED; retry not stated) | A collection-triggered run refused by a full pool or cut by a pod kill is not retried for the same snapshot; the next completed collection, a new version or an on-demand submit runs it | **keep** - a retry loop could re-create the overload the bound prevents | Retry: fresher coverage after an outage, plus a retry storm risk |
| Z-26 | same class: `OBSERVED_timeLimitCountsFromExecutionStartNotFromQueueing` | 5.1 and 9 (30 s hard ceiling per run) | The ceiling counts from the start of execution; time queued behind the two workers is not counted, so a run can finish more than 30 s after its RUNNING row was written | **keep** - the ceiling protects CPU and heap while executing; the queue itself is bounded (64) | Count from the row: runs time out while waiting under load |
| Z-27 | same class: `OBSERVED_startupRecoveryFailsRunsAnotherPodIsStillExecuting` | 5.1 ("a run left RUNNING by a pod kill is set FAILED at startup") | Recovery cannot tell a killed pod from one still shutting down: it fails every RUNNING run; the old pod's late result is discarded and the policy keeps its previous COMPLETE run | **keep** - fail-closed; partial findings never become visible | A pod heartbeat per run: more state and a migration |
| Z-28 | `ZoneMatrixNatBoundsSoundnessOracleTest`: `OBSERVED_ipv6OnlyOriginalDestinationGivesAnEmptyIpv4Bound` | 5.6 (NAT dual view), 7.3 limitations (IPv4 only in the first delivery) | A rule whose original destination is IPv6 only resolves to an empty IPv4 range; the bound is not unresolved when the translation resolves | **keep** - sound for an IPv4 engine (the rule matches no IPv4 address) until IPv6 is in scope | Mark unresolved: `NOT_EVALUABLE` noise for rules that cannot match IPv4 |
| Z-29 | `ZoneMatrixViolationFiltersOracle.test.ts`: `OBSERVED_year_0000_to_0099_is_refused_by_the_calendar_check_and_shows_as_not_recorded` | none found (UI filter; 7.1 screen) | The calendar check refuses years 0000-0099 (`Date.UTC` maps them to 1900-1999), so a placeholder such as `0001-01-01` shows "Not recorded" | **no decision needed** - keep; unreadable stays visible as not recorded | Accept the year: a placeholder date reads as a real, very old observation |
| Z-30 | same file: `OBSERVED_future_first_observed_matches_no_range` | none found (7.1; every age is the age of the evidence) | A `first_observed_at` in the future (clock skew) matches no range and not "Not recorded", so the finding disappears under every first-observed choice except "Any" | **change to** read an age below zero as zero for filtering only (the finding stays visible; its stored date is still shown) | Keep: a finding silently hidden by a skewed clock |

## 3. aiview masking (`aiview_masking_leak_audit`)

Controlling text: `AGENTS.md` "Mandatory AIView inspection & post-parsing masking law" (no raw topology identity in an
aiview answer); `PRIVACY_AND_DATA_HANDLING.md`; `ADVISORY_MATCHING_CONTRACT.md` section 8 for the advisory keys. No
document found fixes the pass-through key sets or the masker's boundary rules; those rows say `none found`. The open
decision the queue-truth line names (how aiview sees operator-typed free text) is M-20; the shared cause "a string under
an opaque key passes whatever its shape" is **Q7**.

| ID | Pin | Silent clause | Today | Recommended | If read the other way |
| --- | --- | --- | --- | --- | --- |
| M-01 | `PrivacyMaskingResponseBodyAdviceTreeOracleTest`: `OBSERVED_listOfScalarStringsUnderAPassThroughKeyStaysVerbatim`, `OBSERVED_aStringUnderAPassThroughKeyStaysVerbatim` | none found | A string, or a list of scalar strings, under a pass-through key (`flags`, `node_ids`, `hold_reasons`, `platform`, `device_id`) is kept; a hostname or address placed there would reach aiview; a nested container is masked | **change to** pass such values through the registered-name masker (a value equal to a registered name is a name) - see **Q7** | Keep: relies on every producer writing only ids and closed words there |
| M-02 | same class: `OBSERVED_aValueTheMaskersDoNotKnowIsNotMaskedUnderAnUnspelledKey` | none found | A cold masker (no registered name, no estate dictionary) cannot recognise a hostname or serial by shape under a near-miss key (`serialNumber`, `Hostname`); the exactly spelled keys mask by kind | **keep**, and have the build confirm the registry is warm before the first aiview answer (`UNKNOWN` here) - see **Q7** | Shape-based recognition: false positives on ids |
| M-03 | same class: `OBSERVED_advisoryRowTextPassesOnlyWithAnAdvisoryId` | `ADVISORY_MATCHING_CONTRACT.md` section 8 says advisory text is public and shown as plain text; the key list itself: none found | The four advisory keys (for example `version`) pass on a row carrying an advisory id and are masked as text everywhere else | **no decision needed** - keep | Mask always: version strings read as addresses |
| M-04 | same class (ND): `OBSERVED_binaryAndPrimitiveArraysAreNotInspected` | none found | A byte array or primitive array is left as is (no controller body carries one today) | **no decision needed** - keep | A converter for arrays that do not occur |
| M-05 | same class: `OBSERVED_aLowerSnakeCaseKeyIsAFieldNameEvenWhenItIsARegisteredName`, with `PolicyPrivacyTreeOracleTest`: `OBSERVED_mapKeysAreNeverMasked` and `CutoverPrivacyTreeOracleTest`: `OBSERVED_aFieldNameIsKeptVerbatimWhateverItIs` | none found | Map keys are never masked; a lower snake or lower camel case key is a field name even when it equals a registered name (a hostname has no underscore); no payload is keyed by data today | **keep** - masking keys would rename real fields (`fortinet_conversion`); the oracles plant values under keys, so a data-keyed payload would show up there | Mask keys equal to registered names: breaks field names |
| M-06 | `TopologyNameTextMaskerLeakOracleTest`: `OBSERVED_second_pass_remasks_a_pseudonym_word_glued_by_a_hyphen` (and the `@Disabled` `DEFECT_second_pass_remasks_a_pseudonym_word_glued_by_a_hyphen`) | none found | A second pass over already masked text masks more when a registered name equals a vocabulary word glued by a hyphen; never less, so no raw name leaks | **keep** - see **Q4** | Idempotent masking: would exempt more than today, which could leak |
| M-07 | same class (ND): `OBSERVED_registered_name_equal_to_another_names_pseudonym_is_remasked_not_idempotent`, `OBSERVED_non_ascii_letter_next_to_a_name_counts_as_a_boundary_so_the_name_is_masked` | none found | A registered name equal to another name's pseudonym is masked again; a non-ASCII letter next to a name counts as a boundary so the name is masked | **no decision needed** - keep; both mask more | Narrower rules: leaks in the coincidence cases |
| M-08 | same class: `OBSERVED_case_variant_text_of_a_registered_name_survives_unmasked_in_all_five_kinds`, `OBSERVED_case_variant_gets_the_same_pseudonym_but_is_masked_only_once_registered_itself` | `AGENTS.md` identity law (no case normalization unless proven) against the masking law; none found for masking | The text masker is case-sensitive: `fw-tango-04` is not masked when `FW-TANGO-04` is the registered name, in all five kinds; the pseudonym derivation upper-cases its input, so the variant gets the same pseudonym once registered itself | **change to** case-insensitive text masking of registered names - see **Q8** | Keep exact-case: a differently cased spelling of a hostname stays readable |
| M-09 | `SubnetPreservingIpMaskerLeakOracleTest`: `ipv6_OBSERVED_labelGluedToLeadingDoubleColonLiteralIsReadAsScopeOperator` | none found | `peer:::2001:db8:7` is left unmasked (read as a label and a scope operator); with a space (`peer: ::2001:db8:7`) it is masked; a dotted IPv4 tail is still masked | **change to** mask it - see **Q9** | Keep: avoids masking scope-operator text such as `label::name` |
| M-10 | `LogMaskingLeakOracleTest`: `OBSERVED_with_a_masked_address` (also named `OBSERVED_ADDRESS_PERMUTED_AGAIN` in its comment), `OBSERVED_with_a_host_key_value`, `OBSERVED_with_a_serial_key` | none found | Masking a masked line again never reveals anything; it changes it only for masked addresses (a new permuted address), values under a serial key (tokenised again) and values under a host key (one host label token) | **no decision needed** - keep | Idempotent re-masking: needs a marker on masked values |
| M-11 | same class (ND): `OBSERVED_IPV6_HOST_CONTEXT_FORM`, `OBSERVED_ADDRESS_FORM_DEPENDS_ON_EARLIER_LINES` | none found | An IPv6 address after a host keyword or key masks as a host label plus seven permuted groups; the form depends on earlier lines of the same request; neither form shows a raw group | **no decision needed** - over-masking, not a leak; keep | One clean address form: needs a fixed order of learning |
| M-12 | same class: `OBSERVED_PSEUDONYM_SHAPED_SPELLING_KEPT`, `OBSERVED_CASE_VARIANT_SURVIVORS` | none found (identity law) | The upper-case spelling of a registered mixed-case device name is shaped like a pseudonym and stays readable; the registered spelling is masked; in the 300 generated case-variant lines the pinned survivor count is 0 (another rule masks them) | **change to** the same case rule as M-08 - see **Q8** | Keep: the pinned count of 0 does not cover a pseudonym-shaped spelling |
| M-13 | `PolicyPrivacyTreeOracleTest`: `OBSERVED_aBareNameListUnderAnOpaqueKeyPassesVerbatim`, `OBSERVED_orderBeforeAndAfterCarryBareStringsVerbatim`, `OBSERVED_extrasReferenceFieldsPassLikeRefs` | none found | Bare strings under opaque-id keys (`ruleIds`, `objectIds`, `refs`, `members`, order `before`/`after`, the extras fields `install-on`, `vpn`, `time` ...) pass unchanged; a nested map in the same list is masked | **change to** the registered-name pass of M-01 - see **Q7** | Keep: a mapper that wrote a bare name there would leak |
| M-14 | same class: `OBSERVED_gateShapedTextPassesBecauseTheGateCannotTellANameFromAToken` | none found | Gates that return text unchanged by shape (cursor, an IPv4 lookup address or range, `native-type: token`, a lower-case `extra:` cell) also pass a name of the same shape; IPv6 and dotted hostnames do not pass | **keep** - the lookup address is the operator's own input echoed back; the others are server-issued tokens | Mask the shaped values: breaks cursors and vendor schema tokens |
| M-15 | `CutoverPrivacyTreeOracleTest`: `OBSERVED_aDeviceOrPolicyIdUnderAnOpaqueKeyStaysVerbatimWhateverItsShape`, `OBSERVED_aRuleViewKeepsItsOpaqueIdFieldsVerbatim` | none found (the code fixes no shape for a stored device or policy id: 1..200 characters, no control characters) | `targetDeviceId`, `targetPolicyId`, `oldPolicyId`, `oldDeviceId`, `deviceId` and a rule view's `ruleId`/`refs` pass verbatim whatever their shape; a hostname-looking id would reach aiview; name, section name and comment are masked | **change to** the registered-name pass of M-01 - no safe shape rule can be written from the code - see **Q7** | Keep: operator-supplied ids are passed on as they are |
| M-16 | `PseudonymRegistryPostgresOracleTest`: `OBSERVED_exhaustedCandidatesReturnTheFirstCandidateOfAnotherRawKeyAndStoreNothing` | none found | When every candidate belongs to another raw key, the claim returns the first candidate of another key and stores nothing: two real names read as one pseudonym, from any pod; once a free candidate is offered the later claim stores a different pseudonym | **change to** a keyed gap token instead of another name's pseudonym - see **Q10** | Keep: two names collide in aiview output when the candidate list is exhausted |
| M-17 | same class: `OBSERVED_anEmptyCandidateListThrowsIndexOutOfBoundsForAnUnclaimedRawKey` | none found | An empty candidate list throws `IndexOutOfBoundsException` for an unclaimed raw key and is ignored for a key that has a row | **change to** a clear refusal (same Q) | Keep: an exception type that reads as a bug |
| M-18 | `OfflineAnalysisRawViewApiTest`: `OBSERVED_anIdentityHoldingReplayViewerAndARawViewRoleIsMasked` | `RULE_OBJECT_USAGE_CONTRACT.md` ROU-6 (raw view for roles other than the replay viewer; mixed holders not stated) | An identity that holds the replay viewer role and a raw-view role gets the masked answer (`X-Nexus-Masked: true`) | **keep** - fail-closed - see **Q16** | Raw wins for a mixed holder: a replay-viewer assignment stops masking |
| M-19 | `ScriptExecutionControllerAiviewProjectionOracleTest`: `OBSERVED_credentialStoreReferenceIdsOfOpaqueShapePassToAiview` | Amendment 2026-11-18 item 5 (credential-store reference ids are opaque ids); aiview exposure not stated | A credential-store reference id of opaque shape reaches aiview unchanged, like a device id | **keep** - ids, not secrets; consistent with device ids - see **Q7** | Mask or withhold reference ids: aiview cannot relate a run to its references |
| M-20 | same class: `OBSERVED_anUnenrolledHostnameInAScriptNamePassesBecauseNothingCanRecogniseIt` | none found | A hostname the estate does not know, typed into a script name or a warning, passes; a registered name or an address in the same text is masked | open - this is the pinned finding class of `KNOWN_LEAKS` in `AiviewFailoverIncidentsSweepTest`; see **Q7b** | - |

## 4. ASA and FortiGate policy model (`asa_fortigate_policy_model`)

Controlling text: `PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_14_ASA_FORTIGATE.md` (FROZEN; `A0-ASA-n`,
`A0-FG-n`), `PO_DECISION_RECORD_2026_11_14_ASA_FORTIGATE_POLICY_MODEL.md`. The 2026-11-29 queue-truth line also waits on
the two `@Disabled` pins A0-FG-11 and A0-FG-19 (section 7, Q3).

| ID | Pin | Silent clause | Today | Recommended | If read the other way |
| --- | --- | --- | --- | --- | --- |
| A-01 | `HaPolicyPairingOracleTest`: `OBSERVED_DanglingDeviceDerivedReferenceIsHashedLiterallyAndDiverges` | none found | A reference that names no object stays a literal; a device-derived id that dangles makes the two members' hashes differ | **keep** - fail-closed: a difference is reported, not hidden | Treat a dangling reference as equal: a real difference could hide |
| A-02 | same class: `OBSERVED_NullCellDiffersFromEmptyCell`, `OBSERVED_NullCommentDiffersFromEmptyComment` | none found | A null cell and an empty cell, and a null and an empty comment, hash differently, so the pair reads as different | **keep** - fail-closed; no recorded cell is not the same as an empty cell | Treat as equal: a collection gap could read as agreement |
| A-03 | same class: `OBSERVED_NullContextNameIsNeverCompared` | none found | A null context name on both members is never compared: outcome `UNKNOWN`, reason `CONTEXT_SET_DIFFERS` | **keep** - the missing name is not evidence of equality | Equal nulls count as same context: agreement without evidence |
| A-04 | same class: `OBSERVED_UnknownPartNatFailureDoesNotGateTheComparison` | none found | A Check Point style unknown-part failure on the NAT part keeps a snapshot rule-complete, so it does not gate the comparison: the pair can read `SAME` | **change to** gate the comparison to `UNKNOWN` when any part is unknown - see **Q17** | Keep: the pair answer ignores an unknown part |
| A-05 | same class (ND): `OBSERVED_TwoObjectsWithEqualContentUnderDifferentKeysAreInterchangeable` | none found | Two objects with equal content under different keys count as the same object (content digest, not identity) | **no decision needed** - keep; the comparison is about content | Compare by key: false differences between members |
| A-06 | `HopNatAsaFortiGateOracleTest`: `OBSERVED_anEmptyFgtNatSectionIsUnknownWithoutARuleRow` | A0-FG-21 (central NAT unsupported until measured); the empty section itself: none found | An empty FortiGate NAT section (central NAT enabled with no map entries, or VIP groups only) is `UNKNOWN` with reason `FGT_NAT_NOT_EVALUATED` and no rule row | **keep** - fail-closed until A0-FG-21 is measured | `NO_TRANSLATION` for an empty section: claims no rule can touch it |
| A-07 | `AsaConfigRelationOracleTest`: `OBSERVED_whenTheMaskCheckBudgetIsExhaustedTheLeftoverPairsAreDifferencesNeverAMatch` | none found | After the 4,000,000-check budget the leftover mask pairs are reported as differences and the result is `MISMATCH` | **no decision needed** - keep (fail-closed; needs hundreds of unpaired masked lines) | A larger budget: more CPU per comparison |
| A-08 | same class: `OBSERVED_beyondTheExactDistanceAPureReorderIsInvisible` | none found; the test class calls the fallback a documented design choice | Beyond the exact-distance limit the order-free difference is used, so a configuration whose lines were only re-ordered reads `MATCH`; a smaller reorder is `MISMATCH`; ACL entry order is significant on an ASA | **change to** an explicit "order not verified" result beyond the limit - see **Q18** | Keep: `MATCH` can hide a reorder of access-list entries |

## 5. Rule schedule status (`rule_recertification_campaigns`)

Controlling text: `RULE_RECERTIFICATION_CONTRACT.md` section 3, row "Expired" (DRAFT, revision 2.2; not authority) and
`PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_14_ASA_FORTIGATE.md` A0-ASA-8, A0-FG-5, A0-FG-12 (FROZEN). All rows
are in `PolicyScheduleOracleTest`; they decide the status that drives the "expired" finding. The shared cause of R-02,
R-03 and R-06 (reading unproven timezone and bounds as evidence) is **Q19**.

| ID | Pin | Silent clause | Today | Recommended | If read the other way |
| --- | --- | --- | --- | --- | --- |
| R-01 | `OBSERVED_dateAlsoAcceptsAnHourOnlyOffset` | none found | `+03` is read as `+03:00`: the right instant, not a documented spelling | **no decision needed** - keep | Refuse the spelling: a valid schedule reads unknown |
| R-02 | `OBSERVED_unknownTimezoneRecurringWindowIsEvaluatedAsUtcWallClock` | A0-ASA-8, A0-FG-5, A0-FG-12 (schedule fields; timezone evidence not stated); DRAFT recertification 3 | A recurring schedule without timezone evidence (Check Point and Panorama store none) has its windows read as UTC wall clock: `active` is claimed at 09:00Z for an 08:00-18:00 window | **change to** `unknown` inside the stored bounds when the timezone is not proven - see **Q19** | Keep: `active` claims a runtime truth the data does not give |
| R-03 | `OBSERVED_unknownTimezoneWallClockStartIsReadAsUtc` | same | With an unknown timezone a wall-clock start is read as UTC, so a one-time schedule reads `active` or `upcoming` by that reading; only `expired` carries the 26-hour margin | **change to** the same rule as R-02 - see **Q19** | Keep: a far zone could be on the other side of the start |
| R-04 | `OBSERVED_unknownTimezoneExplicitOffsetEndStillWaitsTheMargin` | same | An end text with an explicit offset is an exact instant, yet with no timezone evidence it still waits the 26-hour margin (status `unknown` in between) | **keep** - sound and fail-closed; the cost is an "expired" up to 26 hours late | Skip the margin for an explicit offset: earlier "expired", correct for that case only |
| R-05 | `OBSERVED_aWindowEndingAt2359DoesNotCoverTheLastMinuteOfTheDay` | none found (whether a device reads 23:59 as the end of the minute is vendor semantics: `UNKNOWN`) | A daily 00:00-23:59 window reads `upcoming` from 23:59:01 to 23:59:59 | **keep** until vendor documentation answers it | Treat 23:59 as end of minute: unproven vendor semantics |
| R-06 | `OBSERVED_aOneTimeWindowWithoutAStoredEndReadsUpcomingAfterItHasPassed` | none found | A one-time schedule with a window but no stored end is never `expired`: after the window it reads `upcoming` again (only a hand-built or future mapper shape reaches it) | **change to** `unknown` after the last window passes - see **Q19** | Keep: a passed schedule can read `upcoming` and the "expired" finding is never raised |
| R-07 | `OBSERVED_aWallClockEndInADaylightSavingGapOrOverlap` | none found; no vendor source (`UNKNOWN`) | A wall-clock end in a daylight-saving gap reads forward by the gap, and in an overlap as the earlier instant (the schedule reads expired for the second 02:30) | **keep** - at most one hour, twice a year, no vendor source to prefer another reading | The later instant: an hour of `active` after the earlier reading |
| R-08 | `OBSERVED_aRecurringScheduleWithoutReadableWindowsStillExpiresByItsStoredEnd` | DRAFT recertification 3 (stored end as proven) | A recurring schedule whose recurrence cannot be read keeps its stored end as proven: `expiring` is true within 14 days of the end while the status inside the bounds is `unknown` | **keep** - the stored end is data, the recurrence is not | `expiring` false: a proven end goes unannounced |

## 6. Policy collection and lookup (`policy_collection_gaps`, `aci_segmentation_step1`)

Controlling text: `PATH_ANALYSIS_VENDOR_SEMANTICS.md` (2b, 3a) for the lookup rows; the collection rows have no
contract clause (`none found`).

| ID | Pin | Silent clause | Today | Recommended | If read the other way |
| --- | --- | --- | --- | --- | --- |
| P-01 | `ZoneUniverseDecisionOracleTest`: `observedAnEmptyListAgainstALoneAnyIsUndecidedEvenWithAKnownUniverse` (javadoc `OBSERVED_`) | none found | An empty zone list against a lone `any` is undecided even with a known universe, where the note's literal definition would give FALSE | **keep** - more cautious than the note; an empty list is not a rule shape | FALSE by the literal note: a decision on a shape that cannot occur |
| P-02 | `CheckPointPaloAltoLookupOracleTest`: `OBSERVED_inlineAcceptContinuesToTheNextOrderedLayer` | `PATH_ANALYSIS_VENDOR_SEMANTICS.md` 2b (MEDIUM; "not stated for inline layers") | An inline Accept decides its own layer only; the next ordered layer still has to allow (a Drop there decides, an Accept there gives ALLOWED with no single deciding rule) | **keep** - the other reading claims more than the evidence | An inline Accept ends the lookup: `ALLOWED` on MEDIUM evidence |
| P-03 | same class: `OBSERVED_installOnOfAnotherGatewayIsAnEarlierUnknownNotASkip` | 3a (infers a rule installed elsewhere is skipped) | The lookup skips an install-on rule only when the queried target is the object id it names; any other or missing target leaves it an earlier unknown | **keep** - the join between an inventory device id and a gateway object id is unproven (identity law) | Skip on any other target: relies on a join nothing proves |
| P-04 | `PanPredefinedApplicationsOracleTest` (ND): `OBSERVED_theShapeIsCheckedButNotTheRange`, `OBSERVED_aNamespacePrefixIsIgnored`, `OBSERVED_twoApplicationElementsAreOneCatalogue`, `OBSERVED_skipBypassesTheCapButTheParserNeverSkips` | none found | Digits-only shape is checked, not the range (port 99999, reversed range, ICMP 999 kept as read); a namespace prefix is ignored; two application elements read as one catalogue (a repeat across them is still a duplicate); the byte cap counts bytes read, not skipped, and the reader never skips | **no decision needed** - keep | A range check: refuses catalogue lines no lookup depends on |
| P-05 | same class: `OBSERVED_aRepeatedIcmpTypeKeepsTheLastOne` | none found | Two `type` (or `code`) elements in one ICMP entry keep the last silently; the first is dropped | **change to** reject the entry as malformed (a silent drop is invented certainty) | Keep: a malformed entry yields a definite-looking value |
| P-06 | `CpGatewayFieldPresenceOracleTest` (ND): `OBSERVED_aBooleanTypeValueReadsAsItsTokenNotOther`, `OBSERVED_aNonTextTypeReadsOther`, `OBSERVED_aRepeatedKeyInTheSourceCountsOnce`, `OBSERVED_theDeepestLineHasThreeKeys` | none found | Counters only: a boolean `type` prints `true` or `false`, a non-text `type` reads `OTHER` (as does a missing one), a repeated source key counts once, the deepest counted path has three keys | **no decision needed** - keep; counts only, no values | Other counter conventions: new numbers for the same data |

## 7. Questions that block work

Each question repeats rows above whose "change" option would touch a contract, a migration, masking or authorization,
plus the six `@Disabled` pins. Option A is the engineering recommendation; no answer is assumed. "Built after" names the
work that would follow each option; none of it is started.

**Q1. S3.5c: mail body is the last 4 KiB, the contract says the first 4 KiB** (`ScriptExecutionContractPinsTest`
`s3_5c_smtpMailCarriesFirst4KibOfMaskedOutputWhenOutputExceeds4Kib`, `@Disabled`; backlog `script_execution_module`).
`SCRIPT_EXECUTION_CONTRACT.md` 3.5 says "the first 4 KiB of masked output"; `ScriptRunNotifier` mails `output_tail`, the
last 4 KiB kept for the Jobs-screen preview (3.3).
- A (recommended): amend 3.5 to "the last 4 KiB". Pros: no storage change; the tail holds the failure message that a
  mail on failure needs. Cons: a contract amendment; a long-output script's header is not in the mail.
- B: store a masked head and mail it. Pros: matches the sentence as frozen. Cons: a new stored column (migration) and a
  second masked copy of output.
- Built after: A - amendment text and the test un-disabled with the new wording; B - migration, service change, test.

**Q2. FortiGate unbalanced configuration loses policies silently** (`FortiGateConfigFailClosedOracleTest`
`unbalancedInputMustMarkTheSnapshotIncomplete`, `@Disabled`, A0-FG-3). A truncated configuration loses its later
policies, the only trace is `counters.unbalancedBlocks`, and the snapshot carries no collection failure, so a lookup
answers DENIED from the implicit deny.
- A (recommended): the mapper puts a collection failure on the snapshot and the lookup reads it (UNKNOWN). Pros: matches
  the UNKNOWN / fail-closed law. Cons: a change in a service file outside the oracle's lane; some stored snapshots would
  read UNKNOWN until re-collected.
- B: keep and document. Pros: no change. Cons: a wrong DENIED for traffic a lost policy allowed.
- Built after: A - mapper change, lookup change, un-disabled test.

**Q3. A0-FG-11 and A0-FG-19 are not modelled** (`FortiGateA0ConformanceTest` `disagreementBetweenTwoEvaluationsIsUnknown`
and `extipAndMappedAddressAreEvaluatedInParallel`, both `@Disabled`, empty bodies). The lookup runs once with
`from = to` and any VIP-destination rule is simply UNKNOWN.
- A (recommended): keep both as not modelled and ask FortiOS corroboration or ratification that "always UNKNOWN" is the
  intended conservative answer (the queue-truth line already waits on this). Pros: no engine work; never a differing
  verdict. Cons: VIP-destination rules stay UNKNOWN.
- B: model the second evaluation. Pros: fewer UNKNOWN. Cons: needs vendor evidence that does not exist here (`UNKNOWN`).
- Built after: A - clause wording and the two disabled tests turned into documented non-goals; B - design, gate review,
  engine change.

**Q4. Second masking pass remasks a pseudonym word glued by a hyphen** (`TopologyNameTextMaskerLeakOracleTest`
`DEFECT_second_pass_remasks_a_pseudonym_word_glued_by_a_hyphen`, `@Disabled`; M-06). The second pass masks more, never less.
- A (recommended): keep today's behaviour and replace the disabled test by a pinned note. Pros: no leak risk. Cons: not
  idempotent in one corner.
- B: widen the exemption to make it idempotent. Pros: idempotent. Cons: exempts more than today, so a raw name could
  survive.
- Built after: A - test rewrite only; B - masker change and a leak sweep.

**Q5. Day-of-week `*/n` starts on Monday in Spring's parser** (`ScriptScheduleCatchUpSimulationTest`
`dayOfWeekStarStepStartsOnSundayAsInClassicCron`, `@Disabled`; also a weekday range that starts at 7 is read as starting at 0, so `7-7/2` fires Sun, Tue, Thu, Sat). Classic cron starts on
Sunday; `BackupScheduleDue` is shared with the backup plane. Contract 3.4 says "five-field cron, normalized as the
backup scheduler does".
- A (recommended): keep the Spring dialect and say so in the schedule help text. Pros: the backup plane is untouched;
  no behaviour change for existing schedules. Cons: a classic-cron expectation fires on other days.
- B: translate to classic cron. Pros: expected days. Cons: changes the shared backup scheduler's meaning for stored
  expressions.
- Built after: A - help text and the pin kept as documentation; B - shared scheduler change, a migration check of stored
  expressions, tests.

**Q6. A credential that stops resolving before finish is not masked by the second layer** (S-10). A: withhold the
output when a declared reference no longer resolves. Pros: fail-closed without keeping secrets in the service. Cons:
a run's output is lost in the race. B: keep the released values in the service for the run's lifetime. Pros: output
kept and masked. Cons: secrets held in service memory longer. C: keep. Pro: no change. Con: a stored unmasked value.
Built after: A - `finish` change plus the output-withheld state; B - lifetime store and cleanup.

**Q7. A string under an opaque key passes whatever its shape** (M-01, M-13, M-15, M-19; also M-02 cold masker).
- A (recommended): pass pass-through scalars and lists through the registered-name text masker (a value equal to a
  registered name is a name, so it is masked even under an opaque key). Pros: no shape rule needed; closes the known
  hostname-in-id case. Cons: whether the registry is available at every projection point is `UNKNOWN`; an id that equals
  a registered name changes.
- B: keep and rely on the planted-value sweeps. Pros: no change. Cons: any producer that puts a name there leaks.
- C: a shape gate. Cons: the tests' own comments say no safe shape rule can be written from the code.
- Built after: A - projection change in `PrivacyMaskingResponseBodyAdvice`, `PolicyPrivacy`, `CutoverPrivacy`, sweep
  cases per class.

**Q7b. How aiview sees operator-typed free text** (M-20; `KNOWN_LEAKS` of `AiviewFailoverIncidentsSweepTest`). A hostname
the estate does not know cannot be recognised in a script name or warning.
- A (recommended): withhold operator-typed free text from aiview (show length or a placeholder), as the policy comment
  fields already read "Withheld in AIView". Pros: closes the class. Cons: aiview sees less.
- B: keep and document the class. Pros: aiview sees names of scripts. Cons: unknown hostnames leak.
- Built after: A - field-by-field withhold list and sweep expectations.

**Q8. Case-variant spellings of a registered name** (M-08, M-12). A (recommended): mask registered names
case-insensitively in text, to the same pseudonym. Pros: no readable variant; matches the pseudonym derivation, which
already upper-cases. Cons: departs from the exact-case identity rule in `AGENTS.md`, though masking is a redaction, not
a join. B: keep exact case. Pros: identity law untouched. Cons: a differently cased hostname stays readable.
Built after: A - masker change, five-kind tests, a log-masking sweep.

**Q9. IPv6 literal glued to a label by one colon** (M-09). A (recommended): mask it. Pros: no address stays readable.
Cons: some `label::name` text may be over-masked. B: keep. Pro: no over-masking. Con: an address stays readable in that
spelling. Built after: A - scanner change and its oracle seeds.

**Q10. Pseudonym candidate list exhausted or empty** (M-16, M-17). A (recommended): return a keyed gap token for that raw
key and refuse an empty list with a clear error. Pros: two names never read as one. Cons: a gap token is not a normal
pseudonym. B: keep. Pro: no change. Con: collisions in aiview output. Built after: A - registry change, Postgres oracle
update (no migration).

**Q11. Role change of a zone and confirmed cells** (Z-02, Z-01). A (recommended): a role change resets that zone's
CONFIRMED cells to PROPOSED; rename keeps them. Pros: a confirmation never covers a different role pair. Cons: compliance
reconfirms after a role change; contract 3.4 needs a sentence. B: keep. Pro: no churn. Con: a confirmed statement
survives under another meaning. Built after: A - amendment text, service change, test.

**Q12. Publish gate: loosening classification and name canonicalization** (Z-10, Z-11, Z-14). A (recommended): flag a
lower severity reached through address moves, and treat a trailing no-break space as the same person (or refuse the
name); keep the over-reports. Pros: closes two ways to publish a loosening without a rationale or a second person.
Cons: a few more rationale prompts; a contract sentence in 3.4/3.5. B: keep. Pros: no change. Cons: the two gaps stay.
Built after: A - amendment, `ZoneMatrixService` and loosening change, oracle updates.

**Q13. Headline when a policy is not evaluated** (Z-16). A (recommended): lower bound whenever an in-scope policy is
not evaluated. Pros: an all-clear is never shown beside an unevaluated ASA-class policy. Cons: the headline reads "at
least 0" more often until coverage widens; 7.2 needs a sentence. B: keep exact. Pro: matches the covered-policy wording of
ZM-35. Con: a "0" next to a gap. Built after: A - view and `StoredHeadline` change, UI text.

**Q14. IPv6 forms that embed a protected IPv4 address** (S-17). A (recommended): unwrap and apply the IPv4 rules.
Pros: no embedded form bypasses the cluster, node and database block. Cons: Amendment (b) item 3 needs a sentence; a
broker and NetworkPolicy check. B: keep. Pro: no change. Con: a translator would open a path. Built after: A - broker
change and tests.

**Q15. Reversed evidence-report period** (Z-17). A (recommended): refuse `from` after `to`; an equal period stays an
instant query. Pros: a stored, audited file never carries a meaningless period. Cons: 7.3 needs a sentence. B: keep.
Pro: no change. Con: a reversed period returns findings. Built after: A - validation, UI message, test.

**Q16. Identity holding replay viewer plus a raw-view role** (M-18). A (recommended): keep masked. Pros: fail-closed,
matches the aiview law. Cons: a raw-view user with a stray replay-viewer role sees masked data. B: raw wins. Pro: roles
behave additively. Con: assigning replay viewer stops masking. Built after: A - a sentence in `RULE_OBJECT_USAGE_CONTRACT.md`
ROU-6; B - gate change, re-recorded goldens.

**Q17. HA pair answer when a part is unknown** (A-04). A (recommended): `UNKNOWN` when any part of either snapshot is
unknown. Pros: UNKNOWN law. Cons: more pairs read UNKNOWN. B: keep. Pro: no change. Con: `SAME` beside an unknown part.
Built after: A - comparison change and tests.

**Q18. ASA configuration relation beyond the exact distance** (A-08). A (recommended): a distinct "order not verified"
result. Pros: no `MATCH` for a possible ACL reorder. Cons: a new result value in the UI. B: keep. Pro: documented design
choice. Con: `MATCH` can hide a reorder. Built after: A - result enum, screen text, tests.

**Q19. Schedule status with an unproven timezone** (R-02, R-03, R-06). A (recommended): `unknown` inside the stored
bounds when the timezone is not proven, and after the last window of a one-time schedule with no stored end. Pros: no
`active` or `upcoming` claim without evidence; the 26-hour margin for `expired` is unchanged. Cons: more `unknown` in the
rule list; the DRAFT recertification contract (not yet authority) must say it. B: keep the UTC reading. Pro: no change.
Con: a status claimed from an assumed zone. Built after: A - `PolicySchedule` change and oracle update; wording in
`RULE_RECERTIFICATION_CONTRACT.md` only after the contract is frozen.

## 8. Checks run for this sheet

- Every `OBSERVED_` name from the recount (130 names) was searched in this file; any missing name would show as a gap
  in the coverage table of section 0. The check command: `grep -rhoE 'OBSERVED_[A-Za-z0-9_]+' ui2 --include='*Test.java'
  --include='*.test.ts' --include='*.test.tsx' | sort -u` compared with the names in this file.
- Each row was written after opening the pinned test; a row that could not be confirmed carries `UNKNOWN`.
- No test was run for this sheet (documents only).
