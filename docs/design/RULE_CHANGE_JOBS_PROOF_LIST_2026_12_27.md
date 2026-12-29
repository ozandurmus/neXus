# Rule change jobs: proof list of contract section 10 point 2

## Status

`DRAFT` -- evidence only. It approves no request, changes no contract and no limit. Contract:
`RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN) section 10.

All proofs are against the simulated managers over HTTPS with the product's own client. Apart from the one vendor answer
below, nothing here says how a real Panorama or management server behaves (section 10 points 3 and 4).

Test classes, both in `ui2/worker-change/src/test/java/com/securityexpert/nexus/ui2/worker/rulechange/`:
`pan/PanRunDriverTest` and `cp/CpRunDriverTest`.

## One vendor answer, known from a real manager

Source: a real Panorama, 2026-12-27 (Product Owner's screen; no address or account recorded). Reading the running
configuration (`action=show`) of a device group's security rules section that does not exist answers `status="error"` with
the text `No such node`; the candidate (`action=get`) answers a missing node with `status="success" code="7"` and an empty
result. The two whole rulebase reads of P3 take exactly these two answers as an empty section; the simulated Panorama gives
them for a section without a rule. Still not proven: how the running view answers a section that exists but holds no rule;
and that the manager refuses the configuration lock of a device group it does not have (the reads alone cannot tell such a
group from one without rules, so only that refusal keeps a create again from writing there).

## Points

| Point | Palo Alto (`PanRunDriverTest`) | Check Point (`CpRunDriverTest`) |
|---|---|---|
| Lost answer before the change | `anAnswerLostBeforeAnyRuleWriteStaysUnclearAndKeepsTheLock` (every write, take back included); lock and unlock: `aLostAnswerOnTheLockOrItsRemovalIsSettledByReadingTheLocks`; commit: `aLostAnswerToTheCommitIsUnclearAndKeepsTheLock` | `anAnswerLostBeforeAnyRuleWriteStaysUnclearAndOurSessionIsDiscarded`; publish: `aPublishWithoutAClearEndStopsEveryFollowingDomain`; discard: `aDiscardWithoutAnAnswerIsUnclearAndNeverSentAgain` |
| Lost answer after the change | `anAnswerLostAfterAnyRuleWriteIsSettledByAReadAndNeverSentAgain`, `aMoveProvenByAReadLeavesNothingUnsettled`; lock, unlock and commit: as above | `anAnswerLostAfterAnyRuleWriteIsProvenByAReadWhereAReadCan` (a create cannot: its UID is in the answer only); publish and discard: as above |
| Crash at every ledger row | `aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven` (four actions, two batches, commit again, four take backs) | `aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven` (four actions, failed publish with discard, two domains) |
| Foreign lock | `aForeignLockStopsBeforeAnyWriteAndLeavesNoLockOfOurs`, `aForeignLockThatAppearsAfterOursRemovesOursAgainAndChangesNoRule` | `aLockedAChangedAndAReplacedRuleAreSkippedByName`, `aLockThatAppearsBetweenOurReadAndOurWriteIsARefusalOfThatRuleOnly` |
| Foreign change during the lock | `aForeignChangeOrMoveDuringTheRunStopsBeforeTheCommit` | `aRuleChangedWhileTheJobHoldsOtherRulesIsSkipped` |
| Name now owned by another UUID | `aNameNowOwnedByAnotherUuidAndAChangedRuleAreSkippedByName`, `aCreateAgainOfANameThatAnotherRuleNowHasIsSkipped`, third case of `aForeignChangeOrMoveDuringTheRunStopsBeforeTheCommit` (see open item 1) | `aLockedAChangedAndAReplacedRuleAreSkippedByName` (rules are found by UID) |
| Failed commit / publish | `aFailedCommitWaitsForAPersonAndCommitAgainFinishes` | `aFailedPublishIsDiscardedAndProvenGone` |
| Partial commit / publish | `aPartialOrNeverEndingCommitIsUnclear` | `aPublishWithoutAClearEndStopsEveryFollowingDomain` |
| Never-ending commit / publish | `aPartialOrNeverEndingCommitIsUnclear` | `aPublishWithoutAClearEndStopsEveryFollowingDomain` |
| Switch off in the middle | `aSwitchTurnedOffStopsBeforeTheNextRequest`, `aCommitThatWasSentIsFollowedToItsEndWithTheSwitchOff` | `aSwitchTurnedOffStopsBeforeTheNextRequest`, `aPublishThatWasSentIsFollowedToItsEndWithTheSwitchOff` |
| Certificate changed | `aChangedCertificateEndsTheRunBeforeAnythingElseIsSent` | `aChangedCertificateEndsTheRunBeforeAnythingElseIsSent` |
| Account without write right | `anAccountWithoutWriteRightChangesNothing` | `anAccountWithoutWriteRightChangesNothing` |
| "Take back" | `takeBackPutsTheWrittenRulesBackAndRemovesTheLock` (four actions), `aTakeBackInterruptedBetweenCreateAndMoveIsNotTakenForDoneAndCanBeRepeated`, `aRefusedMoveWhileTakingBackLeavesTheRuleNotTakenBack`, `commitAgainAndTakeBackWithoutOurLockCompareAndEndUnclear` | the discard of our own session: `tooManyRefusedInARowDiscardOurOwnSessionOnly`; the decision, which sends nothing: `takeBackAfterARestartOnlyComparesAndCommitAgainNeverPublishes` |
| Delete of a rule that was enabled again | `aRuleThatWasEnabledAgainIsNotDeleted`, `aRuleEnabledAgainByOurOwnJobIsNotDeletedByTheFollowUpOfItsDisable` | `aRuleThatWasEnabledAgainIsNotDeleted` |

No point is missing.

2026-12-29 (`PO_DECISION_RECORD_2026_12_29_PAN_PENDING_WORK_DOES_NOT_STOP.md`, `PanRunDriverTest`): uncommitted work in
another device group, in the same group and of the job's own account stops no action (`aJobEndsDoneBesideUncommittedWork`);
a running rulebase that neither view before the job explains is `RUNNING_DIFFERS`
(`aDifferenceInRunningThatNeitherEarlierViewExplainsIsNeverProven`); a take back keeps the work of others
(`takeBackBesideUncommittedWorkOfOthersKeepsItAndLeavesTheCandidateAsBefore`). The "pending change" half of the foreign lock
row no longer applies to Palo Alto; its test is now `aForeignLockStopsBeforeAnyWriteAndLeavesNoLockOfOurs`. Simulator only:
what a real partial commit takes of others' work stays unmeasured (section 10 point 4).

## Measured on the real manager

2026-12-27, first trial: the management server refuses a read-only `login` that carries `session-name` or
`session-description` (`generic_err_invalid_parameter`). The product sends neither with a read-only login, and
`CheckPointSimulator` refuses them in the same way.

2026-12-29: `show config list change-summary` of a real Panorama has at least one more form than the plain text recorded on
2026-12-28; which one is not recorded. An unreadable change summary or lock list now says its shape in the job window and the
server log, never its content.

## Defects these tests found, fixed (Palo Alto, the move of P8)

1. A lost answer to a move that a read then proved stayed unsettled: any later stop ended `UNCLEAR` instead of waiting.
2. A take back whose move was refused, or that was interrupted between set and move, showed the rule as `TAKEN_BACK` although
   it was not at its old place; "commit again" could then have ended the batch `DONE`. The rule now stays `WRITTEN` and another
   "take back" places it.
3. A lost answer to a move in a take back marked the rule `TAKEN_BACK` before the read; a rule found elsewhere then needed a
   state change the database does not permit.

## Open, not fixed (each needs a new request, a changed limit or a contract change)

1. Palo Alto delete is by name and the batch reads once. A rule that takes the name over between that read and the delete
   (possible only if the configuration lock does not stop other accounts, section 10 point 4) is deleted, and the proof, which
   looks for the name to be gone, cannot see it. No test.
2. Check Point delete: a change that another session publishes between the job's read of a rule and its delete goes unnoticed;
   the proof looks for the rule to be gone. No test.
3. Check Point after a crash: the dead session keeps its changes and locks on the manager; no request of section 7 ends another
   session. The crash test shows the job ending `UNCLEAR` where this leaves something unproven.

## Known gaps

| Gap | State | Test, or why it stays |
|---|---|---|
| A rule in an inline layer stops with `LAYER_NOT_IN_PACKAGE` | Closed: the check names it `OUT_OF_SCOPE` / `CP_INLINE_LAYER_RULE`, before any approval. Such a rule cannot be changed by a job. **2026-12-28:** changed. A rule of an inline layer that a rule of the package's own (ordered) layer opens is disabled, enabled, deleted and created again like any rule. The run proves the inline layer with the requests it already sends: `show-package`, then `show-access-rulebase` of each layer the package lists; exactly one rule there must open the inline layer, else the run stops before any change with `LAYER_NOT_IN_PACKAGE` (none) or `INLINE_LAYER_CALLER_SEVERAL` (more than one). It then reads and changes the rule with `layer` = the inline layer. One level only: the check names a rule of an inline layer opened from another inline layer `OUT_OF_SCOPE` / `CP_NESTED_INLINE_LAYER_RULE`; `CP_INLINE_LAYER_RULE` now means the stored policy does not hold the rule that opens its layer. Deleting the opening rule stays refused (`INLINE_LAYER_CALLER_DELETE`, `OPENS_AN_INLINE_LAYER`). | `RuleChangeJobPostgresTest` (the stored policy, its rule index and the service; no stub); since 2026-12-28 also `aRuleInAnInlineLayerIsDisabledAndEnabledAgainAfterTheOneRuleThatOpensItProvesTheLayer`, `aRuleInAnInlineLayerIsDeletedAndCreatedAgainInItsPlace`, `anInlineLayerNoRuleOfThePackageOpensStopsBeforeAnyChange`, `anInlineLayerOpenedByTwoRulesOfThePackageStopsBeforeAnyChange`, `anInlineLayerOpenedFromAnotherInlineLayerStopsBeforeAnyChange`, `theRuleThatOpensAnInlineLayerIsNeverDeleted` |
| The package name comes from the job's policy name | Closed for what the requests show: the run stops before any change with `PACKAGE_NOT_ON_MANAGER`, `LAYER_NOT_IN_PACKAGE`, `LAYER_IN_SEVERAL_PACKAGES` (the job lists the layer under two packages) or `PACKAGE_NOT_KNOWN`, each in words. | `aPackageNameTheManagerDoesNotHaveStopsBeforeAnyChange`, `aPackageThatDoesNotHoldTheLayerStopsBeforeAnyChange`, `aLayerListedUnderTwoPackagesStopsBeforeAnyChange`, `aLayerListedUnderNoPackageStopsBeforeAnyChange` |
| A layer that several packages of the manager hold, listed by the job under one of them | Open, as designed: the check warns `SHARED` when the stored policies show it. No request of section 7 lists the packages of a layer. | None |
| A pending change of the own session is not handled (section 6.2 step 1) | Open: no request of section 7 shows the pending changes of a session, and every sign-in is a new session (`continue-last-session` false). | None |
| The comparison with the approval ignores track, install-on and time (`RuleComparison.Content`) | Closed. Palo Alto: log settings, target, schedule. A Check Point field that one side does not give, or a target of an unparsed shape, makes the rule `CANNOT_BE_COMPARED`. A leaf PAN-OS leaves out of the XML is left out on both sides. | `RuleComparisonTest`, `CpRuleComparisonTest`, `PanRuleComparisonTest`, `PolicyMappersTest.checkpointKeepsTheTrackTheInstallOnAndTheTimeForTheRuleChangeComparison`, `aRuleWhoseTrackInstallOnOrTimeChangedAfterTheApprovalIsSkipped`, `aRuleWhoseLogSettingScheduleOrTargetChangedAfterTheApprovalIsSkipped` |
| Check Point `enable-firewall-session` in a policy collected before this change | Open until the next collection of that domain: the stored form reads it as off, so a rule that has it on is skipped as changed. | None |
| A process that dies between the two engine state changes at the end of a run can leave the engine job `EXECUTING` | Closed when the rule change job has ended (`DONE`, `STOPPED`, `CANCELLED`, `UNCLEAR`): settled at the next cycle of the program from the stored state, with no request to a manager. | `anEngineJobLeftExecutingByADeadProcessIsEndedFromTheStoredStateWithoutARequest`, `onlyAnEndedOrWaitingRuleChangeJobEndsAnEngineJobLeftExecuting`, `aComparisonLeftExecutingIsEndedAsFailed`, `RuleChangeClaimLoopTest`, `RuleChangeRunPostgresTest` |
| The same, when the rule change job is `WAITING_FOR_PERSON` | Closed: settled in the same way, on a run-out lease only. The engine job ends, the rule change job stays `WAITING_FOR_PERSON` with its batches, ledger and lock as they were, no request goes to a manager, and the page offers the decisions again. | `aProcessThatDiedAfterAFailedCommitIsSettledOnceAndTheDecisionRuns`, `aProcessThatDiedDuringADecisionsRunIsSettledOnceAndTheNextDecisionRuns` (`PanRunDriverTest`), `onlyAnEndedOrWaitingRuleChangeJobEndsAnEngineJobLeftExecuting`, `RuleChangeRunPostgresTest` (live lease left alone, ended once, decision buttons back and a new decision claimed) |
