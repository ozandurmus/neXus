# Rule change jobs: proof list of contract section 10 point 2

## Status

`DRAFT` -- evidence only. It approves no request, changes no contract and no limit. Contract:
`RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN) section 10.

All proofs are against the simulated managers over HTTPS with the product's own client. Nothing here says how a real Panorama
or management server behaves (section 10 points 3 and 4).

Test classes, both in `ui2/worker-change/src/test/java/com/securityexpert/nexus/ui2/worker/rulechange/`:
`pan/PanRunDriverTest` and `cp/CpRunDriverTest`.

## Points

| Point | Palo Alto (`PanRunDriverTest`) | Check Point (`CpRunDriverTest`) |
|---|---|---|
| Lost answer before the change | `anAnswerLostBeforeAnyRuleWriteStaysUnclearAndKeepsTheLock` (every write, take back included); lock and unlock: `aLostAnswerOnTheLockOrItsRemovalIsSettledByReadingTheLocks`; commit: `aLostAnswerToTheCommitIsUnclearAndKeepsTheLock` | `anAnswerLostBeforeAnyRuleWriteStaysUnclearAndOurSessionIsDiscarded`; publish: `aPublishWithoutAClearEndStopsEveryFollowingDomain`; discard: `aDiscardWithoutAnAnswerIsUnclearAndNeverSentAgain` |
| Lost answer after the change | `anAnswerLostAfterAnyRuleWriteIsSettledByAReadAndNeverSentAgain`, `aMoveProvenByAReadLeavesNothingUnsettled`; lock, unlock and commit: as above | `anAnswerLostAfterAnyRuleWriteIsProvenByAReadWhereAReadCan` (a create cannot: its UID is in the answer only); publish and discard: as above |
| Crash at every ledger row | `aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven` (four actions, two batches, commit again, four take backs) | `aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven` (four actions, failed publish with discard, two domains) |
| Foreign lock | `aForeignLockOrPendingChangeStopsBeforeAnyWriteAndLeavesNoLockOfOurs`, `aForeignLockThatAppearsAfterOursRemovesOursAgainAndChangesNoRule` | `aLockedAChangedAndAReplacedRuleAreSkippedByName`, `aLockThatAppearsBetweenOurReadAndOurWriteIsARefusalOfThatRuleOnly` |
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

## Known gaps, unchanged

| Gap | Does a test show it? |
|---|---|
| A rule in an inline layer stops with `LAYER_NOT_IN_PACKAGE` | No. The run tests answer the package from a stub and use ordered layers only. |
| The package name comes from the job's policy name | No test of a mismatch. `RuleChangeRunPostgresTest` shows only that `packagesOfLayers` returns the stored policy name. |
| A pending change of the own session is not handled (section 6.2 step 1) | No. |
| The comparison with the approval ignores track, install-on and time (`RuleComparison.Content`) | No. |
| A process that dies between the two engine state changes at the end of a run can leave the engine job `EXECUTING` | No. `RuleChangeRun.finish` is shared by both vendors; such a job has no step attempt, so the reconciler's queries for expired jobs do not pick it up unless a cancellation was asked. Read from code only. |
