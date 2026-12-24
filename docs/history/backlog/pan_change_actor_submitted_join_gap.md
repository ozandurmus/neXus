# Panorama config-log change actor: commits logged Submitted while the join needs Succeeded

status: automated_validated · target: PO_DECISION_RECORD_2026_11_12_PAN_CHANGE_ACTOR_FROM_CONFIG_LOG; trial switch on (642eb4ce)

2026-11-18: the Panorama config-log change-actor trial is on (642eb4ce, switch in the manifest). Known gap: commits are logged with result Submitted while the join to the change needs Succeeded, so those commits get no actor. Keep open until the join accepts the real log vocabulary and a measured sample confirms it.

2026-11-26 backlog truth (origin/main): the join gap is implemented, automated validation only. 42ad066e (Amendment 2026-11-19 in the PAN change actor decision record): PolicyChangeActorResolver pairs a Submitted commit with its later Succeeded/Failed entry (job reference, else same administrator in log order); Succeeded attributes the editor, Failed excludes the commit, no later entry keeps 'submitted by X, outcome pending' (masked for aiview) and re-evaluates on later runs without device reads. Pinned in the worker module by PolicyChangeActorResolverTest: submittedThenSucceededInConfigLogXmlAttributesTheActor, submittedThenFailedInConfigLogXmlDoesNotAttributeTheActor, submittedWithNoLaterEntryInConfigLogXmlKeepsActorAsSubmittedOutcomePending, submittedWithNoRuleEditEntryNeverInventsAnActorFromTheCommit, overlappingSubmittedCommitsMatchTheirOwnJobIdCompletion, aPendingSubmittedCommitUpgradesToAttributedActorWhenSucceededArrivesOnLaterRead. Still open: the measured sample on real data that confirms the join (real environment). Status stays planned.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): PO_DECISION_RECORD_2026_11_12_PAN_CHANGE_ACTOR_FROM_CONFIG_LOG; trial switch on (642eb4ce); Submitted commit paired with its commit job outcome in parse scope (42ad066e); verify on real data.

2026-12-24 backlog truth: The join fix is on main (42ad066e; PolicyChangeActorResolverTest). Missing proof: the measured sample on real data that confirms a Submitted commit pairs with its Succeeded/Failed entry has not been recorded, so this is not real_env_validated and not done.
