# Writing a rule merge on Check Point: what the server side does now

## Status

Delivery note, 2026-12-30. Not an authority. The contract is `RULE_MERGE_WRITE_CONTRACT_2026_12_30.md`
(`FROZEN -- PO APPROVED 2026-12-30`). Tested on the simulated manager over HTTPS only; **no real manager has seen a merge
yet**. Status: automated tests, not real environment.

## What was built

| Part | What it does |
|---|---|
| Order | `POST .../merge-job` plans the finding again from the stored policy and keeps a `PROVEN` plan as a `rule_change_cp` job, action `WRITE`. Refused or not provable: 409, nothing is stored |
| Approval | the existing one: digest, 24 hours, number of rules, business hours, switches, write permission, credential. The digest also covers each old rule (UID, name, content, new comment), the cell with the union and the enabled rules between |
| Run | `CpMergeRun`: contract section 3, all or nothing. The merged rule is created, read back and proven before the first disable |
| Take back | `CpMergeTakeBackRun`: contract section 5. Old rules enabled and read, only then the merged rule deleted |
| Read side | job page data, run page data and the command line show the merge; narrowing and disable jobs are unchanged |
| Database | `V506__rule_merge_write_jobs.sql`: item kind `OLD_RULE`, item line `C3`, and the new use written into the 9 existing gate rows. No new row, no new command |

Palo Alto and the Global domain stay refused. The preview still says "Writing a merge is not switched on yet." and
`writing.available` stays false until the screen lane.

## Routes for the screen lane

| Route | For |
|---|---|
| `POST /api/v2/policy/policies/{id}/merge-preview` | unchanged; `writing` is to be switched by the screen lane |
| `POST /api/v2/policy/policies/{id}/merge-job` | body `insightId`, `requestNumber`, optional `collectedAt`, `name`, `rehearsal` (true unless false). 201 with `jobId`, `ruleCount`, `newRules`, `changes`, `digest`, `requestLines`, `items`, `warnings` |
| `GET /api/v2/change/rule-jobs/{jobId}` | `write.merge` or `takeBack.merge`: `unionCell`, `rulesBetween`, `oldRules[]` (`uid`, `number`, `name`, `comment`, `source`, `destination`, `service`, `state`, `note`, `managerWords`). `null` for every other job. `write.rules[0]` is the merged rule |
| `GET .../{jobId}/approval`, `POST .../{jobId}/approve` | as today; `ruleCount` is 3 for two old rules |
| `GET .../{jobId}/run` | rows of kind `RULE` (merged rule) and `OLD_RULE`; `ruleStates` counts both kinds |
| `POST .../{jobId}/follow-ups` | `REAL_RUN`, `REHEARSAL`, `TAKE_BACK` as today |

Refusal codes of `merge-job`: `ADMIN_REQUIRED`, `MERGE_REQUEST_INVALID`, `REQUEST_NUMBER_INVALID`, `POLICY_NOT_FOUND`,
`POLICY_CHANGED`, `NOT_CHECK_POINT`, `INSIGHT_GONE`, `INSIGHT_NOT_PROVEN`, `PLAN_REFUSED`, `CANNOT_TELL`, `NAME_REQUIRED`,
`REHEARSAL_REQUIRED` and the other rehearsal codes of a write job.

Command line: `policy-merge-job <policyId>` with the same body.

Left for the screen lane:

- the run screen counts rows of kind `RULE` only (`isRule` in `runWords.ts`), so its counters say 1 for a merge although the
  answer counts 3. The rows themselves already read "old rule ...";
- the job page has no part yet that shows `write.merge` and `takeBack.merge`;
- the words for the new stop reasons are in `ruleChangeWords.ts` already.

## The job name is part of the order

The comment of each old rule is `Disabled by Overwatch job <job name>`, so a merge with another name is another order and needs
its own rehearsal. A finished rehearsal job cannot be turned into the real run: `REAL_RUN` is taken only by a checked job that
has not run (`NOT_CHECKED` otherwise). The same merge is ordered again with the same request number and the same name (left out
both times: both jobs take the default name). The new job counts the finished rehearsal of the first one.

## First rehearsal on test rules (for the seat)

Every step below that reaches the manager needs the usual approval of the job itself; nothing here is a new permission.

1. **Test rules.** A person makes, on the management server, in a domain where writing is allowed, two adjacent accept rules that
   match no traffic: same destination, service, track, action settings and install-on, no time, VPN or content; one source host
   each (documentation addresses, for example 192.0.2.11 and 192.0.2.12). Give one of them a comment, so the way back is
   seen as well. Publish, do not install.
2. **Collect the policy** in Overwatch and wait until it is stored. Look in Policy Insights for the merge finding (I5) of the
   two rules.
3. **Preview** (`Show the merged rule…`): state proven, place directly above the first rule, both rules named as disabled.
4. **Order the rehearsal**: `policy-merge-job` with `insightId`, `requestNumber` and `collectedAt` of the finding, no
   `rehearsal` key. Note the `jobId`.
5. **Open the job page** and compare it with the preview: request lines C1, C2, C7, W10, W2, W8, C3 and no other; 3 rules.
6. **Approve** with the change account and the number 3, outside business hours or with the confirmation.
7. **Read the result.** Expected: Done, "rehearsal, not published". Then look at the rehearsal facts:
   - `T6 DISABLED_BESIDE_NEW_RULE` = YES. This answers the open question whether a rule can be disabled beside an unpublished
     new one. NO: the job stopped, discarded everything and holds the manager's own text; stop here and report it.
   - `T6 OLD_RULES_ONLY_DISABLED`, `T6 PLACED_ABOVE`, `T6 COMMENT_KEPT`, `T9 LOCK_RELEASED`, `T9 RULES_GONE` = YES and
     `T7 LOCK_SEEN_BY_OTHERS` = LOCKED_BY_OTHER_SESSION.
8. **Look at the manager** in a read-only session: both test rules enabled with their old comments, no new rule, no lock, no open
   session of the change account.
9. Only when all of this holds, show the same merge again in Policy Insights with the same OCO number and make the job. It is a
   new rehearsal job; choose "Real run" on its page (`REAL_RUN`). This gives the real-run job and cancels the job it replaces.
   (`policy-merge-job` with `"rehearsal": false` and no `name` makes the real-run job directly.) The finished rehearsal counts
   for 7 days, as long as the order is the same: request number, job name, old rules, their content and comments, and the rules
   between. Approve the job and look at the manager again: merged rule on top, both old rules disabled, published,
   **not installed**.
10. **Take back** from the finished job, with a reason and the number 3. Afterwards both rules are enabled with their old comments
    and the merged rule is gone.

## What stays UNKNOWN

- whether the manager accepts a disable beside an unpublished new rule (step 7 answers it);
- whether the check at the publish objects to a rule that covers disabled ones (only the first real run, step 9, answers it);
- what version 2 of the job contract marks `UNKNOWN` for the lines a merge uses.

The hit count of the merged rule starts at zero and the logs stay with the old rules (contract section 6).
