# Palo Alto rule change jobs: uncommitted work does not stop a job

## Status

`RATIFIED -- PO 2026-12-29`. Amends `RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN), section 6.1. Approves no new
request, gate row, timeout or frequency. Install and push stay out.

## Decision

Product Owner, 2026-12-29 (translated): "No problem, you write rules like any user. Work done by another user may go along
with it. That must not block us here. What you can try is a selective commit on Panorama. But it is also no problem if all
changes are committed to Panorama."

## Why

On a working day somebody always has uncommitted work on Panorama. No Palo Alto job got past the check before the lock
(five of five stopped; nothing was changed). On the real manager `check pending-changes` says yes and the change summary
then answers blank, so the product could not even name the place.

## What changes

1. Step 1: `check pending-changes` is still read and noted; it stops nothing, and an unclear answer is noted as unknown. A run
   no longer asks for the change summary. `DEVICE_GROUP_PENDING_CHANGES`, `OWN_PENDING_CHANGES` and
   `PENDING_CHANGES_OF_UNKNOWN_ADMINISTRATOR` are no longer produced; their words stay for old jobs.
2. Step 3: a candidate rulebase that differs from the running one does not stop the job. The window says in one line, with
   counts only, how many rules of the group are changed, added, removed or moved without a commit.
3. The proof after the commit (step 7): the changed rules are as wanted. Every other rule has the text the running or the
   candidate rulebase of step 3 had, a rule that both held is still there, and it stands where one of the two had it. A rule
   the job created stands next to the neighbour the proven candidate shows. Anything else is `RUNNING_DIFFERS`. The window
   says how many other rules went along with the commit.

## What stays

- The commit is the selective one (P9: our account, this device group). No full commit is built; the contract still refuses
  it. If the manager refuses or fails P9 the job stops as before (`COMMIT_REFUSED`, `COMMIT_FAILED`).
- Foreign commit and configuration locks stop the job; our own lock; stored copies; `CHANGED_SINCE_APPROVAL` for a rule
  whose candidate content is not the approved one; the order of the writes; the proof of the candidate before the commit;
  take back by the opposite requests. The candidate is never reverted: that would throw away other people's work.

## Remaining risk

- Uncommitted object or rule changes of the job's own account in that device group are committed too. What the real
  partial commit takes of others' work is not measured (contract section 10 point 4).
- The product reads security rules only: a committed change of an object goes unseen by the proof.
- A rule that is only in the candidate, listed and approved, is written; if the commit does not carry it, the proof does not
  find it in the running rulebase and the job ends `UNCLEAR`.
- Where the job's account and others both moved rules of the same group and the two orders cannot be told apart, the proof
  can answer `RUNNING_DIFFERS` although nothing is wrong. It does not pass an order that neither view holds.
