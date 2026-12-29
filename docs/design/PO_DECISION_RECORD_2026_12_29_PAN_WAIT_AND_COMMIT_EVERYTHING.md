# Palo Alto rule change jobs: warn, wait for another holder's lock or commit, ask before a full commit

## Status

`RATIFIED -- PO 2026-12-29` for the three behaviours. Amends `RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN), sections
1, 6.1 and 7. It adds one request line, P10, with its gate row (V493): the line is new, so the change is held for review
before it is merged, and merging it switches the sending on. Install and push stay out.

## Decision

Product Owner, 2026-12-29 18:40 (translated): "On the Palo Alto side we seem to see very many errors against commits. Can we
make this like Check Point, that is, will it fail as it likes? It should warn us, and if a commit is needed have it done."
Three behaviours were put to him and he answered "Yes, open it". Earlier the same day, on uncommitted work of others: "Work
done by another user may go along with it. That must not block us. You can try a selective commit on Panorama. But it is
also no problem if all changes are committed to Panorama."

## What changes

1. **Warnings.** The check step reads stored policies only and does not sign in to the manager. No sign-in was added: the
   warnings are shown at the start of the run, in the session window and as the running job's code. Another holder's lock
   is named in the line's typed field only, so the masked view masks it. Uncommitted changes: a warning that those of other
   administrators do not go with the job's partial commit. A warning never refuses the start.
2. **Waiting.** A commit lock or configuration lock in the way is waited for: at the start, after the job's own lock, and
   right before the commit. The locks are read again every 30 seconds, at most for the job's "longest wait for a commit"
   (15 to 60 minutes; no new setting). The job stays `RUNNING` with `WAITING_FOR_COMMIT_LOCK` or
   `WAITING_FOR_CONFIG_LOCK`; when the time is over it stops with `COMMIT_LOCK_STAYED` or `CONFIG_LOCK_STAYED`. Another
   holder's lock is never removed. The job's own lock is removed at a stop before the first write, as before. Each wait has
   its own time limit.
3. **Another commit running.** The job makes no read that shows it before its own commit is sent: `UNKNOWN` until then.
   The manager queues commits; a commit job answered as `PEND` is shown as `WAITING_FOR_ANOTHER_COMMIT`. Still queued when
   the wait ends: `UNCLEAR`, `COMMIT_STILL_QUEUED`.
4. **Asking before a full commit.** A refused P9 is `FULL_COMMIT_NEEDED` and the job waits for a person, unless another
   holder's commit lock stands at that moment (then `COMMIT_REFUSED`). The page shows how many security rules of the device
   group were not committed before the job (from the step 3 reads); changes elsewhere on the manager are not counted and
   go along. A `security_admin` chooses "Commit everything to the manager" (reason, audited, business-hours confirmation),
   "Commit again" or "Stop and take my changes back". P10 is sent only on that decision, once; its refusal is
   `FULL_COMMIT_REFUSED`. Proof of the running rulebase as for P9.

## Line P10

`type=commit`, `cmd=<commit></commit>` (no `action`). It commits to Panorama; nothing reaches a firewall (that is
`action=all`, never sent). Class `CLASS_3_CONFIGURATION_WRITE`, gate `rule_change_p10`, 60 s, no repeat.

Source: Palo Alto Networks, PAN-OS XML API, "Commit"
(https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit), read 2026-12-29: the request
form of a full commit. The page's examples for it name a firewall; its partial example names a firewall or Panorama.

`UNKNOWN` until tried on the real manager: that Panorama takes this exact form, that it carries other administrators'
uncommitted changes, which refusals of P9 it solves (every refusal offers it, because the manager's answer is not sorted by
reason), and the status word of a queued commit job.

## Delivery note: what a job did before this change (main at cef98242cc, `PanRunDriver.java`)

| Case | What happened | Where |
|---|---|---|
| (a) Another holder's commit or configuration lock at the start | stopped at once, `COMMIT_LOCKED` / `CONFIG_LOCKED` | lines 424-429 |
| (a) The same, seen after our lock was added | our lock removed, stopped, `FOREIGN_LOCK` | lines 476-481 |
| (a) Commit lock at "Commit again" | waits for a person, `COMMIT_LOCKED` | lines 180-183 |
| (b) Another administrator's commit running | not detected; ours was sent; queued past the wait: `UNCLEAR`, `COMMIT_END_NOT_SEEN` | lines 761-766, 779-803 |
| (c) The manager refuses the partial commit | waits for a person, `COMMIT_REFUSED`; commit again or take back | line 754 |
| (d) Uncommitted changes of others | noted only, stop nothing (since G3028) | lines 416-423, 433-444 |

Missing and built: warnings for (a) and (d), waiting for (a) and (b), the question for (c).

## What stays

- One job per manager; ledger before every changing request; a changing request is never sent twice; stored copies; the
  proof of the candidate before the commit and of the running rulebase after it; take back.
- The candidate is never reverted. No push, no install.
