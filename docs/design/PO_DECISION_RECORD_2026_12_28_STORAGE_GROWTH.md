# PO decision record -- 2026-12-28: storage growth

## Status

RATIFIED -- PO APPROVED 2026-12-28. PO words given in chat and recorded by the engineering session.

## 1. Checkpoints of ended policy reads

### Question and answer

Asked: delete the intermediate records of finished policy reads older than 7 days; the deletion cannot be undone. The PO
answered, in Turkish:

> "1- ok silinebilir."

In English: "1 - ok, they can be deleted."

### Measured (live, 2026-12-28)

`policy_unit_checkpoint` held 17,217 rows. 15,359 of them belonged to jobs in a terminal state that had finished more than
7 days before; they kept 17,217 chunk generations of `cp_policy_json_chunk` from being cleaned.

Product code reads a checkpoint only under its own job_id, to continue an unfinished read, and an ended job never runs
again (a release puts back only a claimed or executing job).

### Decision

1. The hourly policy cleanup deletes a checkpoint row when its job is in a final state (COMPLETED, FAILED, CANCELLED,
   REJECTED or RECONCILED) and finished more than 7 days ago. OUTCOME_UNKNOWN is not final: it can still be reconciled.
2. A row whose job is missing or has no finish time stays.
3. It runs before the chunk collectors, in batches of at most 1,000 rows, never while a policy read is running.
4. The chunk collectors are unchanged: a generation the deleted rows alone had named is removed 24 hours after it is
   first seen unnamed.
