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

## 2. Device reads: the audit log keeps what changed

### Question and answer

Asked: should the audit copy of the collected device data (routes, interfaces) stop (option A item 1 of
`AUDIT_LOG_GROWTH_ANALYSIS_2026_12_28.md`)? The PO answered, in Turkish:

> "2-bunun için sadece farkının bilgisini tutsak ? Full config konusunu zaten backupta yapıyoruz"

In English: "2 - for this, what if we keep only the information about the difference? We already do the full
configuration in backup."

### Measured (live, 2026-12-28)

In the last 8 days 3,615 reads that had an earlier read wrote 1.2 million route rows; 34,124 were new and 41,342 were
gone against the read before, in fewer than 180 reads; one read had 6,880 new rows. 675 of 3,791 runs carry a value in
`not_collected`.

### Decision

1. No audit row per collected row any more; the differences against the previous read of the same device are kept, in
   `device_inventory_change` (migration V477), one row per added, removed or changed route, interface or interface
   address, filled in the transaction that stores the read.
2. The audit log gets one row per difference, with the values stored as digests exactly as for the source tables.
3. Only the INSERT of the reads (`inventory_completed`, `nxos_switch_read`, `cisco_router_read`) into `device_route`,
   `device_interface` and `device_interface_address` writes no audit row, and only when the same transaction recorded the
   differences. Every other INSERT and every UPDATE and DELETE is audited as before. An older image after a rollback
   records no differences and keeps the full copy.
4. What was not read is never reported as removed or added: the difference row then says that no comparison was possible.
5. Nothing already stored is changed or deleted.

Items 2 (admission counters) and 3 (log read positions) of option A are not decided.
