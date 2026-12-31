# Delivery note — Check Point object lists are read before the policies are mapped (2026-12-31)

## Status

Implemented and covered by automated tests only. **Not validated on a real device.** No new or changed device command.
The Product Owner approved changing the order.

## Cause

A full policy read refreshed a domain's object lists only after all policies. After some days without a read the stored lists
were older than the 48 hour bound, so every policy of the run was mapped without them and published with no resolved object.

## Change

Both read paths, serial and parallel:

- A domain's stale object lists are read and stored before its first rulebase is mapped. The Global domain goes first.
- A type still fresh is not read; a type is asked once per run; a one-policy read reads no list.
- A failed read keeps the stored list until the policies are mapped; its `TYPE_INCOMPLETE` record is written afterwards.
- The reads ahead of the policies share half of the run deadline (serial: time of the reads; parallel: their summed time).
  Types not started by then are read after the policies, as before. The deadline itself is unchanged.

## Limits

- A run that reaches its deadline now may have read the lists of early domains but not the policies of late ones; before,
  it had the policies and no lists. A failure record held back is lost with such a run, and the next run reads the type again.
- A domain-scoped read does not read the Global domain's lists, as before.
- In the parallel path a Global domain whose package listing fails has its lists read now; before, only the serial path did.
