# Delivery note — virtual system install time from `vsx stat -v` (2026-12-31)

## Status

Implemented and covered by automated tests only. **Not validated on a real device.** No device was contacted.

Keeping two more columns (policy name, install time) of an approved read **awaits the Product Owner's confirmation**.

Follows [CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME_DELIVERY_NOTE_2026_12_30.md](CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME_DELIVERY_NOTE_2026_12_30.md).

## Cause

On the live estate every per-virtual-system `cpstat -f policy fw` read ended with exit 0 and an empty answer
(45 reads on 17 members), so no virtual system had an install time.

## What changed

- **Source.** The inventory run already reads `vsx stat -v` once per device. Its `Virtual Devices Status` table now
  also gives each virtual system's access control policy and install time. The columns are found by the header line
  (`Access Control Policy` or `Security Policy`, and `Installed at`), never by position; the `VSX Gateway Status`
  block (VS 0) is not used.
- **No value, no guess.** No recognised header or another cell count gives nothing. `<No Policy>`, `-` or an empty
  cell is stored as the name `-`, which the policy installation screen already reads as "no installed policy".
- **Fallback.** Only a virtual system whose row gives nothing (also: a name ending in an ellipsis, or a time that does
  not parse) is asked with the approved `cpstat` read, unchanged in text. An empty answer is now its own reason and
  counts for the stop after 3 failed reads.
- **Unchanged.** Command texts, gate rows, database schema and the stored format.

## What only a real device can prove

1. Whether the estate's releases print the header as parsed here.
2. Whether long policy names are cut in the table. A cut without an ellipsis cannot be recognised; such a name does
   not equal the policy target's package name and reads as a different installed policy.
3. Precision: the table has minutes only, so a change made in the same minute as the installation, but before it,
   can read as out of date.
4. Each member prints one time per virtual system; with several members the oldest one counts.
5. The clock and zone: the time is read as Europe/Istanbul, as for the other gateway policy reads.

## Cut policy names (2026-12-31, follow-up)

The live table cuts long policy names (ending in an ellipsis) and `cpstat` then answers nothing, so the install time in
the row was thrown away. No new command, gate, schema or route.

- **Stored.** When `cpstat` gives no name, the visible start of the name and the row's parsed time are kept
  (`cut_policy_name` inside `virtual_system_policies`; older rows read as before). It is never stored as the policy name
  and never returned by any answer.
- **Members.** All members show the same start, or a full name that the start fits, else they differ.
- **Which package.** Candidates are the management domain's packages whose name is longer than the start and begins with
  it, and that target the virtual system (by name or all targets) or that the stored gateway list names as installed on
  it. The list's `installed` flag is the management's claim at the time it was read, without an install date. If it names
  an installed policy, it must be exactly one and a candidate; among several candidates it decides only when the list was
  read at or after the newest member's install time. Without it only a single candidate counts. Anything else is
  `UNKNOWN` with a reason.
- **Shown.** The full package name, with the reason saying it was matched from a cut name.

Limits: a clone that is not stored as a package and that the management does not report as installed cannot be seen. A
threat policy installed from another package than the access policy makes the management claim name two policies, which
leaves the virtual system `UNKNOWN`. A member with the full name settles a cut one that fits it.
