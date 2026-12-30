# Delivery note — policy install time of Check Point virtual systems (2026-12-30)

## Status

Implemented and covered by automated tests only. **Not validated on a real device.** No device was contacted.

Decision: [PO_DECISION_RECORD_2026_12_30_CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME.md](PO_DECISION_RECORD_2026_12_30_CP_VIRTUAL_SYSTEM_POLICY_INSTALL_TIME.md).

## What changed

- **Read.** The inventory run of a VSX member now asks each virtual system (`vsx stat` type `S`/`B`, never VS 0, never
  a virtual router or switch) `cpstat -f policy fw`, in the run's existing session, one after the other, 30 s each,
  no retry. After 3 failed reads in a row the rest of that device is not asked in that run, and each of them says so.
- **Storage.** `V503` adds `device_policy_install.virtual_system_policies` (jsonb): per virtual system its context
  (VSID), policy name, install time as reported and parsed, the reason when there is no value, and the read time.
  A run of a VSX member replaces the list. The table's own columns keep the physical / VS 0 read, so the nightly
  query on those columns and the older image are unaffected. A row that holds only virtual-system reads is invisible
  to the existing readers.
- **Policy installation screen.** A virtual-system target takes its own read, tied by the exact name the gateways
  report (`PO_DECISION_RECORD_2026_12_26_VIRTUAL_SYSTEM_POLICY_BY_NAME.md`), on the members of exactly one cluster
  or gateway. It never takes VS 0's value. Members naming different policies, a missing value or no tie give
  `UNKNOWN` with the reason. With several members the oldest install time counts.
- **Masking.** Policy names read from virtual systems are part of the estate name list.

## Rule activity

"Rule activity" (`PolicyLastInstall`, `RuleTrafficStart`) takes its value from
`PolicyInstallMonitoringService.rowsForPackages(...)`, which now carries the virtual system's own time. A virtual system
without a value (not tied, not read yet, members differ, read failed) shows no time there, with the warning "A virtual
system's own install time is not known.". One case has the general warning instead: a virtual system never read that the
management says is installed carries `MANAGEMENT_ONLY`, the same reason as a gateway.

## Not changed

Overview buckets, the registration screen, cluster member comparison, change feed, log detection windows and estate
facts keep reading the physical / VS 0 value. Showing the per-virtual-system time on the Configuration or Overview
screens is a separate step.

## What only a real device can prove

1. **Whether `vsenv` exists with the approved command.** The approved literal loads `CP.sh` only. The other
   per-virtual-system reads of the same run use the longer prefix that also loads `/etc/profile.d/vsenv.sh`, and
   `vsenv` was measured undefined after the profile alone (2026-09-14). If it is undefined, every virtual system shows
   "the read ended with an error" and the device stops after 3. Changing the command then needs the Product Owner's
   yes.
2. That `cpstat` inside `vsenv` returns that virtual system's own policy, and that its labels and date format are
   the ones parsed for VS 0.
3. That the names the gateways report match the names of the policy targets. A target named differently (for example
   one per member and virtual system) does not tie and stays `UNKNOWN`.
4. That `vsx stat` on the estate's releases prints virtual systems with type `S` or `B` (or `VS` / `VB`).
5. The added run time on a member with many virtual systems (serial reads; a healthy device that answers some and
   times out on others is not stopped).

## Limits

- The 3-failure stop holds for one run; the next scheduled run asks again.
- A member whose latest inventory run does not list the virtual system's name does not count for it.
