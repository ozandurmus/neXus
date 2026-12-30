# PO Decision Record — Policy install time of Check Point virtual systems (GI-1) (2026-12-30)

## Status

`RATIFIED` — Product Owner, 2026-12-30 14:50, `"Evet, okunsun"`.

## Question and answer

The Product Owner was asked whether the install time of the policy may be read from Check Point virtual systems. He
was shown the command `vsenv <VSID> && cpstat -f policy fw` and told: read only; it returns the name of the loaded
policy and when it was installed; the same command runs today on VS 0 only; the approval extends it to the virtual
systems.

> *"Evet, okunsun"*

## What is approved

The read `GI-1` of
[OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17.md](OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17.md):
`cpstat -f policy fw` inside each virtual system of a Check Point VSX member.

Nothing else is approved: no other flag, no other command, no other vendor. `GI-2` (Panorama job list) and `GI-3`
(FortiManager package status) stay out. No write of any class, no install, no push.

## Command gate entry

| # | Item | Value |
| --- | --- | --- |
| 1 | Why required | name and install time of the policy each virtual system has loaded; VS 0's value says nothing about it |
| 2 | Class | `CLASS_0_READ` |
| 3 | Vendor / platform / shell / context | `check_point` / `cp_gaia_gateway` / Expert / `SSH_EXEC`, inside `vsenv <VSID>` of a VSX member |
| 4 | Timeout | 30 s |
| 5 | Retry | none (no second channel, no interactive fallback) |
| 6 | Frequency | once per virtual system per inventory run; after 3 failed reads in a row, no further virtual system of that device is asked in that run |
| 7 | Session reuse | the inventory run's existing SSH session; serial, one virtual system after the other; no new session, no new schedule |
| 8 | Unsupported behaviour | non-zero exit, timeout or missing line → `UNKNOWN` with its reason for that virtual system; the inventory run continues |
| 9 | Secret-bearing output risk | policy name and install time only are kept; the raw output is parsed in memory and discarded |
| 10 | Safe telemetry | VSID, outcome, elapsed milliseconds |

Gate row: `cp_policy_install_cpstat_vsid_inventory` (migration `V503`, and the gate registry fixture).

Command, byte for byte (the form the P1 contract fixes; never `bash -lc`):

```
. /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; vsenv <VSID> >/dev/null && cpstat -f policy fw
```

`<VSID>` comes only from the list of virtual systems the inventory run read from the device and is checked as an
opaque decimal token.

## Open point between two frozen texts

The P1 contract fixes the literal above.
[CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md](CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md) §0.2
gives a longer prefix for Check Point commands that also sources `/etc/profile.d/vsenv.sh`, and records that
`vsenv` was measured undefined after sourcing the profile alone (2026-09-14). The literal above is used as
instructed. Where `vsenv` is undefined the read exits non-zero and every virtual system stays `UNKNOWN`; it never
reads another context. Changing to the longer prefix changes the gate row and needs the Product Owner's yes.
