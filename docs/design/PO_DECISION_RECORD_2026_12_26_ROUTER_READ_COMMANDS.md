# PO Decision Record — 2026-12-26 — Read commands for the Cisco routers (IOS XR and IOS)

## Status

**RATIFIED -- PO APPROVED 2026-12-26** (chat). It answers `ROUTER_READ_COMMANDS_CONTRACT_2026_12_26.md` ("the contract")
and freezes its sections 1 to 7. It adds no code, gate row or migration; those are build lanes under the existing gates.

## PO answer (verbatim)

The list was put to the Product Owner as a table: 11 commands for the seven ASR routers, 9 for the one IOS router, with the
size guard, the order (one trial on two routers, then the regular read) and what happens when a login or a command is
refused. The question: "Router komutları bu listeyle okunsun mu?" ("Shall the router commands be read with this list?"),
where yes approves the trial and then the regular read.

Answer: "komıut ok" ("commands ok").

## 1. Approved literals

Read-only, one SSH session per router, in this order, each sent once, no retry.

| Order | IOS XR row | Exact literal | Timeout |
| --- | --- | --- | --- |
| 1 | XR1 | `show version` | 30 s |
| 2 | XR2 | `show inventory` | 30 s |
| 3 | XR3 | `show vrf all` | 30 s |
| 4 | XR4 | `show ipv4 interface` | 60 s |
| 5 | XR5 | `show ipv4 vrf all interface` | 60 s |
| 6 | XR6 | `show route ipv4 unicast summary` | 30 s |
| 7 | XR7 | `show route vrf all ipv4 unicast summary` | 30 s |
| 8 | XR8 | `show route ipv4 unicast` | 120 s |
| 9 | XR9 | `show route vrf all ipv4 unicast` | 120 s |
| 10 | XR10 | `show hsrp brief` | 30 s |
| 11 | XR11 | `show vrrp brief` | 30 s |

| Order | IOS row | Exact literal | Timeout |
| --- | --- | --- | --- |
| 1 | IO1 | `show version` | 30 s |
| 2 | IO2 | `show inventory` | 30 s |
| 3 | IO3 | `show vrf` | 30 s |
| 4 | IO4 | `show ip interface` | 60 s |
| 5 | IO5 | `show ip route summary` | 30 s |
| 6 | IO6 | `show ip route` | 120 s |
| 7 | IO7 | `show ip route vrf *` | 120 s |
| 8 | IO8 | `show standby brief` | 30 s |
| 9 | IO9 | `show vrrp brief` | 30 s |

## 2. Conditions

1. **Size guard.** XR8, XR9, IO6 and IO7 are sent only under section 5 of the contract (at most 50,000 routes, known first).
2. **Trial first.** One run on the IOS router and one on one ASR, started by hand. It stores outcomes, durations, sizes and
   line shapes without values.
3. **Regular read after it**, only with the literals that answered: by hand on one ASR, then the others two at a time, then
   once a day at 06:00 Europe/Istanbul. It needs no further approval while the literals stay the same.
4. **A refused login** stops the reads of every router of that kind. A changed host key gets no password.
5. **A refused command** leaves the list. A replacement is a new approval.

## 3. Who may start it

`security_admin` by hand, and the masked persona under `PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS.md` ("the
device reads you approved").

## 4. Login method (Product Owner, 2026-12-26 11:18: "Evet, kullan")

The first ASR trial ended after 0.08 s and the password was never sent: IOS XR asks for it as a `keyboard-interactive`
question. The router login may answer that question under the rules of the F5 jobs: one credential submission per connection,
exactly one hidden question, nothing sent to a password-change question or to a changed host key. No new command.

## Addendum 2026-12-26 — one more connection when the router closes before the password

Question: "Router, şifre sorulmadan bağlantıyı kapatırsa bir kez daha denensin mi?" ("If the router closes the connection
before asking for the password, shall it be tried once more?")

Answer: "Evet, denensin" ("Yes, try it"), PO APPROVED 2026-12-26 (chat).

Seen: two of eleven logins were closed within 25 ms, before any password was sent; a second start worked. For the router
jobs only, and only for `CONNECTION_CLOSED_BEFORE_LOGIN` or `CONNECTION_CLOSED_BEFORE_PASSWORD`, the job connects once
more after 10 seconds, with its own ledgered login step. Never after a password was sent, a refused login, a changed host
key, a negotiation failure or a timeout, never a third time, and a reclaimed job still replays nothing.

