# PO Decision Record — 2026-12-25 — Regular read of the F5 BIG-IP units over SSH (tmsh)

## Status

**RATIFIED -- PO APPROVED 2026-12-25** (chat). Amends `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` for the F5 BIG-IP only (Q4, Q6 and Q11, section 3 below).

It answers D-1 to D-5 of `F5_REGULAR_READ_CONTRACT_2026_12_25.md` ("the contract") and freezes the contract. It adds no
code, gate row or migration; those are the build lanes of the contract's section 9 under the existing gates.

## PO answer (verbatim)

The five points were put to the Product Owner one by one on 2026-12-25 (the commands and their frequency, how a unit is
recognised, the protection against an account lockout, every registered unit, the one extra measurement), together with
what the network team has to provide. The question was repeated later the same day: "F5'lerden on komutluk salt okuma
düzenli yapılsın mı?" ("Should the read-only read of ten commands from the F5 units be done regularly?").

Answer: "Evet, okunsun" ("Yes, let it be read").

## 1. Approved literals

Read-only, one SSH session, in this order, each sent once, no retry; copied byte for byte from section 4.1 of the contract.

| Order | Row | Exact literal | Timeout |
| --- | --- | --- | --- |
| 1 | S1 | `show sys version` | 30 s |
| 2 | S2 | `list auth partition` | 30 s |
| 3 | S3 | `list net route-domain id parent partition strict vlans` | 30 s |
| 4 | S4 | `list net self` | 60 s |
| 5 | S5 | `list net route` | 60 s |
| 6 | S6 | `show net route static dynamic field-fmt` | 120 s |
| 7 | S7 | `list ltm virtual recursive` | 120 s |
| 8 | S8 | `list ltm pool recursive` | 120 s |
| 9 | S9 | `list ltm snatpool recursive` | 60 s |
| 10 | S10 | `list ltm snat-translation recursive` | 60 s |

## 2. Decisions

| # | Answer |
| --- | --- |
| D-1 | Yes. Manual runs until the unit kind is `REAL_ENV_VALIDATED`; then at most one scheduled run per unit per day in the 06:00 Europe/Istanbul job window. Of S1 only the major.minor version is kept. Pools and source address pools stay `UNKNOWN` until a unit that has them is checked |
| D-2 | Yes to both. A unit is accepted on its first SSH host key, one login and one `OK` S1; its identity is shown as `UNKNOWN`. If the recorded key later changes, nothing is sent, the password included |
| D-3 | Yes. One unit first, then at most two at a time; a refused first login or a second refused unit holds every read with that credential. A dedicated read-only account is used |
| D-4 | Yes. Every registered unit is read by itself; two units that look like a pair are shown, never merged |
| D-5 | Yes, once: the same ten commands on one unit that has pools, source address pools, a second partition and a route domain, recording names and counts only |

## 3. What this changes in the 2026-11-14 record, for the F5 only

- **Q4 (certificates against the bank CA):** the F5 is read over SSH, which has a host key instead of a certificate; D-2 applies.
- **Q6 (one unit per pair is read):** replaced by D-4. Every hop through a load balancer still carries the caveat that the
  sync state was not read.
- **Q11 (versions are not read):** the major.minor version of S1 may be kept.

`WARN` as the stored SSH host key mode does not apply to these reads: D-2 withholds the password on a changed key (the
contract's X-4).

## 4. Who may start it

`security_admin` by hand. The question of `PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS.md` ("the device
reads you approved") named the F5, so the masked persona may start the confirm and the regular read through the same
`generic_device_read_run` action, as for the switch and the APIC. The hold of D-3 is cleared by a `security_admin` only.

## 5. Needed before the first regular read

- From the network team: the dedicated read-only account, after how many failed logins it is locked, and the name of a unit for D-5.
- The build lanes. No regular read uses the present measurement credential on the registered units.

## 5a. Amendment 2026-12-25 (later the same day, chat): the present account is used

Told that the regular read waits for a new dedicated account, the Product Owner answered that the account already stored for the
F5 units is the one Tufin uses and has sufficient rights (paraphrased
from a Turkish chat message with typing errors).

- The regular read and the confirm use the credential reference already registered on the units. This replaces the last sentence
  of D-3 and the first and third items of section 5 (a new account, its lockout threshold, no use of the measurement credential).
- The threshold after which the account is locked stays `UNKNOWN`. Because Tufin uses the same account, a lock would stop Tufin's
  reads too: the rest of D-3 (one unit first, at most two at a time, hold on a refused first login or a second refused unit) and
  the single login attempt per run stay as they are.
- The rights of the account are proven for one unit only (the measurement of 2026-12-25). A refused command on another unit is
  recorded as `REFUSED`, never as an empty answer.
- The unit for D-5 may be chosen from the first regular reads: a unit whose S8 or S9 answer is not `EMPTY`.

## 6. Not approved

Any other F5 command, `cd`, `modify`, `create`, `show running-config`, `all-properties` or a shell command; reading identity,
high-availability or sync state; member or server health; the REST interface as a regular read; any higher frequency.
