# PO Decision Record — 2026-12-23 — The three topology measurements are admissible against a DRAFT device

## Status

**FROZEN — PRODUCT OWNER DIRECTIVE, 2026-12-23 (chat).** Successor amendment to
`PO_DECISION_RECORD_2026_09_14B_ENROLLMENT_CONFIRM_IS_THE_ONE_JOB_ADMISSIBLE_AGAINST_DRAFT.md`
(EC-J1, EC-J2; FROZEN, not edited in place), confined to three capabilities. The Product Owner
directed: add one device of each kind, then test it, and run the approved read list on the chosen
device.

This record approves **no command** and **no frequency**. It changes no gate row, no server setting,
no certificate rule, no job window and no business-hours rule.

## 1. The contradiction, as found

A topology source (Cisco NX-OS switch, F5 BIG-IP unit, Cisco APIC) is registered `DRAFT` and has no
enrollment confirm job, so nothing moves it out of `DRAFT`. EC-J1 admits only the confirm against a
`DRAFT` device, so `nexus_command_measurement`, `f5_bigip_command_measurement` and
`apic_command_measurement` could never be admitted.

## 2. The decision

- **TM-1. Exactly three further capabilities are admissible against a `DRAFT` device**, each only
  against its own vendor token:

  | Capability | Vendor token |
  |---|---|
  | `nexus_command_measurement` | `cisco_nxos` |
  | `f5_bigip_command_measurement` | `f5_bigip` |
  | `apic_command_measurement` | `cisco_apic` |

- **TM-2. The device is not disabled**, and the existing target rules of each job (role, transport,
  enabled rows, MEASUREMENT_ONLY gate) are unchanged.
- **TM-3. Only a `security_admin` starts them**, through the typed intent of `POST /api/v2/diagnostics`.
  The aiview persona and every other role are refused. The exception is reachable only through its own
  admission method, which the three measurement services alone call; the general admission path keeps
  refusing `DRAFT` for these capabilities too.
- **TM-4. Everything else stays refused on `DRAFT`** (EC-J2 unchanged). `permitsReadCollection()` is
  not widened.
- **TM-5. A measurement never enrolls the device and never writes a device identity.** The device stays
  `DRAFT` after the run; only the confirm moves a row (EC-J3).
- **TM-6. The claim-time re-check of each of the three executors applies the same rule** as admission.

## 3. What this does not change

- The settings `UI2_NEXUS_MEASURE_ALLOWED`, `UI2_F5_MEASURE_ALLOWED` and `UI2_APIC_MEASURE_ALLOWED`
  stay empty by default; an empty setting refuses the job.
- The F5 and APIC certificate rule (2026-11-14 Q4) stands: without a bank-CA channel those jobs end
  `F5_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE` / `APIC_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE` before any
  contact.
- SSH host key handling is the product's existing one. The first contact with a `DRAFT` Nexus switch
  that has no pinned key records it on first use (unless trust on first use is switched off), as any
  first SSH contact does. A host key record is transport trust, not a device identity, and it does not
  enroll the device.
