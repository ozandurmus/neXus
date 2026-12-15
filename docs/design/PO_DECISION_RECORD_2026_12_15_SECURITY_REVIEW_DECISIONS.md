# PO Decision Record — 2026-12-15 — Decisions on the Mythos security review

## Status

**RATIFIED — PRODUCT OWNER DECISION, 2026-12-15** (decided in chat). Records the decisions on the findings of `MYTHOS_SECURITY_REVIEW_2026_12_15.md` (DRAFT) as triaged in `MYTHOS_SECURITY_REVIEW_2026_12_15_TRIAGE.md` (DRAFT). The review, its brief and the triage stay DRAFT; this record is the decision authority. It does not widen any decision below. `AGENTS.md` is NOT changed.

## 1. Script Execution scope (M-01)

- The `AGENTS.md` 2026-09-22 amendment and the network-device command gate govern every command Overwatch ITSELF sends to a device. Those stay gated, approved and tested.
- Script Execution runs third-party-developed scripts written by the customer's team. It is outside that amendment and outside the command gate, and falls under `PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md`. The `AGENTS.md` text is not changed. The script-to-device path stays open.
- Phase 1: a password may be written inside a script. A script that contains a user name/password gets a warning and a notifier.
- Next phase: a Script Execution-owned encrypted user/password store from which the script pulls at run time (design first).
- A new, selectively grantable `Script Executor` permission is required to run scripts. Without it only `security_admin` may run them.

## 2. SSH first use (M-03)

Refuse the connection when the host key cannot be recorded. Trust on first use stays for every job type, reads and writes (internal deployment; pre-registered keys are not required).

## 3. Database login (M-02)

The packet-analysis pod gets its own least-privilege database login. The database NetworkPolicy becomes part of the deploy set. Risk noted as low (captures come from internal products, taken by the team).

## 4. aiview masking (M-04)

A test enumerates controller response types; an unmapped type opens a work item rather than blocking the ship. At runtime an unmapped body for a replay viewer passes a generic masking (IP-, hostname- and serial-shaped values become pseudonyms) and raises a notifier. Raw values never reach aiview; the response is not refused.

## 5. Credentials in transit

- M-07: refuse non-`https` Palo Alto addresses at save. TLS verification stays off per `PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md`.
- M-06: support-bundle upload checks the recorded host key before sending the password; first use is still accepted.
- M-05: LDAP `TRUST_ANY` stays; only a quiet, non-prominent note at the side of the settings screen.

## 6. Hardening batch

M-08 residual, M-09, M-10, M-12, M-13, M-14: approved.

## 7. Open

M-15 (device transcript buffering versus the raw-evidence law) stays a question; no decision.
