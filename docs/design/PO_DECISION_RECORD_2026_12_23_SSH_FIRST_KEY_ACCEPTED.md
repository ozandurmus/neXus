# PO Decision Record — 2026-12-23 — Read-only jobs accept and record the first SSH host key; a changed key warns

## Status

**RATIFIED — PRODUCT OWNER DIRECTIVE, 2026-12-23 (chat).** Amends, for the read-only jobs of §2 only, the
"no trust-on-first-use" sentence of `UI2_0_B1_04_COLLECTION_ENGINE_CORE_CONTRACT.md` §5 and the `AGENTS.md`
"Check Point" line "Production SSH requires trusted host keys" (`AGENTS.md` is not edited). The mismatch rule of
`PO_DECISION_RECORD_2026_10_14_SSH_HOST_KEY_WARN_MODE.md` (WARN or STRICT) is unchanged and now covers §4.

This record approves **no command** and **no frequency**. It changes no gate row, no server setting and no certificate
rule.

## 1. The Product Owner's words and what was found

"accept all SSH keys directly, and when one changes, show a warning" (2026-12-23, chat).

The worker's normal transport already did this. Many jobs that only read were given the strict failover transport,
only because they need derived-only output. An approved `nexus_command_measurement` on a new switch ended
`CONNECTION_FAILED` with nothing sent (`TRUST_ENTRY_MISSING`) and no reason on screen.

## 2. Decision: one read-only transport

Derived-only output, with the normal transport's first-use setting (`UI2_SSH_ALLOW_TOFU`, on unless `false`) and the
same host-key policy. It is used by:

- Cisco Nexus command measurement, Check Point hit-count retention measurement, Spike Detective layout review;
- diagnostic reads (the syslog measurement included), Check Point system-log collection;
- Check Point, Cisco ASA and FortiGate support bundles (class 1 only for the approved transient work files; the
  2026-11-15 decision already treats them as reads for a mismatch);
- policy collection (the policy pod included), path validation, static route preview (reads only);
- Cisco ASA failover readiness (no write path; its request still requires an already recorded key).

## 3. What stays strict (a key must already be recorded)

- **Every failover execution** (Check Point, FortiGate).
- **Check Point failover readiness:** the same executor performs the execution
  (`FAILOVER_EXECUTION_CP_CONTRACT.md`, FROZEN, "Host keys trusted").
- **FortiGate failover readiness:** `FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md` (FROZEN), Amendment A1 §4
  and §5 (each member read "with its own credential reference and its own trusted host key"; "trusted host key on
  every member").

The request-time `TRUSTED_HOST_KEY_REQUIRED` checks of the service are unchanged.

## 4. A changed key

The stored mode decides: `WARN` connects (read jobs and support bundles only), records the observation and shows the
warning; `STRICT` refuses. A recorded key is never replaced without a `security_admin`.

- A key presented under **another algorithm** than the recorded one is a change, not a first use. Before this record
  it was recorded silently, in `STRICT` mode too. This applies to every job on a transport with first use on, so a
  write job now refuses it.
- Accepting such a change adds a pin for the new algorithm; the earlier algorithm's pin stays, as
  `UI2_0_C10_DISCOVERY_SSH_TRUST_ENROLLMENT_CONTRACT.md` §5.1 allows one key per algorithm.
- The warning is on: Operations (top of the screen), the device page (device workspace and the device view in
  Inventory), and Administration > SSH trust. Job history shows `host_key_mismatch_warned`.

## 5. The measurement says why it could not connect

The Nexus measurement row and job carry one closed code: `TRUST_ENTRY_MISSING`, `HOST_KEY_MISMATCH`,
`HOST_KEY_REJECTED`, `HOST_KEY_NOT_RECORDED`, `AUTH_FAILED`, `TCP_CONNECT_FAILED`, `SSH_CONNECT_TIMEOUT`, else
`CONNECTION_FAILED`. No address, user or library message. For this, a refused credential on a recorded key is
`AUTH_FAILED` again (C10 §7): the SSH library appends the offered methods to "Auth fail", which had turned it into
`NOT_EVALUABLE`.

## 6. Accepted risk

**The first contact is not verified.** Whoever answers on the device's address at the first contact has its key
recorded and receives the job's credential. Later contacts are compared with that key.

## 7. Known limits, not changed here

- `management_endpoint_ssh_trust.vendor` admits only `CHECK_POINT`, so every row says `CHECK_POINT` whatever the
  device is. Trust is looked up by address, port and algorithm; a fix needs a migration.
- The table does not admit `ssh-dss`, so the first key of a DSS-only device is not recorded and the connection is
  refused (`HOST_KEY_NOT_RECORDED`).
- Of two first contacts at the same time one records the key; the other is refused once and succeeds when run again.
