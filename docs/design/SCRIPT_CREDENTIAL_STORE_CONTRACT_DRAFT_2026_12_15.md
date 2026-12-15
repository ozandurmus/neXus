# Script Execution credential store — design contract

## Status

**DRAFT -- DO NOT FREEZE.** Written 2026-12-15 for the Product Owner and an external review. It is not
implementation authority (`AGENTS.md` "Contract-status law"): nothing here may be built, migrated or deployed until
the Product Owner answers section 13 and a later revision of this document says `FROZEN`. No migration number is
reserved; no code, deploy file, gate row or device command is changed by this document.

Source: PO decision 2026-12-15 (`PO_DECISION_RECORD_2026_12_15_SECURITY_REVIEW_DECISIONS.md` §1, "Next phase: a
Script Execution-owned encrypted user/password store from which the script pulls at run time (design first)"),
external review finding M-01 (`MYTHOS_SECURITY_REVIEW_2026_12_15.md`, `..._TRIAGE.md`). Backlog
`security_review_1215__script_credential_store_design`.

Builds on, and when frozen would amend: `SCRIPT_EXECUTION_CONTRACT.md` (FROZEN) Amendment 2026-11-18 item 5,
Amendment 2026-11-18 (b) items 2, 4, 6 and 10, and Amendment 2026-12-09;
`PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md` (RATIFIED) §5. It does not touch §1-§3 of that record
(warn, never refuse, on secret findings and device egress) and does not touch the 2026-12-15 Script Executor rule
(lane sec-02, commit `20548b331a`, not yet on this base).

This is a new credential boundary, so `AGENTS.md` "Diagnostic-path law" applies: it needs its own security review.
This document is the object of that review.

## 1. Problem and intent, in one paragraph

Today a script reaches a secret in one of two ways. (a) It carries the secret as text in its body; since lane sec-02
that is warned and notified, never refused. (b) A `security_admin` declares `credential_refs` on the script version;
these are rows of the **device credential vault** (`credential_references` -> `credentials`, the store that holds the
logins Overwatch uses for collection, backup and failover). At run start the service decrypts them
(`ScriptCredentialSource.fromStore`, `ScriptRunDispatchService.java:199-212`) and the broker writes the clear values
into the execution pod (`ScriptRunPodSpec.java:486-493` `credentialsEnv`, `:511-514` seed Secret data; the triage cites
the older `:416-423`, `:506-515`). Path (b) means a script author's code holds a firewall master credential. The
Product Owner's intent: Script Execution gets **its own** encrypted user/password store; a script selects an entry; the
value is injected only at run time; scripts never see device-vault credentials.

## 2. What stays as it is

- Execution model of Amendment 2026-11-18 (b): broker pod, one short-lived execution pod per run, one-time seed
  Secrets, init container copy to `/scratch` mode `0400`, launcher sourcing `credentials.env`, everything deleted at
  run end, per-run default-deny egress.
- The service is the only workload that holds store keys and the only one that decrypts (Amendment (b) item 4).
- Script bodies stay encrypted and never readable back; secret findings stay warnings.
- Device egress stays a warning (2026-11-18 §2); the script-to-device path stays open (2026-12-15 §1). This store does
  not gate what a script does with a value; it controls **which** values a script can obtain.
- `role:script_executor` or `role:security_admin` runs a script (2026-12-15 §1, sec-02).

## 3. Data model and encryption at rest

### 3.1 Encryption mechanism (reuse)

The product already has two AES-256-GCM mechanisms:

| mechanism | file | shape |
|---|---|---|
| `CredentialStoreCipher` | `ui2/platform-core/.../platform/CredentialStoreCipher.java` | value encrypted directly under a 256-bit master key read from a `_FILE` secret; wire = 12-byte random nonce + ciphertext + tag; `envelope_key_id` column per row |
| `ArtefactStoreCipher` | `ui2/platform-core/.../platform/ArtefactStoreCipher.java` | per-object random data key, wrapped under the master key; `rewrap` for master-key rotation |

Proposal: values are small strings, so reuse the `CredentialStoreCipher` format and code path (the same class,
a second instance), **under its own, separately named key** — `ui2_script_credential_store_key`, key id
`script_credential_store_key_v1`. This follows the rule both cipher classes already state (C1 §6.1: one key per
purpose; the credential-store key is never the role-binding or artefact key). Today the device-vault key is mounted
in the service, worker and backup pods (`deploy/ui2/50-`, `52-`, `53-*.yaml`); the script store key is mounted in the
service only. A leak of one key does not open the other store. Alternatives in Q1 and Q10.

### 3.2 Tables (names proposed; migration number to be reserved at implementation)

`script_credential` — one row per entry:

| column | meaning |
|---|---|
| `script_credential_id` | opaque server-generated id (UUID text); never derived from the name |
| `name` | operator label, unique, `[A-Z][A-Z0-9_]{0,47}`; it is also the alias in `NEXUS_CRED_<NAME>_*` (section 5) |
| `description` | free text, optional, shown to `security_admin` only |
| `kind` | `user_password` (first slice); `secret_only` later (Q4) |
| `encrypted_value` | `BYTEA`; one ciphertext of a small JSON object `{username, secret}` — the user name is encrypted too (Q2) |
| `key_id` | master key id the row is encrypted under |
| `value_version` | integer, 1 at create, +1 on every replace |
| `value_set_at`, `value_set_by_actor_fingerprint` | last replace |
| `created_at`, `created_by_actor_fingerprint` | create |
| `state` | `active` / `disabled` |
| `deleted_at`, `deleted_by_actor_fingerprint` | tombstone; ciphertext is gone once set (section 9) |

`script_credential_previous_value` — the ciphertext of the one value a replace superseded, kept only while a run that
received it can still finish (section 9.1): `script_credential_id`, `value_version`, `encrypted_value`, `key_id`,
`retire_after`.

`script_credential_use` — append-only, one row per entry per run start (section 7).

Script side:

- `script_version.script_credential_ids TEXT[] NOT NULL DEFAULT '{}'` — the entries the version declares. Kept apart
  from `credential_refs` so the two sources never share a column and the migration (section 10) can be counted.
- `script_run.script_credentials_used` — the `(script_credential_id, value_version)` pairs released for that run.

Audit of administration: the V11 pattern (`fn_audit_capture_credentials()`): a narrow trigger with an explicit column
allowlist that never includes `encrypted_value`, not even as ciphertext. Data classification rows for every new column
(tier 2 for ids and names, as `script_version.credential_refs` is today).

No column holds a clear value. No value, user name or ciphertext is ever in `audit_log`, `script_run`, job
transcripts, the run output artefact, notifications or application logs.

## 4. Who may do what

| action (proposed id) | who | what it returns |
|---|---|---|
| `script_credential_create` | `security_admin` | id, name, `value_version`; never the value |
| `script_credential_replace_value` | `security_admin` | new `value_version`, `value_set_at` |
| `script_credential_disable` / `_enable` | `security_admin` | state |
| `script_credential_delete` | `security_admin` | tombstone; warning listing the scripts that declare it (section 9.2) |
| `script_credential_list` | `security_admin`; `script_executor` sees names and ids only (Q5) | metadata: id, name, kind, state, `value_set_at`, number of script versions declaring it, last use time |
| declare an entry on a script version | `security_admin` (it is part of `script_write`, which stays `security_admin`) | — |
| use an entry (its value reaches a run) | a run of a version that declares it, started by `script_executor` or `security_admin`, or by the schedule of such an actor | — |

**Nobody reads a value back.** No API route, CLI command or UI view returns a stored user name or secret, not to
`security_admin`, not to the per-run `nexus-cli` session (its `run_as` allowlist never includes `security_admin`,
Amendment (b) item 9, and the routes above are `security_admin` only). Replacing a value is the only way to change it,
the same write-only model as script bodies (2026-11-18 §1.3). aiview (`role:replay_viewer`) sees counts only, through
the masked projection; it never sees names (operator free text) or ids.

The decrypting code path is one class (successor of `ScriptCredentialSource`) used only by
`ScriptRunDispatchService` start and finish; a new architecture test asserts that no other class calls it.

## 5. How a script refers to an entry

- The `security_admin` declares entries on a script (API `script_credentials`, CLI `--script-credentials NAME,...`,
  form select in Operations > Script Execution). Declaring creates a new version with the same encrypted body
  (Amendment (b) item 10). The script record stores ids; names are resolved for display.
- Inside the run the script reads, unchanged from today's interface:
  - `NEXUS_CRED_<NAME>_USERNAME` and `NEXUS_CRED_<NAME>_SECRET` (environment, set by the launcher from
    `/scratch/credentials.env`);
  - `$NEXUS_CREDENTIALS_FILE` (`/scratch/credentials.json`), one object per entry with `id`, `alias`, `username`,
    `secret` and a new `source: "script_store"`.
- Keeping the same names means a script migrated from a device-vault ref (section 10) keeps running without a body
  change, provided the new entry's name equals the old alias. Alias collisions keep today's rule: numeric suffix and a
  warning, never a refusal (`ScriptCredentialAliases`).
- A script cannot ask for an entry at run time. There is no token, route or socket in the execution pod that reaches
  the store; an undeclared entry is unreachable (2026-11-18 §5.2, unchanged).

## 6. How the value reaches the run pod

Unchanged channel, new source:

1. Broker holds an `EXECUTING` lease and calls `POST /internal/script-runs/start` (port 8086, broker token).
2. Service, in this order, **fail closed at every step**: loads the version; checks the run permission (sec-02);
   decrypts every declared entry (all or nothing); writes one `script_credential_use` row per entry and the
   `script_run.script_credentials_used` pairs in the same transaction as `beginDispatch`; only after that commit
   returns the bundle. No row, no release.
3. Broker writes the one-time seed Secret (`credentials.env`, `credentials.json`), creates the Job; the init container
   copies them into `/scratch` mode `0400`; only the init container mounts the Secret.
4. The launcher sources `credentials.env` into the script process environment.
5. At run end, whatever the outcome (success, failure, timeout, lease loss), the broker deletes the Job, pod, seed
   Secrets and NetworkPolicy; the `emptyDir` dies with the pod.

**Lifetime of a value outside the service:** broker memory for the run, the seed Secret (Kubernetes API / etcd) from
creation to deletion, the scratch file and the script's process environment for the pod's life, which is bounded by
`activeDeadlineSeconds = timeout_s` (at most 3600 s). Known residuals, stated plainly: etcd encryption at rest on
HOST-A is UNKNOWN (Q13); broker-to-service traffic is plain HTTP inside the single node (M-11, Q14); a script can copy
or exfiltrate the value it was given, as with any secret handed to code — the store limits which values, not what the
code does with them.

**Never logged:** the `Resolved` / `BundleCredential` records keep their redacting `toString`; the broker never logs a
bundle, Secret body or `credentials.*`; the service logs ids and `value_version` only. A test asserts that no log
line of a start/finish round trip carries the test value in any of the masked encodings of section 8.

## 7. Audit of every use

`script_credential_use` (append-only, no `UPDATE`/`DELETE` grant to any application role): `use_id`, `job_id`,
`script_id`, `script_version`, `script_credential_id`, `value_version`, `trigger` (`run_now` / `schedule`), the actor
the run is attributed to (the caller of run-now or the schedule's `schedule_actor_fingerprint`), `run_as`, `released_at`,
and `outcome` (`RELEASED`, or a refusal token from section 11 when a start was refused after the entry was selected).
Never a value or a user name.

Read: `security_admin` per entry ("used by which runs") and per run (Jobs screen run detail lists entry names, not
values). A use is not a notification (Q15): refusals, replace, disable and delete each send one syslog line over the
existing notification target, naming entries by id and name only.

## 8. Masking

- **Output:** every released user name and secret is fed into the broker's masker and the service's second layer
  (exact, Base64 with and without trailing newline, URL-encoded, lower/upper hex, JSON-escaped; Amendment (b) item 6),
  before truncation. Statement kept: masking is a safety net, not a boundary.
- **Second layer at finish** resolves exactly the `(id, value_version)` pairs recorded at start, from the current row
  or `script_credential_previous_value`. This closes a gap of today's device-vault path, where a value rotated during
  the run resolves to the new value and the old one is not masked by the second layer. If a released pair can no longer
  be resolved, the output is withheld exactly as Amendment 2026-12-09 says (`OUTPUT_WITHHELD_CREDENTIAL_UNRESOLVED`).
- **Surfaces:** API, CLI and UI show name, kind, state, dates, counts; aiview counts only; audit rows ids only; the
  Logback masking applies as for every service log.
- **Masking law:** documentation, fixtures and tests use synthetic names (`REPORT_SFTP`, `FW-TANGO-04`, `192.0.2.x`)
  and values built at runtime, never literals.

## 9. Rotation and deletion

### 9.1 Replace (rotation of a value)

`script_credential_replace_value` encrypts the new value, increments `value_version`, moves the old ciphertext to
`script_credential_previous_value` with `retire_after = now + 3600 s + 15 min` (the longest possible run plus the
session grace), and is audited. Runs already started keep the value they received; the next start gets the new one. A
purge job deletes retired previous values once no `EXECUTING` run holds that pair and `retire_after` has passed. A
replace never refuses because a run is executing.

Optional age warning (Q16): an entry whose `value_set_at` is older than a setting shows a warning on the list; no
refusal.

### 9.2 Delete and disable

- **Disable** keeps the ciphertext; a start that needs a disabled entry is refused (section 11). Reversible.
- **Delete** removes the current ciphertext at once and the previous one under 9.1's rule, and keeps a tombstone (id,
  name, deleted_at, deleted_by) so audit and run history still name it. The response warns, with a count and the
  script names, when enabled scripts still declare the entry; it does not refuse (PO rule 2026-11-18: warn, do not
  refuse, operator input). Those scripts' next starts are refused with `SCRIPT_CREDENTIAL_UNRESOLVED` until a
  `security_admin` declares another entry.
- A deleted name may be reused by a new entry; it gets a new id, so history never confuses the two.

### 9.3 Master key rotation

`key_id` is stored per row from day one. A rewrap procedure (decrypt under the old key, encrypt under the new, per row,
in one transaction) is out of scope for the first slices and shares the open gap of the device vault, which has no
rotation either (Q12).

## 10. Migration from today's `credential_refs`

Today: `script.credential_refs` / `script_version.credential_refs` point at the device vault; `ScriptCredentialSource`
also accepts a raw credential id when the reference is not found (`ScriptCredentialSource.java:49-52`, triage M-01).
How many scripts declare refs on the live system: UNKNOWN; to be counted with a masked count-only query when the
implementation starts.

| phase | what changes | refusals |
|---|---|---|
| M0 (slice S1) | Store, admin routes, CLI and screen exist. Nothing on scripts changes. | none |
| M1 (slice S2) | Versions may declare `script_credential_ids`. A version that still declares device-vault `credential_refs` gets a warning on save and on the list: "uses a device credential; move it to the script credential store". The raw-credential-id fallback is removed (a ref must be a `credential_references` row); this closes the triage sub-finding. | none on save |
| M2 (slice S3) | **Copy helper**: per declared ref, a `security_admin` action "copy into the script credential store": the service decrypts the device credential in memory, encrypts it under the script store key as a new entry (name = today's alias, so the script body keeps working), and creates a new script version replacing the ref with the entry. Audited on both sides. Never automatic, never in bulk without a per-script confirmation. The recommended practice the screen states: give scripts their own account rather than a copy of a device login. | none |
| M3 (slice S4, PO decision Q6) | The service stops resolving device-vault refs for scripts. A start of a version that still declares one is refused with `SCRIPT_CREDENTIAL_DEVICE_VAULT_RETIRED`; the column becomes read-only history. | run start only |

After M3, `ScriptCredentialSource.fromStore` over `CredentialReferenceRepository` / `CredentialRepository` is deleted,
and an architecture test asserts that nothing in the script packages imports the device vault's decrypt path. That is
the point at which "scripts never see device-vault credentials" becomes true in code rather than in practice.

## 11. Failure modes — fail closed

| condition | behaviour |
|---|---|
| Script store key file missing or wrong length at service start | the store reports unavailable; admin routes answer `503 SCRIPT_CREDENTIAL_STORE_UNAVAILABLE`; starts of versions that declare an entry are refused with that token; versions that declare none run as today |
| Decrypt fails (wrong key, tampered or swapped ciphertext) | start refused `SCRIPT_CREDENTIAL_UNRESOLVED`; nothing of the run is released (all or nothing); one syslog line |
| Entry deleted or disabled | start refused `SCRIPT_CREDENTIAL_UNRESOLVED` / `SCRIPT_CREDENTIAL_DISABLED` |
| Use-audit insert or `beginDispatch` fails | nothing released; session revoked |
| Seed Secret or Job creation fails | broker deletes whatever it created, aborts; session revoked |
| Lease lost mid-run | Job deleted at once, session revoked (Amendment (b) item 7) |
| Second layer cannot resolve a released pair at finish | output withheld (Amendment 2026-12-09) |
| Value contains NUL, or exceeds 8 KiB | refused at create/replace with that technical reason (a process environment cannot carry NUL); same footing as `.bat` |
| Run permission revoked for the scheduled actor | start refused `SCRIPT_RUN_PERMISSION_REVOKED` before any decrypt (sec-02) |

Refusal tokens are recorded on the run record as `START_REFUSED:<token>` and worded on the Jobs screen.

## 12. Slices, tests and what implementation needs outside the code

Slices: S1 store + admin (routes, CLI, Operations > Script Execution > Credentials section in the standard view);
S2 declaration, release, use audit, masking by `value_version`, warning on device-vault refs; S3 copy helper;
S4 retire device-vault refs (after Q6).

Tests that must exist before S2 ships (added to `SCRIPT_EXECUTION_CONTRACT.md` §5 when frozen):

- No route, CLI command or view returns a user name or secret of an entry, for every role (route enumeration test).
- Admin audit rows and `script_credential_use` rows never contain the value or the ciphertext.
- A run gets exactly the declared entries; an undeclared entry is unreachable.
- A start with one undecryptable entry releases nothing (no Secret created, session revoked).
- No use row, no release.
- A value replaced during a run is still masked by the second layer (previous value path).
- A tampered ciphertext fails closed with one fixed message and no key or ciphertext in it.
- The script store key is mounted only in the service manifest (manifest test).
- No log line of a start/finish round trip contains the runtime-built test value in any masked encoding.
- After S4: architecture test, no script package imports the device-vault decrypt path.

Outside the lane-editable paths, each needs its own authorized lane and is **not** done here: a new Kubernetes Secret
`ui2-script-credential-store-key` and its mount in `deploy/ui2/50-service-deployment.yaml`; a key-generation step in
the deploy tooling (`tools/delivery/`); new action ids in `ActionRegistry.java` and their route rows; reserved
migration numbers via `reserve-migration.sh`.

## 13. Open questions (each with a recommended option)

1. **Key: own key or the device vault's key?** A: own key, service-only mount. B: reuse `ui2-credential-store-key`
   (no deploy change; but the worker and backup pods, which hold that key, could decrypt script entries, and one key
   leak opens both stores). **Recommend A.**
2. **Encrypt the user name as well?** The device vault keeps `username` in clear. A: encrypt `{username, secret}`
   together. B: clear user name for display. **Recommend A** (user names are sensitive identities under the masking
   law; the list shows the entry name instead).
3. **Variable names inside the script.** A: keep `NEXUS_CRED_<NAME>_USERNAME/_SECRET` and `credentials.json`, add
   `source`. B: a new prefix (`NEXUS_SECRET_*`). **Recommend A** (migration without body changes; one alias namespace
   with today's collision rule).
4. **Entry kinds.** A: `user_password` only in S1, user name optional. B: also tokens and private keys from the start.
   **Recommend A**, `secret_only` (token, API key) as a follow-up; private keys later, as a file under `/scratch`.
5. **Who sees the entry list.** A: `security_admin` full metadata; `script_executor` names and ids of entries declared
   by scripts it may run; aiview counts only. B: `security_admin` only. **Recommend A** (an executor should see what a
   run will use, never a value).
6. **End state of device-vault refs on scripts (phase M3).** A: after a migration window the PO dates, refuse the
   start of a version that still declares one. B: keep them forever with a warning. **Recommend A** — it is the only
   way the PO intent "scripts never see firewall master credentials" holds; it is a run-start refusal on a security
   boundary, not an upload refusal, but it touches the 2026-11-18 "warn, do not refuse" rule, so it needs an explicit
   PO ratification.
7. **Copy helper from the device vault (M2).** A: explicit per-ref `security_admin` action, audited, never
   automatic. B: no helper; re-type values. **Recommend A**, with the screen advising a dedicated script account.
8. **Same value as a device credential.** A: on create/replace the service compares the new secret locally with
   device-vault secrets in memory and warns "this value equals a device credential" (relationship only, never which
   value). B: no check. **Recommend A** (warning, never refusal; it makes accidental reuse of a firewall login visible).
9. **Per-entry allowlist of scripts.** A: no; the `security_admin`'s declaration on a version is the grant. B: each
   entry lists the scripts that may declare it. **Recommend A** for S1-S2 (the same person does both today); revisit
   if `script_write` is ever opened to another role.
10. **Bind ciphertext to its row.** A: AES-GCM associated data = `script_credential_id || value_version`, in a sibling
    method or class (`CredentialStoreCipher` itself unchanged), so a database writer cannot swap one entry's ciphertext
    into another (relevant to M-02). B: plain `CredentialStoreCipher`. **Recommend A.**
11. **Previous-value retention.** A: until no `EXECUTING` run holds the pair, capped at 3600 s + 15 min. B: no
    previous value (withhold output whenever a value was replaced mid-run). **Recommend A.**
12. **Master key rotation.** A: `key_id` per row now, rewrap tool as a later item shared with the device vault. B:
    build rewrap in S1. **Recommend A.**
13. **Seed Secret in etcd.** Whether Kubernetes Secret encryption at rest is configured on HOST-A is UNKNOWN. A: verify
    with a boolean-only check in a host lane; if off, enable it there. B: replace the seed Secret with a one-time pull
    by the init container from the service. **Recommend A** first; B only if A is not possible.
14. **Plain HTTP broker-to-service (M-11).** A: accepted for the single-node cluster; precondition for any multi-node
    move. B: TLS on port 8086 now. **Recommend A** (matches the triage).
15. **Notification per use.** A: audit row per use; syslog only for refusals, replace, disable and delete. B: syslog
    line per use. **Recommend A** (per-use lines add noise without new information over the audit row).
16. **Value-age warning.** A: setting `script_credential_max_age_days` (security_admin, audited), default 180, warning
    only. B: none. **Recommend A.**
17. **Where the screen lives.** A: Operations > Script Execution, "Credentials" section, standard view. B: Settings >
    Credentials next to the device vault. **Recommend A** (keeps the two stores visibly apart).
18. **May `script_executor` declare entries on a script?** A: no; declaring is `script_write`, `security_admin` only.
    B: yes for its own runs. **Recommend A.**
