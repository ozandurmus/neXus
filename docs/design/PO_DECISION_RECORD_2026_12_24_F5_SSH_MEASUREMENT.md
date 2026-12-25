# PO Decision Record — 2026-12-24 — One F5 BIG-IP measurement over SSH (tmsh)

## Status

**RATIFIED -- PO APPROVED 2026-12-24 (chat).** Successor amendment to
`F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md` section 5: the sentence "no tmsh / SSH context exists
for topology sources" no longer holds for this one measurement. Nothing else in that document changes,
and it is not edited in place.

**Note 2026-12-25.** The first run on 2026-12-25 was refused at login and sent no command.

**Note 2026-12-25 (second run).** The second run answered: software 21.1, all ten commands, each in under 60 ms, no pager
prompt, no secret-shaped property; S8, S9 and S10 were `EMPTY`. The names and counts are read into
`F5_REGULAR_READ_CONTRACT_2026_12_25.md` (DRAFT) section 1. This approves nothing further.

**Note 2026-12-25 (regular read).** Approved separately by `PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md`.

This record approves no regular read. Under it, no collection, schedule or capability step may issue these commands.

## 1. Why

The registered F5 accepts TCP on 443 and never answers a TLS or HTTP request, so the REST measurement
cannot run. Port 22 answers. Tufin reads an F5 over SSH with tmsh.

## 2. What the Product Owner approved

One run, on the one registered F5, of exactly these ten read-only commands, in this order. Raw answers
are not kept; only outcome, field names and counts are reported.

| Row | Command | Timeout (s) |
|---|---|---|
| S1 | `show sys version` | 30 |
| S2 | `list auth partition` | 30 |
| S3 | `list net route-domain id parent partition strict vlans` | 30 |
| S4 | `list net self` | 60 |
| S5 | `list net route` | 60 |
| S6 | `show net route static dynamic field-fmt` | 120 |
| S7 | `list ltm virtual recursive` | 120 |
| S8 | `list ltm pool recursive` | 120 |
| S9 | `list ltm snatpool recursive` | 60 |
| S10 | `list ltm snat-translation recursive` | 60 |

`show running-config` is never sent, nor any `modify`, `create`, `cd` or shell command.

## 3. How it runs

- Job `f5_bigip_ssh_measurement`, started by a `security_admin` only, through the typed intent of
  `POST /api/v2/diagnostics`. The aiview persona and every other role are refused. The client sends a
  device id, never a command.
- The registered address of the device, port 22, the credential reference the device already has, and
  the SSH host key handling of the Cisco switch measurement: a recorded key that does not match sends
  nothing, not even the credential; a first contact records the key.
- One session and one login attempt. The login is ledgered before it is made and is not repeated, also
  not when the job is claimed again.
- The login shell is expected to be tmsh. A login that cannot run tmsh ends the run with its own result
  (`TMSH_NOT_AVAILABLE`) after at most the first command.
- No setting of the device is changed. A pager prompt is answered with a space, the pager's `(END)` with
  `q`, and the question "Display all ... items? (y/n)" with `y`.
- Each row's gate is `MEASUREMENT_ONLY`, class 0, retry none (migration V437). A row runs only while the
  server setting `UI2_F5_SSH_MEASURE_ALLOWED` names it. The setting is empty by default. Because the
  approval is for one run, the setting is removed again after the run.
- Run ceiling 15 minutes; an answer is bounded at 16 MiB.

## 4. What is kept

Per command: the outcome (`OK`, `REFUSED` with the vendor's error class, `EMPTY`, `NOT_COMPLETE`,
`TIMEOUT`, `OVER_LIMIT`, `CHANNEL_FAILED`, `NOT_TMSH`), a size bucket, the line count, the pager prompts
answered, the object count, property names one and two levels below an object in the shape
`[a-z][a-z0-9-]{0,39}`, whether an address with a `%` route domain suffix occurs, the number of
partitions, the secret-shape flags of the REST form and, for `show sys version` only, the major.minor
number. No name, address, version text or excerpt. The answer is discarded after this projection.

## 5. Admission of a DRAFT device

The registered F5 has no enrollment confirm job, so it stays `DRAFT`.
`PO_DECISION_RECORD_2026_12_23_TOPOLOGY_MEASUREMENT_DRAFT_ADMISSION.md` admits its REST measurement
against a `DRAFT` device. This SSH form of the same measurement is admitted the same way, for the vendor
token `f5_bigip` only, under the same conditions (TM-2 to TM-6 of that record). Without this the
approved run could not be started.
