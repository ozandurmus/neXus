# PO decision record -- 2026-12-02: event trigger, direct plain syslog from Check Point

## Status

**RATIFIED — PO APPROVED 2026-12-02 00:55.** 2026-12-02 successor amendment to
`PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md` (FROZEN): it amends that record's `Q1` and `Q2` only;
every other clause of the 2026-11-26 record stands. The receiver settings clause (section 2.1) was added by the PO at
2026-12-02 01:00. This record approves no device command, no `gate_registry` row, no job submission and no change to
the event-trigger kill switch.

## 1. Decision

The Check Point MDS / Domain Log Exporter sends its audit logs **directly** to Overwatch as standard syslog over UDP
or TCP, on a port the operator chooses. No TLS, no mutual TLS, no certificates (PO: "DC içindeyiz").

- `Q1` amended: the direct feed (`1C`) is allowed without the "only if no collector carries the logs" condition.
- `Q2` amended: `TLS_MUTUAL` on TCP 6514, certificate pins and the per-source `required_transport` lock are not
  required for this feed. Plain TCP (RFC 6587, octet-counted or newline-delimited framing) is allowed.

## 2. Controls that remain

1. **Per-source enrollment by source IP.** Only a `security_admin` enrolls a source (opaque source id, vendor
   `CHECK_POINT`, source IP, optional domain label); every change is audited; CLI parity. A frame from an address
   that is not an enrolled `CHECK_POINT` source is dropped and counted as `UNKNOWN_SOURCE`.
2. **Check Point operation allowlist.** Operations 7, 39/41 and 40 are accepted; 8 (uninstall) is refused; every
   other operation is refused.
3. **Outcome `UNKNOWN` unless proven.** An event without an explicit, recognised outcome field is `UNKNOWN`, never
   a successful install.
4. **Rate cap per source and globally.** Frames over the cap are dropped in memory and counted.
5. **Dedupe.** The same event seen twice is recorded once (keyed HMAC dedupe key, no raw value in the key).
6. **Frame size cap.** A datagram or frame over 8192 bytes is dropped and counted.
7. **No raw line persisted.** Each frame is parsed in memory; only closed words, counts and opaque ids are kept.
   Source IPs and domain labels are masked for `aiview`.
8. **Kill switch OFF.** The event-trigger kill switch stays OFF until the PO turns it on; receiving and recording
   events does not submit any job.

### 2.1 Receiver settings (PO 2026-12-02 01:00)

No hard-coded port or transport. The listener's transport (`UDP` | `TCP`) and port (1-65535) are runtime settings a
`security_admin` sets on the event-trigger settings screen and in the CLI (audited, validated, closed values), stored
in the database. A change re-binds the listener without a pod restart; the screen shows the effective transport, port
and whether it is listening. With nothing set the receiver does **not** listen. The cluster exposure (Service /
`hostPort`) follows the configured port.

## 3. Accepted risk

UDP syslog carries no sender authentication, so a host inside the data centre that can forge an enrolled source IP
can inject events; the PO accepts this risk, bounded by the operation allowlist, the rate caps, dedupe and the fact
that an accepted event can at most cause one read-only policy collection once the kill switch is on.
