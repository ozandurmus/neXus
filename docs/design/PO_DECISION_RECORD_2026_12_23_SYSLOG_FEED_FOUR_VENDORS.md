# PO decision record -- 2026-12-23: policy-change syslog feed for four vendors

## Status

**RATIFIED -- PO APPROVED, 2026-12-23 (chat).** A successor amendment to
`PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md`. The Product Owner was told that port 5514 (UDP and
TCP) opens on the server as an exception to the frozen deployment contract, that every host that reaches the server
reaches the port, that plain syslog has no sender authentication and that OpenShift needs another exposure, and
answered "Yes, open it". Section 5 points 1 to 3 and 5 are accepted as written; point 4 stays report-only under the PO
decision of 2026-12-03. It approves no device command, no `gate_registry` row, no job submission and no change to the
event-trigger kill switch.

## 1. Decision

The plain-syslog feed of the 2026-12-02 record, with every control of its section 2, also applies to Palo Alto,
Fortinet and Cisco ASA sources.

Section 2 of that record reads as follows with this amendment:

1. A source is enrolled by a `security_admin` with an opaque id, **one vendor word**, one source address and an
   optional label. The words are `CHECK_POINT`, `PALO_ALTO`, `PANORAMA`, `FORTIGATE`, `FORTIMANAGER`, `CISCO_ASA`.
   A manager (`PANORAMA`, `FORTIMANAGER`) is a source of its own, separate from any firewall source.
2. **One allowlist per vendor** (section 2 below). Every other message, traffic and threat logs included, is dropped
   and counted `NOT_ALLOWLISTED`.
3. The vendor of a frame must be the vendor of its enrolled source. A mismatch is dropped and counted
   `VENDOR_MISMATCH`.
4. Controls 3 to 8 are unchanged: outcome `UNKNOWN` unless proven, rate caps, keyed dedupe, 8192-byte frame cap, no
   raw line persisted, masked source addresses and labels for `aiview`, kill switch OFF.

## 2. Accepted events per source kind

"Read" means the page was read on 2026-12-23. The pages were read in part; a statement below is no stronger than
that.

| Source kind | Accepted | Outcome | Official documentation | What stays UNKNOWN |
|---|---|---|---|---|
| `CHECK_POINT` | Audit operations 7, 39, 40, 41. 8 (uninstall) is refused. | From an explicit status field, else `UNKNOWN`. | sk144192 (as cited by the 2026-11-26 design); Log Exporter guide, "Appendix A: Deployment - CLI". | How to export audit logs only (no traffic logs); which status field a real export carries. |
| `PALO_ALTO` | Config log with command `commit`. `commit-all` from a firewall source is a mismatch. | `Succeeded`, `Failed`, `Unauthorized`, `Submitted`; else `UNKNOWN`. | PAN-OS 11.0, "Config Log Fields"; PAN-OS 11.1, "Configure Syslog Monitoring". | Whether a real line has the two change-detail columns (both layouts are read); whether a commit logs `Succeeded` or only `Submitted`. |
| `PANORAMA` | Config log with command `commit` or `commit-all`. | As `PALO_ALTO`. | Same field page; Panorama 11.1, "Configure Log Forwarding from Panorama to External Destinations". | The push marker: the documented command list does not contain `commit-all`. Whether Panorama offers its Config log for forwarding by that name. The device-group identifier column. |
| `FORTIGATE` | Log ids 44546 and 44547 (also 0100044546, 0100044547). | `UNKNOWN` (no status field is documented). | FortiOS Log Message Reference, 44546 (7.6.0) and 44547 (7.4.4); CLI reference 7.4.4, `log syslogd setting`. | The exact default line on the wire (assumed: priority, then `date=...` with no header); whether `devid` equals the serial. |
| `FORTIMANAGER` | Log ids 21023, 21024, 21015 (also with the `000402` prefix). | 21024 is `FAILED`; else `UNKNOWN` unless a status field says otherwise. | FortiManager 7.6.4 Log Message Reference, event logs; CLI reference 7.6.0, `system syslog` and `system locallog`. | The field names that carry the target and the session; which subtype filter passes these ids. |
| `CISCO_ASA` | Message ids 111004, 111005, 111010. | 111004/111005: `OK` is `SUCCEEDED`, `FAILED` is `FAILED`. 111010 is `UNKNOWN`. | Cisco ASA syslog messages 101001-199021; ASA 9.19 general configuration guide, "Logging". | Any device identifier in the message (the enrolled address is the only identity); EMBLEM format is not read. |

A line with a priority and no RFC 3164 header is read in two forms only: a Fortinet line starting with `date=`, and a
Cisco ASA line starting at its `%ASA-` id or at its own timestamp. The relay heartbeat marker belongs to no source
kind here and is counted `VENDOR_MISMATCH`.

## 3. Exposure

- Default and documented port: **5514**, UDP and TCP. It needs no privileged port.
- `deploy/ui2/50-service-deployment.yaml` declares `hostPort: 5514` (UDP and TCP) on the `ui2-service` container.
  The receiver still does not listen until a `security_admin` sets transport and port; it listens on one transport at
  a time.
- The sender address must arrive unchanged, because the source allowlist compares it. `hostPort` forwards to the pod
  by destination translation only. **Not proven until a real datagram arrives**, including any translation on the
  network path between a firewall and the node. A `Service` of type `LoadBalancer` was not used: on `k3s` it is not
  established that it keeps the sender address.
- No network policy is widened: the existing service policy already admits this port.

## 4. Kill switch and triggers

The kill switch stays OFF. A received event is recorded and shown and submits no job. No trigger is added for Palo
Alto, Panorama, FortiGate, FortiManager or Cisco ASA: their events are always recorded with the switch closed,
whatever the switch rows say.

A later trigger would need, for every vendor: a vendor kill-switch row, a widened job trigger constraint (today it
allows Check Point policy collection only), an identity binding from source to inventory unit, the
`gate_registry.max_frequency` amendments of 2026-11-26 `Q6`, and the Phase 2 decision of `Q5`. Per vendor:

| Source kind | Identity binding and capability still to decide |
|---|---|
| `PALO_ALTO` | Proven serial in the message to one device; `pan_policy_collect`. |
| `PANORAMA` | Proven device-group identifier to a group; `pan_policy_collect`. |
| `FORTIGATE` | `devid` to the stored serial by exact match, once proven; `fgt_configuration_collect`. |
| `FORTIMANAGER` | A stored mapping of the manager's device id to a device (none is stored today); `fgt_configuration_collect`. |
| `CISCO_ASA` | The enrolled source to exactly one device, chosen by the operator; `asa_configuration_collect`. |

## 5. Points the PO decided

1. **`hostPort` against the frozen deployment contract.** `UI2_0_B1_01C_CONTAINER_IMAGE_AND_KUBERNETES_DEPLOYMENT_CONTRACT.md`
   OS-5 allows no `hostPort`, and OS-9 no `NodePort` or `LoadBalancer`. The ratified 2026-12-02 record section 2.1
   names "Service / `hostPort`". Approval of this record is an exception to OS-5 for UDP and TCP 5514 of the service
   pod only.
2. **The port does not follow the setting.** Section 2.1 says the exposure follows the configured port. The manifest
   fixes 5514; the screen warns when another port is set.
3. **No host firewall restriction on 5514.** 2026-11-26 `Q9` pairs a `hostPort` with a source `drop` rule on the
   node. This build adds none, so any host that reaches the node on 5514 reaches the listener, which drops and counts
   senders that are not enrolled.
4. **The security scan.** A host port is expected to be reported by the deployment configuration scan (`KSV-0024`).
   Accepting it is an entry in `security/baseline.yaml`, which this build does not change.
5. **OpenShift.** The `restricted-v2` security context refuses `hostPort`; the corporate platform needs another
   exposure before this manifest is applied there.

## 6. Accepted risk

As in the 2026-12-02 record section 3, for every source kind: plain syslog carries no sender authentication, so a host
that can forge an enrolled source address can inject events. An injected event is bounded by the allowlist, the rate
caps and dedupe; for the three new vendors it can cause no collection at all.
