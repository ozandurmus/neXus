# Root Cause Analysis — Recurring Cisco NX-OS confirm failure `TCP_CONNECT_FAILED` (signature `a84ea83af236`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-25). Movement type: `ROOT_CAUSE`.
**Signature:** `job:device_confirm_cisco_nxos|TCP_CONNECT_FAILED`
**Occurrences:** 9 (jobs, last 7 days), detected 2026-12-25 16:36.
**Debt item:** `tdb_recurring_a84ea83af236`, **P2**, `technical_debt` / `java_debt`.
**No fix is implemented** (PO 2026-12-18). No code, command, timeout, gate row or migration changed.

## 1. Cause

The worker could not open a TCP connection to the switch's SSH port. The job stops before SSH: no host key,
no sign-in, no command.

This points to reachability (path, filtering, the SSH service on the switch, or the registered address), not to
a parser, credential, gate or host-key defect. **Which of these it is stays UNKNOWN.**

A product weakness adds to the noise: one code covers timeout, connection refused, no route and unresolved name,
so the job record cannot say which it was.

## 2. Evidence

| Fact | Source |
|---|---|
| The code is returned only when the plain socket pre-connect throws `IOException`; it is limited to 10 s and runs before the SSH library. | `SshExecTransport.connectRaw` |
| The switch executor uses the redacting transport, so every such exception becomes `TCP_CONNECT_FAILED`. | `Ui2WorkerMain` (`readOnlySsh`), `NxosSwitchJobExecutor.connectReason` |
| The exception class and the elapsed time go to the worker log only (`[SSH_CONNECT] TCP pre-connect FAILED`), address redacted. | `SshExecTransport.connectRaw` |
| The port is the one in the stored address, else 22. | `WorkerClaimLoop.portOf`, `EndpointAddress.port` |
| An NX-OS switch is registered as `DRAFT` with no job. A confirm is queued only by an operator read request (one device or a bulk run). No schedule. | `DeviceAddSingleService`, `GenericDeviceReadController.read`, gate rows (V442) |
| The confirm does not consult the stored connection check; a bulk run stops by itself only on refused logins. | `GenericDeviceReadController.read`, `generic/bulkRun.ts` |
| At least one registered switch was reached on 2026-12-25: its inventory answer arrived and failed later in the parser. So the code path and worker egress worked for that one. | commit `2040cccc5` message |
| `deploy/ui2/52-worker-deployment.yaml` defines no egress policy for the worker. The live cluster policy was not read. | repository search |
| The existing test pins the mapping of the transport reason to the job code (measurement executor, same pattern). | `NexusCommandMeasurementJobExecutorTest` |

### UNKNOWN

No HOST-A database or log read was made. The brief asks for live evidence, while the lane rules allow HOST-A only
through the test tool; the stricter rule was followed.

- How many different switches the 9 jobs cover (a few retried, or one bulk run over many).
- Whether any of those switches was ever reached.
- Timeout, refused, no route or unresolved name.
- Whether the registered address is the switch's management address that serves SSH.
- Whether a network firewall between the Overwatch host and these switches allows TCP/22.

Reads that close them (counts and classes only):

```sql
SELECT count(*) AS jobs,
       count(DISTINCT target_device_id) AS switches,
       count(DISTINCT target_device_id) FILTER (WHERE EXISTS (
           SELECT 1 FROM jobs ok WHERE ok.target_device_id = j.target_device_id AND ok.state = 'COMPLETED')) AS ever_reached
  FROM jobs j
 WHERE job_type = 'device_confirm_cisco_nxos' AND terminal_reason = 'TCP_CONNECT_FAILED'
   AND submitted_at >= now() - interval '7 days';
```

Worker log, last 24 h: count the `TCP pre-connect FAILED` lines per exception class and elapsed time. These lines
do not name the job type, so match them by time.

Without a host read: the Generic Devices **check** action already records, per switch, `timeout`,
`no route or connection refused`, `no SSH banner` or `reachable` (`GenericDeviceProbe.ssh`).

## 3. How to read the result

| Result | Meaning | Owner of the fix |
|---|---|---|
| Timeout (about 10 s) | Packets are dropped or not routed. | Network team: allow TCP/22 from the Overwatch host. |
| Refused, fast | Host answers, SSH is not listening or an access list resets it. | Switch owner. |
| No route | Routing gap. | Network team. |
| Unresolved name | The registered address is a name the worker cannot resolve. | Re-register with an address. |

## 4. Fix options

| Option | What | Effort and impact |
|---|---|---|
| **M (recommended first)** | Run the check action on the failed switches (or the read above), then have the network team open the path, or correct the address. | Minutes in the product; the network change is outside it. No code. |
| A | Split the job code into timeout, refused, no route and unresolved name, with plain words in the UI. | Small, about half a day. Shared transport, so every caller that matches `TCP_CONNECT_FAILED` needs review. |
| B | Show the last check result next to a failed confirm and warn before a confirm when it was not reachable (warn, do not refuse). | Small, about half a day, UI and tests. |
| C | Bulk run: report the unreachable count as one summary, or check before confirming. | Small to medium, up to one day. |
| D | Have the recurring detector treat operator-started reachability failures separately. | Under `tools/delivery/`; needs its own task. |

A longer timeout or automatic retry is not recommended: nothing shows the connection is merely slow.

## 5. Priority

**P2.** The failure is reported as a failure, not as wrong data, and at least one switch was reached. The affected
switches stay `DRAFT` with no inventory. If the read shows that no switch besides one can be reached and the NX-OS
view is needed now, raise it to **P1**.

## 6. PO questions

1. Should these switches be reachable on TCP/22 from the Overwatch host? If yes, will you ask the network team
   after the check in option M shows which class it is?
2. May the orchestrator run that check (or the read in section 2)? It sends nothing to the switch beyond opening
   the connection and reading the SSH identification line.
3. Does this debt interrupt current work, or wait in the queue? Recommended: wait in the queue, with option A
   added when the Generic Devices screens are next changed.
