# Cluster view for Cisco ASA failover pairs and FortiGate HA clusters

status: planned · target: 

PO 2026-09-25: ASA failover pairs and FortiGate HA clusters grouped and compared like Check Point ClusterXL / Palo Alto HA (members, roles, member differences). Needs the pairing evidence from the devices once added (ASA show failover, FortiOS get system ha status).

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): Cluster view for Cisco ASA failover pairs and FortiGate HA clusters

2026-11-14 backlog truth: still open (P2, size M). Today: ASA/FortiGate HA pairs are not grouped and compared like Check Point. Evidence: PR 835 (V209) pair identity + HA facts only; ASA/FortiGate pairs listed 'readiness not available' (PR 838); no member diff view; FortiGate pair not enrolled

2026-11-15 10:00 backlog refresh: In the ship queue (batches b4..b9, not yet on main). Partial. Commit 'Show Cisco ASA failover pairs and FortiGate HA clusters in the cluster view' adds haView (members, stored HA role, pair state, sync state always unknown). Still open: a member-difference comparison like Check Point/Palo Alto, and the FortiGate pair enrolment noted on 2026-11-14.

2026-11-16 backlog refresh (origin/main db9b2ecd, live through batch 14, schema V242): the read-only member-difference tab (commit 'Add a member-difference view for cluster members') works on the generic cluster inventory, so it should cover ASA and FortiGate HA groups, and the haView lists their members and roles. Remaining: confirm on a real ASA pair and a FortiGate cluster (the FortiGate pair enrolment noted 2026-11-14 is a data step), and the HA sync state is still always unknown.

2026-11-17 (PO asked for FortiGate readiness next to ASA): lane `lane/fgt-readiness-1117` builds FortiGate (FGCP) failover READINESS only, switched off (`UI2_FGT_FAILOVER_READINESS`, default off, not in any deploy manifest). Reads run on the one enrolled cluster address (the primary) and the secondary is judged from what the primary reports (`basis: PRIMARY_REPORT`); design question Q2 (each member's own HA management address) stays open. Three new read literals approved by the PO in chat 2026-11-17 and signed off by V247 (`PO_DECISION_RECORD_2026_11_17_FGT_FAILOVER_READINESS_READS.md`): `diagnose sys ha checksum cluster`, `diagnose sys ha dump-by group`, `execute ha failover status`. Not built: any switch or execution path (reset-uptime stays design-only), `diagnose sys session stat` (check 6 stays UNKNOWN, not evaluated). Check 7 (version parity) stays UNKNOWN: the primary reports no firmware build for its secondary, so a run cannot reach READY until the PO decides how parity is evidenced. Output shapes of the three new reads are unmeasured; parsers accept the documented forms only and log a masked shape otherwise.

2026-11-18: FortiGate member view landed in batch b37 (290e23e6) and FortiGate FGCP failover readiness is built (2dd1272f, readiness only); the Cisco ASA pair view is not a separate screen yet. Keep planned until both vendors have the cluster view.

HA sync state half delivered by asa_fortinet_cluster_view__ha_sync_from_readiness (sync read from the stored readiness run); the rest of the cluster view stays planned.

2026-12-24 backlog truth: waits for nobody (can be developed now). FortiGate member view, HA sync and ASA/FortiGate HA pair verdicts (HaPairLine.tsx) are on screen; a grouped Cisco ASA member view with member differences was not found.

ASA part (2026-12-24, lane G2756-D31): a corroborated ASA pair is one entry in Devices with a two-member detail and member differences; each role is the latest inventory read's with its age (UNKNOWN when that read had none); a one-sided failover claim is marked, never joined. Remains, not collected or stored today: (1) when each member's pair claim was last recorded (devices.ha_pair_claim has no timestamp; needs an additive column, no new command); (2) the failover link state and the peer's role as each unit reports it outside a readiness run (would need 'show failover' or 'show failover state' in the ASA inventory read, a command-gate change; both are gated for readiness only).

2026-12-29 backlog truth audit: PARTLY. Missing: Age of each member pair claim (no timestamp column); link state and peer role need a command-gate change. On main: AsaFailoverPairView.test.tsx, HaPairLine.tsx; commit 290e23e6. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.

2026-12-30 (lane G3059-D334): the age of each member's pair claim is stored (V499, devices.ha_pair_claim_recorded_at, dated on every read that records the claim) and shown on the ASA one-sided mark, the cluster member rows and the Operations pair line. A claim stored before the column has an unknown time until a read records it again. The age changes no pairing, health or readiness decision. Still open: the failover link state and the peer's role outside a readiness run (command-gate change).
