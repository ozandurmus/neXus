# Log detection P1 runs in shadow: review findings against real evidence before any alerting (V272)

status: planned · target: 842ff7cb

2026-11-26: V273 (d2a95f34) adds the P2 layer behind p2_enabled, default off; it cannot be switched on while the P1 shadow period runs, so this review stays the gate for any alerting and for P2. No shadow findings were reviewed in this sync.

2026-11-28 G980-D15 root cause (d0436b7f): hw.* are layer A (layer-a-severity MARKER findings), layer B needs P2+FROZEN catalog; cp_messages had no severity reader (CpSyslogSeverity added, sev.cp.*); storage markers added (markers-p1-2: disk.medium/ata/offline/smart, raid.degraded/ctrl). List bump re-indexes all chunks once (~15 h at 40 chunks/5 min). Live check after deploy: counts of log_event_count by marker_id for disk.*/raid.*/sev.cp.*, log_finding by kind/marker_id, sum(unparsed) for cp_messages. See docs/design/LOG_DETECTION_ENGINE_P1_IMPLEMENTATION_2026_11_24.md.

Alert-budget counters are on screen: the Log detection phases card shows them (log_detection_p1_shadow_validation__budget_panel, display only, PROVISIONAL numbers); the shadow review stays the PO's.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): 842ff7cb; G980 root cause and marker list a626b1ff; Devices chips and catalog admin UI 5f03c3ea

2026-12-24 backlog truth: waits for PO decision. PO review of shadow findings.
