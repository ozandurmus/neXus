# Path phase B (DRAFT): UDP (literals await PO), chained NAT

status: planned · target: PATH_ANALYSIS_PHASE_B_ARCHITECTURE_2026_11_05.md

2026-11-10 (plan refresh): opened from PO_SESSION_HANDOVER_2026_11_05.md section 6 and PATH_ANALYSIS_PHASE_B_ARCHITECTURE_2026_11_05.md (DRAFT, not implementation authority). Waits on the PO: approval of the new UDP command literals in PATH_ANALYSIS_A6_UDP_PROPOSAL.md (DRAFT) and, for the load-balancer part (D-9), a read-only APIC account. Chained NAT and the return-path check need no new command.

2026-11-14 backlog truth: still open (P2, size M). Today: Path analysis lacks UDP and load-balancer hops; blocked on PO. Evidence: PATH_ANALYSIS_PHASE_B_ARCHITECTURE_2026_11_05 DRAFT; waits for PO UDP literals and read-only APIC account

2026-12-16 (stage P6, Cisco Nexus): PO order (chat) puts Nexus first, then F5, then APIC, as P1 work. Design DRAFT NEXUS_READONLY_ONBOARDING_DRAFT_2026_12_16.md and gate proposal NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md: 16 read-only rows N1-N16, all PROPOSED -- awaiting PO approval; no command sent. Tufin reads show running-config, which the Cisco network-operator role cannot run; Overwatch proposes targeted show commands with | json instead. A separate child item path_analysis_phase_b__p6_nexus_onboarding (P1) was not added: project/backlog.json is within 100 bytes of its 40 KiB GOV.ORCH.9 budget on main. Next: PO answers NQ-1..NQ-11 and approves N10 (show feature) as the first literal.
