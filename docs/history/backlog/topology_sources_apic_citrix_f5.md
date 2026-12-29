# Topology sources: APIC, Citrix ADC, F5 (read-only)

status: in_progress · target: ACI decision 2026-11-14

2026-11-14: PO decision: APIC, Citrix and F5 are topology sources only (no policy plane). Lane topology-sources started. Needs read-only accounts and command-gate rows per vendor; path_analysis_phase_b depends on the load-balancer hops.

2026-11-14: design and PO decisions on main; not built.

APIC exact-literal gate proposal drafted (DRAFT), awaiting PO approval
F5 exact-literal gate proposal drafted (DRAFT), awaiting PO approval

2026-12-24 backlog truth: waits for device access. Out of date: F5 and APIC measurement drivers are built (f9d981c571, db152ca60e), certificate pinning and measurement against a DRAFT device are decided (PO 2026-12-23). Next: PO-run measurements. The Citrix gate proposal of 2026-12-23 needs the PO's literal approval.

2026-12-24: switch, APIC and NetScaler regular reads approved (PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md). F5 measured state: port 443 accepts a connection and never answers a TLS or HTTP request, port 22 answers with an SSH banner; the F5 team has to look at the web service.

2026-12-28: APIC and Citrix ADC are read daily (06:00). The F5 is read only by hand (last 2026-12-26), because decision D-1 of PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md asks for real-environment validation before a scheduled run. S8 to S10 (pools, source address pools) have no validated parser until one unit with pools is measured.

2026-12-29 backlog truth audit: PARTLY. Missing: Lane 2 of the load balancer hop contract (Citrix forwarding modes, route distance and state) is not parsed or stored; F5 pool parsers and scheduled F5 read are open. On main: commits 1a75d0de47, 555f111a17; LoadBalancerForwarding.java, PathEngineLoadBalancerTest. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
