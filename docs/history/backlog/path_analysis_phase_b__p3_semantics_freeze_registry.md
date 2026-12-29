# Path P3: vendor-semantics freeze and topology-source registry

status: planned · target: PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md P3

Done when: T1 vendor-semantics document FROZEN; topology-source registry merged with TS-1/TS-2 architecture tests green. Depends on P0 (P2 for ordering only).

2026-12-16 P3 part 1 (DOCS): T1 vendor-semantics DRAFT written from official documentation only, no device or API contact: docs/design/TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md (DRAFT - DO NOT FREEZE). Covers every field of TS reads F0-F7, N0-N11, A0-A15 with source, version range, path edge cases and grade; reports 6 official-source contradictions (CT-1..CT-6) and 7 proposed corrections to the TS design (R-1..R-7, e.g. EPG pcEnfPref default unenforced = intra-EPG isolation; disabled F5 VS winning precedence rejects; APIC 600 s session vs 15 min run ceiling). Next: PO answers Q-1..Q-8 and forwards the section 6 account request (F5 Auditor, Citrix read-only command policy, APIC read-all read privilege); T1 freezes after the T3 measurement answers M-F2, M-F3, M-C4, M-A3, M-A4.

2026-12-16 (PO confirmation D4, docs/design/PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md): the PO confirmed that the dedicated F5 BIG-IP (role Auditor, all partitions) and Cisco APIC (security domain all, role read-all, read privilege) accounts are provisioned in the section 6 roles of docs/design/TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md. Citrix ADC confirmation and T3 exact-request gate/measurement remain open.

2026-12-24 backlog truth: waits for device access. T3 measurement answers and the Citrix account confirmation.

2026-12-29 backlog truth audit: PARTLY. Missing: The vendor-semantics document is still DRAFT and the TS-1 architecture test does not exist. On main: TopologySourceRepository, TopologySourceStorageTest, NetscalerReadTest. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
