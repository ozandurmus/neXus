# Policy hygiene and V144 lifecycle catalog landed; compliance guidance landed, Java/live acceptance pending

status: in_progress · target: docs/design/PO_DECISION_RECORD_2026_10_09_NSPM_WAVE1.md

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): Policy hygiene and V144 lifecycle catalog landed; compliance guidance landed, Java/live acceptance pending

Target (full): docs/design/PO_DECISION_RECORD_2026_10_09_NSPM_WAVE1.md

2026-10-20: policy view progress. Permissiveness scoring table ratified by the PO 2026-10-20 (Any source/destination/service 3 each, Any application 1 or 0 with a specific service, Large CIDR and Broad range 1 each; Low 0, Medium 1-3, High >= 4; predefined Palo Alto App-ID/service is specific, 0 points; 34d03799). The rule view was redesigned from an ACL line into a rule sentence with object chips, usage and permissiveness (d9c6fbd4, benchmark in docs/design/POLICY_RULE_VIEW_BENCHMARK_2026_10_19.md). Policy changes read without per-row probes (ea24c9b9, 7a2048ab). Open: PAN object precedence (pan_object_precedence_for_permissiveness); PO acceptance. Authority: docs/design/PO_DECISION_RECORD_2026_10_20_POLICY_PERMISSIVENESS_SCORING.md.

2026-11-10 (plan refresh): policy credibility and hygiene work shipped in NXS-LOCAL-0380 (PRs 695-761) with live counts (unresolved CP objects 32,429 to 670; earlier-rule UNKNOWN 60,217 to 56,085). Next levers (POLICY_UNKNOWN_REDUCTION_PLAN_2026_11_05.md section 0.1): CP access roles, PAN source-user, CP gateway objects. PO acceptance still open.

2026-11-14 backlog truth: still open (P2, size S). Today: Features live; formal PO acceptance and next unknown-reduction levers open. Evidence: PRs 569, 644, 695-761 shipped; PO acceptance still open; next levers in POLICY_UNKNOWN_REDUCTION_PLAN_2026_11_05

Hygiene fleet summary counts UNKNOWN shadowing verdicts by reason and by blocker reason (02329517).

2026-12-24 backlog truth: waits for PO decision. PO acceptance.
