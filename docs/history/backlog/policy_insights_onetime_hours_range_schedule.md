# Policy Insights Check Point mapper: one-time schedule with an hours-range left unchanged, reviewer question open for the PO

status: planned · target: 15753699

2026-11-26 (15753699, Policy Insights part A): the pre-merge review item about a one-time schedule with an hours-range was not changed and is recorded as an open question for the PO; it is not a blocking finding. The mapper joins stored schedules onto time stubs, accepts d-MMM-uuuu and colon-less ISO offsets, and proves an expiry without a known timezone only 26 h past the end. Open for the PO: the intended reading of a one-time schedule that carries hours-ranges. Nothing is decided here; automated validation only.

2026-12-18 (closed by PO answer Q23, docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md §9.2 and §17, docs/design/PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md): keep PolicySchedule and CheckPointSchedule time/expiry evaluation unchanged (proven expired past end, plus 26 h when gateway timezone is unknown; fail closed inside bounds when timezone is unknown), and classify Flow 6 Timed-rule sub-filters, badges and POL-01 reports by finite closing bound (Bounded one-time and Bounded daily/repeating hours with end != null vs Open-ended recurring with end == null). UI/service classification ships in policy_insights_cleanup__s01_timed_and_unused_90d_gate.
