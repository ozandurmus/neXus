# Estate view review: PO points (7-day versus 24 h stale backup rule) and unverified fixes 1 and 7

status: done · target: docs/reviews/ESTATE_VIEW_EFFECTIVENESS_REVIEW_2026_11_21.md

Review fixes 2-6 and 8-10 appear in commits 2026-11-21/22; fixes 1 (Brief headline folds UNKNOWN) and 7 (no-evidence failover state) not confirmed shipped.

2026-12-24 backlog truth: Closed as overtaken. The alternative Estate view the review covers was retired on 2026-12-06 (8472e4b65f: ui2/frontend/src/estate and the Standard/Estate switch removed; ui2/frontend/tests/DisplayModeRetiredEstate.test.tsx). Fixes 1 and 7 and the Rewind 24 h rule lived in that screen code, so they have no target left. Backend endpoints were kept.
