# Decide the 21 open GitHub PRs (2026-09-15..17): close 15 superseded, review 3, re-implement 3 hardening items on main (DB role ownership, PostgreSQL network isolation, backup claim authorization)

status: done · target: docs/operations/OPEN_PR_TRIAGE_2026_09_23.md

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): Decide the 21 open GitHub PRs (2026-09-15..17): close 15 superseded, review 3, re-implement 3 hardening items on main (DB role ownership, PostgreSQL network isolation, backup claim authorization)

2026-11-10 (plan refresh): 23 PRs are open: the 21 of 2026-09-15..17 and PRs 711 and 713 (2026-11-03/04), whose content shipped in PR 716 and which can be closed as superseded.

2026-11-14 backlog truth: still open (P3, size S). Today: Stale PRs clutter GitHub; closing them is housekeeping. Evidence: open_prs.tsv: 23 old PRs (357-425 plus 711, 713) still open; triage doc 2026-09-23 not executed

2026-12-24 backlog truth: Closed. Read from GitHub on 2026-12-24 (gh pr list, read only): every PR listed in docs/operations/OPEN_PR_TRIAGE_2026_09_23.md (357-425, 711, 713) is CLOSED or MERGED; the four PRs open that day are numbered 1204 and higher. The hardening items the triage named are tracked on their own rows (ui2_database_roles_and_data_ownership, backup_claim_time_authorization_recheck).
