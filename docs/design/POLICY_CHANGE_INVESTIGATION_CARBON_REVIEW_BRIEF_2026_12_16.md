# Policy Change Investigation -- Carbon review brief (2026-12-16)

Status: BRIEF for external review. Independently verify the design in
`docs/design/POLICY_CHANGE_INVESTIGATION_DESIGN_FABLE_2026_12_16.md` (written by Fable 5.2 from
`docs/design/POLICY_CHANGE_INVESTIGATION_BRIEF_2026_12_16.md`) against the repository source, tests, migrations and
FROZEN contracts. Read-only; do not implement or change anything.

For every load-bearing claim in its evidence table and design, check the cited path and say CONFIRMED, WRONG (with the
correct source), or UNVERIFIABLE. Then list: (1) design errors or overclaims (completeness, attribution, timestamps,
timezones, identity joins on display labels, enforcement vs configuration), (2) missing requirements from the brief,
(3) privacy/RBAC/masking/audit problems, (4) whether the smallest first slice really uses only data already retained,
(5) your verdict: ACCEPT, ACCEPT WITH CHANGES (list them), or REJECT. English; no real environment names or values.
