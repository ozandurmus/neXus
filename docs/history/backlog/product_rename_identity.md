# Product rename: display name, DNS, certificate, CMDB only

status: planned · target: Blocked: final name from the PO

2026-11-14: scope fixed by the PO: display name, DNS name, TLS certificate and CMDB record only; no package, code or database renames. Waits for the final product name.

2026-11-14: name still an open PO decision.

User-visible text R1 and OVERWATCH_* env dual-read R1b shipped d0134f0c, 3621381c; display name, DNS, certificate, CMDB remain.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): Blocked: final name from the PO; R1 user-visible text and R1b env dual-read shipped (d0134f0c, 3621381c); DNS, certificate, CMDB open.

2026-12-24 backlog truth: waits for PO decision. Out of date: the product name is decided (Overwatch, AGENTS.md title). Open: DNS name, TLS certificate and CMDB record; no repository record says which of them are done.

2026-12-29 backlog truth audit: PARTLY. Missing: DNS name, certificate and CMDB entry: operations work with no record. On main: commits d0134f0c5d, 3621381c9a (display and CLI names). See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
