# aiview as a masked read-only administrator (PO 2026-09-23): first extend server-side masking to principals (usernames, audit actors, LDAP bind DN and group names, e-mail addresses, credential usernames) with per-endpoint aiview tests; then grant role:replay_viewer the READ actions of Credentials, Local identities, Sessions, Roles & Permissions, LDAP, Notifications and Audit Logs (every write action stays denied); record the RBAC change as a PO decision record

status: planned · target:

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): aiview as a masked read-only administrator (PO 2026-09-23): first extend server-side masking to principals (usernames, audit actors, LDAP bind DN and group names, e-mail addresses, credential usernames) with per-endpoint aiview tests; then grant role:replay_viewer the READ actions of Credentials, Local identities, Sessions, Roles & Permissions, LDAP, Notifications and Audit Logs (every write action stays denied); record the RBAC change as a PO decision record

2026-11-14 backlog truth: still open (P2, size M). Today: aiview cannot review admin screens; masked read-only admin view not built. Evidence: ActionRegistry: LOCAL_IDENTITY_LIST etc. security_admin only; aiview not granted admin reads; principal masking absent

Slice 1 shipped 26330958: UI2_AIVIEW_READONLY_ADMIN switch, default off, three masked settings reads. Draft: AIVIEW_MASKED_READONLY_ADMIN_DRAFT_2026_11_20.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): Slice 1 on main behind UI2_AIVIEW_READONLY_ADMIN, default off (26330958).

2026-12-24 backlog truth: waits for PO decision. Slice 1 is behind a default-off switch; the next scope (RBAC grant and its record) is the PO's.

2026-12-29 backlog truth audit: PARTLY. Missing: Principal masking on admin reads, seven admin-area grants and the decision record (design is DRAFT). On main: commit 263309586f; AiviewReadonlyAdminFlagTest (switch off). See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
