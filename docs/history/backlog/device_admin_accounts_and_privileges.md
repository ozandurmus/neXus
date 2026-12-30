# Device administrator accounts and their privileges, collected and shown per device

status: planned · target: 

Product Owner request 2026-09-14: the configuration screen (or its own menu entry) should list the administrator accounts defined on each firewall and the privileges each carries. Not urgent. Source is the configuration read we already take: Check Point Gaia 'show configuration' carries the user and role lines (the measured section histogram showed 'set user', 'set user admin', 'set user monitor' and the aaa radius-servers block); Palo Alto's effective-running carries mgt-config users and their role/profile assignments. So no new device command is needed for a first version -- it is a projection over the artefact we already hold, which keeps it inside the current gate. Secret-bearing lines (password hashes, keys) stay withheld as they are today; only the account name, its role or profile, and whether it is enabled are shown.

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): Device administrator accounts and their privileges, collected and shown per device

2026-11-14 backlog truth: still open (P3, size M). Today: Operators cannot see who holds admin rights on each firewall without raw config. Evidence: No screen or API lists device admin accounts; ConfigurationProjection only withholds Users/AAA sections

2026-12-24 backlog truth: waits for nobody (can be developed now). Out of date: collection, storage (V287), API, the ADM-01 report, CLI admin-accounts and the per-device Administrator accounts section on the Configuration tab (AdminAccountsSection.tsx, 38d468c249) are on main. Still open: the request also named whether an account is enabled, which is not collected (no enabled/disabled field in AdminAccountExtractor or the row); and real configurations are not checked by the PO.

2026-12-29 backlog truth audit: PARTLY. Missing: Whether an account is enabled is not collected. On main: commit 658d11ae53; AdminAccountExtractor, AdminAccountsSection.tsx, V287. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.

2026-12-30: 'enabled' added to account rows (NO only for a Gaia /sbin/nologin shell, otherwise UNKNOWN; docs/design/ADMIN_ACCOUNTS_REPORT_2026_11_30.md). No migration or device command. Real-environment check pending; Check Point management administrators stay a separate lane.
