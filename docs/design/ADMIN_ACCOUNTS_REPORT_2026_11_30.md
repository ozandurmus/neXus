# Administrator accounts report ADM-01 — from stored configurations

**Status: DRAFT - 2026-11-30.** Records the scope of the `ADM-01` predefined report and its storage under Product Owner
directive 2026-11-30, inheriting every rule of `docs/design/REPORTS_R1_CONTRACT.md` (FROZEN - 2026-11-05) without modifying
that frozen contract beyond the one-line amendment recorded there. This lane adds **no device command**: every source below is
configuration text the collection already reads (parse-scope extension, `AGENTS.md` "Network action taxonomy").

## Product Owner request (2026-11-30)

> "Give me the admin lists on all firewalls and management servers as a report." Everything from data we already hold now;
> the Check Point management administrators follow in a separate lane with a new read-only command.

## What is parsed, from which stored text

| Vendor and kind | Source text | Fields kept |
| --- | --- | --- |
| FortiGate | `config system admin` (kept by `FortiGateConfigurationAllowlist`) | name; `accprofile` (role); `vdom` list; trusthost **count** (never the addresses); `remote-auth` (REMOTE), `remote-group`, `wildcard`; `two-factor` (YES/NO); password and `ssh-public-key` line present flags |
| Cisco ASA | `username` lines | name; `privilege` level, or the `service-type` of the `attributes` block; `password` present, `nopassword`; `ssh authentication publickey` present. The sanitized text keeps `username <name> password [withheld] privilege <n>` and drops the secret and the encoding flags after it |
| Palo Alto firewall, Panorama | effective-running XML, `mgt-config/users/entry` (one StAX pass) | name; role element (`superuser`, `superreader`, `deviceadmin`, ...) or the custom role-based profile name; authentication profile name and, when the same document carries the profile, its method (RADIUS, TACACS+, LDAP, SAML, local database, other remote) and `mfa-enable`; `phash` and `public-key` present flags; `access-domain` |
| Check Point Gaia (gateways and management servers, OS users) | `show configuration` | `add user <name> uid`, `set user <name> shell`, `add rba user <name> roles`; `password-hash` present flag. The hash, the real name and the home directory are never read |

Never stored: a password, a hash, a key, a token, a real name, a trusted host address. A fact the text does not state is
`UNKNOWN`, never guessed: a FortiGate account with no `two-factor` line is `UNKNOWN` (the stored `show` omits defaults); a
Gaia user with no hash line has an `UNKNOWN` password flag; Check Point second factor and public key are `UNKNOWN` (not in
`show configuration`). Auth source is one of `LOCAL`, `REMOTE` (a remote server authenticates, protocol not resolved),
`RADIUS`, `TACACS_PLUS`, `LDAP`, `SAML`, `UNKNOWN`.

## Enabled or not (2026-12-30)

Each account row also says `enabled`: `NO` or `UNKNOWN`. It is derived when read from the fields already stored (source and
the `shell` detail), so there is no migration, no new device command and no re-collection. `YES` is never derived: no parsed
source writes a positive statement, a missing field is not "enabled", and a lockout is runtime state.

| Source | Value | Basis |
| --- | --- | --- |
| Check Point Gaia | `NO` when the shell is `/sbin/nologin`, otherwise `UNKNOWN` | Check Point Gaia Administration Guide, Gaia Clish, Users, "Login Shells": "User is not allowed to log in to Gaia." ([R81.20](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_Gaia_AdminGuide/Content/Topics-GAG/Users-Gaia-Clish.htm), [R80.40](https://sc1.checkpoint.com/documents/R80.40/WebAdminGuides/EN/CP_R80.40_Gaia_AdminGuide/Topics-GAG/Users-Gaia-Clish.htm)). `/usr/bin/scponly` still accepts SCP and stays `UNKNOWN`. |
| FortiGate | `UNKNOWN` | [FortiOS 7.6.0 CLI reference, `config system admin`](https://docs.fortinet.com/document/fortigate/7.6.0/cli-reference/390485493/config-system-admin) lists no enable/disable parameter for the account (`schedule` only limits login times). |
| Cisco ASA | `UNKNOWN` | No documented account-disable field is established here. |
| Palo Alto, Panorama | `UNKNOWN` | No documented account-disable field is established here. |

The value is shown as "Enabled" after the existing columns (device section, ADM-01 table) and as the last CSV column
`enabled`; the CLI prints what the routes return.

## Storage (migration V287)

`device_admin_account`, one row per (device, account name, source); source tokens `FORTIOS_SYSTEM_ADMIN`, `ASA_USERNAME`,
`PAN_MGT_CONFIG`, `GAIA_USER` (the next lane adds its own, e.g. `CP_MGMT_ADMIN`, without touching these). The configuration
job replaces a device's rows **of the source it parsed** in one audited transaction after storing its run; a text the parser
does not recognise produces no snapshot, so the previous rows stay; a recognised text with no account replaces them with
none. A failed write is logged by class and never fails the configuration run. Audited by `trg_audit_device_admin_account`
(`fn_audit_capture('account_id')`; account name, role or profile and detail tier-2 redacted; `AuditPresentationAllowlist`
and `AuditRedactionPolicyTest` list the rest). Grants: `ui2_app` all four, `ui2_configuration` and `ui2_worker_general`
select, insert, delete, `ui2_service` select. No trigger function of its own.

## Report, screen, CLI

- **ADM-01 "Administrator accounts"** (audience Security / Auditor; read action `device_read`; CSV and PDF, XLSX refused with
  `INVALID_FORMAT`; no parameter beyond the date range every R1 template carries, ignored). Section 1, the summary: devices in
  scope (gateways and management servers of Check Point, Palo Alto, Fortinet and Cisco ASA), devices with account data,
  devices without data with their reason (`NOT COLLECTED`, `NOT STORED YET`, `VENDOR NOT PARSED`; a Check Point management
  server also says its management administrators are pending the next lane), accounts per role, local against remote,
  accounts known to have no second factor, accounts where the vendor does not report it. Section 2: one row per account,
  grouped by device. A device without data is never printed as "no accounts" (`NO EVIDENCE` notice).
- **Masking.** Account names are `PRINCIPAL` cells: the real name in a RAW projection, the keyed `USR-` token of
  `IdentityTokens.user` in a MASKED one (the AIView persona always); devices follow the existing `FW-` pseudonyms; the
  customer-defined object names inside the detail (`remote_group`, `auth_profile`, `access_domain`, `vdoms`) become `GRP-` and
  `VS-` pseudonyms (`AdminAccountDetailMasking`), counts and flags stay readable; role and profile names are authorization
  labels and are shown as stored (they pass through the free-text masker).
- **Device detail.** `GET /devices/{id}/configuration/admin-accounts` and the fleet list `GET /configuration/admin-accounts`
  (`device_read`, as the configuration list; `?format=csv` for the CSV form); the Configuration detail shows an
  "Administrator accounts" section under its tabs. The AIView session gets the `USR-` tokens.
- **CLI.** `nexus-cli admin-accounts [--device <id>] [--csv]` sends those routes.

## Status

Automated validation only (parser tests per vendor over synthetic text, report and masking tests, PostgreSQL schema tests).
Real-environment evidence (a real FortiGate, ASA, firewall and Panorama configuration through the parsers; a PostgreSQL dry
run of V287) is **not** gathered by this lane; the backlog item stays `automated_validated`.
