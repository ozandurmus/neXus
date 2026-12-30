# Read-only API account, lane 1: accounts and keys

## Status

Delivery note, 2026-12-30. Not an authority. It delivers lane 1 of section 10 of `READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md`
(`FROZEN`). No key opens anything yet: there is no API port, no reader of a key and no screen.

## What was built

- Migration `V502__read_only_api_accounts_and_keys.sql` (number reserved for this lane): three tables, audit triggers,
  redaction, grants. The product switch starts off, a new key is valid for 180 days.
- `ui2_service` gets its rights through `ui2_apply_module_role_grants()`, which V502 replaces with the body of V486 plus the three
  tables, so a role created later holds the same rights. The next lane that replaces that function starts from V502. Replacing it
  makes V502 a `barrier-release` migration, like V486; an older image keeps working on the new schema.
- Nine administration routes, `security_admin` only, reading included; aiview, machine sessions and all other roles get `403`.
- A key is 256 random bits, is in one answer only (`Cache-Control: no-store`) and is stored as SHA-256. The database roles of
  the service can write the revocation of a key, but not its digest, account or end, and cannot delete it.
- "Revoke all keys" and a new key at the same moment cannot miss each other: both take the row of the product switch first.

## Names for the later lanes

**Tables**

| Table | Columns that matter later |
|---|---|
| `api_access_setting` (one row, `setting_id = 'current'`) | `enabled`, `key_validity_days`. No row or not readable: refuse. |
| `api_account` | `account_id`, `names_mode` (`MASKED`, `REAL`), `allowed_addresses` (`cidr[]`, empty = no access), `enabled`, `requests_per_minute`, `device_lists_per_minute`, `parallel_requests` |
| `api_account_key` | `key_id` (primary key), `account_id`, `key_digest` (SHA-256 of the whole key, lower-case hex), `expires_at`, `revoked_at` |

A key is live when `revoked_at` is null and `expires_at` is later than the database's `now()`.
`service/apiaccount/ApiKeys` makes the key and its digest; lane 3 reads the key there. The storage is
`persistence/identity/ApiAccountRepository`, a package that no worker may use (`ModuleDatabaseOwnershipArchTest`).

**Routes** (actions `api_account_read` for the `GET`, `api_account_write` for all others)

| Route | Body | Does |
|---|---|---|
| `GET /api/v2/api-accounts` | | the switch and all accounts with their keys |
| `POST /api/v2/api-accounts` | account, `reason` | creates an account (off) with its first key |
| `PUT /api/v2/api-accounts/{accountId}` | account in full, `revision`, `reason` | changes it; masked to real revokes its keys |
| `POST /api/v2/api-accounts/{accountId}/switch` | `enabled`, `reason` | account on or off |
| `POST /api/v2/api-accounts/{accountId}/keys` | `reason` | rotate: one more key, at most two live |
| `POST /api/v2/api-accounts/{accountId}/revoke` | `reason` | ends all keys of the account and switches it off |
| `POST /api/v2/api-account-keys/{keyId}/revoke` | `reason` | ends one key |
| `PUT /api/v2/api-access` | `enabled`, `key_validity_days`, `reason` | product switch and validity of new keys |
| `POST /api/v2/api-access/revoke-all` | `reason` | ends every key and turns the product switch off |

"Account" in a body: `display_name`, `purpose`, `responsible_person`, `names`, `allowed_addresses`, `requests_per_minute`,
`device_lists_per_minute`, `parallel_requests`. On create, `names`, addresses and limits may be left out.
The route gate matches one `*` per route, so the key has a route of its own instead of one below its account.

**Answer** (the same for every route)

- `access`: `enabled`, `key_validity_days`, `reason`, `changed_by`, `changed_at`.
- `accounts[]`: `account_id`, `display_name`, `purpose`, `responsible_person`, `names`, `allowed_addresses`,
  `limits` (the three numbers), `enabled`, `revision`, `reason`, `created_by`, `created_at`, `changed_by`, `changed_at`,
  `warnings[]` (`code` `NO_ADDRESS` or `WIDE_NETWORK`, `message`, `network`), `keys[]`.
- `keys[]`: `key_id`, `state` (`LIVE`, `EXPIRED`, `REVOKED`), `reason`, `created_by`, `created_at`, `expires_at`, `revoked_by`,
  `revoked_at`, `revoke_reason`.
- Only after create and rotate: `account_id`, `key_id`, `key` (the one time it is shown). After revoke all: `revoked_keys`.
- Refusal: `error` (closed code) and `message`; `400` for a value, `404 NOT_FOUND`, `409 CHANGED_MEANWHILE`,
  `409 TWO_LIVE_KEYS`.

**Audit** `action_id`: `api_account_create`, `api_account_change`, `api_account_switch_on`, `api_account_switch_off`,
`api_account_key_rotate`, `api_account_key_revoke`, `api_account_revoke`, `api_access_change`, `api_access_revoke_all`.

## Choices the contract leaves open

| Choice | Why |
|---|---|
| Reasons are readable in `audit_log`, other typed text is a digest there | Section 7 asks for person and reason in the audit row. |
| A text with a key in it is refused (`TEXT_HOLDS_A_KEY`) | No key may reach a table or the audit log. |
| Validity 1 to 3,650 days | "Never" does not exist, so there has to be a last value. |
| "Very wide" is wider than /16 (IPv4) or /48 (IPv6) | A warning only. |
| "Revoke the account" ends its keys and switches it off; the row stays | The contract knows an account as on or off. |

## Not in this lane

- Notifications (new account or key, 30, 14 and 3 days before the end): lane 3, with the other notifications of section 7.
- "Last used" and the setting "keep API usage": lane 3, with the usage table.
- **The audit screen shows these rows with person, action and time, but not their field values.** That needs entries in
  `AuditPresentationAllowlist.java`, a guarded file this lane may not change; the triggers are therefore named `tr_audit_*` like
  those of V471. The values are in `audit_log`.
