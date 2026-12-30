-- V505 -- Read-only API accounts: what each account may read (docs/design/READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md, Amendment
-- A-2026-12-30). An account that exists already gets the empty set and may read nothing until a security_admin chooses, as an empty
-- address list means no access. No gate row, no device command; the product switch, the accounts and their keys stay as they are.
--
-- The words are those of ReadOnlyApiRoutes.Feature. The audit trigger and the table grants of V502 cover the column.
--
-- Expand-safe: one column with a default; an older image does not name it, so its writes keep the stored set.
SELECT set_config('app.actor_fingerprint', 'migration:V505_read_only_api_features', true);
SELECT set_config('app.action_id', 'read_only_api_features_migration', true);

ALTER TABLE api_account
    ADD COLUMN IF NOT EXISTS allowed_features TEXT[] NOT NULL DEFAULT '{}'
        CHECK (allowed_features <@ ARRAY['IPAM', 'FIREWALLS', 'OTHER_DEVICES', 'NETWORK_MAP', 'POLICY']::TEXT[]);
COMMENT ON COLUMN api_account.allowed_features IS
    'What the account may read on the read-only API port, words of a closed set. Empty: nothing.';
