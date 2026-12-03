-- Usage ledger, coverage key (amendment 6.1 as replaced by PO decision 2026-11-30 22:10): the covered device ids of one
-- upload are derived from the day's log rows (alias-resolved, RouLedgerDayCoverage.derive) at intake and stored here. The
-- manifest's gateway_set is no longer a coverage source. Existing uploads get an empty set, so their gateways read UNKNOWN
-- (fail-closed) until they are re-ingested. Device ids only; never a log gateway value.
ALTER TABLE rou_ledger_upload ADD COLUMN IF NOT EXISTS covered_gateways TEXT[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(covered_gateways) <= 200 AND array_position(covered_gateways, NULL) IS NULL);
COMMENT ON COLUMN rou_ledger_upload.covered_gateways IS
    'Device ids the upload''s log rows resolved to (UTF-8 byte order, distinct). Empty = no gateway covered by this upload.';

-- Classification (AuditRedactionPolicyTest, AuditPresentationAllowlistMatchesLiveSchemaTest): the set holds the gateway
-- identities one upload covered, which can be a log gateway name; like the alias log_value it is tier 2. The audit rows of
-- rou_ledger_upload carry only the opaque upload id, so nothing is lost.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('rou_ledger_upload', 'covered_gateways', 2, 'gateway identities the upload covered, as the log may write them')
ON CONFLICT (table_name, column_name) DO NOTHING;
