-- V401 -- A device's declared name (PO 2026-12-16: "register all switches, add them by name" -- register every Cisco Nexus switch of the
-- Tufin SecureTrack device list under its name so the PO can pick the one for the Nexus command measurement; the same path later
-- enrols F5 and APIC). POST /devices/add-batch (security_admin, gate action device_register_batch) writes it in the device row's own
-- INSERT (audited per device under device_register, like add-single); POST /devices/add-single never sets it.
--
-- declared_name is PRESENTATION ONLY: the name an operator or an external list (declared_name_source, e.g. 'tufin') gave the device.
-- It is NEVER an identity or a join key (AGENTS.md identity law and "presentation identity != security identity"): no identity
-- comparison, deduplication, cluster/HA pairing or evidence join reads it; those stay on the recorded and observed identity
-- (observed_hostname, first-contact identity, endpoint address). The registry list and detail show it only while the device has no
-- observed hostname, labelled as declared; the aiview projection masks it like a hostname.
--
-- Expand-safe (the migration fence: an older image keeps working while this rolls out): two nullable columns with inline length
-- bounds, no default, no backfill; an older image's INSERT/UPDATE of devices names its own columns and leaves these NULL. devices
-- already carries trg_audit_devices (V1), which captures the whole row, so a set declared name is audited with the device. Both
-- columns are classified here (contract UI2_0_B1_02A section 4: every column of an audited table is redacted or allowlisted) as
-- tier-2 redacted, like observed_hostname (V153), before any row carries them: the audit row records that the name was set, never
-- the name itself.
SELECT set_config('app.actor_fingerprint', 'migration:V401_devices_declared_name', true);
SELECT set_config('app.action_id', 'devices_declared_name_by_migration', true);

ALTER TABLE devices ADD COLUMN declared_name TEXT NULL CHECK (declared_name IS NULL OR char_length(declared_name) BETWEEN 1 AND 255);
ALTER TABLE devices ADD COLUMN declared_name_source TEXT NULL
    CHECK (declared_name_source IS NULL OR char_length(declared_name_source) BETWEEN 1 AND 64);

COMMENT ON COLUMN devices.declared_name IS 'Presentation only: the name declared at registration (operator or external list). Never an identity or join key; identity comparisons use recorded/observed identity only. Shown when observed_hostname is absent, labelled as declared; masked for aiview.';
COMMENT ON COLUMN devices.declared_name_source IS
    'Where declared_name came from (e.g. tufin, operator). Presentation provenance only.';

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('devices', 'declared_name', 2, 'operator-declared device name (presentation only)'),
    ('devices', 'declared_name_source', 2, 'where the declared device name came from')
ON CONFLICT (table_name, column_name) DO NOTHING;
