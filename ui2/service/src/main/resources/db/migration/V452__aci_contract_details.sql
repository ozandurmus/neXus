-- V452 -- keep the contract details that the approved APIC answers already carry.
-- Authority: docs/design/PATH_ANALYSIS_DESIGN_AMENDMENT_2026_12_25_ACI_CONTRACTS.md section 7 A, lane L5 (FROZEN by
-- PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md). No request, literal, gate row or schedule changes.
--
-- Every new column is a closed word of the fabric (Cisco model metadata), a keyed hash or a set of closed words.
-- NULL: the answer did not have the property, or the row has none, or the row was read before this migration.
-- UNKNOWN (yes/no columns: unknown): the property was there with a value that is not a documented word.
-- No column can hold a name or a description. Every statement is repeatable and only adds.
SELECT set_config('app.actor_fingerprint', 'migration:V452_aci_contract_details', true);
SELECT set_config('app.action_id', 'aci_contract_details_by_migration', true);

-- A1 fvCtx.pcEnfDir; A3 the application profile (keyed hash, from the dn) and fvAEPg.shutdown.
ALTER TABLE ts_aci_object
    ADD COLUMN IF NOT EXISTS enforcement_direction TEXT
        CHECK (enforcement_direction IN ('ingress', 'egress', 'mixed', 'UNKNOWN')),
    ADD COLUMN IF NOT EXISTS app_profile_key TEXT CHECK (app_profile_key ~ '^[0-9a-f]{64}$'),
    ADD COLUMN IF NOT EXISTS shut_down TEXT CHECK (shut_down IN ('yes', 'no', 'unknown'));

-- A3, A5, A10 matchT of a provider relation.
ALTER TABLE ts_contract_relation
    ADD COLUMN IF NOT EXISTS match_type TEXT
        CHECK (match_type IN ('All', 'AtleastOne', 'AtmostOne', 'None', 'UNKNOWN'));

-- A8 priorityOverride of a filter reference, consMatchT and provMatchT of its subject.
ALTER TABLE ts_contract_clause
    ADD COLUMN IF NOT EXISTS priority_override TEXT
        CHECK (priority_override IN ('default', 'level1', 'level2', 'level3', 'UNKNOWN')),
    ADD COLUMN IF NOT EXISTS consumer_match TEXT
        CHECK (consumer_match IN ('All', 'AtleastOne', 'AtmostOne', 'None', 'UNKNOWN')),
    ADD COLUMN IF NOT EXISTS provider_match TEXT
        CHECK (provider_match IN ('All', 'AtleastOne', 'AtmostOne', 'None', 'UNKNOWN'));

-- A9 vzEntry: the further match fields.
ALTER TABLE ts_filter_entry
    ADD COLUMN IF NOT EXISTS tcp_rules TEXT[]
        CHECK (tcp_rules <@ ARRAY['unspecified', 'syn', 'ack', 'fin', 'rst', 'est', 'UNKNOWN']::text[]),
    ADD COLUMN IF NOT EXISTS stateful TEXT CHECK (stateful IN ('yes', 'no', 'unknown')),
    ADD COLUMN IF NOT EXISTS apply_to_fragments TEXT CHECK (apply_to_fragments IN ('yes', 'no', 'unknown')),
    ADD COLUMN IF NOT EXISTS icmpv4_type TEXT CHECK (icmpv4_type IN ('unspecified', 'echo-rep', 'dst-unreach',
        'src-quench', 'echo', 'time-exceeded', 'UNKNOWN')),
    ADD COLUMN IF NOT EXISTS icmpv6_type TEXT CHECK (icmpv6_type IN ('unspecified', 'dst-unreach', 'time-exceeded',
        'echo-req', 'echo-rep', 'nbr-solicit', 'nbr-advert', 'redirect', 'UNKNOWN')),
    ADD COLUMN IF NOT EXISTS dscp TEXT CHECK (dscp IN ('unspecified', 'CS0', 'CS1', 'CS2', 'CS3', 'CS4', 'CS5', 'CS6',
        'CS7', 'AF11', 'AF12', 'AF13', 'AF21', 'AF22', 'AF23', 'AF31', 'AF32', 'AF33', 'AF41', 'AF42', 'AF43', 'EF', 'VA',
        'UNKNOWN'));
