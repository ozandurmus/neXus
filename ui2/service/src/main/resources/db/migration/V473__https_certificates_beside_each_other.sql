-- barrier-release: V473 adds one column with a default and replaces two unique indexes by narrower ones that hold the same for every row an older image writes; an older image keeps working on this schema.
-- V473 -- Several accepted certificates for one address (PO_DECISION_RECORD_2026_12_27_SPLUNK_RULE_LOG_QUERY, amendment
-- "several certificates"). The Splunk name is a load balancer: each server behind it shows a certificate of its own.
-- Only the Splunk connection writes one_of_several = true. For every other endpoint one accepted certificate stays the
-- limit, by the same unique index as before. No gate row, no device command, no new grant. Every statement is repeatable.
ALTER TABLE https_endpoint_cert_trust ADD COLUMN IF NOT EXISTS one_of_several BOOLEAN NOT NULL DEFAULT false;

DROP INDEX IF EXISTS https_endpoint_cert_trust_active;
CREATE UNIQUE INDEX https_endpoint_cert_trust_active
    ON https_endpoint_cert_trust(management_address, management_port) WHERE status = 'ACTIVE' AND NOT one_of_several;
CREATE UNIQUE INDEX IF NOT EXISTS https_endpoint_cert_trust_active_beside
    ON https_endpoint_cert_trust(management_address, management_port, fingerprint_sha256)
    WHERE status = 'ACTIVE' AND one_of_several;

DROP INDEX IF EXISTS https_endpoint_cert_trust_pending;
CREATE UNIQUE INDEX https_endpoint_cert_trust_pending
    ON https_endpoint_cert_trust(management_address, management_port, fingerprint_sha256, one_of_several)
    WHERE status = 'PENDING';
