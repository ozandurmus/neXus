-- V430 -- label suggestions from the IPAM networks a firewall is directly connected to (PO 2026-12-23, second source).
-- A network suggestion is an estate_label_assignment row like a name suggestion: one row per label and target, so a
-- person's decision and the approved-label filters need nothing new. V420's source CHECK is left as it is (widening it
-- would mean dropping a constraint, which the expand/contract fence forbids): the new origin column says that a row came
-- from the networks, and the product reads such a row's source as NETWORK_SUGGESTION. An earlier image reads it as a name
-- suggestion without a reason, which only ever touches undecided rows. No device command, no new table, only adds.
ALTER TABLE estate_label_assignment ADD COLUMN IF NOT EXISTS origin TEXT
    CHECK (origin IS NULL OR origin = 'NETWORK_SUGGESTION');
COMMENT ON COLUMN estate_label_assignment.origin IS
    'NETWORK_SUGGESTION: suggested from the IPAM networks the firewall is connected to; it overrides source. NULL otherwise.';
