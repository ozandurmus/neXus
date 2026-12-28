-- V476 -- The distinct policy change authors are read through an index (JooqEstateNameRepository).
--
-- The aiview free-text masking dictionary rebuilds every 30 seconds and read every policy_rule_history row twice to find
-- a handful of names. No rewrite can find the distinct values of an unindexed column without reading every row.
--
-- Additive. A plain CREATE INDEX holds a SHARE lock: writes to policy_rule_history (a policy collection storing changes)
-- wait while the two indexes build, reads continue. About 92k rows on the live size: seconds at most.
SET LOCAL lock_timeout = '30s';

CREATE INDEX IF NOT EXISTS idx_policy_rule_history_changed_by ON policy_rule_history (changed_by)
    WHERE changed_by IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_policy_rule_history_before_changed_by ON policy_rule_history (before_changed_by)
    WHERE before_changed_by IS NOT NULL;
