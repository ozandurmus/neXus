-- V475: the largest number of new rules one real run may write on a manager (RULE_CHANGE_JOBS_CONTRACT_V2 section 6).
-- It stands beside the day limit; no stored row means 3. Never above the 100 changes one publish may hold.
-- The table's grants and audit trigger (V474) cover the new column.
ALTER TABLE rule_change_daily_limit ADD COLUMN IF NOT EXISTS new_rules_per_job INTEGER NOT NULL DEFAULT 3
    CHECK (new_rules_per_job BETWEEN 1 AND 100);
