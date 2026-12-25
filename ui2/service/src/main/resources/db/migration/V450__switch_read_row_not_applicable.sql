-- barrier-release: V450 only widens one CHECK of switch_read_row; no row, grant or table changes.
-- V450 -- a switch read row may be NOT_APPLICABLE: the features read says HSRP is disabled, so `show hsrp brief` is not sent.
-- The command set, order and timeouts of V442 are unchanged.
ALTER TABLE switch_read_row DROP CONSTRAINT switch_read_row_outcome_check;
ALTER TABLE switch_read_row ADD CONSTRAINT switch_read_row_outcome_check
    CHECK (outcome IN ('OK', 'NOT_READ', 'NOT_SENT', 'NOT_APPLICABLE'));
