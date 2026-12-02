# Violations tab: a future first-observed time stays filterable

status: planned · target: violationFilters.matchesFirstObserved

Z-30 fixed in violationFilters.matchesFirstObserved: a first_observed_at ahead of the browser clock (clock skew) is read as age zero for the filter only, so it matches Last 24 hours and Last 7 days and never Older than 7 days or Not recorded; the stored time is still printed unchanged. Unparsable, date-only, year 0000-0099 and missing times keep matching only Not recorded. Oracle test future_first_observed_is_read_as_age_zero, the seeded 3000-instant partition property test (future folded into recent), the per-filter reference and one rendered Violations tab case updated. Automated validation only; contract 7.1 and the reading sheet were not edited.
