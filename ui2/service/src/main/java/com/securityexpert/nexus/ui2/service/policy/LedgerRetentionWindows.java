package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;

/**
 * Retention windows of the rule object usage ledger (amendment {@code RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md}
 * (FROZEN) section 11; PO rule 2026-12-02 01:00 "retention days are settings, not constants"). The two windows the hourly
 * retention pass uses; the 35-day correction window is not one of them and stays a constant.
 *
 * <p>Observed value sets are tuple-derived traffic metadata, kept at most {@value #VALUE_SET_DAYS} days (PO Q6, D15): the window can
 * only be shortened, a longer one is a Product Owner decision, not a setting. Cumulative usage, coverage and the upload registry of a
 * removed rule or member are kept {@value #REMOVAL_DAYS} days after removal by default (D1 needs more than 90 days of evidence; 400 days
 * cover one year end); the window may not go below {@value #MIN_REMOVAL_DAYS} days and not above {@value #MAX_REMOVAL_DAYS}, the most
 * the one-year-end reasoning plus a margin supports. The table's CHECK constraints repeat these bounds.</p>
 */
public final class LedgerRetentionWindows {
    /** Default and ceiling of the value-set window (PO Q6, D15). */
    public static final int VALUE_SET_DAYS = RouLedgerRepository.VALUE_SET_RETENTION_DAYS;
    /** Smallest value-set window. */
    public static final int MIN_VALUE_SET_DAYS = RouLedgerRepository.MIN_VALUE_SET_RETENTION_DAYS;
    /** Default of the removal window (D15). */
    public static final int REMOVAL_DAYS = RouLedgerRepository.REMOVAL_RETENTION_DAYS;
    /** Smallest removal window: the frozen D1 evidence needs more than 90 days. */
    public static final int MIN_REMOVAL_DAYS = RouLedgerRepository.MIN_REMOVAL_RETENTION_DAYS;
    /** Largest removal window. */
    public static final int MAX_REMOVAL_DAYS = RouLedgerRepository.MAX_REMOVAL_RETENTION_DAYS;

    /** The windows one retention pass runs under; {@code source} says whether both equal the defaults. */
    public record Current(int valueSetDays, int removalDays, LedgerUploadLimits.Source source) {}

    /** The defaults: today's constants, source {@link LedgerUploadLimits.Source#DEFAULT}. */
    public static Current defaults() {
        return new Current(VALUE_SET_DAYS, REMOVAL_DAYS, LedgerUploadLimits.Source.DEFAULT);
    }

    /** The windows of stored values; both equal to the defaults read as {@link LedgerUploadLimits.Source#DEFAULT}. */
    public static Current of(int valueSetDays, int removalDays) {
        boolean defaults = valueSetDays == VALUE_SET_DAYS && removalDays == REMOVAL_DAYS;
        return new Current(valueSetDays, removalDays, defaults ? LedgerUploadLimits.Source.DEFAULT : LedgerUploadLimits.Source.SETTING);
    }

    /** True when both days are inside their bounds (a hand-edited row outside them is not trusted). */
    public static boolean inBounds(int valueSetDays, int removalDays) {
        return valueSetDays >= MIN_VALUE_SET_DAYS && valueSetDays <= VALUE_SET_DAYS
            && removalDays >= MIN_REMOVAL_DAYS && removalDays <= MAX_REMOVAL_DAYS;
    }

    /** The warning for a value-set window shorter than the stored one: what the next hourly pass removes, and that it is final. */
    public static String valueSetWarning(int newDays, int storedDays) {
        return "The next hourly pass removes observed value sets older than " + newDays + " days (now " + storedDays + " days); this cannot be undone.";
    }

    /** The warning for a removal window shorter than the stored one. */
    public static String removalWarning(int newDays, int storedDays) {
        return "The next hourly pass removes the usage, coverage and registry rows of rules and members removed more than " + newDays
            + " days ago (now " + storedDays + " days); this cannot be undone.";
    }

    private LedgerRetentionWindows() {}
}
