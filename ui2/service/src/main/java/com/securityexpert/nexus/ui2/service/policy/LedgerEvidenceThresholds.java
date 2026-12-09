package com.securityexpert.nexus.ui2.service.policy;

/**
 * The three evidence thresholds of the rule object usage ledger as operator settings (amendment
 * {@code RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md} (FROZEN) decision D9 and row L9; PO rule 2026-12-02 01:00
 * "configurable, not constant"). Each default is today's constant, so nothing changes until a security administrator changes one.
 *
 * <ul>
 * <li><b>Unattributable-row tolerance</b> (D9), in basis points = hundredths of a percent as a whole number (no floating point is stored):
 * the share of an upload's rows that no rule could be attributed to, above which the upload makes the day of its gateways {@code DEGRADED}.
 * {@value #DEFAULT_TOLERANCE_BP} (default) = any unattributable row; {@value #MAX_TOLERANCE_BP} = 100 %. A share exactly at the tolerance is
 * not above it.</li>
 * <li><b>Value-set cap</b> (L9): the most ranges one rule x cell x day keeps; over it the cell is "too diverse" (UNKNOWN, no proposal).
 * Default {@value #DEFAULT_VALUE_SET_MAX_ENTRIES}, bounds {@value #MIN_VALUE_SET_MAX_ENTRIES} to {@value #MAX_VALUE_SET_MAX_ENTRIES}.</li>
 * <li><b>Minimum days</b> (L9): the covered days of observed values I14 needs before it proposes. Default
 * {@value #DEFAULT_MIN_VALUE_SET_DAYS}, bounds {@value #MIN_MIN_VALUE_SET_DAYS} to {@value #MAX_MIN_VALUE_SET_DAYS} (the value-set window is
 * at most {@value #MAX_MIN_VALUE_SET_DAYS} days, so a larger number could never be met).</li>
 * </ul>
 *
 * <p>A change applies to the next evaluation: the coverage words are recomputed at the next upload or recompute of a day and the cap
 * applies to the next upload; a stored coverage word or value set is never rewritten. The table's CHECK constraints repeat the bounds.</p>
 */
public final class LedgerEvidenceThresholds {
    public static final int DEFAULT_TOLERANCE_BP = 0, MIN_TOLERANCE_BP = 0, MAX_TOLERANCE_BP = 10_000;
    public static final int DEFAULT_VALUE_SET_MAX_ENTRIES = 200, MIN_VALUE_SET_MAX_ENTRIES = 10, MAX_VALUE_SET_MAX_ENTRIES = 1000;
    public static final int DEFAULT_MIN_VALUE_SET_DAYS = 30, MIN_MIN_VALUE_SET_DAYS = 7, MAX_MIN_VALUE_SET_DAYS = 90;

    /** The thresholds one evaluation runs under; {@code source} says whether all three equal the defaults. */
    public record Current(int toleranceBp, int valueSetMaxEntries, int minValueSetDays, LedgerUploadLimits.Source source) {
        /** The tolerance as a percent for a sentence, for example {@code 2.5}. */
        public String tolerancePercent() { return percent(toleranceBp); }
    }

    /** The defaults: today's constants, source {@link LedgerUploadLimits.Source#DEFAULT}. */
    public static Current defaults() {
        return new Current(DEFAULT_TOLERANCE_BP, DEFAULT_VALUE_SET_MAX_ENTRIES, DEFAULT_MIN_VALUE_SET_DAYS, LedgerUploadLimits.Source.DEFAULT);
    }

    /** The thresholds of stored values; all three equal to the defaults read as {@link LedgerUploadLimits.Source#DEFAULT}. */
    public static Current of(int toleranceBp, int valueSetMaxEntries, int minValueSetDays) {
        boolean defaults = toleranceBp == DEFAULT_TOLERANCE_BP && valueSetMaxEntries == DEFAULT_VALUE_SET_MAX_ENTRIES
            && minValueSetDays == DEFAULT_MIN_VALUE_SET_DAYS;
        return new Current(toleranceBp, valueSetMaxEntries, minValueSetDays,
            defaults ? LedgerUploadLimits.Source.DEFAULT : LedgerUploadLimits.Source.SETTING);
    }

    /** True when all three are inside their bounds (a hand-edited row outside them is not trusted). */
    public static boolean inBounds(int toleranceBp, int valueSetMaxEntries, int minValueSetDays) {
        return toleranceBp >= MIN_TOLERANCE_BP && toleranceBp <= MAX_TOLERANCE_BP
            && valueSetMaxEntries >= MIN_VALUE_SET_MAX_ENTRIES && valueSetMaxEntries <= MAX_VALUE_SET_MAX_ENTRIES
            && minValueSetDays >= MIN_MIN_VALUE_SET_DAYS && minValueSetDays <= MAX_MIN_VALUE_SET_DAYS;
    }

    /**
     * True when {@code unattributable} of {@code rows} is above the tolerance: whole-number arithmetic, so a share exactly at the tolerance
     * is not above it. No unattributable row is never above, whatever the tolerance.
     */
    public static boolean above(long unattributable, long rows, int toleranceBp) {
        return unattributable > 0 && unattributable * 10_000L > (long) toleranceBp * rows;
    }

    /** Basis points as a percent text with at most two decimals and no trailing zeros ({@code 250} gives {@code 2.5}). */
    public static String percent(int bp) {
        String text = String.format(java.util.Locale.ROOT, "%d.%02d", bp / 100, bp % 100);
        return text.endsWith("00") ? text.substring(0, text.length() - 3) : text.endsWith("0") ? text.substring(0, text.length() - 1) : text;
    }

    /** The warning for a minimum that the stored retention window can never satisfy. */
    public static String minDaysWarning(int minDays, int retentionDays) {
        return "Observed-narrower needs " + minDays + " days of observed values but observed value sets are kept " + retentionDays
            + " days; it can never propose until the window or the minimum changes.";
    }

    /** The warning for a lower value-set cap. */
    public static String capWarning(int newCap, int storedCap) {
        return "From the next upload a rule, cell and day with more than " + newCap + " ranges is too diverse (now " + storedCap
            + "); value sets already stored are not rewritten.";
    }

    /** The warning for a higher unattributable-row tolerance. */
    public static String toleranceWarning(int newBp, int storedBp) {
        return "From the next coverage recompute an upload with up to " + percent(newBp) + " % unattributable rows no longer makes its gateways DEGRADED (now "
            + percent(storedBp) + " %); coverage words already stored are not rewritten.";
    }

    private LedgerEvidenceThresholds() {}
}
