package com.securityexpert.nexus.ui2.service.policy;

/**
 * Limits for a daily ledger (S1) upload of the rule object usage ledger. They are separate from the one-off analysis
 * limits ({@link OfflineCsv#MAX_BYTES}, {@link OfflineCsv#MAX_ROWS}), which stay as they are.
 *
 * <p>Source: {@code docs/design/ROU_MEMORY_MEASUREMENT_2026_11_30.md} (lane G1169), sections "Result" 2, 3, 5 and 6,
 * 5.1, 5.5 and "What the numbers support"; authority {@code RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md}
 * (FROZEN) ROU-L14. Evidence grade: developer-workstation measurement, not a real-environment run.
 *
 * <p>Arithmetic. Memory does not bind: 20 000 000 rows fit the 6 144 MiB heap with at most 24 MiB retained (record
 * section 5.5); the aggregate cap of 500 000 keeps the retained set near 100 MiB. Time binds: 13.5 s per million rows
 * at about 100 rules and about 108 s per million rows at about 1 000 rules (record section 5.1). Wall-time budget for
 * one upload: 20 minutes (1 200 s) at the largest measured shape (about 1 000 rules). 10 000 000 rows x 108 s per
 * million = 1 080 s, inside the budget; at 100 rules the same upload takes about 135 s. 20 000 000 rows would take
 * 2 160 s at 1 000 rules, so the measured memory ceiling is deliberately not used.
 *
 * <p>Bytes. The largest measured file was 0.99 GB for 20 000 000 rows (about 50 bytes a row, record section 5.5);
 * 10 000 000 rows of that shape are about 0.5 GB. The decompressed limit of 1 000 000 000 bytes leaves room for about
 * 100 bytes a row at the row limit; a vendor's wider export (record "What the numbers support", Rows and bytes) then
 * hits the byte limit before the row limit, which is intended. The compressed limit is one quarter of it: the gzip
 * ratio was not measured (record section 5.4 measured memory only), so it is a transfer guard, not a measured figure.
 * Both are far above the one-off limits.
 *
 * <p>Settings (PO 2026-12-02 01:00, "configurable, not constant"). The constants below are the defaults and the settable
 * ceilings; a security_admin may lower or raise the limits inside {@link #MIN_ROWS}..{@link #CEILING_ROWS} rows and
 * {@link #MIN_BYTES}..{@link #CEILING_BYTES} bytes ({@code rou_ledger_settings}). The ceilings are the largest shapes the record
 * measured (20 000 000 rows, 0.99 GB): a value above them is refused because it is unmeasured, not on policy grounds; raising
 * them needs a new measurement and a migration. A limit change that cites the record still needs its own real-environment check.
 */
public final class LedgerUploadLimits {
    /** Rows per ledger upload: 10 000 000 rows x 108 s per million = 1 080 s, inside the 1 200 s budget (record 5.1). */
    public static final long MAX_ROWS = 10_000_000L;
    /** Decompressed bytes per ledger upload: 1 000 000 000, about 100 bytes a row at {@link #MAX_ROWS} (record 5.5). */
    public static final long MAX_BYTES = 1_000_000_000L;
    /** Compressed bytes per ledger upload: a quarter of {@link #MAX_BYTES}; gzip ratio unmeasured (record 5.4). */
    public static final long MAX_COMPRESSED_BYTES = 250_000_000L;
    /** Wall-time budget in seconds that the row limit is derived from, at about 1 000 rules (record 5.1). */
    public static final long WALL_TIME_BUDGET_SECONDS = 1_200L;

    /** Seconds per million rows at about 1 000 rules, the largest measured shape (record 5.1); the time warning is computed from it. */
    public static final long SECONDS_PER_MILLION_ROWS_AT_1000_RULES = 108L;
    /** Smallest settable row limit. */
    public static final long MIN_ROWS = 100_000L;
    /** Largest settable row limit: the largest row count the record measured (20 000 000 rows, record 5.5). */
    public static final long CEILING_ROWS = 20_000_000L;
    /** Smallest settable decompressed byte limit. */
    public static final long MIN_BYTES = 10_000_000L;
    /** Largest settable decompressed byte limit: the largest file the record measured (0.99 GB, record 5.5). */
    public static final long CEILING_BYTES = 1_000_000_000L;
    /** The compressed limit is a quarter of the decompressed one (gzip ratio unmeasured). */
    public static final long COMPRESSED_DIVISOR = 4L;

    /** Where the limits in force come from. */
    public enum Source { DEFAULT, SETTING }

    /** The limits one upload runs under: read once at the start of the upload and kept for all of it. */
    public record Current(long maxRows, long maxBytes, long maxCompressedBytes, Source source) {}

    /** The defaults: today's constants, source {@link Source#DEFAULT}. */
    public static Current defaults() {
        return new Current(MAX_ROWS, MAX_BYTES, MAX_COMPRESSED_BYTES, Source.DEFAULT);
    }

    /** The limits of stored values: the compressed limit is a quarter of the bytes; stored values equal to both defaults read as {@link Source#DEFAULT}. */
    public static Current of(long maxRows, long maxBytes) {
        Source source = maxRows == MAX_ROWS && maxBytes == MAX_BYTES ? Source.DEFAULT : Source.SETTING;
        return new Current(maxRows, maxBytes, maxBytes / COMPRESSED_DIVISOR, source);
    }

    /** Whole millions of rows above which an upload at about 1 000 rules may exceed the wall-time budget, from the budget and the measured rate. */
    public static long wallTimeRowsMillions() {
        return WALL_TIME_BUDGET_SECONDS / SECONDS_PER_MILLION_ROWS_AT_1000_RULES;
    }

    /** The warning sentence for a row limit above the default, or {@code null} when there is nothing to warn about. */
    public static String rowsWarning(long maxRows) {
        if (maxRows <= MAX_ROWS) return null;
        return "A limit above " + MAX_ROWS / 1_000_000L + " million rows is stored as set, but at about " + SECONDS_PER_MILLION_ROWS_AT_1000_RULES
            + " seconds per million rows with about 1 000 rules an upload above about " + wallTimeRowsMillions()
            + " million rows may exceed the " + WALL_TIME_BUDGET_SECONDS / 60 + "-minute wall-time budget the default was derived from.";
    }

    private LedgerUploadLimits() {}
}
