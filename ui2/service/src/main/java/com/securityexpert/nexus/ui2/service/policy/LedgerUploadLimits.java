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

    private LedgerUploadLimits() {}
}
