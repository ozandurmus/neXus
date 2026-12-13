package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The one place of the sentences for the closed reason words of {@code log_coverage.reason} (design section 7.4, amendment
 * 2026-12-13 "window reason sentences"). A window that is UNKNOWN to the reader says why in words instead of a bare code.
 *
 * <p>Every sentence is taken from the wording of {@code DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md} (run outcomes of section 9, gap
 * kinds of section 4.5) or of the design's section 7.4. Where those documents give a word no meaning of its own (the chunk index
 * statuses, a gap kind the contract only lists, a run with no outcome row), the sentence says only what the stored word says in
 * plain form and nothing more: a field name is not its contract (AGENTS.md vendor-semantics law). A word this class does not know
 * has no sentence ({@code null}); it is never guessed, and readers then print the stored word as "reason code <WORD>".
 *
 * <p>The unparsed words keep their live-limit sentence: both stored words, the old fixed-5 % one and the current one, read with
 * the limit in force now.
 */
public final class LogCoverageReasonWords {
    /** The fixed sentences by closed reason word; the unparsed words carry the live limit and are not here. */
    private static final Map<String, String> SENTENCES = words();

    private LogCoverageReasonWords() {
    }

    /**
     * @param reason the stored closed reason word of a coverage window
     * @param unparsedShareBp the live unparsed share limit in basis points, for the unparsed words
     * @return the sentence, or {@code null} when the word is not known (never a guess)
     */
    public static String sentence(String reason, int unparsedShareBp) {
        if (reason == null) return null;
        if (LogCoverage.isUnparsedOverLimit(reason)) return LogFindingReadService.unparsedSentence(unparsedShareBp);
        return SENTENCES.get(reason);
    }

    /** Every closed reason word with a sentence, the unparsed ones included (a test checks this against {@link LogCoverage}). */
    static java.util.Set<String> knownWords() {
        java.util.Set<String> all = new java.util.TreeSet<>(SENTENCES.keySet());
        all.add(LogCoverage.UNPARSED_OVER_LIMIT);
        all.add(LogCoverage.UNPARSED_OVER_5_PERCENT);
        return all;
    }

    private static Map<String, String> words() {
        Map<String, String> m = new LinkedHashMap<>();
        // Design 7.4 states and their reasons.
        m.put("SOURCE_NOT_ANALYSED_IN_P1", "this source is not analysed yet");
        m.put("ESTATE_DICTIONARY_UNAVAILABLE", "masking was unavailable, so the window's lines were not processed");
        m.put(LogCoverage.EVALUATION_FAILED, "the findings of this window could not be evaluated (a store or read error); the next pass evaluates it again");
        // No run outcome row: the stored word says only that none was recorded.
        m.put("NO_RUN_RECORD", "no run outcome was recorded for this source and collection job");
        // Run outcomes, contract section 9 (the table's own meanings).
        m.put("RUN_BACKLOG", "the run stored up to its budget and exact unread bytes remain on the device (BACKLOG)");
        m.put("RUN_GAP", "a collection gap was recorded in this run and whatever remained was collected (GAP)");
        m.put("RUN_ABSENT", "the source is not present on this device (missing file or directory)");
        m.put("RUN_UNSUPPORTED", "the platform is not covered by this source (Gaia Embedded, or management server while disabled)");
        m.put("RUN_TOO_LARGE", "a whole-file fetch was over its size bound and the file was not fetched");
        m.put("RUN_STORAGE_REFUSED", "the free-space guard refused to store the run; the cursor did not move, so nothing is lost while the device still holds the bytes");
        m.put("RUN_UNKNOWN", "the run could not read the source (transport failure, timeout, unreadable output, stat parse failure, SFTP unavailable, or anchor region not received)");
        // Gap kinds, contract section 4.5 and the places that name each kind.
        m.put("GAP_ROTATED_AWAY", "the file being read rotated away before its remaining bytes were read (ROTATED_AWAY gap)");
        m.put("GAP_TRUNCATED", "the file became smaller than the read offset and no rotated sibling continued it (TRUNCATED gap)");
        m.put("GAP_ANCHOR_MISMATCH", "the anchor did not match the file, so it was read again from the start and the extent of the loss is unknown (ANCHOR_MISMATCH gap)");
        m.put("GAP_INITIAL_BASELINE", "the first read started near the end of the file and the earlier bytes were skipped (INITIAL_BASELINE gap)");
        m.put("GAP_BACKLOG", "bytes remain unread on the device; not yet a loss (BACKLOG gap)");
        m.put("GAP_COLLECTION_FAILED", "the collection failed in this window; any loss shows up in the next run (COLLECTION_FAILED gap)");
        m.put("GAP_PAGE_STALL", "more entries fell in the same second than one page holds, so paging could not advance and the extent is unknown (PAGE_STALL gap)");
        m.put("GAP_RETENTION_SHORTENED_BY_CAP", "the device reached its storage cap and its oldest chunks were pruned early (RETENTION_SHORTENED_BY_CAP gap)");
        // The contract lists this kind and gives it no meaning of its own: the stored word in plain form, nothing more.
        m.put("GAP_SEQ_GAP_SUSPECTED", "a collection gap of kind sequence gap suspected was recorded");
        // Chunk index statuses: no contract meaning, the stored word in plain form.
        m.put("CHUNK_UNREADABLE", "a stored chunk of this window has the index status UNREADABLE");
        m.put("CHUNK_LINE_TOO_LONG", "a stored chunk of this window has the index status LINE_TOO_LONG");
        m.put("CHUNK_LINE_COUNT_MISMATCH", "a stored chunk of this window has the index status LINE_COUNT_MISMATCH");
        m.put("CHUNK_STORE_UNAVAILABLE", "a stored chunk of this window has the index status STORE_UNAVAILABLE");
        m.put("EVIDENCE_PRUNED_BEFORE_INDEX", "a stored chunk of this window was pruned before it was indexed");
        m.put("DEVICE_NOT_APPLICABLE", "a stored chunk of this window is marked not applicable for this device");
        // Windows that are evaluated or learning (not UNKNOWN), design 7.4 history tiers.
        m.put("HISTORY_UNDER_7_DAYS", "evaluated by the hardware rules only: under 7 days of history");
        m.put("HISTORY_7_TO_13_DAYS", "evaluated, baseline still learning: 7 to 13 days of history");
        m.put("LAYER_A_ONLY", "evaluated; the stored reason says layer A only, with 14 days of history or more");
        return java.util.Collections.unmodifiableMap(m);
    }
}
