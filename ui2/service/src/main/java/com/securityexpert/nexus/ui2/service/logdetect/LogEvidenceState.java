package com.securityexpert.nexus.ui2.service.logdetect;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.EvidenceFacts;

/**
 * Whether the evidence behind a finding can still be read (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 8.5: "after expiry a
 * finding keeps its numbers and shows 'evidence expired'"). The finding's own counts never change; only this state does.
 *
 * <ul>
 *   <li>{@link #EXPIRED}: positive proof that the evidence is gone: every chunk its pointers name was removed by retention, or its
 *       evidence rows were rolled up into the daily table and no evidence row is left.</li>
 *   <li>{@link #AVAILABLE}: evidence rows are stored and at least one pointed chunk is still stored (or it has no pointer).</li>
 *   <li>{@link #UNKNOWN}: the store could not be read, or it shows neither evidence rows nor a roll-up. Never read as expired.</li>
 * </ul>
 */
public final class LogEvidenceState {
    public static final String AVAILABLE = "AVAILABLE";
    public static final String EXPIRED = "EXPIRED";
    public static final String UNKNOWN = "UNKNOWN";

    public static final String NOTE_AVAILABLE = "evidence rows are stored";
    public static final String NOTE_EXPIRED = "Evidence expired; the counts above are kept";
    public static final String NOTE_UNKNOWN = "evidence state could not be determined; this is not an expiry";

    private LogEvidenceState() {
    }

    /** The state for the facts of one finding; {@code null} facts (no answer from the store) are UNKNOWN. */
    public static String of(EvidenceFacts facts) {
        if (facts == null) return UNKNOWN;
        if (facts.pointers() > 0 && facts.liveChunks() == 0) return EXPIRED;
        if (facts.rawRows() > 0) return AVAILABLE;
        if (facts.rolledRows() > 0) return EXPIRED;
        return UNKNOWN;
    }

    public static String note(String state) {
        return switch (state) {
            case AVAILABLE -> NOTE_AVAILABLE;
            case EXPIRED -> NOTE_EXPIRED;
            default -> NOTE_UNKNOWN;
        };
    }
}
