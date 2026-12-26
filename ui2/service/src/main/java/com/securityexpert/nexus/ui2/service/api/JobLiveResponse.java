package com.securityexpert.nexus.ui2.service.api;

import java.time.Instant;
import java.util.List;

/**
 * The live lines of a job with the fact of their projection. The controller builds every line's text, masked when the
 * caller is the aiview persona; the privacy body advice passes a masked body through untouched and refuses an unmasked
 * one for that persona, so a pseudonym is never masked twice.
 */
public record JobLiveResponse(boolean masked, View body) {

    /**
     * @param ended      the job is in a final state
     * @param serverTime the server's clock, so the age of a line does not depend on the browser's
     * @param more       further lines were already stored and not sent in this answer
     */
    public record View(String jobId, String state, boolean ended, Instant serverTime, List<Line> lines, boolean more) {}

    /** {@code kind} is one of sent, answer, note, progress, warning, error. */
    public record Line(long seq, Instant at, String kind, String text) {}
}
