package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

/** The catalogue card prints each template's title, audience and question on the Reports screen. */
class ReportTemplateTextTest {

    /** A copy of {@code loadErrorText} in ui2/frontend/e2e/safety.ts: the screen test fails on visible text that matches. */
    private static final Pattern LOAD_ERROR_TEXT = Pattern.compile(
            "something went wrong|uncaught|unhandled (?:api|error)|failed to fetch|networkerror|(?:api|request|read|load) "
                    + "(?:failed|error)|could not be (?:read|loaded)|(?:inventory|overview|workspace|job logs|device registry) "
                    + "unavailable",
            Pattern.CASE_INSENSITIVE);

    @Test
    void noCatalogueTextReadsAsAScreenLoadError() {
        for (ReportTemplate t : ReportTemplate.values()) {
            String card = t.title() + "\n" + t.audience() + "\n" + t.question();
            assertFalse(LOAD_ERROR_TEXT.matcher(card).find(), t.id() + " catalogue text reads as a load error");
        }
    }
}
