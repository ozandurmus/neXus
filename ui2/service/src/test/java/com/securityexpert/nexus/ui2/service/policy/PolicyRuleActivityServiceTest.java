package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Instant;

import org.junit.jupiter.api.Test;

/** Use of a rule since the last install: what a counter may and may not say. */
class PolicyRuleActivityServiceTest {

    private static final Instant INSTALL = Instant.parse("2026-12-02T08:00:00Z");
    private static final Instant AFTER = INSTALL.plusSeconds(3600);
    private static final String BEFORE_TEXT = "2026-12-01T08:00:00Z";

    private static String usage(Instant install, Long hits, String lastHit, Instant collectedAt) {
        var usage = PolicyRuleActivityService.usage(install, hits, lastHit, null, collectedAt);
        if ("UNKNOWN".equals(usage.usage())) assertNotNull(usage.reason());
        else assertNull(usage.reason());
        return usage.usage();
    }

    @Test
    void aHitSinceTheInstallIsUse() {
        assertEquals("USED", usage(INSTALL, 4L, INSTALL.toString(), AFTER));
        assertEquals("USED", usage(INSTALL, 4L, AFTER.toString(), INSTALL.minusSeconds(1)));
    }

    @Test
    void noHitSeenNeedsACounterReadAfterTheInstall() {
        assertEquals("NO_HIT_SEEN", usage(INSTALL, 0L, null, AFTER));
        assertEquals("NO_HIT_SEEN", usage(INSTALL, 9L, BEFORE_TEXT, AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, 0L, null, INSTALL));
        assertEquals("UNKNOWN", usage(INSTALL, 0L, null, null));
    }

    @Test
    void aMissingValueIsUnknownNeverUnused() {
        assertEquals("UNKNOWN", usage(null, 0L, AFTER.toString(), AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, null, null, AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, null, "not a time", AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, 3L, null, AFTER));
        assertEquals("UNKNOWN", PolicyRuleActivityService.usage(INSTALL, 0L, null, "NOT_ON_FIREWALL", AFTER).usage());
    }
}
