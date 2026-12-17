package com.securityexpert.nexus.ui2.service.privacy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/** PO decision 2026-11-30: when no free candidate is left, the in-memory registry fails closed instead of reusing one. */
class PseudonymRegistryExhaustionTest {

    private static final String KIND = "device";

    @Test
    void exhaustedCandidatesFailClosedWithANamedErrorThatNamesNoRawKey() {
        PseudonymRegistry registry = PseudonymRegistry.inMemory();
        String first = "rawkey-one";
        String second = "rawkey-two";
        assertEquals("FW-TANGO-04", registry.claim(KIND, first, List.of("FW-TANGO-04")));

        var refused = assertThrows(PseudonymRegistryExhaustedException.class,
                () -> registry.claim(KIND, second, List.of("FW-TANGO-04")));
        assertTrue(refused.getMessage().contains(PseudonymRegistryExhaustedException.CODE));
        assertTrue(refused.getMessage().contains(KIND));
        assertFalse(refused.getMessage().contains(second));
        assertFalse(refused.getMessage().contains("FW-TANGO-04"));
    }

    @Test
    void aRawKeyThatAlreadyHoldsItsCandidateStillReadsIt() {
        PseudonymRegistry registry = PseudonymRegistry.inMemory();
        assertEquals("FW-TANGO-04", registry.claim(KIND, "rawkey-one", List.of("FW-TANGO-04")));
        assertThrows(PseudonymRegistryExhaustedException.class,
                () -> registry.claim(KIND, "rawkey-two", List.of("FW-TANGO-04")));
        assertEquals("FW-TANGO-04", registry.claim(KIND, "rawkey-one", List.of("FW-TANGO-04")));
        assertEquals("FW-TANGO-04", registry.claim(KIND, "rawkey-one", List.of()));
    }

    @Test
    void anEmptyCandidateListFailsClosedWithTheSameError() {
        PseudonymRegistry registry = PseudonymRegistry.inMemory();
        var refused = assertThrows(PseudonymRegistryExhaustedException.class,
                () -> registry.claim(KIND, "rawkey-one", List.of()));
        assertTrue(refused.getMessage().startsWith(PseudonymRegistryExhaustedException.CODE));
    }

    @Test
    void theRefusalNamesTheCountsThatTellAFullNameSpaceFromAShortList() {
        PseudonymRegistry registry = PseudonymRegistry.inMemory();
        List<String> space = List.of("FW-ALPHA-01", "FW-BRAVO-02", "FW-CHARLIE-03");
        for (int i = 0; i < space.size(); i++) registry.claim(KIND, "rawkey-" + i, space);

        var full = assertThrows(PseudonymRegistryExhaustedException.class, () -> registry.claim(KIND, "rawkey-late", space));
        assertTrue(full.getMessage().contains("candidates offered 3, held by other raw keys 3"));
        var empty = assertThrows(PseudonymRegistryExhaustedException.class, () -> registry.claim(KIND, "rawkey-empty", List.of()));
        assertTrue(empty.getMessage().contains("candidates offered 0"));
        for (var refused : List.of(full, empty)) {
            assertFalse(refused.getMessage().contains("rawkey"));
            assertFalse(refused.getMessage().contains("FW-"));
        }
    }
}
