package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;

import org.junit.jupiter.api.Test;

/** The golden comparison accepts any row order and still names every doubled, missing and extra row. */
class GoldenRowsTest {

    private static final String TITLE = "# route authorization decision table\n";
    private static final String A = "anonymous | GET /a | REFUSE 401";
    private static final String B = "anonymous | GET /b | REFUSE 401";
    private static final String C = "anonymous | GET /c | PERMIT";

    private static String file(String... rows) {
        return TITLE + String.join("\n", rows) + "\n";
    }

    @Test
    void rowOrderIsFree() {
        assertDoesNotThrow(() -> GoldenRows.assertSame(file(B, A), file(A, B), "f"));
    }

    @Test
    void aDoubledRowIsNamed() {
        assertEquals(List.of("duplicate row (twice or more in the golden file): " + B),
                GoldenRows.problems(file(B, A, B), file(A, B)));
        assertThrows(AssertionError.class, () -> GoldenRows.assertSame(file(B, A, B), file(A, B), "f"));
    }

    @Test
    void aMissingAndAnExtraRowAreNamed() {
        assertEquals(List.of("missing row (decided, not in the golden file): " + B,
                "extra row (in the golden file, not decided): " + C), GoldenRows.problems(file(A, C), file(A, B)));
    }

    @Test
    void aBlankLineIsAnExtraRow() {
        assertEquals(List.of("extra row (in the golden file, not decided): "), GoldenRows.problems(file(A, "", B), file(A, B)));
    }

    @Test
    void anOldCountedHeaderBesideThePlainOneReadsAsTheSameTitleButAnotherHeaderFails() {
        String counted = "# route authorization decision table; kinds=1 routes=1 rows=1\n";
        assertDoesNotThrow(() -> GoldenRows.assertSame(counted + file(A), file(A), "f"));
        assertThrows(AssertionError.class, () -> GoldenRows.assertSame("# another\n" + file(A), file(A), "f"));
        assertThrows(AssertionError.class, () -> GoldenRows.assertSame(A + "\n", file(A), "f"));
    }

    @Test
    void theCountsComeFromTheRows() {
        String other = "root | GET /a | PERMIT";
        assertDoesNotThrow(() -> GoldenRows.assertCounts(file(A, other), List.of("GET /a"), 2, "f"));
        assertThrows(AssertionError.class, () -> GoldenRows.assertCounts(file(A), List.of("GET /a"), 2, "f"));
        assertThrows(AssertionError.class, () -> GoldenRows.assertCounts(file(A, other, B), List.of("GET /a"), 2, "f"));
    }
}
