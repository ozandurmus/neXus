package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.RuleComparison.Cell;
import com.securityexpert.nexus.ui2.policy.RuleComparison.Content;

class RuleComparisonTest {
    private static final Cell ANY = new Cell(false, List.of("any"));

    private static Content rule(boolean enabled, Cell source, List<String> from, String comment) {
        return new Content("uid-1", "RULE-1", enabled, "allow", source, ANY, ANY, ANY, from, List.of("untrust"), comment);
    }

    @Test
    void theSameContentHasTheSameDigestAndEveryDifferenceShows() {
        String digest = RuleComparison.digest(rule(true, new Cell(false, List.of("a", "b")), List.of("trust"), ""));
        assertEquals(digest, RuleComparison.digest(rule(true, new Cell(false, List.of("a", "b")), List.of("trust"), "")));
        assertNotEquals(digest, RuleComparison.digest(rule(false, new Cell(false, List.of("a", "b")), List.of("trust"), "")));
        assertNotEquals(digest, RuleComparison.digest(rule(true, new Cell(true, List.of("a", "b")), List.of("trust"), "")));
        assertNotEquals(digest, RuleComparison.digest(rule(true, new Cell(false, List.of("ab")), List.of("trust"), "")));
        assertNotEquals(digest, RuleComparison.digest(rule(true, new Cell(false, List.of("a", "b")), List.of(), "")));
        assertNotEquals(digest, RuleComparison.digest(rule(true, new Cell(false, List.of("a", "b")), List.of("trust"), "x")));
    }

    @Test
    void anUnreadableReferenceHasNoDigest() {
        Content unreadable = rule(true, new Cell(false, List.of(RuleComparison.UNREADABLE)), List.of(), "");
        assertThrows(IllegalArgumentException.class, () -> RuleComparison.digest(unreadable));
    }
}
