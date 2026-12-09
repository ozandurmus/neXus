package com.securityexpert.nexus.ui2.platform;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class RuleLabelTest {
    @Test void numberThenName() {
        assertEquals("12 · Allow web", RuleLabel.of("12", "Allow web", "ignored comment"));
    }

    @Test void numberThenCommentWhenNameEmpty() {
        assertEquals("12 · vendor access", RuleLabel.of("12", "", "vendor access"));
        assertEquals("12 · vendor access", RuleLabel.of("12", null, " vendor access "));
    }

    @Test void numberAloneWhenNameAndCommentEmptyOrBlank() {
        assertEquals("12", RuleLabel.of("12", null, null));
        assertEquals("12", RuleLabel.of("12", "   ", "\t"));
    }

    @Test void blankNameFallsThroughToComment() {
        assertEquals("12 · c", RuleLabel.of("12", "  ", "c"));
    }

    @Test void longTextIsNeverShortenedAndNoPlaceholderIsProduced() {
        String longComment = "x".repeat(500);
        assertEquals("1 · " + longComment, RuleLabel.of("1", "", longComment));
        assertEquals("", RuleLabel.of(null, "", ""));
        assertEquals("", RuleLabel.text(" ", " "));
    }
}
