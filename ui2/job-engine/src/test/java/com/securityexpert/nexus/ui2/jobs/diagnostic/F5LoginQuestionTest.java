package com.securityexpert.nexus.ui2.jobs.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Optional;

import org.junit.jupiter.api.Test;

class F5LoginQuestionTest {
    private static final String SENTENCE = "the unit asked a question that is not answered; no password was sent";

    @Test
    void everyWordBecomesOneClosedJobReasonWithPlainWords() {
        assertEnds("prompts=2", "PROMPTS_2", "more than one question");
        assertEnds("echo", "ECHO", "visible answer");
        assertEnds("change_question", "CHANGE_QUESTION", "password change");
        assertEnds("change_text", "CHANGE_TEXT", "password change");
        assertEnds("second_question", "SECOND_QUESTION", "more than one question");
    }

    private static void assertEnds(String word, String suffix, String why) {
        String reason = F5LoginQuestion.jobReason("LOGIN_QUESTION_NOT_ANSWERED " + word);
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED_" + suffix, reason);
        assertEquals(Optional.of(SENTENCE + " (" + why + ")"), F5LoginQuestion.words(reason));
    }

    @Test
    void everyOtherReasonStaysAsItIs() {
        for (String other : new String[] {"AUTH_FAILED", "AUTH_FAILED offered=password second_question", "NEGOTIATION",
                "LOGIN_QUESTION_NOT_ANSWERED synthetic text"}) {
            assertEquals(other, F5LoginQuestion.jobReason(other));
            assertEquals(Optional.empty(), F5LoginQuestion.words(other));
        }
        assertEquals(Optional.empty(), F5LoginQuestion.words(null));
    }
}
