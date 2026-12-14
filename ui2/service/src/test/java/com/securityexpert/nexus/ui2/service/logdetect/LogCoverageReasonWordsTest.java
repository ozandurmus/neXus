package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.RunFacts;

/** Every closed reason word {@link LogCoverage} can write has one sentence, and a word nobody wrote has none. */
class LogCoverageReasonWordsTest {
    /** The run outcomes of the {@code system_log_run.outcome} CHECK (V160). */
    private static final List<String> OUTCOMES = List.of("COLLECTED", "NO_NEW_DATA", "BACKLOG", "GAP", "ABSENT", "UNSUPPORTED", "TOO_LARGE",
            "STORAGE_REFUSED", "UNKNOWN");
    /** The gap kinds of the {@code system_log_gap.kind} CHECK (V160). */
    private static final List<String> GAP_KINDS = List.of("ROTATED_AWAY", "TRUNCATED", "ANCHOR_MISMATCH", "INITIAL_BASELINE", "BACKLOG",
            "COLLECTION_FAILED", "PAGE_STALL", "SEQ_GAP_SUSPECTED", "RETENTION_SHORTENED_BY_CAP");

    private static RunFacts run(String outcome, List<String> gaps) {
        return new RunFacts(outcome, gaps, 1);
    }

    /** Every reason word the engine can produce, by driving {@link LogCoverage#of} over every input class of its branches. */
    private static Set<String> producedWords() {
        Set<String> words = new TreeSet<>();
        Map<String, Integer> none = Map.of();
        words.add(LogCoverage.of(false, run("COLLECTED", List.of()), none, 10, 0, 30).reason());
        words.add(LogCoverage.of(true, run("COLLECTED", List.of()), Map.of("MASKING_UNAVAILABLE", 1), 10, 0, 30).reason());
        words.add(LogCoverage.of(true, run(null, List.of()), none, 10, 0, 30).reason());
        for (String outcome : OUTCOMES) words.add(LogCoverage.of(true, run(outcome, List.of()), none, 10, 0, 30).reason());
        for (String kind : GAP_KINDS) words.add(LogCoverage.of(true, run("COLLECTED", List.of(kind)), none, 10, 0, 30).reason());
        for (String bad : new String[] {"UNREADABLE", "LINE_TOO_LONG", "LINE_COUNT_MISMATCH", "STORE_UNAVAILABLE", "PRUNED", "NOT_APPLICABLE"}) {
            words.add(LogCoverage.of(true, run("COLLECTED", List.of()), Map.of(bad, 1), 10, 0, 30).reason());
        }
        words.add(LogCoverage.of(true, run("COLLECTED", List.of()), none, 100, 90, 30).reason());
        for (int days : new int[] {3, 10, 30}) words.add(LogCoverage.of(true, run("COLLECTED", List.of()), none, 100, 0, days).reason());
        words.add(LogCoverage.EVALUATION_FAILED); // written by the repository's marking of a failed device-day, not by of(...)
        words.add(LogCoverage.UNPARSED_OVER_5_PERCENT); // the word of rows written while the limit was fixed
        return words;
    }

    @Test
    void everyReasonWordTheEngineCanWriteHasASentence() {
        Set<String> produced = producedWords();
        assertTrue(produced.size() >= 30, "the enumeration reaches every branch: " + produced);
        for (String word : produced) {
            String sentence = LogCoverageReasonWords.sentence(word, 500);
            assertNotNull(sentence, "no sentence for the reason word " + word);
            assertFalse(sentence.isBlank(), word);
        }
        assertTrue(LogCoverageReasonWords.knownWords().containsAll(produced));
    }

    @Test
    void theClassKnowsNoWordTheEngineCannotWrite() {
        // a sentence for a word nothing writes is a stale entry: the class is the one place of the words and stays in step
        assertEquals(producedWords(), LogCoverageReasonWords.knownWords());
    }

    @Test
    void aWordNobodyWroteHasNoSentenceNeverAGuess() {
        assertNull(LogCoverageReasonWords.sentence("RUN_SOMETHING_NEW", 500));
        assertNull(LogCoverageReasonWords.sentence("GAP_SOMETHING_NEW", 500));
        assertNull(LogCoverageReasonWords.sentence("", 500));
        assertNull(LogCoverageReasonWords.sentence(null, 500));
        assertNull(LogCoverageReasonWords.sentence("R", 500));
    }

    @Test
    void theUnparsedSentenceCarriesTheLimitInForceForBothStoredWords() {
        for (String word : new String[] {LogCoverage.UNPARSED_OVER_LIMIT, LogCoverage.UNPARSED_OVER_5_PERCENT}) {
            assertEquals("more than 5 % of the window's lines could not be read", LogCoverageReasonWords.sentence(word, 500));
            assertEquals("more than 4.5 % of the window's lines could not be read", LogCoverageReasonWords.sentence(word, 450));
            assertEquals("more than 30 % of the window's lines could not be read", LogCoverageReasonWords.sentence(word, 3000));
        }
    }

    @Test
    void theRunOutcomeSentencesFollowTheContractWording() {
        assertTrue(LogCoverageReasonWords.sentence("RUN_STORAGE_REFUSED", 500).contains("free-space guard"));
        assertTrue(LogCoverageReasonWords.sentence("RUN_ABSENT", 500).contains("not present on this device"));
        assertTrue(LogCoverageReasonWords.sentence("RUN_TOO_LARGE", 500).contains("not fetched"));
        assertTrue(LogCoverageReasonWords.sentence("RUN_UNKNOWN", 500).contains("transport failure"));
        // a kind the contract gives no meaning says only what the stored word says
        assertEquals("a collection gap of kind sequence gap suspected was recorded", LogCoverageReasonWords.sentence("GAP_SEQ_GAP_SUSPECTED", 500));
    }
}
