package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeCopyStore;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;

/** A follow-up of a large job asks for every rule's copy: each stored set is decrypted once, not once per rule. */
class DatabaseRunRecordsCopyTest {

    private static final int BATCHES = 40;
    private static final int PER_BATCH = 500;

    @Test
    void theCopiesOfTwentyThousandRulesAreReadOneSetAtATime() {
        var copies = mock(RuleChangeCopyStore.class);
        when(copies.batchNumbers("source")).thenReturn(IntStream.rangeClosed(1, BATCHES).boxed().toList());
        when(copies.read(anyString(), anyInt())).thenAnswer(call -> {
            int batch = call.getArgument(1);
            return Optional.of(new RuleChangeCopyStore.Stored(IntStream.range(0, PER_BATCH)
                    .mapToObj(n -> copy((batch - 1) * PER_BATCH + n)).toList(), List.of()));
        });
        var records = new DatabaseRunRecords(mock(RuleChangeRunRepository.class), copies);

        for (int rule = 0; rule < BATCHES * PER_BATCH; rule++) {
            assertEquals("uid-" + rule, records.copyOf("source", "uid-" + rule).orElseThrow().ruleUid());
        }

        verify(copies, times(BATCHES)).read(anyString(), anyInt());
        verify(copies, never()).batches(anyString());
        assertTrue(records.copyOf("source", "uid-none").isEmpty());
        // A set that left memory is read again for a rule of it.
        assertEquals("uid-1", records.copyOf("source", "uid-1").orElseThrow().ruleUid());
        verify(copies, times(BATCHES + 1)).read(anyString(), anyInt());
    }

    private static RuleChangeCopyStore.Copy copy(int rule) {
        return new RuleChangeCopyStore.Copy("uid-" + rule, "rule-" + rule, "layer", rule, "{}", null, null, null);
    }
}
