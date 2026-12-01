package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.jooq.Field;
import org.jooq.Record3;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockDataProvider;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** PO 2026-11-30: an exhausted registry fails closed with a named error and never answers a colliding pseudonym. */
class PseudonymRegistryExhaustionTest {

    private static final String RAW = "FW-TANGO-04";

    /** A registry table holding the given pseudonyms of kind "device" under other raw keys; inserts conflict (0 rows). */
    private static TransactionBoundary tableHolding(List<String> heldPseudonyms, AtomicInteger inserts) {
        MockDataProvider provider = context -> {
            String sql = context.sql().toLowerCase();
            var dsl = DSL.using(SQLDialect.POSTGRES);
            if (sql.startsWith("insert")) {
                inserts.incrementAndGet();
                return new MockResult[] {new MockResult(0)};
            }
            Field<String> kind = DSL.field("kind", String.class);
            Field<String> rawKey = DSL.field("raw_key", String.class);
            Field<String> pseudonym = DSL.field("pseudonym", String.class);
            Result<Record3<String, String, String>> rows = dsl.newResult(kind, rawKey, pseudonym);
            if (!sql.contains("where")) {
                for (int i = 0; i < heldPseudonyms.size(); i++) {
                    rows.add(dsl.newRecord(kind, rawKey, pseudonym).values("device", "FW-OTHER-" + i, heldPseudonyms.get(i)));
                }
            }
            return new MockResult[] {new MockResult(rows.size(), rows)};
        };
        return new TransactionBoundary() {
            @Override
            public <T> T inTransaction(java.util.function.Function<org.jooq.DSLContext, T> work) {
                return work.apply(DSL.using(new MockConnection(provider), SQLDialect.POSTGRES));
            }
        };
    }

    @Test
    void jooqRegistryThrowsTheNamedErrorWhenEveryCandidateIsHeldByAnotherRawKey() {
        AtomicInteger inserts = new AtomicInteger();
        var registry = new JooqPseudonymRegistry(tableHolding(List.of("FW-ALPHA-01", "FW-BRAVO-02"), inserts));

        assertThatThrownBy(() -> registry.claim("device", RAW, List.of("FW-ALPHA-01", "FW-BRAVO-02")))
                .isInstanceOf(PseudonymRegistryExhaustedException.class)
                .hasMessageContaining("device")
                .hasMessageNotContaining(RAW)
                .hasMessageNotContaining("FW-ALPHA-01")
                .hasMessageNotContaining("FW-BRAVO-02");
        assertThat(inserts.get()).as("candidates already known taken are not tried").isZero();
    }

    @Test
    void jooqRegistryThrowsWhenEveryInsertLosesTheRaceAndKeepsNothing() {
        AtomicInteger inserts = new AtomicInteger();
        var registry = new JooqPseudonymRegistry(tableHolding(List.of(), inserts));
        List<String> candidates = List.of("FW-ALPHA-01", "FW-BRAVO-02");

        assertThatThrownBy(() -> registry.claim("device", RAW, candidates))
                .isInstanceOf(PseudonymRegistryExhaustedException.class)
                .hasMessageNotContaining(RAW);
        assertThat(inserts.get()).isEqualTo(2);
        // The losing candidates are remembered as taken; the exhaustion itself is not cached as an answer.
        assertThatThrownBy(() -> registry.claim("device", RAW, candidates))
                .isInstanceOf(PseudonymRegistryExhaustedException.class);
        assertThat(inserts.get()).isEqualTo(2);
    }

    @Test
    void inMemoryRegistryThrowsTheNamedErrorOnExhaustionAndKeepsEarlierClaims() {
        PseudonymRegistry registry = PseudonymRegistry.inMemory();
        assertThat(registry.claim("device", "FW-JULIET-06", List.of("FW-ALPHA-01"))).isEqualTo("FW-ALPHA-01");

        assertThatThrownBy(() -> registry.claim("device", RAW, List.of("FW-ALPHA-01")))
                .isInstanceOf(PseudonymRegistryExhaustedException.class)
                .hasMessageContaining("device")
                .hasMessageNotContaining(RAW);
        assertThat(registry.claim("device", "FW-JULIET-06", List.of("FW-ALPHA-01"))).isEqualTo("FW-ALPHA-01");
        assertThat(registry.claim("domain", RAW, List.of("FW-ALPHA-01"))).as("another kind is independent").isEqualTo("FW-ALPHA-01");
    }

    @Test
    void theNamePseudonymizerLetsTheExhaustionPropagateInsteadOfMaskingToAFallbackWord() {
        var pseudonymizer = new TopologyNamePseudonymizer("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8));
        pseudonymizer.setRegistry((kind, rawKey, candidates) -> {
            throw new PseudonymRegistryExhaustedException(kind);
        });

        assertThatThrownBy(() -> pseudonymizer.maskDeviceName(RAW, null))
                .isInstanceOf(PseudonymRegistryExhaustedException.class)
                .hasMessageNotContaining(RAW);
        assertThatThrownBy(() -> pseudonymizer.maskClusterName("FW-TANGO-04-CLS"))
                .isInstanceOf(PseudonymRegistryExhaustedException.class);
    }
}
