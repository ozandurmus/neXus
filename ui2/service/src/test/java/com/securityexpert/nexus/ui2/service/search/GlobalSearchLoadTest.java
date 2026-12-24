package com.securityexpert.nexus.ui2.service.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.Field;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockExecuteContext;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ModuleEntitlements;

/** Loading of configuration texts for the search: one load at a time, one text at a time, a broken text is counted. */
class GlobalSearchLoadTest {

    private static final String PAN = "<config><deviceconfig><system><timezone>Synthetic/Zone</timezone></system></deviceconfig></config>";

    private record Run(String runId, String vendor, String text) { }

    private final Map<String, Run> runs = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> textReads = new ConcurrentHashMap<>();
    private CountDownLatch runListings = new CountDownLatch(0);

    private MockResult[] answer(MockExecuteContext ctx) throws SQLException {
        String sql = ctx.sql();
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        Field<String> first = DSL.field(DSL.name("device_id"), String.class);
        Field<String> runId = DSL.field(DSL.name("run_id"), String.class);
        Field<String> vendor = DSL.field(DSL.name("vendor"), String.class);
        if (sql.startsWith("select p.device_id")) {
            var result = create.newResult(first, runId, vendor);
            new java.util.TreeMap<>(runs).forEach((device, run) -> {
                var record = create.newRecord(first, runId, vendor);
                record.value1(device);
                record.value2(run.runId());
                record.value3(run.vendor());
                result.add(record);
            });
            runListings.countDown();
            return new MockResult[] {new MockResult(result.size(), result)};
        }
        Field<String> text = DSL.field(DSL.name("sanitized_text"), String.class);
        if (sql.startsWith("select sanitized_text")) {
            assertEquals(1, ctx.bindings().length, "one run's text per read");
            String id = (String) ctx.bindings()[0];
            textReads.computeIfAbsent(id, k -> new AtomicInteger()).incrementAndGet();
            try {
                // the first load stays busy until every request has asked for the run list
                if (!runListings.await(30, TimeUnit.SECONDS)) throw new SQLException("requests did not arrive");
            } catch (InterruptedException e) {
                throw new SQLException(e);
            }
            var result = create.newResult(text);
            runs.values().stream().filter(r -> r.runId().equals(id)).forEach(r -> {
                var record = create.newRecord(text);
                record.value1(r.text());
                result.add(record);
            });
            return new MockResult[] {new MockResult(result.size(), result)};
        }
        var none = create.newResult(text);
        return new MockResult[] {new MockResult(0, none)};
    }

    private GlobalSearchService service() {
        TransactionBoundary transactions = new TransactionBoundary() {
            @Override
            public <T> T inTransaction(Function<DSLContext, T> work) {
                return work.apply(DSL.using(new MockConnection(GlobalSearchLoadTest.this::answer), SQLDialect.POSTGRES));
            }
        };
        DeviceRepository devices = mock(DeviceRepository.class);
        List<DeviceSummaryRecord> rows = new ArrayList<>();
        new java.util.TreeSet<>(runs.keySet()).forEach(device -> rows.add(new DeviceSummaryRecord(device, "gateway",
                runs.get(device).vendor(), DeviceEnrollmentState.ENROLLED, Optional.of("FW-TANGO-" + device), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), false, false)));
        when(devices.listAll()).thenReturn(rows);
        DevicePlatformFactsRepository facts = mock(DevicePlatformFactsRepository.class);
        when(facts.findAll()).thenReturn(Map.of());
        byte[] key = String.join("-", "synthetic", "search", "load", "0001").getBytes(StandardCharsets.UTF_8);
        var masking = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        return new GlobalSearchService(devices, facts, transactions, masking, mock(PolicyQueryService.class));
    }

    private static Map<String, Object> search(GlobalSearchService search, String term) {
        return search.search(term, 20, false, "", 0, Set.of(ModuleEntitlements.INVENTORY));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> settings(Map<String, Object> answer) {
        return (List<Map<String, Object>>) answer.get("settings");
    }

    private Map<String, Integer> reads() {
        Map<String, Integer> out = new LinkedHashMap<>();
        new java.util.TreeMap<>(textReads).forEach((id, n) -> out.put(id, n.get()));
        return out;
    }

    @Test
    void twentyParallelSearchesOnAnEmptyCacheCauseOneLoad() throws Exception {
        runs.put("01", new Run("run-pan", "palo_alto", PAN));
        runs.put("02", new Run("run-cp", "check_point", "set timezone Synthetic / Zone\n"));
        GlobalSearchService search = service();
        runListings = new CountDownLatch(20);
        var pool = Executors.newFixedThreadPool(20);
        try {
            List<Future<Map<String, Object>>> answers = new ArrayList<>();
            for (int i = 0; i < 20; i++) answers.add(pool.submit(() -> search(search, "Synthetic")));
            for (Future<Map<String, Object>> answer : answers) {
                Map<String, Object> out = answer.get(60, TimeUnit.SECONDS);
                // one setting group per vendor: a waiting request has the whole load, not part of it
                assertEquals(List.of("System \u203a System \u00b7 Timezone", "System \u203a Timezone"), settings(out).stream()
                        .map(hit -> hit.get("section") + " \u203a " + hit.get("setting")).sorted().toList());
                assertEquals(0, out.get("devices_not_searched"));
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(Map.of("run-cp", 1, "run-pan", 1), reads());
    }

    @Test
    void oneBrokenTextIsCountedAndReadAgainOnlyLaterOrUnderANewRun() {
        runs.put("01", new Run("run-good", "palo_alto", PAN));
        runs.put("02", new Run("run-broken", "palo_alto", "<config><deviceconfig>"));
        GlobalSearchService search = service();
        long[] now = {1_000L};
        search.nanoTime = () -> now[0];

        Map<String, Object> out = search(search, "Synthetic/Zone");
        assertEquals(1, settings(out).size());
        assertEquals(1, out.get("devices_not_searched"));
        Map<String, Object> nothing = search(search, "no-such-setting");
        assertTrue(settings(nothing).isEmpty());
        assertEquals(1, nothing.get("devices_not_searched"), "an empty result says it is not complete");
        assertEquals(Map.of("run-broken", 1, "run-good", 1), reads());

        now[0] += GlobalSearchService.RETRY_FAILED_AFTER.toNanos();
        search(search, "Synthetic/Zone");
        assertEquals(Map.of("run-broken", 2, "run-good", 1), reads());

        runs.put("02", new Run("run-repaired", "palo_alto", PAN));
        Map<String, Object> repaired = search(search, "Synthetic/Zone");
        assertEquals(0, repaired.get("devices_not_searched"));
        assertEquals(2, settings(repaired).get(0).get("device_count"));
        assertEquals(Map.of("run-broken", 2, "run-good", 1, "run-repaired", 1), reads());
    }

    @Test
    void aRunWhoseTextIsGoneIsCountedAndAnAnswerWithoutInventoryCarriesNoCount() {
        runs.put("01", new Run("run-gone", "check_point", null));
        GlobalSearchService search = service();
        assertEquals(1, search(search, "Synthetic").get("devices_not_searched"));
        var recovery = search.search("Synthetic", 20, false, "", 0, Set.of(ModuleEntitlements.RECOVERY));
        assertFalse(recovery.containsKey("devices_not_searched"));
    }
}
