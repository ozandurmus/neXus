package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.util.*;
import org.jooq.*;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.*;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration.ArtefactStoreAccess;

/**
 * Which enrolled ASA / FortiGate gateways are not in the policy counts, and why: the per-gateway outcome of the last list
 * build (PO_DECISION_RECORD_2026_11_14 decision 6). Opaque ids and closed reason words only; synthetic ids and text.
 */
class LocalFirewallGatewayCoverageDetailTest {
    static final String RUN_AT = "2026-11-14T02:00:00Z";

    private static org.jooq.Record run(String device, String artefact) {
        var row = mock(org.jooq.Record.class);
        when(row.get("device_id", String.class)).thenReturn(device);
        when(row.get("observed_software_version", String.class)).thenReturn("7.4.3");
        when(row.get("collected_at", Timestamp.class)).thenReturn(Timestamp.from(java.time.Instant.parse(RUN_AT)));
        when(row.get("artefact_ref", String.class)).thenReturn(artefact);
        when(row.get("wrapped_data_key", byte[].class)).thenReturn(new byte[32]);
        when(row.get("compression", String.class)).thenReturn("none");
        return row;
    }

    private static org.jooq.Record id(String device) {
        var row = mock(org.jooq.Record.class);
        when(row.get(0, String.class)).thenReturn(device);
        return row;
    }

    @SuppressWarnings("unchecked")
    private static Result<org.jooq.Record> result(List<org.jooq.Record> rows) {
        Result<org.jooq.Record> result = mock(Result.class);
        when(result.iterator()).thenAnswer(call -> rows.iterator());
        when(result.isEmpty()).thenReturn(rows.isEmpty());
        return result;
    }

    private record Fixture(LocalFirewallPolicyService service, Runnable pass) {}

    /** One vendor: dev-1 readable, dev-2 not that vendor's text, dev-3 retrieve failure, and the given enrolled ids. */
    private static Fixture fixture(String vendor, String goodText, List<String> enrolled) throws Exception {
        var db = mock(DSLContext.class);
        var stored = result(List.of(run("dev-1", "synthetic-ok"), run("dev-2", "synthetic-text"), run("dev-3", "synthetic-broken")));
        var enrolledRows = result(enrolled.stream().map(LocalFirewallGatewayCoverageDetailTest::id).toList());
        var nothing = result(List.of());
        when(db.fetch(anyString())).thenAnswer(call -> {
            String sql = call.getArgument(0);
            if (sql.contains("r.read_kind")) return sql.contains("'" + vendor + "'") ? stored : nothing;
            return enrolledRows;
        });
        TransactionBoundary tx = new TransactionBoundary() {
            @Override public <T> T inTransaction(java.util.function.Function<DSLContext, T> work) { return work.apply(db); }
        };
        var store = mock(ArtefactStore.class);
        when(store.retrieve(argThat(ref -> ref != null && ref.toString().contains("synthetic-ok")), any(), eq(false)))
            .thenAnswer(call -> new ByteArrayInputStream(goodText.getBytes(StandardCharsets.UTF_8)));
        when(store.retrieve(argThat(ref -> ref != null && ref.toString().contains("synthetic-text")), any(), eq(false)))
            .thenAnswer(call -> new ByteArrayInputStream("<config/>".getBytes(StandardCharsets.UTF_8)));
        when(store.retrieve(argThat(ref -> ref != null && ref.toString().contains("synthetic-broken")), any(), eq(false)))
            .thenThrow(new IOException("synthetic secret-looking failure text"));
        var service = new LocalFirewallPolicyService(tx, new ArtefactStoreAccess(store));
        return new Fixture(service, vendor.equals("cisco_asa") ? service::asaSnapshots : service::fgtSnapshots);
    }

    private static void assertDetail(String vendor, String goodText) throws Exception {
        var f = fixture(vendor, goodText, List.of("dev-1", "dev-2", "dev-3", "dev-4", "dev-5"));
        assertTrue(f.service().gatewayCoverageDetail().isEmpty(), "before the list ran once the coverage is unknown, never zero");
        f.pass().run();
        var all = f.service().gatewayCoverageDetail();
        assertEquals(Set.of(vendor), all.keySet(), "the other vendor's list has not run, so it is absent, not zero");
        var detail = all.get(vendor);
        assertEquals(new LocalFirewallPolicyService.GatewayCoverage(5, 1, 2, 2), detail.counts());
        assertEquals(detail.counts(), f.service().gatewayCoverage().get(vendor), "the sentence and the list share one definition");
        Map<String, List<String>> byReason = new TreeMap<>();
        for (var gateway : detail.gateways()) {
            byReason.computeIfAbsent(gateway.reason(), k -> new ArrayList<>()).add(gateway.deviceId());
            if (gateway.reason().equals(LocalFirewallPolicyService.STORED_CONFIGURATION_NOT_READABLE)) assertEquals(RUN_AT, gateway.lastRunAt());
            else assertNull(gateway.lastRunAt(), "a gateway with no stored run has no collection time");
        }
        assertEquals(List.of("dev-2", "dev-3"), byReason.get(LocalFirewallPolicyService.STORED_CONFIGURATION_NOT_READABLE).stream().sorted().toList());
        assertEquals(List.of("dev-4", "dev-5"), byReason.get(LocalFirewallPolicyService.NO_STORED_CONFIGURATION).stream().sorted().toList());
        assertFalse(byReason.values().stream().flatMap(List::stream).anyMatch("dev-1"::equals), "a readable gateway is never listed");
        assertFalse(detail.gateways().toString().contains("secret-looking"), "no exception text is kept");
    }

    @Test void asaListsUnreadableAndNeverStoredGatewaysWithTheirReasons() throws Exception {
        assertDetail("cisco_asa", LocalFirewallAsaPolicyTest.ASA);
    }

    @Test void fortiGateListsUnreadableAndNeverStoredGatewaysWithTheirReasons() throws Exception {
        assertDetail("fortinet", LocalFirewallFortiGatePolicyTest.FGT);
    }

    @Test void theListIsCappedButTheCountsStayFull() throws Exception {
        List<String> enrolled = new ArrayList<>(List.of("dev-1", "dev-2", "dev-3"));
        for (int i = 0; i < 250; i++) enrolled.add(String.format("dev-x%03d", i));
        var f = fixture("cisco_asa", LocalFirewallAsaPolicyTest.ASA, enrolled);
        f.pass().run();
        var detail = f.service().gatewayCoverageDetail().get("cisco_asa");
        assertEquals(253, detail.counts().enrolled());
        assertEquals(250, detail.counts().noStoredConfiguration(), "the count is the full number");
        long none = detail.gateways().stream().filter(g -> g.reason().equals(LocalFirewallPolicyService.NO_STORED_CONFIGURATION)).count();
        assertEquals(LocalFirewallPolicyService.COVERAGE_CAP, none, "at most 200 kept per reason and vendor");
        assertEquals(2, detail.gateways().stream().filter(g -> g.reason().equals(LocalFirewallPolicyService.STORED_CONFIGURATION_NOT_READABLE)).count());
    }

    @Test void aFailedEnrolledQueryIsUnavailableNeverAnEmptyList() throws Exception {
        var db = mock(DSLContext.class);
        var stored = result(List.of(run("dev-1", "synthetic-ok")));
        var nothing = result(List.of());
        var fail = new java.util.concurrent.atomic.AtomicBoolean();
        when(db.fetch(anyString())).thenAnswer(call -> {
            String sql = call.getArgument(0);
            if (sql.contains("r.read_kind")) return sql.contains("'cisco_asa'") ? stored : nothing;
            if (fail.get()) throw new IllegalStateException("synthetic database failure");
            return result(List.of(id("dev-1")));
        });
        TransactionBoundary tx = new TransactionBoundary() {
            @Override public <T> T inTransaction(java.util.function.Function<DSLContext, T> work) { return work.apply(db); }
        };
        var store = mock(ArtefactStore.class);
        when(store.retrieve(any(), any(), eq(false))).thenAnswer(call -> new ByteArrayInputStream(LocalFirewallAsaPolicyTest.ASA.getBytes(StandardCharsets.UTF_8)));
        var service = new LocalFirewallPolicyService(tx, new ArtefactStoreAccess(store));
        service.asaSnapshots();
        assertEquals(1, service.gatewayCoverageDetail().get("cisco_asa").counts().enrolled());
        fail.set(true);
        assertThrows(IllegalStateException.class, service::gatewayCoverageDetail);
        assertTrue(service.gatewayCoverage().isEmpty(), "the counts stay absent (unknown), never zero");
    }
}
