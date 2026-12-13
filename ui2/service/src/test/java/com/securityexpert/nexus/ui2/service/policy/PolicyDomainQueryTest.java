package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyDomainIndexTest.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.policy.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.*;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.stream.IntStream;

class PolicyDomainQueryTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final List<CpObjectInventory> inventories = new ArrayList<>();
    private final List<PolicySnapshot> snapshots = new ArrayList<>();
    private final java.util.concurrent.atomic.AtomicInteger maskCalls = new java.util.concurrent.atomic.AtomicInteger();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]) {
        @Override public String maskPolicyName(String namespace, String value) { maskCalls.incrementAndGet(); return super.maskPolicyName(namespace, value); }
    };
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private int revisionQueries, snapshotLoads;
    /** Pinned: a Tuesday, 12:00 UTC. Schedule fixtures are written relative to it. */
    private final java.time.Clock clock = java.time.Clock.fixed(java.time.Instant.parse("2026-12-01T12:00:00Z"), java.time.ZoneOffset.UTC);
    private PolicyQueryService query() { return query(false); }
    private PolicyQueryService query(boolean chunked) { return query(chunked, clock); }
    private PolicyQueryService query(boolean chunked, java.time.Clock scheduleClock) {
        var create = DSL.using(SQLDialect.POSTGRES);
        var tx = new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            // The Palo Alto inventory links of a stored snapshot (V288): none are stored for these snapshots.
            if (context.sql().contains("from pan_policy_snapshot_scope")) {
                var rows = create.newResult(new org.jooq.Field<?>[]{DSL.field("depth", Integer.class), DSL.field("scope_ref", String.class),
                    DSL.field("chunk_generation", String.class), DSL.field("content_hash", String.class)});
                return new MockResult[]{new MockResult(0, rows)};
            }
            String scope = context.sql() + Arrays.toString(context.bindings());
            assertTrue(scope.contains("source-1")); assertTrue(scope.contains("domain-1"));
            if (context.sql().contains("from cp_policy_json_chunk")) {
                var inventory = inventories.stream().filter(i -> i.type().equals(context.bindings()[3])).findFirst().orElseThrow();
                String json = mapper.valueToTree(inventory).toString();
                int start = (Integer) context.bindings()[5] * 512;
                byte[] plain = json.substring(start, Math.min(json.length(), start + 512)).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                var rows = create.newResult(new org.jooq.Field<?>[]{DSL.field("payload", byte[].class), DSL.field("plain_bytes", Integer.class)});
                var row = create.newRecord(rows.fields());
                row.set(DSL.field("payload", byte[].class), gzip(plain)); row.set(DSL.field("plain_bytes", Integer.class), plain.length); rows.add(row);
                return new MockResult[]{new MockResult(1, rows)};
            }
            if (context.sql().contains("from devices manager")) {
                var rows = create.fetchFromStringData(new String[]{"stable_identifier", "display_name", "device_id"},
                    new String[]{"gateway-uid", "Synthetic gateway", "device-1"});
                return new MockResult[]{new MockResult(rows.size(), rows)};
            }
            if (context.sql().contains("as revision")) {
                revisionQueries++;
                var rows = create.newResult(new org.jooq.Field<?>[]{DSL.field("revision", String.class)});
                for (var snapshot : snapshots) {
                    var row = create.newRecord(rows.fields());
                    row.set(DSL.field("revision", String.class), snapshot.metadata().id() + "|" + snapshot.metadata().collectedAt() + "|" + mapper.valueToTree(snapshot).toString().length());
                    rows.add(row);
                }
                return new MockResult[]{new MockResult(rows.size(), rows)};
            }
            boolean inventoryQuery = context.sql().contains("cp_policy_object_inventory");
            if (!inventoryQuery) snapshotLoads++;
            var rows = create.fetchFromStringData(new String[]{"snapshot", "object_type", "chunk_generation", "chunk_count"});
            var values = inventoryQuery ? inventories : snapshots;
            for (var value : values) {
                var row = create.newRecord(rows.fields());
                var json = mapper.valueToTree(value);
                String payload = json.toString();
                if (chunked && inventoryQuery) {
                    String type = ((CpObjectInventory) value).type();
                    var header = ((com.fasterxml.jackson.databind.node.ObjectNode) json).deepCopy(); header.putArray("objects");
                    row.set(DSL.field("snapshot", String.class), header.toString());
                    row.set(DSL.field("object_type", String.class), type);
                    row.set(DSL.field("chunk_generation", String.class), "generation-" + type);
                    row.set(DSL.field("chunk_count", String.class), String.valueOf((payload.length() + 511) / 512));
                } else row.set(DSL.field("snapshot", String.class), payload);
                rows.add(row);
            }
            return new MockResult[]{new MockResult(rows.size(), rows)};
        }), SQLDialect.POSTGRES));
        return new PolicyQueryService(tx, mapper, names, null, ips, scheduleClock);
    }
    private static byte[] gzip(byte[] plain) {
        try {
            var out = new java.io.ByteArrayOutputStream();
            try (var gzip = new java.util.zip.GZIPOutputStream(out)) { gzip.write(plain); }
            return out.toByteArray();
        } catch (java.io.IOException failure) { throw new AssertionError(failure); }
    }
    @Test void chunkStreamPreservesEveryDomainApiIncludingCountsAndCrossBatchUsageAndDuplicates() {
        var hosts = IntStream.range(0, 401).mapToObj(i -> item("uid-" + i, "Synthetic host " + i, "host", List.of(),
            "ipv4-address: 192.0.2.8")).toArray(CpObjectInventory.Item[]::new);
        inventories.add(inventory("hosts", "RESOLVED", hosts));
        inventories.add(inventory("unused-objects", "RESOLVED", hosts[0], hosts[400]));
        inventories.add(inventory("groups", "RESOLVED", item("group-uid", "Synthetic group", "group", List.of("uid-0", "uid-400"))));
        inventories.add(inventory("gateways-and-servers", "RESOLVED", new CpObjectInventory.Item(
            "gateway-1", "gateway-uid", "Synthetic gateway", "simple-gateway", List.of(), List.of(), null,
            List.of(new CpObjectInventory.Installation("Synthetic package", true)))));
        snapshots.add(snapshot(List.of(new Target("all-reference", "ALL", "", "UNKNOWN"))));
        var old = query(false); var chunks = query(true);
        for (String view : List.of("objects", "unused", "gateways")) for (int page : List.of(0, 1, 2))
            assertEquals(old.domainInventory("source-1", "domain-1", view, page).orElseThrow().body(),
                chunks.domainInventory("source-1", "domain-1", view, page).orElseThrow().body());
        assertEquals(old.domainObjects("source-1", "domain-1", 2, "", "", "", false).orElseThrow().body(),
            chunks.domainObjects("source-1", "domain-1", 2, "", "", "", false).orElseThrow().body());
        assertEquals(old.objectUsage("source-1", "domain-1", "uid-0", 0).orElseThrow().body(),
            chunks.objectUsage("source-1", "domain-1", "uid-0", 0).orElseThrow().body());
        assertEquals(old.objectDuplicates("source-1", "domain-1", 0, "", false).orElseThrow().body(),
            chunks.objectDuplicates("source-1", "domain-1", 0, "", false).orElseThrow().body());
        assertEquals(old.installations("source-1", "domain-1", 0, "", "", false).orElseThrow().body(),
            chunks.installations("source-1", "domain-1", 0, "", "", false).orElseThrow().body());
    }
    /** Guards the 2026-10-15 Objects-tab slowness: masking was O(n log n) per request and every request re-read all snapshots. */
    @Test void maskedSearchProjectionIsBuiltOncePerIndexAndWarmRequestsDoNotReloadSnapshots() {
        int count = 3000;
        var objects = new LinkedHashMap<String, PolicyObject>();
        for (int i = 0; i < count; i++) objects.put("a" + i, new PolicyObject("a" + i, "ADDR-SYNTH-" + i, "address", List.of(), List.of("ip-netmask: 192.0.2." + (i % 250)), "RESOLVED"));
        var empty = new Cell(List.of(), false);
        var rules = IntStream.range(0, 900).mapToObj(r -> new Rule("r" + r, "u" + r, r + 1, "RULE-" + r, true,
            new Cell(List.of("a" + (r % count)), false), empty, empty, empty, "allow", "Log", "", Map.of())).toList();
        var meta = new Metadata("policy-1", "source-1", "Synthetic Panorama", "PAN", "domain-1", "DG-TANGO-04", "DG-TANGO-04",
            "2026-10-15T00:00:00Z", "artifact-1", List.of());
        snapshots.add(new PolicySnapshot(meta, List.of(new Section("pre", "Pre rules", "DG-TANGO-04", null, rules)), objects));
        var query = query();
        query.domainObjects("source-1", "domain-1", 0, "", "", "", true).orElseThrow();
        int firstMaskCalls = maskCalls.get();
        assertTrue(firstMaskCalls <= 3 * count, "one masked projection pass, not one per comparison: " + firstMaskCalls);
        for (int page = 0; page < 5; page++) {
            var body = query.domainObjects("source-1", "domain-1", page, "", "", "", true).orElseThrow().body();
            assertEquals(count, body.get("total"));
        }
        assertEquals(1, query.domainObjects("source-1", "domain-1", 0, names.maskPolicyName("address", "ADDR-SYNTH-7"), "", "", true).orElseThrow().body().get("total"));
        assertEquals(firstMaskCalls + 1, maskCalls.get(), "warm masked requests reuse the projection");
        var index = query.domainIndex("source-1", "domain-1");
        assertEquals(1, index.viewBuilds); assertEquals(1, index.rulePasses);
        assertEquals(1, snapshotLoads, "revision checks must not reload full snapshot documents");
        assertTrue(revisionQueries >= 7);
        var row = (Map<?, ?>) ((List<?>) query.domainObjects("source-1", "domain-1", 0, "", "", "", false).orElseThrow().body().get("objects")).get(0);
        assertEquals(false, row.get("usageComplete"));
    }
    @Test void serverPagingSearchHygieneAndUsageAreScopedAndCacheInvalidatesOnAnySnapshotChange() {
        var hosts = IntStream.range(0, 201).mapToObj(i -> item("uid-" + i, "Synthetic host " + i, "host", List.of(), "ipv4-address: 192.0.2.8")).toArray(CpObjectInventory.Item[]::new);
        inventories.add(inventory("hosts", "RESOLVED", hosts));
        inventories.add(inventory("unused-objects", "RESOLVED", hosts[0]));
        var query = query();
        var cached = query.domainIndex("source-1", "domain-1");
        assertSame(cached, query.domainIndex("source-1", "domain-1"));
        var page = mapper.valueToTree(query.domainObjects("source-1", "domain-1", 1, "", "host", "", false).orElseThrow().body());
        assertEquals(201, page.path("total").asInt()); assertEquals(1, page.path("objects").size());
        assertEquals(1, query.domainObjects("source-1", "domain-1", 0, "", "host", "unused", false).orElseThrow().body().get("total"));
        assertEquals(0, query.domainObjects("source-1", "domain-1", 0, "Synthetic host", "", "", true).orElseThrow().body().get("total"));
        String maskedName = names.maskPolicyName("address", hosts[0].name());
        assertEquals(1, query.domainObjects("source-1", "domain-1", 0, maskedName, "", "", true).orElseThrow().body().get("total"));
        String maskedIp = ips.maskText("192.0.2.8");
        assertEquals(201, query.domainObjects("source-1", "domain-1", 0, maskedIp, "", "", true).orElseThrow().body().get("total"));
        assertEquals(1, query.objectDuplicates("source-1", "domain-1", 0, "", true).orElseThrow().body().get("total"));
        assertTrue(query.objectUsage("source-1", "domain-1", "missing", 0).isEmpty());
        inventories.add(inventory("groups", "RESOLVED", item("group-uid", "Synthetic group", "group", List.of("uid-0"))));
        snapshots.add(snapshot(List.of()));
        assertNotSame(cached, query.domainIndex("source-1", "domain-1"));
        var usage = mapper.valueToTree(query.objectUsage("source-1", "domain-1", "uid-0", 0).orElseThrow().body());
        assertEquals(1, usage.path("ruleCount").asInt()); assertEquals(1, usage.path("groupCount").asInt());
        assertEquals(7, usage.path("rules").get(0).path("number").asInt());
        assertEquals(1, query.domainObjects("source-1", "domain-1", 0, "", "group", "single", false).orElseThrow().body().get("total"));
    }
    @Test void allTargetsAndReportedInstallationRemainSeparateAndInventoryLinksUseExactMatches() {
        var gateway = new CpObjectInventory.Item("gateway-1", "gateway-uid", "Synthetic gateway", "simple-gateway", List.of(), List.of(), null,
            List.of(new CpObjectInventory.Installation("Synthetic package", true)));
        var unknown = new CpObjectInventory.Item("gateway-2", "other-uid", "Synthetic unmatched gateway", "simple-cluster", List.of(), List.of(), null,
            List.of(new CpObjectInventory.Installation("Synthetic package", null)));
        var manager = item("manager-uid", "Synthetic manager", "checkpoint-host", List.of());
        inventories.add(inventory("gateways-and-servers", "RESOLVED", gateway, unknown, manager));
        snapshots.add(snapshot(List.of(new Target("all-reference", "ALL", "", "UNKNOWN"))));
        var query = query();
        var result = mapper.valueToTree(query.installations("source-1", "domain-1", 0, "", "", false).orElseThrow().body());
        assertEquals(2, result.path("total").asInt());
        var rows = result.path("installations");
        assertEquals("device-1", rows.get(0).path("deviceId").asText());
        assertTrue(rows.get(0).path("installed").asBoolean()); assertTrue(rows.get(0).path("allTargets").asBoolean());
        assertEquals("", rows.get(1).path("deviceId").asText()); assertTrue(rows.get(1).path("installed").isNull());
        assertTrue(rows.get(1).path("targeted").asBoolean());
        assertEquals(0, query.installations("source-1", "domain-1", 0, "", "wrong-policy", false).orElseThrow().body().get("total"));
        assertEquals(0, query.installations("source-1", "domain-1", 0, "Synthetic", "", true).orElseThrow().body().get("total"));
        var conflicting = new CpObjectInventory.Item(gateway.id(), gateway.uid(), gateway.name(), gateway.type(), List.of(), List.of(), null,
            List.of(new CpObjectInventory.Installation("Synthetic package", true), new CpObjectInventory.Installation("Synthetic package", false)));
        inventories.set(0, inventory("gateways-and-servers", "RESOLVED", conflicting));
        var ambiguous = mapper.valueToTree(query.installations("source-1", "domain-1", 0, "", "", false).orElseThrow().body());
        assertTrue(ambiguous.path("installations").get(0).path("installed").isNull());
        inventories.clear();
        var missing = mapper.valueToTree(query.installations("source-1", "domain-1", 0, "", "", false).orElseThrow().body());
        assertEquals(1, missing.path("total").asInt()); assertTrue(missing.path("installations").get(0).path("installed").isNull());
        assertTrue(missing.path("installations").get(0).path("allTargets").asBoolean());
    }

    @Test void domainObjectsInstallationsAndUsageSupportAllowListedSortNullsLastAndTiebreak() {
        var hostB = item("uid-b", "Bravo", "host", List.of(), "ipv4-address: 192.0.2.20");
        var hostA = item("uid-a", "Bravo", "host", List.of(), "ipv4-address: 192.0.2.10");
        var hostNoVal = item("uid-c", "Alpha", "host", List.of());
        inventories.add(inventory("hosts", "RESOLVED", hostB, hostA, hostNoVal));
        var gwInstalled = new CpObjectInventory.Item("gw-1", "gateway-uid", "Gateway Z", "simple-gateway", List.of(), List.of(), null,
            List.of(new CpObjectInventory.Installation("Synthetic package", true)));
        var gwUnknown = new CpObjectInventory.Item("gw-2", "other-uid", "Gateway A", "simple-gateway", List.of(), List.of(), null,
            List.of(new CpObjectInventory.Installation("Synthetic package", null)));
        inventories.add(inventory("gateways-and-servers", "RESOLVED", gwInstalled, gwUnknown));
        var meta = new Metadata("policy-1", "source-1", "Synthetic manager", "CP", "domain-1", "Synthetic domain", "Synthetic package",
            "2026-10-05T00:00:00Z", "artifact-1", List.of(new Target("all-reference", "ALL", "", "UNKNOWN")));
        var empty = new Cell(List.of(), false);
        var usedCell = new Cell(List.of(ref("source-1", "domain-1", "object", "uid-a")), false);
        var r1 = new Rule("r-2", "u-2", 10, "Zeta", true, usedCell, empty, empty, empty, "Accept", "Log", "", Map.of());
        var r2 = new Rule("r-1", "u-1", 2, "Alpha", true, usedCell, empty, empty, empty, "Drop", "Log", "", Map.of());
        snapshots.add(new PolicySnapshot(meta, List.of(new Section("s-1", "Layer", "CP access layer", null, List.of(r1, r2))), Map.of()));

        var q = query();
        // Domain objects sorted by name asc: Alpha first, then equal "Bravo" rows tiebreak stably by primary key id.
        var expectedTiebreak = hostA.id().compareTo(hostB.id()) < 0
            ? List.of("uid-c", "uid-a", "uid-b")
            : List.of("uid-c", "uid-b", "uid-a");
        var byName = mapper.valueToTree(q.domainObjects("source-1", "domain-1", 0, "", "", "", false, "name", "asc").orElseThrow().body()).path("objects");
        assertEquals(expectedTiebreak,
            List.of(byName.get(0).path("uid").asText(), byName.get(1).path("uid").asText(), byName.get(2).path("uid").asText()));
        // Domain objects sorted by value asc and desc: empty values (uid-c) stay last in both directions.
        var valAsc = mapper.valueToTree(q.domainObjects("source-1", "domain-1", 0, "", "", "", false, "value", "asc").orElseThrow().body()).path("objects");
        var valDesc = mapper.valueToTree(q.domainObjects("source-1", "domain-1", 0, "", "", "", false, "value", "desc").orElseThrow().body()).path("objects");
        assertEquals("uid-c", valAsc.get(2).path("uid").asText());
        assertEquals("uid-c", valDesc.get(2).path("uid").asText());

        // Installations sorted by installed asc and desc: null installed status stays last in both directions.
        var instAsc = mapper.valueToTree(q.installations("source-1", "domain-1", 0, "", "", false, "installed", "asc").orElseThrow().body()).path("installations");
        var instDesc = mapper.valueToTree(q.installations("source-1", "domain-1", 0, "", "", false, "installed", "desc").orElseThrow().body()).path("installations");
        assertTrue(instAsc.get(1).path("installed").isNull());
        assertTrue(instDesc.get(1).path("installed").isNull());

        // Object usage rules sorted by number asc vs desc.
        var usageAsc = mapper.valueToTree(q.objectUsage("source-1", "domain-1", "uid-a", 0, "number", "asc").orElseThrow().body()).path("rules");
        var usageDesc = mapper.valueToTree(q.objectUsage("source-1", "domain-1", "uid-a", 0, "number", "desc").orElseThrow().body()).path("rules");
        assertEquals(2, usageAsc.get(0).path("number").asInt());
        assertEquals(10, usageDesc.get(0).path("number").asInt());

        assertThrows(IllegalArgumentException.class, () -> q.domainObjects("source-1", "domain-1", 0, "", "", "", false, "bogus", "asc"));
        assertThrows(IllegalArgumentException.class, () -> q.installations("source-1", "domain-1", 0, "", "", false, "gateway", "bogus"));
        assertThrows(IllegalArgumentException.class, () -> q.objectUsage("source-1", "domain-1", "uid-a", 0, "bogus", "asc"));
    }

    private static CpObjectInventory.Item timeItem(String uid, PolicySchedule schedule) {
        return new CpObjectInventory.Item(ref("source-1", "domain-1", "object", uid), uid, "TIME-SYNTH-" + uid, "time", List.of(), List.of(), schedule, List.of());
    }
    private static PolicySchedule oneTime(String start, String end, String zone, boolean known) {
        return new PolicySchedule("one-time", start, end, List.of(), zone, known);
    }
    private void scheduleFixtures() {
        var every = new PolicySchedule.Window(List.of(), List.of(), "09:00", "17:00");
        var night = new PolicySchedule.Window(List.of(), List.of(), "01:00", "02:00");
        inventories.add(inventory("times", "RESOLVED",
            timeItem("known-expired", oneTime("2026-11-01T00:00", "2026-11-28T12:00", "Europe/Berlin", true)),
            timeItem("unknown-zone-25h", oneTime("2026-11-01T00:00", "2026-11-30T11:00", "UTC", false)),
            timeItem("unknown-zone-27h", oneTime("2026-11-01T00:00", "2026-11-30T09:00", "UTC", false)),
            timeItem("future", oneTime("2026-12-10T00:00", "2026-12-20T00:00", "UTC", true)),
            timeItem("soon", oneTime("2026-11-01T00:00", "2026-12-11T12:00", "UTC", true)),
            timeItem("open", oneTime("2026-11-01T00:00", "2027-02-01T12:00", "UTC", true)),
            timeItem("no-end", oneTime(null, null, "UTC", true)),
            timeItem("bad-kind", PolicySchedule.unknown()),
            timeItem("recurring-in", new PolicySchedule("recurring", null, null, List.of(every), "UTC", true)),
            timeItem("recurring-out", new PolicySchedule("recurring", null, null, List.of(night), "UTC", true)),
            item("host-1", "Synthetic host 1", "host", List.of(), "ipv4-address: 192.0.2.8")));
    }
    @SuppressWarnings("unchecked")
    private Map<String, String> statesByUid(String filter, boolean masked) {
        var body = query().domainObjects("source-1", "domain-1", 0, "", "", "", masked, "", "", filter).orElseThrow().body();
        var out = new TreeMap<String, String>();
        for (var row : (List<Map<String, Object>>) body.get("objects")) {
            var state = (Map<String, Object>) row.get("scheduleState");
            out.put(String.valueOf(row.get("uid")), state == null ? "none" : state.get("status") + (Boolean.TRUE.equals(state.get("expiring")) ? "+expiring" : ""));
        }
        return out;
    }
    @Test void scheduleObjectsCarryTheirEvaluatedStateAtTheInjectedClockAndOtherObjectsCarryNone() {
        scheduleFixtures();
        var states = statesByUid("", false);
        assertEquals("expired", states.get("known-expired"));
        assertEquals("unknown", states.get("unknown-zone-25h"), "inside the 26 h margin an unknown zone is never expired");
        assertEquals("expired", states.get("unknown-zone-27h"));
        assertEquals("upcoming", states.get("future"));
        assertEquals("active+expiring", states.get("soon"));
        assertEquals("active", states.get("open"));
        assertEquals("always", states.get("no-end"));
        assertEquals("unknown", states.get("bad-kind"));
        assertEquals("active", states.get("recurring-in"));
        assertEquals("upcoming", states.get("recurring-out"));
        assertEquals("none", states.get("host-1"));
        var rows = (List<?>) query().domainObjects("source-1", "domain-1", 0, "", "", "", false).orElseThrow().body().get("objects");
        var soon = (Map<?, ?>) ((Map<?, ?>) rows.stream().filter(r -> "soon".equals(((Map<?, ?>) r).get("uid"))).findFirst().orElseThrow()).get("scheduleState");
        assertEquals("2026-12-01T12:00:00Z", soon.get("asOf"));
        assertEquals(10L, soon.get("daysLeft"));
        assertEquals(true, soon.get("timezoneKnown"));
    }
    @Test void scheduleStateFilterNarrowsBeforePagingAndTheTotalFollows() {
        scheduleFixtures();
        assertEquals(Set.of("known-expired", "unknown-zone-27h"), statesByUid("expired", false).keySet());
        assertEquals(Set.of("unknown-zone-25h", "bad-kind"), statesByUid("unknown", false).keySet());
        assertEquals(Set.of("future", "recurring-out"), statesByUid("upcoming", false).keySet());
        assertEquals(Set.of("soon"), statesByUid("expiring", false).keySet());
        assertEquals(Set.of("soon", "open", "recurring-in"), statesByUid("active", false).keySet());
        var body = query().domainObjects("source-1", "domain-1", 0, "", "", "", false, "", "", "expired").orElseThrow().body();
        assertEquals(2, body.get("total"));
        assertEquals(11, query().domainObjects("source-1", "domain-1", 0, "", "", "", false, "", "", "").orElseThrow().body().get("total"));
        assertThrows(IllegalArgumentException.class, () -> query().domainObjects("source-1", "domain-1", 0, "", "", "", false, "", "", "always"));
    }
    @SuppressWarnings("unchecked")
    @Test void theExpiringFlagFollowsTheHorizonTheServiceWasGivenAndTheAnswerNamesIt() {
        scheduleFixtures();
        var def = query().domainObjects("source-1", "domain-1", 0, "", "", "", false).orElseThrow().body();
        assertEquals(14L, def.get("expiringHorizonDays"));
        var narrow = query(); narrow.setExpiringHorizon(() -> java.time.Duration.ofDays(5));
        var body = narrow.domainObjects("source-1", "domain-1", 0, "", "", "", false, "", "", "expiring").orElseThrow().body();
        assertEquals(5L, body.get("expiringHorizonDays"));
        assertEquals(0, body.get("total"), "the 10-day schedule is outside a 5-day horizon");
        var wide = query(); wide.setExpiringHorizon(() -> java.time.Duration.ofDays(60));
        var wideBody = wide.domainObjects("source-1", "domain-1", 0, "", "", "", false, "", "", "expiring").orElseThrow().body();
        assertEquals(60L, wideBody.get("expiringHorizonDays"));
        assertEquals(2, wideBody.get("total"), "soon (10 days) and future (19 days) end within 60 days; open (62 days) does not");
        var broken = query(); broken.setExpiringHorizon(() -> { throw new IllegalStateException("settings unreadable"); });
        assertEquals(14L, broken.domainObjects("source-1", "domain-1", 0, "", "", "", false).orElseThrow().body().get("expiringHorizonDays"));
        // "expired" and the unknown-zone margin do not move with the horizon.
        for (var q : List.of(narrow, wide)) {
            var states = new TreeMap<String, String>();
            for (var row : (List<Map<String, Object>>) q.domainObjects("source-1", "domain-1", 0, "", "", "", false).orElseThrow().body().get("objects")) {
                var state = (Map<String, Object>) row.get("scheduleState");
                if (state != null) states.put(String.valueOf(row.get("uid")), String.valueOf(state.get("status")));
            }
            assertEquals("expired", states.get("known-expired")); assertEquals("unknown", states.get("unknown-zone-25h")); assertEquals("expired", states.get("unknown-zone-27h"));
        }
    }
    @Test void maskedAnswerKeepsTheClosedStateWords() {
        scheduleFixtures();
        var rows = query().domainObjects("source-1", "domain-1", 0, "", "", "", true).orElseThrow().body();
        var masked = PolicyPrivacy.mask(rows, "", names, ips);
        var json = mapper.valueToTree(masked);
        var states = new TreeMap<String, String>();
        for (var row : json.path("objects")) if (row.has("scheduleState")) states.put(row.path("scheduleState").path("status").asText() + row.path("scheduleState").path("expiring").asText(), "x");
        assertEquals(Set.of("expiredfalse", "unknownfalse", "upcomingfalse", "activetrue", "activefalse", "alwaysfalse"), states.keySet());
        for (var row : json.path("objects")) if (row.has("scheduleState"))
            assertEquals("2026-12-01T12:00:00Z", row.path("scheduleState").path("asOf").asText());
    }
    /** Recurring objects of three vendors' shapes beside the fixtures above: a daily Check Point window, a weekly FortiGate window with no stored zone, a Panorama daily window. */
    private void recurringFixtures() {
        scheduleFixtures();
        var weekly = new PolicySchedule.Window(List.of(1, 2), List.of(), "01:00", "02:00");
        var daily = new PolicySchedule.Window(List.of(), List.of(), "08:00", "09:00");
        inventories.add(inventory("times-more", "RESOLVED",
            timeItem("recurring-weekly-nozone", new PolicySchedule("recurring", null, null, List.of(weekly), "UTC", false)),
            timeItem("recurring-pan-daily", new PolicySchedule("recurring", null, null, List.of(daily), "UTC", false)),
            timeItem("one-time-asa", oneTime("2026-12-02T00:00", "2026-12-05T00:00", "UTC", true))));
    }
    private static final Set<String> RECURRING = Set.of("recurring-in", "recurring-out", "recurring-weekly-nozone", "recurring-pan-daily");
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> rows(String q, String type, String sort, String order, String filter, boolean masked) {
        return (List<Map<String, Object>>) query().domainObjects("source-1", "domain-1", 0, q, type, "", masked, sort, order, filter).orElseThrow().body().get("objects");
    }
    @SuppressWarnings("unchecked")
    @Test void recurringFlagIsTrueFalseOrNullPerObjectAndNeverFalseForAnUnreadableSchedule() {
        recurringFixtures();
        var all = new TreeMap<String, Object>();
        for (var row : rows("", "", "", "", "", false)) {
            var state = (Map<String, Object>) row.get("scheduleState");
            all.put(String.valueOf(row.get("uid")), state == null ? "none" : state.get("recurring"));
        }
        for (var uid : RECURRING) assertEquals(Boolean.TRUE, all.get(uid), uid);
        for (var uid : List.of("known-expired", "unknown-zone-25h", "unknown-zone-27h", "future", "soon", "open", "no-end", "one-time-asa"))
            assertEquals(Boolean.FALSE, all.get(uid), uid);
        assertNull(all.get("bad-kind"), "an unreadable schedule is never recurring and never one-time");
        assertTrue(all.containsKey("bad-kind"));
        assertEquals("none", all.get("host-1"));
    }
    @Test void recurringFilterReturnsExactlyTheRecurringObjectsWhateverTheirStatusWord() {
        recurringFixtures();
        var found = rows("", "", "", "", "recurring", false);
        assertEquals(RECURRING, new TreeSet<>(found.stream().map(r -> String.valueOf(r.get("uid"))).toList()));
        var statuses = new TreeSet<String>();
        for (var row : found) statuses.add(String.valueOf(((Map<?, ?>) row.get("scheduleState")).get("status")));
        assertEquals(Set.of("active", "upcoming", "unknown"), statuses, "active, outside its window and zone-only unknown are all listed");
        assertEquals(RECURRING.size(), query().domainObjects("source-1", "domain-1", 0, "", "", "", false, "", "", "recurring").orElseThrow().body().get("total"));
        // The other words are unchanged and never list a recurring object that is not in that state.
        assertFalse(statesByUid("expired", false).keySet().stream().anyMatch(RECURRING::contains));
        assertTrue(statesByUid("unknown", false).keySet().contains("recurring-weekly-nozone"));
        assertFalse(statesByUid("recurring", false).containsKey("bad-kind"));
    }
    @Test void recurringFilterComposesWithTypeSearchAndSort() {
        recurringFixtures();
        assertEquals(RECURRING.size(), rows("", "time", "", "", "recurring", false).size());
        assertEquals(List.of(), rows("", "host", "", "", "recurring", false), "no host is a recurring time object");
        var searched = rows("synth-recurring-w", "time", "", "", "recurring", false);
        assertEquals(List.of("recurring-weekly-nozone"), searched.stream().map(r -> String.valueOf(r.get("uid"))).toList());
        assertEquals(List.of(), rows("synth-known-expired", "", "", "", "recurring", false), "the search narrows, it does not widen the filter");
        var asc = rows("", "time", "name", "asc", "recurring", false).stream().map(r -> String.valueOf(r.get("name"))).toList();
        var desc = rows("", "time", "name", "desc", "recurring", false).stream().map(r -> String.valueOf(r.get("name"))).toList();
        assertEquals(RECURRING.size(), asc.size());
        assertEquals(asc.stream().sorted().toList(), asc);
        assertEquals(asc.reversed(), desc);
    }
    @Test void anUnknownScheduleStateWordIsStillRefusedAndTheOldServerWordsStillWork() {
        recurringFixtures();
        for (var word : List.of("Recurring", "one-time", "always", "RECURRING ", "recurring,expired"))
            assertThrows(IllegalArgumentException.class, () -> query().domainObjects("source-1", "domain-1", 0, "", "", "", false, "", "", word), word);
        assertEquals(Set.of("known-expired", "unknown-zone-27h"), statesByUid("expired", false).keySet());
    }
    @SuppressWarnings("unchecked")
    @Test void theClockDecidesTheStatusWordButNotTheRecurringFlag() {
        recurringFixtures();
        var later = java.time.Clock.fixed(java.time.Instant.parse("2026-12-01T22:00:00Z"), java.time.ZoneOffset.UTC);
        var service = query(false, later);
        var body = service.domainObjects("source-1", "domain-1", 0, "", "time", "", false, "", "", "recurring").orElseThrow().body();
        var byUid = new TreeMap<String, Map<?, ?>>();
        for (var row : (List<Map<String, Object>>) body.get("objects")) byUid.put(String.valueOf(row.get("uid")), (Map<?, ?>) row.get("scheduleState"));
        assertEquals(RECURRING, byUid.keySet());
        assertEquals("upcoming", byUid.get("recurring-in").get("status"), "22:00 is outside the 09:00-17:00 window");
        assertEquals("2026-12-01T22:00:00Z", byUid.get("recurring-in").get("asOf"));
    }
    @Test void maskedAnswerKeepsRecurringAsABooleanOrNullAndNothingAboutTheWindows() {
        recurringFixtures();
        var body = query().domainObjects("source-1", "domain-1", 0, "", "", "", true, "", "", "recurring").orElseThrow().body();
        var json = mapper.valueToTree(PolicyPrivacy.mask(body, "", names, ips));
        assertEquals(RECURRING.size(), json.path("objects").size());
        for (var row : json.path("objects")) {
            var state = row.path("scheduleState");
            assertTrue(state.path("recurring").isBoolean() && state.path("recurring").asBoolean());
            var keys = new ArrayList<String>(); state.fieldNames().forEachRemaining(keys::add);
            assertEquals(List.of("status", "statusBasis", "expiring", "daysLeft", "recurring", "timezoneKnown", "asOf", "expiringHorizonDays"), keys);
        }
        var unfiltered = mapper.valueToTree(PolicyPrivacy.mask(query().domainObjects("source-1", "domain-1", 0, "", "", "", true).orElseThrow().body(), "", names, ips));
        for (var row : unfiltered.path("objects")) if (row.has("scheduleState")) {
            var flag = row.path("scheduleState").path("recurring");
            assertTrue(flag.isBoolean() || flag.isNull(), "only a boolean or null passes");
        }
    }

    // ---- Where used of a time object (backlog policy_collection_gaps__where_used_schedule_state) ----
    @SuppressWarnings("unchecked")
    private Map<String, Object> usageObject(PolicyQueryService service, String uid) {
        return (Map<String, Object>) service.objectUsage("source-1", "domain-1", uid, 0).orElseThrow().body().get("object");
    }
    @SuppressWarnings("unchecked")
    private Map<String, Object> usageState(PolicyQueryService service, String uid) { return (Map<String, Object>) usageObject(service, uid).get("scheduleState"); }
    @SuppressWarnings("unchecked")
    @Test void whereUsedOfAnExpiredOneTimeObjectCarriesTheStateAtTheInjectedClockAndTheEvaluationTime() {
        recurringFixtures();
        var state = usageState(query(), "known-expired");
        assertEquals("expired", state.get("status"));
        assertEquals(false, state.get("recurring"));
        assertEquals(true, state.get("timezoneKnown"));
        assertEquals("2026-12-01T12:00:00Z", state.get("asOf"));
        // the same evaluation the Objects list prints for the same object
        var listed = ((List<Map<String, Object>>) query().domainObjects("source-1", "domain-1", 0, "", "", "", false).orElseThrow().body().get("objects")).stream()
            .filter(r -> "known-expired".equals(r.get("uid"))).findFirst().orElseThrow();
        assertEquals(listed.get("scheduleState"), state);
    }
    @Test void whereUsedOfARecurringObjectIsRecurringAndOfAZoneUnknownOneCarriesTheZoneBasis() {
        recurringFixtures();
        var service = query();
        assertEquals(true, usageState(service, "recurring-in").get("recurring"));
        assertEquals("active", usageState(service, "recurring-in").get("status"));
        var zone = usageState(service, "recurring-pan-daily");
        assertEquals("unknown", zone.get("status"));
        assertEquals("ZONE_UNKNOWN", zone.get("statusBasis"));
        assertEquals(false, zone.get("timezoneKnown"));
        assertEquals(true, zone.get("recurring"));
        // inside the 26 h margin an unknown zone is never expired
        assertEquals("unknown", usageState(service, "unknown-zone-25h").get("status"));
        assertEquals("expired", usageState(service, "unknown-zone-27h").get("status"));
    }
    @Test void whereUsedOfAnObjectWithoutAScheduleCarriesNoStateKeyAndKeepsTheResponseShape() {
        recurringFixtures();
        var body = query().objectUsage("source-1", "domain-1", "host-1", 0).orElseThrow().body();
        assertFalse(usageObject(query(), "host-1").containsKey("scheduleState"));
        assertEquals(Set.of("object", "rules", "groups", "ruleCount", "groupCount", "page", "pageSize", "usageComplete", "managementInUse", "usageReasons"), body.keySet());
        // an unreadable schedule is still a schedule: it reads unknown, never absent-as-fine
        assertEquals("unknown", usageState(query(), "bad-kind").get("status"));
    }
    @Test void whereUsedEvaluatesAtEachRequestClockAndNeverChangesTheCachedObject() {
        recurringFixtures();
        var morning = query(false, java.time.Clock.fixed(java.time.Instant.parse("2026-12-01T12:00:00Z"), java.time.ZoneOffset.UTC));
        var evening = query(false, java.time.Clock.fixed(java.time.Instant.parse("2026-12-01T22:00:00Z"), java.time.ZoneOffset.UTC));
        var first = usageState(morning, "recurring-in");
        var second = usageState(evening, "recurring-in");
        assertEquals("active", first.get("status")); assertEquals("2026-12-01T12:00:00Z", first.get("asOf"));
        assertEquals("upcoming", second.get("status")); assertEquals("2026-12-01T22:00:00Z", second.get("asOf"));
        // the cached index object holds no state: the usage answer was a copy
        var cached = morning.domainIndex("source-1", "domain-1").objects.stream().filter(o -> "recurring-in".equals(o.get("uid"))).findFirst().orElseThrow();
        assertFalse(cached.containsKey("scheduleState"));
        assertNotSame(cached, usageObject(morning, "recurring-in"));
        assertEquals("active", usageState(morning, "recurring-in").get("status"));
    }
    @Test void whereUsedMaskedKeepsTheClosedStateShapeAndNoScheduleDetailTheMaskedListWithholds() {
        recurringFixtures();
        var service = query();
        for (var uid : List.of("known-expired", "recurring-pan-daily", "unknown-zone-27h")) {
            var body = service.objectUsage("source-1", "domain-1", uid, 0).orElseThrow().body();
            var json = mapper.valueToTree(PolicyPrivacy.mask(body, "", names, ips));
            var state = json.path("object").path("scheduleState");
            var keys = new ArrayList<String>(); state.fieldNames().forEachRemaining(keys::add);
            assertEquals(List.of("status", "statusBasis", "expiring", "daysLeft", "recurring", "timezoneKnown", "asOf", "expiringHorizonDays"), keys, uid);
            assertEquals("2026-12-01T12:00:00Z", state.path("asOf").asText(), uid);
            // the object's own schedule (windows, end, zone name) is withheld as in the masked Objects list
            assertEquals("Withheld in AIView", json.path("object").path("schedule").asText(), uid);
        }
        var masked = mapper.valueToTree(PolicyPrivacy.mask(service.objectUsage("source-1", "domain-1", "recurring-pan-daily", 0).orElseThrow().body(), "", names, ips));
        assertEquals("ZONE_UNKNOWN", masked.path("object").path("scheduleState").path("statusBasis").asText());
        assertTrue(masked.path("object").path("scheduleState").path("recurring").asBoolean());
    }

    // ---- Objects CSV (backlog policy_collection_gaps__policy_objects_csv) ----
    private static List<String> csvFields(String line) {
        var out = new ArrayList<String>(); var cell = new StringBuilder(); boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quoted && c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') { cell.append('"'); i++; }
            else if (c == '"') quoted = !quoted;
            else if (c == ',' && !quoted) { out.add(cell.toString()); cell.setLength(0); }
            else cell.append(c);
        }
        out.add(cell.toString());
        return out;
    }
    private static String csvText(PolicyQueryService.ObjectsCsv csv) { return new String(csv.body(), java.nio.charset.StandardCharsets.UTF_8); }
    private static List<List<String>> csvRows(String text) {
        assertTrue(text.endsWith("\r\n"), "every line ends with CRLF");
        return Arrays.stream(text.split("\r\n")).map(PolicyDomainQueryTest::csvFields).toList();
    }
    private PolicyQueryService.ObjectsCsv csvOf(String q, String type, String hygiene, boolean masked, String sort, String order, String state) {
        return query().domainObjectsCsv("source-1", "domain-1", q, type, hygiene, masked, sort, order, state).orElseThrow();
    }
    private static Map<String, List<String>> byName(List<List<String>> rows) {
        var out = new LinkedHashMap<String, List<String>>();
        for (var row : rows.subList(1, rows.size())) out.put(row.get(1), row);
        return out;
    }
    /** Pinned clock 2026-12-01T12:00Z: an ended, an ending-in-3-days, a far-future and an unreadable time object, a group, an unused and an in-use host, a duplicate pair. */
    private void objectsCsvFixtures() {
        inventories.add(inventory("times", "RESOLVED",
            timeItem("t-ended", oneTime("2026-11-01T00:00", "2026-11-28T12:00", "Europe/Berlin", true)),
            timeItem("t-soon", oneTime("2026-11-01T00:00", "2026-12-04T12:00", "UTC", true)),
            timeItem("t-far", oneTime("2026-12-10T00:00", "2027-02-20T00:00", "UTC", true)),
            timeItem("t-bad", PolicySchedule.unknown())));
        inventories.add(inventory("hosts", "RESOLVED",
            item("h-unused", "HOST-SYNTH-UNUSED", "host", List.of(), "ipv4-address: 192.0.2.10"),
            item("h-used", "HOST-SYNTH-USED", "host", List.of(), "ipv4-address: 192.0.2.11"),
            item("h-dup-a", "HOST-SYNTH-DUP-A", "host", List.of(), "ipv4-address: 198.51.100.7"),
            item("h-dup-b", "HOST-SYNTH-DUP-B", "host", List.of(), "ipv4-address: 198.51.100.7")));
        inventories.add(inventory("groups", "RESOLVED", item("group-uid", "GROUP-SYNTH-7", "group", List.of("h-used", "h-dup-a"))));
        inventories.add(inventory("unused-objects", "RESOLVED", item("h-unused", "HOST-SYNTH-UNUSED", "host", List.of(), "ipv4-address: 192.0.2.10")));
        snapshots.add(snapshot(List.of()));
    }
    @Test void objectsCsvHasTheHeaderCrlfAndEveryColumnForEveryKindOfObject() {
        objectsCsvFixtures();
        var csv = csvOf("", "", "", false, "", "", "");
        assertFalse(csv.capped());
        var rows = csvRows(csvText(csv));
        assertEquals(PolicyObjectsCsv.HEADER.trim(), String.join(",", rows.get(0)));
        assertEquals(20, rows.get(0).size());
        for (var row : rows) assertEquals(20, row.size());
        assertEquals(List.of("Schedule recurring", "Schedule status basis"), rows.get(0).subList(18, 20), "the two recurring cells are the last columns");
        var by = byName(rows);
        assertEquals(9, by.size());
        // Container, name, type, status, unused, rules, groups, usage is, empty, single, duplicate, members, schedule, state, expiring, days, tz known, as of, recurring, basis
        assertEquals(List.of("Synthetic domain", "HOST-SYNTH-UNUSED", "host", "RESOLVED", "YES", "0", "0", "COMPLETE", "NO", "NO", "", "", "none", "", "", "", "", "", "", ""),
            by.get("HOST-SYNTH-UNUSED"), "unused by the management's report and no stored reference: the zero is complete");
        var used = by.get("HOST-SYNTH-USED");
        assertEquals("NO", used.get(4)); assertEquals("1+", used.get(5)); assertEquals("1+", used.get(6)); assertEquals("LOWER BOUND", used.get(7));
        var group = by.get("GROUP-SYNTH-7");
        assertEquals("group", group.get(2)); assertEquals("2", group.get(11)); assertEquals("NO", group.get(8)); assertEquals("none", group.get(12));
        assertEquals("1+", group.get(5), "one stored rule reference, not proven complete"); assertEquals("0+", group.get(6));
        assertEquals(by.get("HOST-SYNTH-DUP-A").get(10), by.get("HOST-SYNTH-DUP-B").get(10));
        assertFalse(by.get("HOST-SYNTH-DUP-A").get(10).isEmpty(), "the duplicate set id as given");
        assertEquals("", used.get(10));
        var ended = by.get("TIME-SYNTH-t-ended");
        assertEquals(List.of("defined", "expired", "NO", "", "YES", "2026-12-01T12:00:00Z", "NO", ""), ended.subList(12, 20));
        var soon = by.get("TIME-SYNTH-t-soon");
        assertEquals(List.of("defined", "active", "YES", "3", "YES", "2026-12-01T12:00:00Z", "NO", ""), soon.subList(12, 20));
        assertEquals(List.of("defined", "upcoming", "NO", "", "YES", "2026-12-01T12:00:00Z", "NO", ""), by.get("TIME-SYNTH-t-far").subList(12, 20));
        var bad = by.get("TIME-SYNTH-t-bad");
        assertEquals("unknown", bad.get(13)); assertEquals("NO", bad.get(14)); assertEquals("", bad.get(15)); assertEquals("NO", bad.get(16)); assertEquals("UNKNOWN", bad.get(18)); assertEquals("", bad.get(19));
        for (var row : List.of(used, group)) {
            assertEquals("none", row.get(12));
            assertEquals(List.of("", "", "", "", "", "", ""), row.subList(13, 20), "no schedule: no schedule-state cells, never expired or unknown, never recurring NO");
        }
    }
    @Test void objectsCsvRecurringFilterListsTheRecurringTimeObjectsAtTheInjectedClock() {
        recurringFixtures();
        var rows = csvRows(csvText(csvOf("", "time", "", false, "", "", "recurring")));
        var names = new TreeSet<String>();
        for (var row : rows.subList(1, rows.size())) {
            names.add(row.get(1));
            assertEquals("defined", row.get(12));
            assertEquals("2026-12-01T12:00:00Z", row.get(17), "every schedule is evaluated at the one injected instant");
        }
        assertEquals(RECURRING.stream().map(uid -> "TIME-SYNTH-" + uid).collect(java.util.stream.Collectors.toCollection(TreeSet::new)), names);
    }
    @Test void objectsCsvPrintsTheRecurringFactAndTheZoneBasisOfEveryTimeObject() {
        recurringFixtures();
        var header = csvRows(csvText(csvOf("", "time", "", false, "", "", ""))).get(0);
        var by = byName(csvRows(csvText(csvOf("", "time", "", false, "", "", ""))));
        int recurring = header.indexOf("Schedule recurring"), basis = header.indexOf("Schedule status basis"), state = header.indexOf("Schedule state");
        assertEquals(header.size() - 2, recurring); assertEquals(header.size() - 1, basis);
        for (var uid : RECURRING) assertEquals("YES", by.get("TIME-SYNTH-" + uid).get(recurring), uid);
        assertEquals("NO", by.get("TIME-SYNTH-one-time-asa").get(recurring));
        assertEquals("NO", by.get("TIME-SYNTH-known-expired").get(recurring));
        assertEquals("UNKNOWN", by.get("TIME-SYNTH-bad-kind").get(recurring), "an unreadable schedule is UNKNOWN, never NO");
        assertEquals("", by.get("TIME-SYNTH-bad-kind").get(basis));
        // Unknown only because the zone is not stored: the closed basis word, recurring or one-time.
        assertEquals("unknown", by.get("TIME-SYNTH-recurring-weekly-nozone").get(state));
        assertEquals("ZONE_UNKNOWN", by.get("TIME-SYNTH-recurring-weekly-nozone").get(basis));
        // Inside the 26 h expiry margin the server carries no basis word (the zone is not the only reason): the cell stays empty.
        assertEquals("unknown", by.get("TIME-SYNTH-unknown-zone-25h").get(state));
        assertEquals("", by.get("TIME-SYNTH-unknown-zone-25h").get(basis));
        assertEquals("", by.get("TIME-SYNTH-known-expired").get(basis));
        var masked = byName(csvRows(csvText(csvOf("", "time", "", true, "", "", ""))));
        assertEquals(by.size(), masked.size());
    }
    @Test void objectsCsvTimeObjectFilterGivesOnlyTheExpiredRowAndMatchesThePagedList() {
        objectsCsvFixtures();
        var expired = byName(csvRows(csvText(csvOf("", "time", "", false, "", "", "expired"))));
        assertEquals(List.of("TIME-SYNTH-t-ended"), List.copyOf(expired.keySet()));
        assertEquals(List.of("TIME-SYNTH-t-soon"), List.copyOf(byName(csvRows(csvText(csvOf("", "time", "", false, "", "", "expiring")))).keySet()));
        // The file lists the rows of the paged list for the same filters, in the same order.
        for (var filter : List.of(new String[] {"", "", "", "", ""}, new String[] {"", "host", "", "name", "desc"}, new String[] {"SYNTH", "", "duplicates", "", ""}, new String[] {"", "", "unused", "type", "asc"})) {
            @SuppressWarnings("unchecked")
            var paged = ((List<Map<String, Object>>) query().domainObjects("source-1", "domain-1", 0, filter[0], filter[1], filter[2], false, filter[3], filter[4], "").orElseThrow().body().get("objects"))
                .stream().map(o -> String.valueOf(o.get("name"))).toList();
            var file = csvRows(csvText(csvOf(filter[0], filter[1], filter[2], false, filter[3], filter[4], ""))).stream().skip(1).map(r -> r.get(1)).toList();
            assertEquals(paged, file, String.join("|", filter));
        }
        assertThrows(IllegalArgumentException.class, () -> query().domainObjectsCsv("source-1", "domain-1", "", "", "", false, "", "", "always"));
        assertThrows(IllegalArgumentException.class, () -> query().domainObjectsCsv("source-1", "domain-1", "", "", "", false, "bogus", "asc", ""));
    }
    @Test void objectsCsvUsageUnknownIsUnknownNeverNoAndEmptyContainerNameIsUnknown() {
        inventories.add(inventory("hosts", "RESOLVED", item("h-1", "HOST-SYNTH-1", "host", List.of(), "ipv4-address: 192.0.2.10")));
        var rows = csvRows(csvText(csvOf("", "", "", false, "", "", "")));
        var row = rows.get(1);
        assertEquals("UNKNOWN", row.get(0), "no stored policy names the container");
        assertEquals("UNKNOWN", row.get(4), "no management unused report: the usage is unknown, never NO");
        assertEquals("0+", row.get(5)); assertEquals("0+", row.get(6)); assertEquals("LOWER BOUND", row.get(7));
    }
    @Test void objectsCsvGuardsAFormulaLeadingNameWithTheListsOwnWriter() {
        inventories.add(inventory("hosts", "RESOLVED", item("h-1", "=SUM(1+1)", "host", List.of(), "ipv4-address: 192.0.2.10")));
        String text = csvText(csvOf("", "", "", false, "", "", ""));
        assertTrue(text.contains("\"'=SUM(1+1)\""));
        assertEquals("\"'=SUM(1+1)\"", PolicyQueryService.csvCell("=SUM(1+1)"));
    }
    @Test void objectsCsvEndsWithTheCapLineAndSaysCappedAboveTwentyThousandObjects() {
        var hosts = IntStream.range(0, 20_001).mapToObj(i -> item("uid-" + i, String.format("HOST-SYNTH-%05d", i), "host", List.of(), "ipv4-address: 192.0.2.8"))
            .toArray(CpObjectInventory.Item[]::new);
        inventories.add(inventory("hosts", "RESOLVED", hosts));
        var csv = csvOf("", "", "", false, "", "", "");
        assertTrue(csv.capped());
        var lines = csvText(csv).split("\r\n");
        assertEquals(1 + 20_000 + 1, lines.length);
        assertEquals("\"capped at 20000 objects; narrow the filters\"", lines[lines.length - 1]);
        assertEquals("HOST-SYNTH-00000", csvFields(lines[1]).get(1));
        assertFalse(csvText(csvOf("HOST-SYNTH-1999", "", "", false, "", "", "")).contains("capped at"));
    }
    @Test void objectsCsvMaskedCallerGetsPseudonymsAndClosedWordsOnly() {
        objectsCsvFixtures();
        String raw = csvText(csvOf("", "", "", false, "", "", ""));
        String masked = csvText(csvOf("", "", "", true, "", "", ""));
        assertTrue(raw.contains("GROUP-SYNTH-7") && raw.contains("Synthetic domain"));
        assertFalse(masked.contains("GROUP-SYNTH-7")); assertFalse(masked.contains("HOST-SYNTH")); assertFalse(masked.contains("TIME-SYNTH")); assertFalse(masked.contains("Synthetic domain"));
        var rows = csvRows(masked);
        assertEquals(PolicyObjectsCsv.HEADER.trim(), String.join(",", rows.get(0)));
        assertEquals(10, rows.size());
        assertEquals(Set.of("expired", "active", "upcoming", "unknown"), rows.stream().skip(1).map(r -> r.get(13)).filter(w -> !w.isEmpty()).collect(java.util.stream.Collectors.toSet()));
        assertEquals(rows.size(), csvRows(raw).size());
    }
}
