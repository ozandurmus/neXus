package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;
import java.util.function.Supplier;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Element;

/**
 * PANINV-9 (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.3, 3.8): every reader of a Palo Alto snapshot's objects returns the same
 * result whether the stored snapshot holds its full object map or only its rule closure plus the inventory generations it
 * is linked to. Each seeded configuration is stored twice under one policy id, first full, then pruned with links, and
 * the service answers are compared. Synthetic names and documentation addresses only.
 */
class PanInventoryReadersEqualTest {
    /** One source per test instance, so no stored row of another test or seed shares a scope reference or a policy id. */
    private final String SOURCE = "manager-" + java.util.UUID.randomUUID().toString().substring(0, 8);
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyQueryService query;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Map<String, List<String>> CATALOGUE = Map.of("ssl", List.of("default/port: tcp/443"), "web-browsing", List.of("default/port: tcp/80"));

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.create("pan_inventory_readers");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        // Pinned clock: the schedule state carries its evaluation instant, and two reads must compare equal.
        query = new PolicyQueryService(tx, JSON, new TopologyNamePseudonymizer(new byte[32]), null,
            new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]),
            java.time.Clock.fixed(java.time.Instant.parse("2026-12-01T10:00:00Z"), java.time.ZoneOffset.UTC));
    }
    @AfterAll static void close() { if (fixture != null) fixture.close(); }

    private String ref(String group) { return PolicySnapshot.ref(SOURCE, "device-group", group); }

    // --- a seeded Panorama configuration -----------------------------------------------------------------------------

    private static String members(List<String> names) {
        StringBuilder out = new StringBuilder();
        for (String name : names) out.append("<member>").append(name).append("</member>");
        return out.toString();
    }
    private static <T> T pick(Random random, List<T> values) { return values.get(random.nextInt(values.size())); }
    private static List<String> picks(Random random, List<String> pool, int max) {
        var out = new ArrayList<String>();
        for (int i = 0, n = 1 + random.nextInt(max); i < n; i++) out.add(pick(random, pool));
        return out;
    }
    private static String scopeObjects(Random random, String prefix, List<String> shared, List<String> own) {
        StringBuilder xml = new StringBuilder("<address>");
        for (int i = 0; i < 6; i++) {
            // Some names repeat a name of an ancestor scope with another value: a precedence collision.
            String name = random.nextInt(4) == 0 && !shared.isEmpty() ? pick(random, shared) : prefix + "-ADDR-" + i;
            own.add(name);
            xml.append("<entry name='").append(name).append("'><ip-netmask>").append(random.nextBoolean() ? "192.0.2." : "198.51.100.")
                .append(random.nextInt(250)).append("/32</ip-netmask></entry>");
        }
        xml.append("</address><address-group>");
        var pool = new ArrayList<>(own); pool.addAll(shared); pool.add("OBJ-NOWHERE"); pool.add("192.0.2.77"); pool.add("any");
        for (int i = 0; i < 3; i++) xml.append("<entry name='").append(prefix).append("-GRP-").append(i).append("'><static>")
            .append(members(picks(random, pool, 4))).append("</static></entry>");
        xml.append("</address-group><service><entry name='").append(prefix).append("-SVC'><protocol><tcp><port>").append(1024 + random.nextInt(9000))
            .append("</port></tcp></protocol></entry></service><application-group><entry name='").append(prefix).append("-APG'><members>")
            .append(members(List.of("ssl", "web-browsing", "APP-" + random.nextInt(3)))).append("</members></entry></application-group>");
        return xml.toString();
    }
    private static String rules(Random random, String prefix, List<String> addresses, int count, String phase) {
        StringBuilder xml = new StringBuilder("<" + phase + "><security><rules>");
        var apps = List.of("ssl", "web-browsing", "any", "APP-0", prefix + "-APG");
        var services = List.of("any", "service-https", prefix + "-SVC", "SVC-NOWHERE");
        for (int i = 0; i < count; i++)
            xml.append("<entry name='").append(prefix).append("-RULE-").append(phase.charAt(0)).append(i).append("' uuid='uuid-").append(prefix).append(phase.charAt(0)).append(i)
                .append("'><from><member>ZONE-IN</member></from><to><member>ZONE-OUT</member></to><source>").append(members(picks(random, addresses, 3)))
                .append("</source><destination>").append(members(picks(random, addresses, 3))).append("</destination><service>")
                .append(members(picks(random, services, 2))).append("</service><application>").append(members(picks(random, apps, 2)))
                .append("</application><action>").append(random.nextBoolean() ? "allow" : "deny").append("</action></entry>");
        return xml.append("</rules></security></").append(phase).append(">").toString();
    }
    private static String config(long seed) {
        var random = new Random(seed);
        var sharedNames = new ArrayList<String>();
        String shared = "<shared>" + scopeObjects(random, "SH", List.of(), sharedNames)
            + "<external-list><entry name='EDL-SH'><type><ip><url>https://edl.example.invalid/list.txt</url></ip></type></entry></external-list>"
            + "<schedule><entry name='SCH-SH'><schedule-type><recurring><daily><member>08:00-17:00</member></daily></recurring></schedule-type></entry></schedule></shared>";
        sharedNames.add("EDL-SH");
        var rootNames = new ArrayList<String>(); var childNames = new ArrayList<String>();
        String root = "<entry name='DG-ALPHA'>" + scopeObjects(random, "RT", sharedNames, rootNames) + rules(random, "RT", join(sharedNames, rootNames), 8, "pre-rulebase") + "</entry>";
        String child = "<entry name='DG-ALPHA-CHILD'>" + scopeObjects(random, "CH", join(sharedNames, rootNames), childNames)
            + rules(random, "CH", join(sharedNames, rootNames, childNames), 10, "pre-rulebase")
            + "<post-rulebase><nat><rules><entry name='NAT-CH' uuid='uuid-nat'><from><member>ZONE-IN</member></from><to><member>ZONE-OUT</member></to>"
            + "<source>" + members(picks(random, join(sharedNames, rootNames, childNames), 2)) + "</source><destination><member>any</member></destination><service>any</service>"
            + "<source-translation><dynamic-ip><translated-address>" + members(picks(random, join(sharedNames, rootNames, childNames), 2))
            + "</translated-address></dynamic-ip></source-translation></entry></rules></nat></post-rulebase></entry>";
        String sibling = "<entry name='DG-BRAVO'><address><entry name='BR-ADDR-0'><ip-netmask>203.0.113.1/32</ip-netmask></entry></address></entry>";
        return "<config>" + shared + "<devices><entry name='localhost.localdomain'><device-group>" + root + child + sibling + "</device-group></entry></devices></config>";
    }
    @SafeVarargs private static List<String> join(List<String>... lists) { var all = new ArrayList<String>(); for (var l : lists) all.addAll(l); return all; }

    private static final Map<String, String> PARENTS = Map.of("DG-ALPHA", "", "DG-ALPHA-CHILD", "DG-ALPHA", "DG-BRAVO", "");
    private static Element group(Element root, String name) {
        return PolicyXml.selectRelative(root, "devices/entry/device-group/entry").stream().filter(e -> e.getAttribute("name").equals(name)).findFirst().orElseThrow();
    }
    private PolicySnapshot.Metadata meta(String group) {
        return new PolicySnapshot.Metadata(PolicySnapshot.ref(ref(group), "policy"), SOURCE, "Synthetic manager", "PAN", ref(group), group, group,
            "2026-11-30T10:00:00Z", "", List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "UNKNOWN")));
    }

    // --- the readers ------------------------------------------------------------------------------------------------

    private static String json(Object value) {
        try { return JSON.writeValueAsString(value); } catch (Exception e) { throw new IllegalStateException(e); }
    }
    private static String attempt(Supplier<Object> reader) {
        try { return json(reader.get()); } catch (RuntimeException refused) { return "REFUSED " + refused.getMessage(); }
    }
    /** Everything the viewer, the engines and the views derive from the stored policy, as comparable text. */
    private static SortedMap<String, String> answers(String policyId, String group) {
        var out = new TreeMap<String, String>();
        var snapshot = query.find(policyId).orElseThrow();
        out.put("sections", json(snapshot.sections()));
        out.put("objects", json(new TreeMap<>(snapshot.objects())));
        out.put("failures", json(snapshot.failures()));
        out.put("page", attempt(() -> query.page(snapshot, 0, "", false).body()));
        out.put("pageMasked", attempt(() -> query.page(snapshot, 0, "", true).body()));
        out.put("hygiene", attempt(() -> query.hygiene(snapshot, 0, "", "", 30).body()));
        out.put("insights", attempt(() -> withoutPanObjectsView(query.insights(snapshot, 0, "", "", 30).body())));
        out.put("proposal", attempt(() -> query.proposal(snapshot, 30).body()));
        snapshot.sections().stream().flatMap(s -> s.rules().stream()).limit(6).forEach(rule -> {
            out.put("rule " + rule.id(), attempt(() -> query.rule(snapshot, rule.id(), 30).map(PolicyResponse::body).orElse(null)));
            out.put("signature " + rule.id(), String.valueOf(PolicyEffectSignature.of("PAN", rule)));
        });
        new TreeMap<>(snapshot.objects()).keySet().forEach(id -> out.put("object " + id, attempt(() -> query.object(snapshot, id).body())));
        for (String q : List.of("192.0.2.1", "198.51.100.2", "203.0.113.1"))
            out.put("lookup " + q, attempt(() -> PolicyLookup.evaluate(snapshot, new PolicyLookup.Query(q, "192.0.2.50", "tcp/443", "ZONE-IN", "ZONE-OUT", null, null), 250_000, ExpirySkip.NONE).body()));
        String source = snapshot.metadata().sourceId(), domain = snapshot.metadata().containerId();
        for (String hygiene : List.of("", "duplicates", "empty", "single", "unused")) for (boolean masked : List.of(false, true)) {
            out.put("domainObjects " + hygiene + masked, attempt(() -> query.domainObjects(source, domain, 0, "", "", hygiene, masked).map(PolicyResponse::body).map(PanInventoryReadersEqualTest::withoutInventoryView).orElse(null)));
        }
        out.put("duplicates", unordered(attempt(() -> query.objectDuplicates(source, domain, 0, "", false).map(PolicyResponse::body).orElse(null))));
        var index = query.domainIndex(source, domain);
        for (var row : index.objects) out.put("usage " + row.get("uid"), unordered(attempt(() -> query.objectUsage(source, domain, String.valueOf(row.get("uid")), 0).map(PolicyResponse::body).orElse(null))));
        out.put("search", attempt(() -> query.searchAddresses("192.0.2.1", 50, 0, false)));
        out.put("searchMasked", attempt(() -> query.searchAddresses("198.51.100.2", 50, 0, true)));
        // The raw lists follow the iteration order of an immutable hash map; every view sorts them, so compare them sorted.
        out.put("indexObjects", json(index.objects.stream().sorted(java.util.Comparator.comparing(o -> String.valueOf(o.get("id")))).toList()));
        out.put("indexDuplicates", unordered(json(index.duplicates.stream().sorted(java.util.Comparator.comparing(o -> String.valueOf(o.get("id")))).toList())));
        out.put("indexGaps", json(index.usageGaps));
        return out;
    }
    /**
     * Members of a duplicate set and the groups that name an object come out in the iteration order of the snapshot's immutable
     * hash map, which depends on how the map was built, not on its content; the sets are what must be equal.
     */
    private static String unordered(String text) {
        try { return sortArrays(JSON.readTree(text)).toString(); } catch (Exception e) { throw new IllegalStateException(e); }
    }
    private static com.fasterxml.jackson.databind.JsonNode sortArrays(com.fasterxml.jackson.databind.JsonNode node) {
        if (node.isArray()) {
            var items = new ArrayList<String>();
            node.forEach(item -> items.add(sortArrays(item).toString()));
            Collections.sort(items);
            var array = JSON.createArrayNode();
            items.forEach(item -> { try { array.add(JSON.readTree(item)); } catch (Exception e) { throw new IllegalStateException(e); } });
            return array;
        }
        if (node.isObject()) {
            var object = JSON.createObjectNode();
            new TreeMap<String, com.fasterxml.jackson.databind.JsonNode>() {{ node.fields().forEachRemaining(e -> put(e.getKey(), sortArrays(e.getValue()))); }}.forEach(object::set);
            return object;
        }
        return node;
    }
    /** The inventory block is new information about the lists, not part of what the readers return. */
    private static Object withoutInventoryView(Map<String, Object> body) {
        var copy = new LinkedHashMap<>(body); copy.remove("inventory"); return copy;
    }
    /**
     * Child B (G1698, PANINV-14..22) reads Palo Alto I11/I12 and {@code panObjects} from {@code pan_policy_object_inventory}
     * rather than {@code PolicySnapshot.objects()}; project those fields out so PANINV-9 still compares every
     * {@code PolicySnapshot.objects()}-backed insight ({@code I1..I10}, {@code I13}, counts, coverage, and metadata) strictly.
     */
    @SuppressWarnings("unchecked")
    private static Object withoutPanObjectsView(Map<String, Object> body) {
        var copy = new LinkedHashMap<>(body);
        copy.remove("panObjects");
        var rawNotEvaluable = (List<Map<String, Object>>) copy.get("notEvaluable");
        if (rawNotEvaluable != null) {
            copy.put("notEvaluable", rawNotEvaluable.stream()
                .filter(row -> !Set.of("I11", "I12").contains(String.valueOf(row.get("insightType"))))
                .toList());
        }
        var rawInsights = (List<Map<String, Object>>) copy.get("insights");
        if (rawInsights != null) {
            int total = ((Number) copy.get("total")).intValue();
            int pageSize = ((Number) copy.get("pageSize")).intValue();
            assertTrue(total <= pageSize, "all insights fit on page 0 so I11/I12 adjustment is exact");
            int removed = 0;
            var removedByGrade = new LinkedHashMap<String, Integer>();
            var kept = new ArrayList<Map<String, Object>>(rawInsights.size());
            for (var row : rawInsights) {
                String type = String.valueOf(row.get("insightType"));
                if ("I11".equals(type) || "I12".equals(type)) {
                    removed++;
                    removedByGrade.merge(String.valueOf(row.get("evidenceGrade")), 1, Integer::sum);
                } else {
                    kept.add(row);
                }
            }
            copy.put("insights", kept);
            copy.put("total", total - removed);
            var byType = (Map<String, Object>) copy.get("byType");
            if (byType != null) {
                var typeCopy = new LinkedHashMap<>(byType);
                typeCopy.put("I11", 0);
                typeCopy.put("I12", 0);
                copy.put("byType", typeCopy);
            }
            var byGrade = (Map<String, Object>) copy.get("byGrade");
            if (byGrade != null) {
                var gradeCopy = new LinkedHashMap<>(byGrade);
                removedByGrade.forEach((grade, count) ->
                    gradeCopy.put(grade, ((Number) gradeCopy.getOrDefault(grade, 0)).intValue() - count));
                copy.put("byGrade", gradeCopy);
            }
        }
        return copy;
    }
    @SuppressWarnings("unchecked")
    private static void assertLinkedInsightsEvaluatedFromInventory(PolicySnapshot snapshot, List<PanScopeLink> links) {
        var body = query.insights(snapshot, 0, "", "", 30).body();
        var panObjects = (Map<String, Object>) body.get("panObjects");
        assertNotNull(panObjects, "linked snapshot insights must include panObjects");
        assertEquals(PolicyInsights.PAN_OBJECTS_NOTE, panObjects.get("countsNote"));
        var scopes = (List<Map<String, Object>>) panObjects.get("scopes");
        assertNotNull(scopes);
        assertEquals(links.stream().map(PanScopeLink::scopeRef).toList(),
            scopes.stream().map(s -> String.valueOf(s.get("scopeRef"))).toList());
        assertTrue(scopes.stream().mapToInt(s -> ((Number) s.get("objects")).intValue()).sum() > 0);
        var notEvaluable = (List<Map<String, Object>>) body.get("notEvaluable");
        assertNotNull(notEvaluable);
        for (var row : notEvaluable) {
            String type = String.valueOf(row.get("insightType"));
            var evidence = (List<String>) row.get("evidence");
            assertNotEquals("I12", type, "linked snapshot evaluates I12 from inventory instead of I12_NOT_COMPARABLE");
            assertFalse(evidence.contains(PolicyInsights.I11_NOT_COLLECTED), "linked snapshot must not report missing-inventory I11");
            assertFalse(evidence.contains(PolicyInsights.I12_NOT_COMPARABLE), "linked snapshot must not report missing-inventory I12");
            if ("I11".equals(type)) {
                assertNotNull(row.get("objects"), "per-object I11 notEvaluable row reports object count");
                assertTrue(PanObjectInsights.NOT_EVALUABLE_REASONS.containsAll(evidence));
            }
        }
        boolean hasI11OrI12Insight = ((List<Map<String, Object>>) body.get("insights")).stream()
            .anyMatch(row -> Set.of("I11", "I12").contains(String.valueOf(row.get("insightType"))));
        boolean hasInventoryI11Gap = notEvaluable.stream()
            .anyMatch(row -> "I11".equals(row.get("insightType")));
        assertTrue(hasI11OrI12Insight || hasInventoryI11Gap, "linked snapshot evaluates I11/I12 from stored inventory");
    }

    @ParameterizedTest @ValueSource(longs = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
    void everyReaderReturnsTheSameForTheFullSnapshotAndTheClosureWithItsInventory(long seed) throws Exception {
        Element config = PolicyXml.parse(config(seed)).getDocumentElement();
        var mapper = new PanoramaPolicyMapper();
        var inventory = new PanPolicyInventoryRepository(tx);
        var snapshots = new PolicySnapshotRepository(tx);
        for (String name : List.of("DG-ALPHA", "DG-ALPHA-CHILD")) {
            var meta = meta(name);
            // One source per seed and group, so seeds never see each other's rows.
            var full = PanoramaPolicyMapper.withPredefinedApplications(mapper.mapUnverifiedPrecedence(meta, config, name, PARENTS), CATALOGUE);
            String policyId = meta.id();
            String t1 = java.time.Instant.parse("2026-11-30T10:00:00Z").plusSeconds(seed * 7200).toString();
            String t2 = java.time.Instant.parse("2026-11-30T10:00:00Z").plusSeconds(seed * 7200 + 3600).toString();
            assertTrue(snapshots.save(new PolicySnapshotRepository.Stored(policyId, t1, JSON.writeValueAsString(meta), JSON.writeValueAsString(full)),
                "synthetic-actor", "policy_collect_publish"));
            var expected = answers(policyId, name);
            assertTrue(expected.get("objects").length() > 100);

            // The same policy, now with its rule closure and the inventory of its chain.
            var links = new ArrayList<PanScopeLink>();
            var shared = new PanPolicyInventoryRepository.Scope(PanScopeInventory.sharedRef(SOURCE), "SHARED", null, 0, "Shared");
            links.add(inventory.publish(SOURCE, shared, t2, t2,
                mapper.scopeItems(SOURCE, shared.ref(), PolicyXml.selectRelative(config, "shared").get(0))));
            List<String> lineage = new ArrayList<>();
            for (String g = name; g != null && !g.isEmpty(); g = PARENTS.get(g)) lineage.add(0, g);
            for (String g : lineage) {
                var scope = new PanPolicyInventoryRepository.Scope(ref(g), "DEVICE_GROUP", links.get(links.size() - 1).scopeRef(), links.size(), g);
                links.add(inventory.publish(SOURCE, scope, t2, t2, mapper.scopeItems(SOURCE, ref(g), group(config, g))));
            }
            var pruned = PanoramaPolicyMapper.pruneToRuleClosure(full);
            assertTrue(pruned.objects().size() < full.objects().size());
            assertTrue(snapshots.save(new PolicySnapshotRepository.Stored(policyId, t2, JSON.writeValueAsString(meta), JSON.writeValueAsString(pruned), links),
                "synthetic-actor", "policy_collect_publish"));
            assertEquals(links, inventory.links(policyId));
            var actual = answers(policyId, name);
            assertEquals(expected.keySet(), actual.keySet());
            for (var entry : expected.entrySet()) assertEquals(entry.getValue(), actual.get(entry.getKey()), seed + " " + name + " " + entry.getKey());
            assertLinkedInsightsEvaluatedFromInventory(query.find(policyId).orElseThrow(), links);
        }
    }

    @Test void aMissingGenerationReadsUnknownNeverAnEmptyObjectListAndIsNotCached() throws Exception {
        Element config = PolicyXml.parse(config(99)).getDocumentElement();
        var mapper = new PanoramaPolicyMapper();
        var inventory = new PanPolicyInventoryRepository(tx);
        var snapshots = new PolicySnapshotRepository(tx);
        var meta = meta("DG-ALPHA");
        var full = mapper.mapUnverifiedPrecedence(meta, config, "DG-ALPHA", PARENTS);
        var shared = new PanPolicyInventoryRepository.Scope(PanScopeInventory.sharedRef(SOURCE), "SHARED", null, 0, "Shared");
        var sharedLink = inventory.publish(SOURCE, shared, "2026-11-30T10:00:00Z", "2026-11-30T10:00:00Z", mapper.scopeItems(SOURCE, shared.ref(), PolicyXml.selectRelative(config, "shared").get(0)));
        var own = new PanPolicyInventoryRepository.Scope(ref("DG-ALPHA"), "DEVICE_GROUP", shared.ref(), 1, "DG-ALPHA");
        var ownLink = inventory.publish(SOURCE, own, "2026-11-30T10:00:00Z", "2026-11-30T10:00:00Z", mapper.scopeItems(SOURCE, own.ref(), group(config, "DG-ALPHA")));
        var pruned = PanoramaPolicyMapper.pruneToRuleClosure(full);
        assertTrue(snapshots.save(new PolicySnapshotRepository.Stored(meta.id(), "2026-11-30T10:00:00Z", JSON.writeValueAsString(meta),
            JSON.writeValueAsString(pruned), List.of(sharedLink, ownLink)), "synthetic-actor", "policy_collect_publish"));
        assertSameObjects(full.objects(), query.find(meta.id()).orElseThrow());
        // The generation of Shared disappears (a failure this build prevents; the reader must still fail closed).
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db ->
            db.execute("delete from pan_policy_json_chunk where generation = {0}", sharedLink.generation()));
        // A fresh service has neither the parsed snapshot nor the parsed generations cached.
        var query = new PolicyQueryService(tx, JSON, new TopologyNamePseudonymizer(new byte[32]));
        var degraded = query.find(meta.id()).orElseThrow();
        assertEquals(pruned.objects(), degraded.objects(), "the stored closure is all that is left");
        assertTrue(degraded.failures().stream().anyMatch(f -> f.reason().equals("PAN_OBJECT_INVENTORY_UNREADABLE")));
        assertFalse(degraded.ruleComplete(), "never a complete reading");
        var view = query.domainObjects(SOURCE, ref("DG-ALPHA"), 0, "", "", "", false).orElseThrow().body();
        @SuppressWarnings("unchecked") var inventoryView = (Map<String, Object>) view.get("inventory");
        assertEquals("UNKNOWN", inventoryView.get("inventoryStatus"));
        assertEquals("PAN_OBJECT_INVENTORY_UNREADABLE", inventoryView.get("inventoryReason"));
        // The next read tries again: a degraded snapshot is not cached.
        var again = query.find(meta.id()).orElseThrow();
        assertTrue(again.failures().stream().anyMatch(f -> f.reason().equals("PAN_OBJECT_INVENTORY_UNREADABLE")));
    }

    private static void assertSameObjects(Map<String, PolicyObject> expected, PolicySnapshot actual) {
        var onlyExpected = new TreeSet<String>(); var onlyActual = new TreeSet<String>(); var differing = new TreeSet<String>();
        expected.forEach((id, o) -> { var a = actual.objects().get(id); if (a == null) onlyExpected.add(o.type() + ":" + o.name()); else if (!a.equals(o)) differing.add(o + " vs " + a); });
        actual.objects().forEach((id, o) -> { if (!expected.containsKey(id)) onlyActual.add(o.type() + ":" + o.name()); });
        assertEquals(List.of(Set.<String>of(), Set.<String>of(), Set.<String>of()), List.of(onlyExpected, onlyActual, differing), "failures " + actual.failures());
    }

    @Test void aSnapshotStoredBeforeTheInventoryReadsAsItDid() throws Exception {
        Element config = PolicyXml.parse(config(7)).getDocumentElement();
        var meta = meta("DG-ALPHA-CHILD");
        var full = new PanoramaPolicyMapper().mapUnverifiedPrecedence(meta, config, "DG-ALPHA-CHILD", PARENTS);
        assertTrue(new PolicySnapshotRepository(tx).save(new PolicySnapshotRepository.Stored(meta.id(), "2026-11-30T10:00:00Z",
            JSON.writeValueAsString(meta), JSON.writeValueAsString(full)), "synthetic-actor", "policy_collect_publish"));
        var read = query.find(meta.id()).orElseThrow();
        assertEquals(full.objects(), read.objects());
        assertTrue(read.failures().isEmpty());
        var view = query.domainObjects(SOURCE, ref("DG-ALPHA-CHILD"), 0, "", "", "", false).orElseThrow().body();
        assertFalse(view.containsKey("inventory"), "no links, nothing to say about scopes");
    }

    @Test void theDomainViewNamesWhatItCountsAndTheOldestAgeOfItsScopes() throws Exception {
        Element config = PolicyXml.parse(config(5)).getDocumentElement();
        var mapper = new PanoramaPolicyMapper();
        var inventory = new PanPolicyInventoryRepository(tx);
        var meta = meta("DG-ALPHA");
        var shared = new PanPolicyInventoryRepository.Scope(PanScopeInventory.sharedRef(SOURCE), "SHARED", null, 0, "Shared");
        var sharedLink = inventory.publish(SOURCE, shared, "2026-11-30T09:00:00Z", "2026-11-30T09:00:00Z", mapper.scopeItems(SOURCE, shared.ref(), PolicyXml.selectRelative(config, "shared").get(0)));
        var own = new PanPolicyInventoryRepository.Scope(ref("DG-ALPHA"), "DEVICE_GROUP", shared.ref(), 1, "DG-ALPHA");
        var ownLink = inventory.publish(SOURCE, own, "2026-11-30T10:00:00Z", "2026-11-30T10:00:00Z", mapper.scopeItems(SOURCE, own.ref(), group(config, "DG-ALPHA")));
        var pruned = PanoramaPolicyMapper.pruneToRuleClosure(mapper.mapUnverifiedPrecedence(meta, config, "DG-ALPHA", PARENTS));
        assertTrue(new PolicySnapshotRepository(tx).save(new PolicySnapshotRepository.Stored(meta.id(), "2026-11-30T10:00:00Z", JSON.writeValueAsString(meta),
            JSON.writeValueAsString(pruned), List.of(sharedLink, ownLink)), "synthetic-actor", "policy_collect_publish"));
        inventory.markFailed(SOURCE, own.ref(), "2026-11-30T12:00:00Z", "SIZE_LIMIT");
        @SuppressWarnings("unchecked") var view = (Map<String, Object>) query.domainObjects(SOURCE, ref("DG-ALPHA"), 0, "", "", "", false).orElseThrow().body().get("inventory");
        assertEquals("COLLECTION_FAILED", view.get("inventoryStatus"));
        assertEquals("PAN_SCOPE_READ_FAILED", view.get("inventoryReason"));
        assertEquals(PolicyQueryService.PAN_INVENTORY_NOTE, view.get("inventoryNote"));
        assertEquals("2026-11-30T09:00:00Z", view.get("oldestCollectedAt"));
        @SuppressWarnings("unchecked") var scopes = (List<Map<String, Object>>) view.get("scopes");
        assertEquals(List.of("Shared", "DG-ALPHA"), scopes.stream().map(s -> s.get("scopeName")).toList());
        assertEquals(List.of("SHARED", "DEVICE_GROUP"), scopes.stream().map(s -> s.get("scopeKind")).toList());
        assertEquals(List.of("RESOLVED", "COLLECTION_FAILED"), scopes.stream().map(s -> s.get("attemptStatus")).toList());
        assertEquals("2026-11-30T10:00:00Z", scopes.get(1).get("collectedAt"), "a failed read keeps the age of the retained evidence");
    }
}
