package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.FirewallHits;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

/** One decision per rule (PO 2026-12-26): each line of the method and each caution, the sizes, and the AIView projection. */
class PolicyRuleDecisionsTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);

    private static final String COLLECTED = "2026-12-01T10:00:00Z";
    private static final String SITE = "SITE-TEST-A";
    /** Synthetic operator text, built at runtime: none of it may reach a masked caller. */
    private static final String RULE_NAME = String.join("-", "zeta", "payroll", "rule");
    private static final String OBJECT_NAME = String.join("-", "ZETA", "PAYROLL", "HOST");
    private static final String ROLE_NAME = String.join("-", "ZETA", "PAYROLL", "STAFF");

    private static final HitCounts USED = hits(5L, "2026-11-30T08:00:00Z");
    private static final HitCounts NEVER = hits(0L, null);

    private static HitCounts hits(Long count, String lastHit) {
        return new HitCounts(count, null, lastHit, "mds", COLLECTED, null, List.of());
    }

    private static void put(Map<String, PolicyObject> into, String id, String type, String... values) {
        into.put(id, new PolicyObject(id, "OBJ-TEST-" + id, type, List.of(), List.of(values), "RESOLVED"));
    }

    private static void group(Map<String, PolicyObject> into, String id, String type, String... members) {
        into.put(id, new PolicyObject(id, "OBJ-TEST-" + id, type, List.of(members), List.of(), "RESOLVED"));
    }

    private static void tcp(Map<String, PolicyObject> into, String id, String ports) {
        put(into, id, "service", "protocol: tcp", "port: " + ports);
    }

    private static Map<String, PolicyObject> objects() {
        Map<String, PolicyObject> out = new LinkedHashMap<>();
        out.put("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        out.put("host", new PolicyObject("host", OBJECT_NAME, "address", List.of(), List.of("ip-netmask: 192.0.2.1"), "RESOLVED"));
        put(out, "host2", "address", "ip-netmask: 192.0.2.2");
        put(out, "host3", "address", "ip-netmask: 198.51.100.3");
        put(out, "net24", "network", "ip-netmask: 192.0.2.0/24");
        put(out, "net25", "network", "ip-netmask: 192.0.2.0/25");
        put(out, "net8", "network", "ip-netmask: 10.0.0.0/8");
        put(out, "in8", "address", "ip-netmask: 10.20.30.7");
        put(out, "in8b", "address", "ip-netmask: 10.20.30.8");
        put(out, "prot", "address", "ip-netmask: 198.51.100.10");
        put(out, "r65535", "address-range", "ip-range: 10.1.0.0-10.1.255.254");
        put(out, "r65536", "address-range", "ip-range: 10.1.0.0-10.1.255.255");
        put(out, "half1", "network", "ip-netmask: 10.2.0.0/17");
        put(out, "half2", "network", "ip-netmask: 10.2.128.0/17");
        put(out, "fqdn", "address", "fqdn: host.example.invalid");
        put(out, "fw", "gateway", "gateway-ipv4: 192.0.2.250", "gateway-addresses: complete");
        put(out, "mgmt", "gateway", "ipv4-address: 192.0.2.251");
        group(out, "fwgroup", "group", "fw", "mgmt");
        group(out, "protgroup", "group", "host", "prot");
        tcp(out, "https", "443");
        tcp(out, "near443", "440-445");
        tcp(out, "p99", "100-198");
        tcp(out, "p100", "100-199");
        tcp(out, "high", "1024-65535");
        tcp(out, "lower", "1000-65535");
        put(out, "esp", "service", "protocol: other");
        group(out, "webgroup", "service-group", "https", "near443");
        out.put("role", new PolicyObject("role", ROLE_NAME, "access-role", List.of(), List.of("networks: any"), "DYNAMIC"));
        out.put("zone", new PolicyObject("zone", "OBJ-TEST-zone", "security-zone", List.of(), List.of(), "DYNAMIC"));
        return out;
    }

    private static Cell cell(String... refs) { return new Cell(List.of(refs), false); }

    private static Rule rule(int number, Cell source, Cell destination, Cell service, HitCounts hits, String log,
            Map<String, List<String>> extras) {
        return new Rule("r" + number, "u" + number, number, number == 2 ? RULE_NAME : "RULE-TEST-" + number, true, source,
            destination, service, new Cell(List.of(), false), "Accept", log, "", extras, hits);
    }

    private static Rule rule(int number, String source, String destination, String service, HitCounts hits) {
        return rule(number, cell(source), cell(destination), cell(service), hits, "Log", Map.of());
    }

    private static Rule changed(int number, String source, String destination, String service, HitCounts hits, String when) {
        return rule(number, cell(source), cell(destination), cell(service), hits, "Log", Map.of("last-modified", List.of(when)));
    }

    private static PolicySnapshot snapshot(String vendor, Map<String, PolicyObject> objects, List<Rule> rules) {
        String source = "CP".equals(vendor) ? "CP access layer" : "Shared";
        if ("CP".equals(vendor)) rules = rules.stream().map(PolicyRuleDecisionsTest::asCollected).toList();
        return new PolicySnapshot(new Metadata("p1", "s1", "MGR-BRAVO-01", vendor, "c1", "DOM-TANGO-01", "POL-ALPHA-01", COLLECTED,
            "a1", List.of()), List.of(new Section("s1", "Pre rules", source, null, rules)), objects);
    }

    /** A collected Check Point rule carries these; without them no earlier rule can be shown to cover it. */
    private static Rule asCollected(Rule r) {
        Map<String, List<String>> extras = new LinkedHashMap<>(r.extras());
        for (String key : List.of("from", "to", "time", "install-on")) extras.put(key, List.of("any"));
        extras.put("layer-name", List.of("LAYER-ALPHA"));
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(), r.source(), r.destination(), r.service(),
            r.application(), r.action(), r.log(), r.comment(), extras, r.hitCounts());
    }

    private static PolicySnapshot cp(Rule... rules) { return snapshot("CP", objects(), List.of(rules)); }

    private static IpamNetworkRepository.Network network(String block, String location, Instant missingSince) {
        var attributes = new IpamNetworkRepository.Attributes(null, null, null, null, null, null, location, null, null, null);
        var none = IpamNetworkRepository.Assigned.NONE;
        return new IpamNetworkRepository.Network(block, IpamNetworkRepository.SOURCE_CSV,
            new IpamNetworkRepository.ImportRow("default", block, false, null, null, attributes), none, none, none, null, null,
            null, null, Instant.parse(COLLECTED), missingSince);
    }

    /** 198.51.100.0/24 and 10.20.30.0/24 belong to the protected site. */
    private void protect() {
        var sites = ProtectedSites.of(List.of(network("198.51.100.0/24", SITE, null), network("10.20.30.0/24", SITE, null)),
            List.of(SITE));
        query.setProtectedSites(() -> sites);
    }

    private JsonNode body(PolicySnapshot snapshot, String decision, String q, boolean masked) {
        return mapper.valueToTree(query.ruleDecisions(snapshot, decision, 0, q, 90, masked).body());
    }

    private Map<String, JsonNode> decide(PolicySnapshot snapshot) {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        body(snapshot, "", "", false).path("rows").forEach(row -> out.put(row.path("ruleId").asText(), row));
        return out;
    }

    /** {@code DECISION reasons cautions related}, one string per answer. */
    private static String answer(JsonNode row) {
        List<String> related = new ArrayList<>();
        row.path("relatedRules").forEach(r -> related.add(r.path("ruleId").asText()));
        return row.path("ruleDecision").asText() + " " + texts(row.path("decisionReasons")) + " " + texts(row.path("decisionCautions"))
            + " " + related;
    }

    private static List<String> texts(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(value -> out.add(value.asText()));
        return out;
    }

    private String one(Rule rule) { return answer(decide(cp(rule)).get(rule.id())); }

    @Test void line0ACellThatCannotBeResolvedOrIsNegatedIsNeverCountedAsFine() {
        String cannot = "CANNOT_TELL [CELL_UNREADABLE] [] []";
        assertEquals(cannot, one(rule(1, "fqdn", "host", "https", NEVER)));
        assertEquals(cannot, one(rule(1, "host", "missing", "https", USED)));
        assertEquals(cannot, one(rule(1, "host", "host2", "missing", USED)));
        assertEquals(cannot, one(rule(1, new Cell(List.of("host"), true), cell("host2"), cell("https"), USED, "Log", Map.of())));
        var row = decide(cp(rule(1, "fqdn", "host", "https", NEVER))).get("r1");
        assertTrue(row.path("openSpace").isNull());
        assertFalse(row.path("openSpaceKnown").asBoolean());
    }

    private static Rule from(int number, Cell source, String destination, HitCounts hits) {
        return rule(number, source, cell(destination), cell("https"), hits, "Log", Map.of());
    }

    @Test void aUserGroupInTheSourceIsDecidedFromUseDestinationAndService() {
        for (Cell source : List.of(cell("role"), cell("role", "host"))) {
            assertEquals("KEEP [NOTHING_TO_DO] [SOURCE_IS_USER_GROUP] []", one(from(1, source, "host2", USED)));
            assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS, SOURCE_IS_USER_GROUP] []", one(from(1, source, "host2", NEVER)));
            assertEquals("NARROW [WIDE_DESTINATION] [SOURCE_IS_USER_GROUP] []", one(from(1, source, "any", USED)));
            var row = decide(cp(from(1, source, "any", USED))).get("r1");
            assertEquals(List.of("destination"), texts(row.path("wideFields")));
            assertTrue(row.path("openSpace").isNull());
            assertFalse(row.path("openSpaceKnown").asBoolean());
        }
        assertEquals("WAIT [CHANGED_RECENTLY] [SOURCE_IS_USER_GROUP] []",
            one(changed(1, "role", "host2", "https", NEVER, "2026-11-20T09:00:00Z")));
        // Any beside a role is still wide.
        assertEquals("NARROW [WIDE_SOURCE] [SOURCE_IS_USER_GROUP] []", one(from(1, cell("role", "any"), "host2", USED)));
        // The role is not a firewall object, so this is not the firewall's own rule.
        assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS, SOURCE_IS_USER_GROUP] []",
            one(from(1, cell("role", "fw"), "mgmt", NEVER)));
        protect();
        assertEquals("KEEP_PROTECTED [PROTECTED_SITE] [SOURCE_IS_USER_GROUP] []", one(from(1, cell("role"), "prot", USED)));
        assertEquals("KEEP_PROTECTED [PROTECTED_SITE] [NOT_USED, SOURCE_IS_USER_GROUP] []", one(from(1, cell("role"), "prot", NEVER)));
    }

    @Test void aUserGroupDoesNotMakeTheOtherUnreadableCellsReadable() {
        String cannot = "CANNOT_TELL [CELL_UNREADABLE] [] []";
        for (String beside : List.of("fqdn", "zone", "missing"))
            assertEquals(cannot, one(from(1, cell("role", beside), "host2", USED)), beside);
        assertEquals(cannot, one(rule(1, "host", "role", "https", USED)));
        // The same role read first as a source still cannot be a destination.
        var rows = decide(cp(rule(1, "role", "host2", "https", USED), rule(2, "host3", "role", "https", USED)));
        assertEquals("CANNOT_TELL", rows.get("r2").path("ruleDecision").asText());
        assertEquals(cannot, one(from(1, new Cell(List.of("role"), true), "host2", USED)));
    }

    @Test void theCsvSaysInWordsThatTheSourceIsAUserGroupAndAiviewHidesTheRole() throws Exception {
        var snapshot = cp(from(1, cell("role"), "host2", NEVER));
        String csv = new String(query.ruleDecisionsCsv(snapshot, "", "", 90, false), StandardCharsets.UTF_8);
        assertTrue(csv.contains(PolicyRuleDecisions.SOURCE_IS_USER_GROUP_WORDS));
        assertTrue(csv.contains(ROLE_NAME));
        String safe = new String(query.ruleDecisionsCsv(snapshot, "", "", 90, true), StandardCharsets.UTF_8);
        assertTrue(safe.contains(PolicyRuleDecisions.SOURCE_IS_USER_GROUP_WORDS));
        assertFalse(safe.contains(ROLE_NAME));
        var body = query.ruleDecisions(snapshot, "", 0, "", 90, false).body();
        var masked = mapper.readTree(mapper.writeValueAsString(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips)));
        assertEquals(List.of("CONFIRM_IN_LOGS", "SOURCE_IS_USER_GROUP"), texts(masked.path("rows").get(0).path("decisionCautions")));
        assertFalse(masked.toString().contains(ROLE_NAME));
    }

    @Test void aGroupCycleOrATooDeepGroupCannotBeToldAndDoesNotSpoilTheNextRule() {
        var objects = objects();
        group(objects, "loop", "group", "loop");
        for (int i = 0; i < 40; i++) group(objects, "deep" + i, "group", "deep" + (i + 1));
        put(objects, "deep40", "address", "ip-netmask: 192.0.2.9");
        var rows = decide(snapshot("CP", objects, List.of(rule(1, "loop", "host", "https", USED), rule(2, "deep0", "host", "https", USED),
            rule(3, "deep20", "host2", "https", USED))));
        assertEquals("CANNOT_TELL", rows.get("r1").path("ruleDecision").asText());
        assertEquals("CANNOT_TELL", rows.get("r2").path("ruleDecision").asText());
        assertEquals("KEEP", rows.get("r3").path("ruleDecision").asText());
    }

    @Test void line1FirewallAndManagementObjectsOnBothSidesAreTheFirewallsOwnRule() {
        assertEquals("KEEP [FIREWALL_OWN_RULE] [] []", one(rule(1, "fwgroup", "fw", "https", NEVER)));
        assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS] []", one(rule(1, "fw", "host", "https", NEVER)));
    }

    @Test void line2ARuleChangedInTheLast60DaysWaitsEvenWhenWideAndUnused() {
        assertEquals("WAIT [CHANGED_RECENTLY] [] []", one(changed(1, "any", "any", "any", NEVER, "2026-11-20T09:00:00Z")));
        assertEquals("WAIT [CHANGED_RECENTLY] [] []", one(changed(1, "host", "host2", "https", USED, "2026-10-02T10:00:00Z")));
        assertEquals("KEEP [NOTHING_TO_DO] [] []", one(changed(1, "host", "host2", "https", USED, "2026-10-01T09:00:00Z")));
    }

    private static final String PROVEN_UNUSED = "DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS] []";
    private static final String NOT_PROVEN = "WAIT [UNUSED_NOT_PROVEN_YET] [] []";

    private static String daysBefore(int days) { return Instant.parse(COLLECTED).minus(days, ChronoUnit.DAYS).toString(); }

    /** Overwatch has watched the package and every rule of {@code snapshot} for {@code days}, as the server reads it. */
    private void watched(PolicySnapshot snapshot, int days) {
        Map<String, String> starts = new LinkedHashMap<>();
        snapshot.sections().forEach(s -> s.rules().forEach(r -> starts.put(r.id(), daysBefore(days))));
        query.observationReader = (s, hygiene) -> new PolicyObservationFacts.Result(true, true, daysBefore(days), starts);
    }

    private Map<String, JsonNode> decide(PolicySnapshot snapshot, int days) {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        mapper.valueToTree(query.ruleDecisions(snapshot, "", 0, "", days, false).body()).path("rows")
            .forEach(row -> out.put(row.path("ruleId").asText(), row));
        return out;
    }

    /** One zero-hit Check Point rule changed {@code changed} days before the count, or with no date for null. */
    private static PolicySnapshot zeroHit(Integer changed) {
        return cp(changed == null ? rule(1, "host", "host2", "https", NEVER)
            : changed(1, "host", "host2", "https", NEVER, daysBefore(changed)));
    }

    /** One zero-hit Palo Alto rule created 500 days before the count and changed {@code changed} days before it. */
    private static PolicySnapshot panZeroHit(int changed) {
        var firewall = new FirewallHits("fw-1", "vsys1", 0L, null, null, daysBefore(500), daysBefore(changed), COLLECTED);
        var hits = new HitCounts(0L, null, null, "device", COLLECTED, null, List.of(firewall));
        return snapshot("PAN", objects(), List.of(rule(1, cell("host"), cell("host2"), cell("https"), hits, "start=no, end=yes", Map.of())));
    }

    private String answerOf(PolicySnapshot snapshot, int days) {
        watched(snapshot, 30);
        return answer(decide(snapshot, days).get("r1"));
    }

    @Test void aRuleWithoutAHitIsDisabledOnlyWhenItIsOlderThanTheUnusedWindow() {
        assertEquals("WAIT [CHANGED_RECENTLY] [] []", answerOf(zeroHit(59), 180));
        for (int changed : new int[]{61, 89, 91, 179}) {
            assertEquals(NOT_PROVEN, answerOf(zeroHit(changed), 180), "CP " + changed);
            assertEquals(NOT_PROVEN, answerOf(panZeroHit(changed), 180), "PAN " + changed);
        }
        assertEquals(PROVEN_UNUSED, answerOf(zeroHit(181), 180));
        assertEquals(PROVEN_UNUSED, answerOf(panZeroHit(181), 180));
        assertEquals("WAIT [CHANGED_RECENTLY] [] []", answerOf(panZeroHit(59), 180));
    }

    @Test void theUnusedDaysSettingMovesTheLineAndNeverBelow90() {
        for (int days : new int[]{1, 90}) {
            assertEquals(NOT_PROVEN, answerOf(zeroHit(89), days));
            assertEquals(PROVEN_UNUSED, answerOf(zeroHit(91), days));
            assertEquals(PROVEN_UNUSED, answerOf(panZeroHit(91), days));
        }
        assertEquals(NOT_PROVEN, answerOf(zeroHit(181), 365));
        assertEquals(PROVEN_UNUSED, answerOf(zeroHit(366), 365));
    }

    @Test void withNoDateStoredOnlyOverwatchsOwnObservationProvesTheAge() {
        var snapshot = zeroHit(null);
        assertEquals(NOT_PROVEN, answerOf(snapshot, 180));
        watched(snapshot, 200);
        assertEquals(PROVEN_UNUSED, answer(decide(snapshot, 180).get("r1")));
        query.observationReader = (s, hygiene) -> PolicyObservationFacts.Result.unreadable();
        assertEquals(NOT_PROVEN, answer(decide(snapshot, 180).get("r1")));
        // A change history that cannot be read proves no age either.
        var rule = snapshot.sections().get(0).rules().get(0);
        var unreadable = new RuleReferenceDates.Dates(null, false, null, false, true);
        assertFalse(PolicyInsights.unusedRemovalCandidate(snapshot.metadata(), rule, 180, PolicyObservationFacts.Result.NOT_WIRED, unreadable));
        assertTrue(PolicyInsights.unusedRemovalCandidate(snapshot.metadata(), rule, 180, PolicyObservationFacts.Result.NOT_WIRED,
            RuleReferenceDates.Dates.UNKNOWN));
    }

    @Test void anOldLastHitWaitsOnlyWhileTheRuleIsMarkedNotACandidate() {
        HitCounts old = hits(5L, daysBefore(200));
        for (int changed : new int[]{61, 89})
            assertEquals(NOT_PROVEN, answerOf(cp(changed(1, "host", "host2", "https", old, daysBefore(changed))), 180));
        assertEquals("DISABLE [LAST_HIT_OLD] [CONFIRM_IN_LOGS, USED_NEAR_THRESHOLD] []",
            answerOf(cp(changed(1, "host", "host2", "https", old, daysBefore(91))), 180));
    }

    @Test void anUnprovenRuleKeepsItsUserGroupCautionItsProtectionAndItsWaitForTheCoveringRule() {
        assertEquals("WAIT [UNUSED_NOT_PROVEN_YET] [SOURCE_IS_USER_GROUP] []",
            answerOf(cp(changed(1, "role", "host2", "https", NEVER, daysBefore(100))), 180));
        assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS, SOURCE_IS_USER_GROUP] []",
            answerOf(cp(changed(1, "role", "host2", "https", NEVER, daysBefore(181))), 180));
        // A wide rule without a proven age waits; it is not narrowed or kept.
        assertEquals(NOT_PROVEN, answerOf(cp(changed(1, "any", "any", "any", NEVER, daysBefore(100))), 180));

        var kept = cp(changed(1, "net24", "host3", "https", USED, daysBefore(400)),
            changed(2, "host", "host3", "https", NEVER, daysBefore(100)));
        watched(kept, 30);
        assertEquals(NOT_PROVEN, answer(decide(kept, 180).get("r2")));
        var narrowed = cp(changed(1, "any", "net8", "https", USED, daysBefore(400)),
            changed(2, "host", "in8", "https", NEVER, daysBefore(100)));
        watched(narrowed, 30);
        var rows = decide(narrowed, 180);
        assertEquals("NARROW [WIDE_SOURCE, WIDE_DESTINATION] [HIDES_LOWER_RULES] [r2]", answer(rows.get("r1")));
        assertEquals("WAIT [COVERING_RULE_WILL_CHANGE] [] [r1]", answer(rows.get("r2")));

        protect();
        assertEquals("KEEP_PROTECTED [PROTECTED_SITE] [NOT_USED] []",
            answerOf(cp(changed(1, "host", "prot", "https", NEVER, daysBefore(100))), 180));
    }

    @Test void everyRuleDisabledForNonUseIsARemovalCandidateInPolicyInsights() {
        Integer[] changed = {null, 10, 59, 61, 89, 90, 91, 179, 180, 181, 366, 500};
        List<Rule> checkPoint = new ArrayList<>(), paloAlto = new ArrayList<>();
        int number = 0;
        for (Integer age : changed) {
            // Never hit, last hit long ago, last hit recently; each on its own destination, so no rule covers another.
            for (HitCounts counter : java.util.Arrays.asList(NEVER, hits(5L, daysBefore(200)), hits(5L, daysBefore(400)), USED)) {
                number++;
                String destination = "d" + number;
                checkPoint.add(age == null ? rule(number, "host", destination, "https", counter)
                    : changed(number, "host", destination, "https", counter, daysBefore(age)));
                var firewall = new FirewallHits("fw-1", "vsys1", counter.hits(), null, counter.lastHit(),
                    age == null ? null : daysBefore(age), age == null ? null : daysBefore(age), COLLECTED);
                paloAlto.add(rule(number, cell("host"), cell(destination), cell("https"), new HitCounts(counter.hits(), null,
                    counter.lastHit(), "device", COLLECTED, null, List.of(firewall)), "start=no, end=yes", Map.of()));
            }
        }
        var objects = objects();
        for (int i = 1; i <= number; i++) put(objects, "d" + i, "address", "ip-netmask: 198.51.100." + (100 + i));
        for (var snapshot : List.of(snapshot("CP", objects, checkPoint), snapshot("PAN", objects, paloAlto))) {
            for (int watched : new int[]{30, 200, 400}) {
                for (int days : new int[]{90, 180, 365}) {
                    watched(snapshot, watched);
                    var listed = query.cleanupInsights(snapshot, days).insights().stream().filter(i -> i.type().equals("I10")).toList();
                    var candidates = listed.stream()
                        .filter(i -> !i.counter().containsKey("recentMark") && !i.counter().containsKey("changeHistory"))
                        .map(i -> i.rules().get(0).ruleId()).collect(java.util.stream.Collectors.toSet());
                    var disabled = decide(snapshot, days).values().stream()
                        .filter(row -> row.path("ruleDecision").asText().equals("DISABLE"))
                        .map(row -> row.path("ruleId").asText()).collect(java.util.stream.Collectors.toSet());
                    String at = snapshot.metadata().vendor() + " watched " + watched + ", days " + days;
                    assertFalse(disabled.isEmpty(), at);
                    // No rule here is covered, protected or a firewall's own: the two lists name the same rules.
                    assertEquals(candidates, disabled, at);
                }
            }
        }
    }

    @Test void line3AProtectedRuleIsKeptUnlessItIsWideAndUsed() {
        protect();
        assertEquals("KEEP_PROTECTED [PROTECTED_SITE] [] []", one(rule(1, "host", "prot", "https", USED)));
        assertEquals("KEEP_PROTECTED [PROTECTED_SITE] [NOT_USED] []", one(rule(1, "host", "prot", "https", NEVER)));
        // A group member counts.
        assertEquals("KEEP_PROTECTED [PROTECTED_SITE] [] []", one(rule(1, "protgroup", "host2", "https", USED)));
        // A protected narrow side with a /8 on the other side.
        assertEquals("NARROW [WIDE_SOURCE] [PROTECTED_SIDE_STAYS] []", one(rule(1, "net8", "prot", "https", USED)));
        assertEquals("KEEP_PROTECTED [PROTECTED_SITE] [NOT_USED] []", one(rule(1, "net8", "prot", "https", NEVER)));
        // A /8 or Any that contains a protected network is not protected.
        assertEquals("NARROW [WIDE_SOURCE] [] []", one(rule(1, "net8", "host", "https", USED)));
        assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS] []", one(rule(1, "net8", "host", "https", NEVER)));
        assertEquals("NARROW [WIDE_SOURCE] [] []", one(rule(1, "any", "host", "https", USED)));
        assertEquals("SET", body(cp(), "", "", false).path("protectedSites").asText());
    }

    @Test void protectedNetworksAreActiveNetworksOfAChosenSiteSmallerThanASlash16() {
        var sites = ProtectedSites.of(List.of(network("10.3.0.0/16", SITE, null), network("10.4.4.0/24", "SITE-TEST-B", null),
            network("10.5.5.0/24", SITE, Instant.parse(COLLECTED)), network("10.6.0.0/17", SITE, null),
            network("10.6.0.0/24", SITE, null)), List.of(SITE));
        long base = 10L << 24;
        assertEquals(ProtectedSites.State.SET, sites.state());
        assertFalse(sites.covers(base + (3 << 16) + 1, base + (3 << 16) + 1), "a /16 is too large");
        assertFalse(sites.covers(base + (4 << 16) + (4 << 8), base + (4 << 16) + (4 << 8)), "another site");
        assertFalse(sites.covers(base + (5 << 16) + (5 << 8), base + (5 << 16) + (5 << 8)), "a missing network");
        assertTrue(sites.covers(base + (6 << 16) + (100 << 8), base + (6 << 16) + (100 << 8) + 5), "a nested block does not hide the outer one");
        assertFalse(sites.covers(base + (6 << 16), base + (6 << 16) + 40_000), "a range that only starts inside");
        assertEquals(ProtectedSites.State.NOT_SET, ProtectedSites.of(List.of(), List.of()).state());
        assertEquals("NOT_SET", body(cp(), "", "", false).path("protectedSites").asText());
        query.setProtectedSites(() -> { throw new IllegalStateException("store"); });
        assertEquals("UNREADABLE", body(cp(), "", "", false).path("protectedSites").asText());
    }

    @Test void line4ARuleWithoutHitsOrWithAnOldLastHitIsDisabledAndAnUnknownCounterNeverIs() {
        assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS] []", one(rule(1, "host", "host2", "https", NEVER)));
        assertEquals("DISABLE [LAST_HIT_OLD] [CONFIRM_IN_LOGS] []", one(rule(1, "host", "host2", "https", hits(5L, "2026-05-01T10:00:00Z"))));
        assertEquals("DISABLE [LAST_HIT_OLD] [CONFIRM_IN_LOGS, USED_NEAR_THRESHOLD] []",
            one(rule(1, "host", "host2", "https", hits(5L, "2026-08-20T10:00:00Z"))));
        assertEquals("KEEP [NOTHING_TO_DO, HITS_UNKNOWN] [] []", one(rule(1, "host", "host2", "https", null)));
        assertEquals("KEEP [NOTHING_TO_DO, HITS_UNKNOWN] [] []", one(rule(1, "host", "host2", "https", hits(null, null))));
        assertEquals("KEEP [NOTHING_TO_DO, HITS_UNKNOWN] [] []", one(rule(1, "host", "host2", "https", hits(3L, null))));
        assertEquals("NARROW [WIDE_DESTINATION] [] []", one(rule(1, "host", "any", "https", null)));
    }

    @Test void line4And5ACoveredRuleWaitsOnlyWhenItsCoveringRuleWillChange() {
        // The covering rule stays as it is.
        var kept = decide(cp(rule(1, "net24", "host3", "https", USED), rule(2, "host", "host3", "https", USED),
            rule(3, "host2", "host3", "https", NEVER)));
        assertEquals("KEEP [NOTHING_TO_DO] [] []", answer(kept.get("r1")));
        assertEquals("DISABLE [COVERED_BY_EARLIER_RULE] [] [r1]", answer(kept.get("r2")));
        assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS] []", answer(kept.get("r3")));

        // A wide rule above two zero-hit rules it covers: they wait, it carries both.
        var waiting = decide(cp(rule(1, "any", "net8", "https", USED), rule(2, "host", "in8", "https", NEVER),
            rule(3, "host2", "in8b", "https", NEVER), rule(4, "host", "in8", "https", USED)));
        assertEquals("NARROW [WIDE_SOURCE, WIDE_DESTINATION] [HIDES_LOWER_RULES] [r2, r3, r4]", answer(waiting.get("r1")));
        assertEquals("WAIT [COVERING_RULE_WILL_CHANGE] [] [r1]", answer(waiting.get("r2")));
        assertEquals("WAIT [COVERING_RULE_WILL_CHANGE] [] [r1]", answer(waiting.get("r3")));
        assertEquals("WAIT [COVERING_RULE_WILL_CHANGE] [] [r1]", answer(waiting.get("r4")));
        assertEquals(1, waiting.get("r2").path("relatedRules").get(0).path("number").asInt());

        // A covering rule that is itself unused is going to change too.
        var disabled = decide(cp(rule(1, "net24", "host3", "https", NEVER), rule(2, "host", "host3", "https", NEVER)));
        assertEquals("DISABLE [NO_HIT_RECORDED] [CONFIRM_IN_LOGS] []", answer(disabled.get("r1")));
        assertEquals("WAIT [COVERING_RULE_WILL_CHANGE] [] [r1]", answer(disabled.get("r2")));
    }

    @Test void line6AWideUsedRuleIsLoggedFirstThenItsServiceOrItsFieldsAreNarrowed() {
        assertEquals("TURN_ON_LOG [NOT_LOGGED] [] []", one(rule(1, cell("any"), cell("host"), cell("https"), USED, "None", Map.of())));
        assertEquals("CHANGE_SERVICE [DYNAMIC_PORT_RANGE] [] []", one(rule(1, "host", "host2", "high", USED)));
        assertEquals("NARROW [WIDE_SERVICE] [] []", one(rule(1, "host", "host2", "lower", USED)));
        assertEquals("NARROW [WIDE_SERVICE] [] []", one(rule(1, "host", "host2", "any", USED)));
        assertEquals("NARROW [WIDE_SOURCE, WIDE_SERVICE] [] []", one(rule(1, "any", "host2", "high", USED)));
        var row = decide(cp(rule(1, "any", "any", "any", USED))).get("r1");
        assertEquals(List.of("source", "destination", "service"), texts(row.path("wideFields")));
        assertEquals("2417851639229258349412352", row.path("openSpace").asText());
        assertTrue(row.path("openSpaceKnown").asBoolean());
        assertTrue(row.path("logged").asBoolean());
    }

    @Test void theWideLimitsAre100PortsAnd65536ContiguousAddresses() {
        String keep = "KEEP [NOTHING_TO_DO] [] []";
        assertEquals(keep, one(rule(1, "host", "host2", "p99", USED)));
        assertEquals("NARROW [WIDE_SERVICE] [] []", one(rule(1, "host", "host2", "p100", USED)));
        assertEquals(keep, one(rule(1, "r65535", "host2", "https", USED)));
        assertEquals("NARROW [WIDE_SOURCE] [] []", one(rule(1, "r65536", "host2", "https", USED)));
        assertEquals("NARROW [WIDE_DESTINATION] [] []",
            one(rule(1, cell("host"), cell("half1", "half2"), cell("https"), USED, "Log", Map.of())));
    }

    @Test void theOpenSpaceCountsOverlapsOnceAndOrdersTheRows() {
        var snapshot = cp(rule(1, cell("host", "net24"), cell("net24", "net25"), cell("webgroup", "https"), USED, "Log", Map.of()),
            rule(2, "host", "host3", "esp", USED), rule(3, "any", "host", "https", USED), rule(4, "host3", "host2", "https", USED));
        var rows = body(snapshot, "", "", false).path("rows");
        List<String> order = new ArrayList<>();
        rows.forEach(r -> order.add(r.path("ruleId").asText()));
        // Largest first, unknown (a protocol without ports) last.
        assertEquals(List.of("r3", "r1", "r4", "r2"), order);
        assertEquals("393216", rows.get(1).path("openSpace").asText());
        assertEquals("1", rows.get(2).path("openSpace").asText());
        assertTrue(rows.get(3).path("openSpace").isNull());
        assertEquals("KEEP", rows.get(3).path("ruleDecision").asText());
    }

    @Test void paloAltoApplicationDefaultIsNotWideAndItsOpenSpaceIsUnknown() {
        var objects = objects();
        String appDefault = PolicySnapshot.ref("p1", "service", "application-default");
        objects.put(appDefault, new PolicyObject(appDefault, "application-default", "service", List.of(), List.of(), "RESOLVED"));
        var rows = decide(snapshot("PAN", objects, List.of(
            rule(1, cell("host"), cell("host2"), cell(appDefault), USED, "start=no, end=yes", Map.of()),
            rule(2, cell("host3"), cell("any"), cell(appDefault), USED, "start=no, end=no", Map.of()))));
        assertEquals("KEEP [NOTHING_TO_DO] [] []", answer(rows.get("r1")));
        assertTrue(rows.get("r1").path("openSpace").isNull());
        assertFalse(rows.get("r1").path("openSpaceKnown").asBoolean());
        assertEquals(List.of(), texts(rows.get("r1").path("wideFields")));
        assertEquals("TURN_ON_LOG [NOT_LOGGED] [] []", answer(rows.get("r2")));
        assertFalse(rows.get("r2").path("logged").asBoolean());
    }

    @Test void theAnswerCountsEveryDecisionAndListsOne() {
        var snapshot = cp(rule(1, "host", "host2", "https", NEVER), rule(2, "host", "any", "https", USED),
            rule(3, "fqdn", "host2", "https", USED));
        var all = body(snapshot, "DISABLE", "", false);
        assertTrue(all.path("supported").asBoolean());
        assertEquals(3, all.path("assessed").asInt());
        assertEquals(90, all.path("unusedDays").asInt());
        assertEquals(60, all.path("recentDays").asInt());
        assertEquals(1, all.path("total").asInt());
        assertEquals("r1", all.path("rows").get(0).path("ruleId").asText());
        List<String> counts = new ArrayList<>();
        all.path("decisions").forEach(d -> counts.add(d.path("id").asText() + "=" + d.path("count").asInt()));
        assertEquals(List.of("DISABLE=1", "NARROW=1", "CHANGE_SERVICE=0", "TURN_ON_LOG=0", "WAIT=0", "KEEP_PROTECTED=0", "KEEP=0",
            "CANNOT_TELL=1"), counts);
        // The unused window is never below the one of the Unused queue.
        assertEquals(90, mapper.valueToTree(query.ruleDecisions(snapshot, "", 0, "", 1, false).body()).path("unusedDays").asInt());
        var other = body(snapshot("ASA", objects(), List.of()), "", "", false);
        assertFalse(other.path("supported").asBoolean());
        assertFalse(other.has("decisions"));
    }

    @Test void theReasonCountsAddUpByTheFirstReason() {
        var all = body(cp(rule(1, "any", "net8", "https", USED), rule(2, "host", "in8", "https", NEVER),
            rule(3, "host", "host2", "https", NEVER), rule(4, "host3", "host2", "https", hits(5L, "2026-05-01T10:00:00Z")),
            rule(5, "host2", "host3", "https", null)), "DISABLE", "payroll-none", false);
        Map<String, List<String>> split = new LinkedHashMap<>();
        for (JsonNode decision : all.path("decisions")) {
            List<String> reasons = new ArrayList<>();
            int sum = 0;
            for (JsonNode reason : decision.path("reasons")) {
                reasons.add(reason.path("id").asText() + "=" + reason.path("count").asInt());
                sum += reason.path("count").asInt();
            }
            assertEquals(decision.path("count").asInt(), sum, decision.path("id").asText());
            split.put(decision.path("id").asText(), reasons);
        }
        // The text filter matches nothing and the counts stay; a rule with two reasons counts once, under the first.
        assertEquals(0, all.path("total").asInt());
        assertEquals(List.of("NO_HIT_RECORDED=1", "LAST_HIT_OLD=1"), split.get("DISABLE"));
        assertEquals(List.of("WIDE_SOURCE=1"), split.get("NARROW"));
        assertEquals(List.of("COVERING_RULE_WILL_CHANGE=1"), split.get("WAIT"));
        assertEquals(List.of("NOTHING_TO_DO=1"), split.get("KEEP"));
        assertEquals(List.of(), split.get("CANNOT_TELL"));
    }

    @Test void orderRuleIsThePolicysOwnOrderAcrossSections() {
        // The second section starts its numbers again: the order is the policy's, not the numbers'.
        var snapshot = new PolicySnapshot(cp().metadata(), List.of(
            new Section("s1", "Pre rules", "CP access layer", null,
                List.of(asCollected(rule(5, "host", "host2", "https", USED)), asCollected(rule(6, "host3", "host2", "https", NEVER)))),
            new Section("s2", "Post rules", "CP access layer", null,
                List.of(asCollected(rule(1, "any", "host", "https", USED))))), objects());
        java.util.function.BiFunction<String, String, List<String>> ids = (decision, order) -> {
            List<String> out = new ArrayList<>();
            mapper.valueToTree(query.ruleDecisions(snapshot, decision, 0, "", 90, order, false).body())
                .path("rows").forEach(r -> out.add(r.path("ruleId").asText()));
            return out;
        };
        assertEquals(List.of("r1", "r5", "r6"), ids.apply("", "open-space"));
        assertEquals(List.of("r5", "r6", "r1"), ids.apply("", "rule"));
        assertEquals(List.of("r6"), ids.apply("DISABLE", "rule"));
        String csv = new String(query.ruleDecisionsCsv(snapshot, "", "", 90, "rule", false), StandardCharsets.UTF_8);
        assertTrue(csv.split("\r\n")[1].startsWith("\"5\""), "the CSV takes the order too");
    }

    @Test void theRuleUidIsTheStoredOneNullWhenNoneAndMaskedLikeThePolicyRows() throws Exception {
        String uid = String.join("-", "uid", "zeta", "0001");
        var stored = rule(1, "host", "host2", "https", USED);
        var with = new Rule(stored.id(), uid, stored.number(), stored.name(), true, stored.source(), stored.destination(),
            stored.service(), stored.application(), stored.action(), stored.log(), stored.comment(), stored.extras(), stored.hitCounts());
        var bare = rule(3, "host3", "host2", "https", USED);
        var without = new Rule(bare.id(), "", bare.number(), bare.name(), true, bare.source(), bare.destination(), bare.service(),
            bare.application(), bare.action(), bare.log(), bare.comment(), bare.extras(), bare.hitCounts());
        var snapshot = cp(with, without);
        var rows = decide(snapshot);
        assertEquals(uid, rows.get("r1").path("ruleUid").asText());
        assertTrue(rows.get("r3").has("ruleUid") && rows.get("r3").path("ruleUid").isNull());

        // What the policy's own rule rows show AIView for the same stored value.
        var policyRow = (Map<?, ?>) PolicyPrivacy.mask(Map.of("uuid", uid), "", names, ips);
        var shown = mapper.valueToTree(PolicyPrivacy.mask(mapper.convertValue(
            query.ruleDecisions(snapshot, "", 0, "", 90, false).body(), Map.class), "", names, ips));
        Map<String, JsonNode> masked = new LinkedHashMap<>();
        ((JsonNode) shown).path("rows").forEach(r -> masked.put(r.path("ruleId").asText(), r));
        assertEquals(policyRow.get("uuid"), masked.get("r1").path("ruleUid").asText());
        assertNotEquals(uid, masked.get("r1").path("ruleUid").asText());
        assertTrue(masked.get("r3").path("ruleUid").isNull());

        String csv = new String(query.ruleDecisionsCsv(snapshot, "", "", 90, false), StandardCharsets.UTF_8);
        assertTrue(csv.contains("\"" + uid + "\""));
        String safe = new String(query.ruleDecisionsCsv(snapshot, "", "", 90, true), StandardCharsets.UTF_8);
        assertFalse(safe.contains(uid), "masked CSV keeps the manager's identifier");
        assertTrue(safe.contains("\"" + policyRow.get("uuid") + "\""));
    }

    @Test void theAiviewProjectionMasksNamesKeepsTheFixedWordsAndCannotBeProbed() throws Exception {
        var sites = ProtectedSites.of(List.of(network("198.51.100.0/24", SITE, null)), List.of(SITE));
        query.setProtectedSites(() -> sites);
        var snapshot = cp(rule(1, "any", "net8", "https", USED), rule(2, "host", "in8", "https", NEVER));
        var body = query.ruleDecisions(snapshot, "", 0, "", 90, false).body();
        String plain = mapper.writeValueAsString(body);
        for (String secret : List.of(RULE_NAME, OBJECT_NAME)) assertTrue(plain.contains(secret), secret);
        // The projection the response advice applies to every PolicyResponse.
        String masked = mapper.writeValueAsString(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
        for (String secret : List.of(RULE_NAME, OBJECT_NAME, SITE)) assertFalse(masked.contains(secret), "masked body keeps operator text");
        var shown = mapper.readTree(masked);
        var real = mapper.readTree(plain);
        for (String key : List.of("vendor", "protectedSites", "decision", "decisions", "unusedDays", "total"))
            assertEquals(real.path(key), shown.path(key), key);
        for (int i = 0; i < 2; i++)
            for (String key : List.of("ruleId", "ruleDecision", "decisionReasons", "decisionCautions", "relatedRules", "wideFields",
                    "openSpace", "openSpaceKnown", "logged", "hits", "lastHit"))
                assertEquals(real.path("rows").get(i).path(key), shown.path("rows").get(i).path(key), key);

        assertEquals(1, body(snapshot, "", "payroll-rule", false).path("total").asInt());
        assertEquals(0, body(snapshot, "", "payroll-rule", true).path("total").asInt());

        String csv = new String(query.ruleDecisionsCsv(snapshot, "", "", 90, false), StandardCharsets.UTF_8);
        assertTrue(csv.startsWith(PolicyRuleDecisions.CSV_HEADER));
        assertEquals(3, csv.split("\r\n").length);
        assertTrue(csv.contains(RULE_NAME) && csv.contains(OBJECT_NAME));
        assertTrue(csv.contains("\"COVERING_RULE_WILL_CHANGE\""));
        assertTrue(csv.contains("\"HIDES_LOWER_RULES\",\"2\""));
        String safe = new String(query.ruleDecisionsCsv(snapshot, "", "", 90, true), StandardCharsets.UTF_8);
        for (String secret : List.of(RULE_NAME, OBJECT_NAME)) assertFalse(safe.contains(secret), "masked CSV keeps operator text");
        assertEquals(3, safe.split("\r\n").length);
        assertTrue(safe.contains("\"WAIT\""));
        assertEquals(2, new String(query.ruleDecisionsCsv(snapshot, "WAIT", "", 90, false), StandardCharsets.UTF_8).split("\r\n").length);
    }

    @Test void theRoutesRefuseUnknownCodesAndPages() {
        var controller = new PolicyController(mock(PolicyQueryService.class));
        var request = mock(HttpServletRequest.class);
        assertEquals(400, controller.ruleDecisions("p1", "BOGUS", 0, "", 90, "rule", request).getStatusCode().value());
        assertEquals(400, controller.ruleDecisions("p1", "", -1, "", 90, "open-space", request).getStatusCode().value());
        assertEquals(400, controller.ruleDecisions("p1", "KEEP", 0, "", 0, "open-space", request).getStatusCode().value());
        assertEquals(400, controller.ruleDecisionsCsv("p1", "BOGUS", "", 90, "rule", request).getStatusCode().value());
        assertEquals(404, controller.ruleDecisions("p1", "", 0, "", 90, "rule", request).getStatusCode().value());
        assertEquals(400, controller.ruleDecisions("p1", "", 0, "", 90, "size", request).getStatusCode().value());
        assertEquals(400, controller.ruleDecisionsCsv("p1", "", "", 90, "", request).getStatusCode().value());
    }

    @Test void threeThousandRulesAreDecidedWithin2Seconds() {
        var objects = objects();
        for (int i = 0; i < 3000; i++) put(objects, "h" + i, "address", "ip-netmask: 10." + (i / 250) + "." + (i % 250) + ".9");
        List<Rule> rules = new ArrayList<>();
        for (int i = 1; i <= 3000; i++)
            rules.add(rule(i, "h" + (i - 1), "host", "https", i % 2 == 0 ? NEVER : USED));
        var snapshot = snapshot("CP", objects, rules);
        assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(2)), () -> {
            assertEquals(3000, query.ruleDecisions(snapshot, "", 0, "", 90, false).body().get("assessed"));
        });
    }
}
