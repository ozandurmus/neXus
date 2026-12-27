package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.PseudonymRegistry;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/**
 * A masked query or sort masks only what it reads ({@code maskedSearchView}). The reference here is the earlier way, the
 * projection of the whole snapshot: every query and every sort key must give the same rules in the same order. Both ways share
 * one label registry, because a label's number depends on the order of first use.
 */
class PolicyMaskedSearchViewTest {
    private static final java.time.Instant NOW = java.time.Instant.parse("2026-10-10T00:00:00Z");
    private final ObjectMapper mapper = new ObjectMapper();
    private final PseudonymRegistry stored = PseudonymRegistry.inMemory();

    /** One service process with its own caches, counting the labels it claims by their namespace-free registry call. */
    private final class Viewer {
        final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
        final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
        final int[] claims = new int[1];
        final PolicyQueryService service;

        Viewer() {
            names.setRegistry((kind, raw, candidates) -> { claims[0]++; return stored.claim(kind, raw, candidates); });
            service = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips,
                    java.time.Clock.fixed(NOW, java.time.ZoneOffset.UTC));
        }

        /** The earlier way: the whole snapshot projected and parsed back. */
        PolicySnapshot wholeCopy(PolicySnapshot snapshot) {
            return mapper.convertValue(PolicyPrivacy.mask(mapper.convertValue(snapshot, Map.class), "", names, ips), PolicySnapshot.class);
        }

        /** Every matching rule id in order, as the list computes it from a searchable snapshot. */
        List<String> ids(PolicySnapshot snapshot, PolicySnapshot searchable, String query, String sort, String order) {
            var hygiene = service.analysis(snapshot, 180);
            var predicate = PolicyRuleQuery.compile(query, searchable.objects(), snapshot.objects(), NOW,
                    snapshot.metadata().vendor(), hygiene.expiringHorizon());
            Set<String> matches = searchable.sections().stream().flatMap(s -> s.rules().stream()).filter(predicate)
                    .map(Rule::id).collect(Collectors.toSet());
            var matching = snapshot.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> matches.contains(r.id()));
            if (!sort.isEmpty()) {
                var searchableRules = searchable.sections().stream().flatMap(s -> s.rules().stream())
                        .collect(Collectors.toMap(Rule::id, r -> r));
                matching = matching.sorted(PolicyQueryService.ruleComparator(searchableRules, searchable.objects(), hygiene,
                        sort, order, NOW, snapshot.objects(), snapshot.metadata().vendor()));
            }
            return matching.map(Rule::id).toList();
        }

        List<String> pageIds(PolicySnapshot snapshot, String query, boolean masked, String sort, String order) {
            var body = mapper.valueToTree(service.page(snapshot, 0, query, masked, "", 180, sort, order).body());
            List<String> ids = new ArrayList<>();
            body.path("sections").forEach(section -> section.path("rules").forEach(rule -> ids.add(rule.path("id").asText())));
            assertEquals(ids.size(), body.path("total").asInt());
            return ids;
        }
    }

    private static PolicyObject object(String id, String name, String type, List<String> members, List<String> values) {
        return new PolicyObject(id, name, type, members, values, "RESOLVED");
    }

    private static PolicySnapshot snapshot() {
        var objects = new LinkedHashMap<String, PolicyObject>();
        for (int i = 0; i < 40; i++) objects.put("h" + i, object("h" + i, "FW-TANGO-HOST-" + i, "host", List.of(),
                List.of("ipv4-address: 192.0.2." + (1 + i))));
        objects.put("net", object("net", "Synthetic network", "network", List.of(), List.of("ip-netmask: 198.51.100.0/24")));
        objects.put("bare", object("bare", "Synthetic bare address", "host", List.of(), List.of("ipv4-address: 198.51.100.9")));
        objects.put("grp", object("grp", "Synthetic group", "group", List.of("h1", "h2", "nested"), List.of()));
        objects.put("nested", object("nested", "Synthetic nested group", "group", List.of("h3", "net"), List.of()));
        objects.put("web", object("web", "Synthetic web", "service-tcp", List.of(), List.of("port: 443")));
        objects.put("app", object("app", "Synthetic application", "application-site", List.of(), List.of()));
        objects.put("any", object("any", "Any", "any", List.of(), List.of()));
        objects.put("odd", new PolicyObject("odd", "Synthetic unresolved", "unresolved", List.of(), List.of(), "UNRESOLVED"));
        objects.put("when", new PolicyObject("when", "Synthetic window", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-09-01T00:00:00", "2026-10-20T00:00:00", List.of(), "UTC", true)));
        var rules = IntStream.range(0, 60).mapToObj(i -> {
            var extras = new LinkedHashMap<String, List<String>>();
            extras.put("layer-name", List.of("Synthetic layer"));
            extras.put("from", List.of(i % 3 == 0 ? "any" : "Synthetic zone " + i % 4));
            extras.put("to", List.of("Synthetic zone " + i % 5));
            if (i % 4 == 0) extras.put("source-user", List.of("Synthetic user " + i % 8));
            if (i % 6 == 0) extras.put("time", List.of("when"));
            var source = switch (i % 5) { case 0 -> List.of("grp"); case 1 -> List.of("bare", "h" + i % 40);
                case 2 -> List.of("any"); case 3 -> List.of("odd"); default -> List.of("h" + (39 - i % 40)); };
            return new Rule("r" + i, "uuid-" + i, i + 1, i % 9 == 0 ? "" : "Synthetic rule " + (60 - i), i % 11 != 0,
                    new Cell(source, i % 7 == 0), new Cell(List.of(i % 2 == 0 ? "net" : "h" + i % 40), i % 13 == 0),
                    new Cell(List.of("web"), false), new Cell(i % 3 == 0 ? List.of("app") : List.of(), false),
                    i % 5 == 0 ? "Drop" : "Accept", "Log", i % 2 == 0 ? "Synthetic comment " + (i % 6 == 0 ? "ticket" : "other") : "",
                    extras, i % 10 == 0 ? null : new HitCounts((long) (i % 4), "2026-09-01T00:00:00Z",
                            i % 4 == 0 ? null : "2026-10-0" + (1 + i % 8) + "T00:00:00Z", "Synthetic", "2026-10-09T12:00:00Z",
                            null, List.of(), null, List.of(), null));
        }).toList();
        var metadata = new Metadata("policy-1", "source-1", "Synthetic manager", "CP", "domain-1", "Synthetic domain",
                "Synthetic policy", "2026-10-09T12:00:00Z", "artifact-1", List.of());
        return new PolicySnapshot(metadata, List.of(
                new Section("sec-1", "Synthetic first", "CP access layer", null, rules.subList(0, 20)),
                new Section("sec-inline", "Synthetic inline", "CP access layer", "r3", rules.subList(20, 35)),
                new Section("sec-2", "Synthetic second", "CP access layer", null, rules.subList(35, 60))), objects);
    }

    private List<String> queries() {
        var labels = new Viewer();
        labels.wholeCopy(snapshot());
        String rule = labels.names.maskPolicyName("rule", "Synthetic rule 12");
        String host = labels.names.maskPolicyName("address", "FW-TANGO-HOST-1");
        String service = labels.names.maskPolicyName("service", "Synthetic web");
        String zone = labels.names.maskPolicyName("to", "Synthetic zone 1");
        String user = labels.names.maskPolicyName("source-user", "Synthetic user 4");
        String address = labels.ips.maskText("ipv4-address: 192.0.2.2").substring("ipv4-address: ".length());
        String bare = labels.ips.maskText("ipv4-address: 198.51.100.9").substring("ipv4-address: ".length());
        return List.of("", "rule", rule, rule.toLowerCase(Locale.ROOT), "Withheld", "ticket", "RULE-",
                "name='" + rule + "'", "comment='Withheld in AIView'", "action='Drop'", "action='Accept' AND NOT enabled=false",
                "source.ip='" + address + "'", "destination.ip='" + address + "'", "source.ip='" + bare + "'",
                "service='tcp/443'", "service='" + service + "'", "source.ip='" + address + "' OR service='" + host + "'",
                "application='" + labels.names.maskPolicyName("application-site", "Synthetic application") + "'",
                "zone.to='" + zone + "'", "zone.from='any'", "user='" + user + "'",
                "hits = 0 OR hits > 2", "lasthit.days < 5", "time='bound'", "schedule='active'", "expiring=true",
                "expired=false AND recurring=false", "name='" + rule + "' OR hits = 1");
    }

    @Test void everyQueryAndSortKeyGivesWhatTheWholeCopyGave() {
        var snapshot = snapshot();
        var sorts = new ArrayList<String>(PolicyQueryService.RULE_SORT_COLUMNS);
        sorts.add("");
        Collections.sort(sorts);
        int matched = 0;
        var queries = queries();
        for (String query : queries) {
            var before = new Viewer();
            var copy = before.wholeCopy(snapshot);
            for (String sort : sorts) for (String order : sort.isEmpty() ? List.of("") : List.of("asc", "desc")) {
                var after = new Viewer();
                var expected = before.ids(snapshot, copy, query, sort, order);
                var view = after.service.maskedSearchView(snapshot, query, sort);
                assertEquals(expected, after.ids(snapshot, view, query, sort, order), query + " / " + sort + " " + order);
                if (!query.isEmpty() || !sort.isEmpty()) {
                    var page = new Viewer().pageIds(snapshot, query, true, sort, order);
                    // A sorted page is grouped in the sorted order; an unsorted one in section order, which is the same list here.
                    assertEquals(expected, page, query + " / " + sort + " " + order);
                }
                if (sort.isEmpty()) matched += expected.isEmpty() ? 0 : 1;
            }
        }
        assertTrue(matched > queries.size() / 2, "most queries must match something, or the comparison proves little");
    }

    @Test void aMaskedCallerFindsNothingByARealNameAddressCommentOrUser() {
        var snapshot = snapshot();
        for (String query : List.of("Synthetic rule 12", "comment ticket", "ticket", "name='Synthetic rule 12'",
                "comment='Synthetic comment ticket'", "service='Synthetic web'", "zone.to='Synthetic zone 1'", "user='Synthetic user 4'")) {
            assertFalse(new Viewer().pageIds(snapshot, query, false, "", "").isEmpty(), "unmasked: " + query);
            assertEquals(List.of(), new Viewer().pageIds(snapshot, query, true, "", ""), "masked: " + query);
        }
        // An ANY or negated cell matches every address: a real one must find no rule that an address nothing uses does not.
        for (var field : List.of("source.ip", "destination.ip")) for (var real : List.of("192.0.2.7", "198.51.100.9")) {
            String query = field + "='" + real + "'";
            var unused = new Viewer().pageIds(snapshot, field + "='203.0.113.200'", true, "", "");
            assertEquals(unused, new Viewer().pageIds(snapshot, query, true, "", ""), "masked: " + query);
        }
        assertNotEquals(new Viewer().pageIds(snapshot, "source.ip='203.0.113.200'", false, "", ""),
                new Viewer().pageIds(snapshot, "source.ip='192.0.2.7'", false, "", ""));
        // An object's real name matches only as the direct reference of a cell.
        for (String query : List.of("service='FW-TANGO-HOST-1'", "application='Synthetic application'"))
            assertEquals(List.of(), new Viewer().pageIds(snapshot, query, true, "", ""), "masked: " + query);
    }

    @Test void aMaskedSearchAndSortClaimLabelsOnlyForWhatTheyRead() {
        var snapshot = snapshot();
        long ruleNames = snapshot.sections().stream().flatMap(s -> s.rules().stream()).map(Rule::name).filter(n -> !n.isEmpty()).distinct().count();
        long sourceObjects = snapshot.sections().stream().flatMap(s -> s.rules().stream()).flatMap(r -> r.source().refs().stream())
                .distinct().filter(id -> !id.equals("any")).count();
        var whole = new Viewer();
        whole.wholeCopy(snapshot);
        var search = new Viewer();
        search.service.page(snapshot, 0, "Synthetic", true);
        assertEquals(ruleNames, search.claims[0]);
        var sort = new Viewer();
        sort.service.page(snapshot, 0, "", true, "", 180, "source", "asc");
        assertEquals(sourceObjects, sort.claims[0]);
        var numbers = new Viewer();
        numbers.service.page(snapshot, 0, "", true, "", 180, "number", "desc");
        assertEquals(0, numbers.claims[0]);
        assertTrue(whole.claims[0] > search.claims[0] + sort.claims[0]);
        var view = new Viewer().service.maskedSearchView(snapshot, "Synthetic", "");
        assertTrue(view.objects().isEmpty());
    }
}
