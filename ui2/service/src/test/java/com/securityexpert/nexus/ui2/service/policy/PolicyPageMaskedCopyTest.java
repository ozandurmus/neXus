package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.PseudonymRegistry;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/**
 * The masked copy of a whole snapshot is built only for a query or a sort. The plain open of a policy answers exactly what it
 * answered with the copy: a query that matches every rule still takes that path, so it is the reference here.
 */
class PolicyPageMaskedCopyTest {
    /** Every rule has a hit counter, so this matches all of them through the full masked copy. */
    private static final String EVERY_RULE = "hits = 0 OR hits > 0";
    private final ObjectMapper mapper = new ObjectMapper();

    /**
     * One service process: its own caches, counting the labels it claims. The registry is the stored one two processes share
     * (the first claim of a label wins and is kept), or its own.
     */
    private final class Viewer {
        final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
        final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
        final int[] claims = new int[1];
        final PolicyQueryService service;

        Viewer() { this(PseudonymRegistry.inMemory()); }

        Viewer(PseudonymRegistry memory) {
            names.setRegistry((kind, raw, candidates) -> { claims[0]++; return memory.claim(kind, raw, candidates); });
            service = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips,
                    java.time.Clock.fixed(java.time.Instant.parse("2026-10-10T00:00:00Z"), java.time.ZoneOffset.UTC));
        }

        /** The answer as the reader receives it: the advice masks the body for a masked reader, and nothing else does. */
        String answer(PolicySnapshot snapshot, int page, String query, boolean masked) {
            Object body = service.page(snapshot, page, query, masked).body();
            try {
                return mapper.writeValueAsString(masked ? PolicyPrivacy.mask(body, "", names, ips) : body);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static PolicySnapshot snapshot() {
        var objects = new LinkedHashMap<String, PolicyObject>();
        for (int i = 0; i < 600; i++) objects.put("h" + i, new PolicyObject("h" + i, "FW-TANGO-HOST-" + i, "host", List.of(),
                List.of("ipv4-address: 192.0.2." + (1 + i % 250)), "RESOLVED"));
        objects.put("grp", new PolicyObject("grp", "Synthetic group", "group", List.of("h1", "h2"), List.of(), "RESOLVED"));
        objects.put("web", new PolicyObject("web", "Synthetic web", "service-tcp", List.of(), List.of("port: 443"), "RESOLVED"));
        var rules = IntStream.range(0, 450).mapToObj(i -> new Rule("r" + i, "uuid-" + i, i + 1, "Synthetic rule " + i, i % 11 != 0,
                new Cell(List.of("h" + i, "grp"), i % 7 == 0), new Cell(List.of("h" + (599 - i)), i % 13 == 0),
                new Cell(List.of("web"), false), new Cell(List.of(), false), i % 5 == 0 ? "Drop" : "Accept", "Log", "Synthetic comment " + i,
                Map.of("layer-name", List.of("Synthetic layer")),
                new HitCounts((long) (i % 4), "2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z", "Synthetic", "2026-10-09T12:00:00Z",
                        null, List.of(), null, List.of(), null).withLevel())).toList();
        var metadata = new Metadata("policy-1", "source-1", "Synthetic manager", "CP", "domain-1", "Synthetic domain",
                "Synthetic policy", "2026-10-09T12:00:00Z", "artifact-1", List.of());
        return new PolicySnapshot(metadata, List.of(
                new Section("sec-1", "Synthetic first", "CP access layer", null, rules.subList(0, 150)),
                new Section("sec-inline", "Synthetic inline", "CP access layer", "r3", rules.subList(150, 190)),
                new Section("sec-2", "Synthetic second", "CP access layer", null, rules.subList(190, 450))), objects);
    }

    @Test void thePlainUnmaskedAnswerIsTheSameAsThroughTheSearchPath() {
        var snapshot = snapshot();
        for (int page = 0; page < 3; page++)
            assertEquals(new Viewer().answer(snapshot, page, EVERY_RULE, false), new Viewer().answer(snapshot, page, "", false));
    }

    @Test void thePlainMaskedAnswerCarriesTheSameLabelsAsThroughTheMaskedCopy() {
        var snapshot = snapshot();
        var stored = PseudonymRegistry.inMemory();
        for (int page = 0; page < 3; page++)
            assertEquals(new Viewer(stored).answer(snapshot, page, EVERY_RULE, true), new Viewer(stored).answer(snapshot, page, "", true));
    }

    @Test void thePlainMaskedOpenClaimsNoLabelBeforeItsAnswerIsMasked() {
        var viewer = new Viewer();
        var body = viewer.service.page(snapshot(), 0, "", true).body();
        assertEquals(0, viewer.claims[0]);
        PolicyPrivacy.mask(body, "", viewer.names, viewer.ips);
        assertTrue(viewer.claims[0] > 0);
    }

    @Test void aMaskedQueryAndAMaskedSortStillReadTheMaskedNames() {
        var snapshot = snapshot();
        var viewer = new Viewer();
        assertEquals(0, viewer.service.page(snapshot, 0, "Synthetic rule", true).body().get("total"));
        assertTrue(viewer.claims[0] > 0);
        var sorted = mapper.valueToTree(viewer.service.page(snapshot, 0, "", true, "", 180, "name", "asc").body());
        String smallest = snapshot.sections().stream().flatMap(s -> s.rules().stream())
                .min(Comparator.comparing((Rule r) -> viewer.names.maskPolicyName("rule", r.name()), String.CASE_INSENSITIVE_ORDER))
                .orElseThrow().id();
        assertEquals(smallest, sorted.path("sections").get(0).path("rules").get(0).path("id").asText());
    }
}
