package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Assigned;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Attributes;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.ImportRow;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Network;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixIpamProposal.Existing;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixIpamProposal.Result;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixIpamProposal.Source;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixIpamProposal.Status;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** Draft zones proposed from the stored IPAM networks (PO 2026-12-23). Documentation ranges and invented zone values only. */
class ZoneMatrixIpamProposalTest {
    private static final Instant IMPORTED = Instant.parse("2026-12-23T08:00:00Z");

    private static Source net(String block, String zone) { return new Source(block, zone, null, false, false, false); }

    private static List<String> text(List<ZoneBlock> blocks) { return blocks.stream().map(ZoneBlock::toString).toList(); }

    private static Existing zone(String name, String... blocks) {
        return new Existing(name, Arrays.stream(blocks).map(ZoneBlock::parse).toList());
    }

    private static ZoneMatrixIpamProposal.Zone only(Result result, String value) {
        return result.zones().stream().filter(z -> z.value().equals(value)).findFirst().orElseThrow();
    }

    @Test
    void adjacentAndContainedBlocksMergeAndAreCountedOnce() {
        Result result = ZoneMatrixIpamProposal.of(List.of(net("192.0.2.0/26", "Dmz"), net("192.0.2.64/26", "Dmz"),
                net("192.0.2.128/25", "Dmz"), net("192.0.2.200/32", "Dmz"), net("198.51.100.0/25", "Intranet")), List.of(), true);
        var dmz = only(result, "Dmz");
        assertEquals(List.of("192.0.2.0/24"), text(dmz.blocks()));
        assertEquals(BigInteger.valueOf(256), dmz.addresses());
        assertEquals(4, dmz.networks());
        assertEquals(Status.NEW, dmz.status());
        assertEquals(List.of("198.51.100.0/25"), text(only(result, "Intranet").blocks()));
        assertEquals(5, result.counts().used());
    }

    @Test
    void aMergeNeverCrossesAnotherZonesBlock() {
        // Intranet holds the /24 itself; joining Dmz's two halves would duplicate it and move the addresses.
        Result result = ZoneMatrixIpamProposal.of(List.of(net("192.0.2.0/25", "Dmz"), net("192.0.2.128/25", "Dmz"),
                net("192.0.2.0/24", "Intranet")), List.of(), true);
        assertEquals(List.of("192.0.2.0/25", "192.0.2.128/25"), text(only(result, "Dmz").blocks()));
        // Dmz's /28 sits in an Intranet /26 inside Dmz's /24: dropping it would hand its addresses to Intranet.
        Result nested = ZoneMatrixIpamProposal.of(List.of(net("198.51.100.0/24", "Dmz"), net("198.51.100.0/26", "Intranet"),
                net("198.51.100.0/28", "Dmz")), List.of(), true);
        assertEquals(List.of("198.51.100.0/24", "198.51.100.0/28"), text(only(nested, "Dmz").blocks()));
    }

    /** The covered addresses and the longest-prefix owner of every address are the same before and after the merge. */
    @Test
    void mergingChangesNoAddressOverRandomBlocks() {
        Random random = new Random(20261223L);
        List<String> values = List.of("Dmz", "Intranet", "Extranet");
        for (int round = 0; round < 400; round++) {
            List<Source> sources = new ArrayList<>();
            int size = 1 + random.nextInt(40);
            for (int i = 0; i < size; i++) {
                int prefix = 24 + random.nextInt(9);
                int host = random.nextInt(256) & (0xff << (32 - prefix)) & 0xff;
                sources.add(net("192.0.2." + host + "/" + prefix, values.get(random.nextInt(random.nextBoolean() ? 1 : 3))));
            }
            Result result = ZoneMatrixIpamProposal.of(sources, List.of(), true);
            Set<String> conflicted = new HashSet<>();
            result.conflicts().forEach(c -> conflicted.add(c.block().toString()));
            List<ZonePartition.Placed> before = sources.stream().filter(s -> !conflicted.contains(s.block()))
                    .map(s -> new ZonePartition.Placed(s.zone(), ZoneBlock.parse(s.block()))).toList();
            List<ZonePartition.Placed> after = result.zones().stream()
                    .flatMap(z -> z.blocks().stream().map(b -> new ZonePartition.Placed(z.value(), b))).toList();
            assertEquals(ZonePartition.of(before).segments(ZoneBlock.Family.IPV4),
                    ZonePartition.of(after).segments(ZoneBlock.Family.IPV4), "round " + round);
            for (var z : result.zones()) {
                List<ZoneBlock> own = before.stream().filter(p -> p.zoneId().equals(z.value())).map(ZonePartition.Placed::block).toList();
                assertEquals(List.of(), ZoneMatrixIpamProposal.difference(own, z.blocks()), "lost in round " + round);
                assertEquals(List.of(), ZoneMatrixIpamProposal.difference(z.blocks(), own), "gained in round " + round);
            }
        }
    }

    @Test
    void networksWithoutAZoneAndLinkOnlyOnesAreLeftOutAndCounted() {
        Result result = ZoneMatrixIpamProposal.of(List.of(net("192.0.2.0/28", null), net("192.0.2.16/28", " "),
                new Source("192.0.2.32/28", "Dmz", "Interface Net", false, false, false),
                new Source("192.0.2.48/28", "Dmz", "NODE", false, false, false),
                new Source("192.0.2.64/28", null, "Nat", false, false, false),
                new Source("192.0.2.80/28", "Dmz", null, true, false, false),
                new Source("192.0.2.96/28", "Dmz", null, false, true, false),
                new Source("192.0.2.112/28", "Dmz", "Db", false, false, true)), List.of(), true);
        var c = result.counts();
        assertEquals(8, c.total());
        assertEquals(1, c.used());
        assertEquals(2, c.unzoned());
        assertEquals(3, c.linkOnly());
        assertEquals(1, c.disabled());
        assertEquals(1, c.missing());
        assertEquals(1, c.personZone());
        assertEquals(List.of("192.0.2.0/28", "192.0.2.16/28"), text(result.unzoned()));
        assertEquals(List.of("192.0.2.112/28"), text(only(result, "Dmz").blocks()));
    }

    @Test
    void oneBlockUnderTwoZonesIsAConflictAndGoesIntoNeither() {
        Result result = ZoneMatrixIpamProposal.of(List.of(net("192.0.2.0/25", "Dmz"), net("192.0.2.0/25", "Intranet"),
                net("192.0.2.128/25", "Dmz")), List.of(), true);
        assertEquals(1, result.conflicts().size());
        assertEquals("192.0.2.0/25", result.conflicts().get(0).block().toString());
        assertEquals(List.of("Dmz", "Intranet"), result.conflicts().get(0).values());
        assertEquals(List.of("192.0.2.128/25"), text(only(result, "Dmz").blocks()));
        assertEquals(Status.NOTHING_TO_ADD, only(result, "Intranet").status());
        assertEquals(2, result.counts().conflicted());
        assertEquals(1, result.counts().used());
    }

    @Test
    void anExistingZoneIsComparedByAddressesAndABlockOfAnotherZoneIsLeftOut() {
        Result result = ZoneMatrixIpamProposal.of(List.of(net("192.0.2.0/25", "Dmz"), net("192.0.2.128/25", "Dmz"),
                        net("198.51.100.0/24", "Intranet"), net("203.0.113.0/25", "Extranet"), net("203.0.113.128/25", "Extranet")),
                List.of(zone("Dmz", "192.0.2.0/24"), zone("Intranet", "198.51.100.0/25", "203.0.113.64/26"),
                        zone("Z-OTHER", "203.0.113.0/25")), true);
        assertEquals(Status.SAME, only(result, "Dmz").status(), "two halves and their /24 are the same addresses");
        var intranet = only(result, "Intranet");
        assertEquals(Status.DIFFERS, intranet.status());
        assertEquals(List.of("198.51.100.128/25"), text(intranet.ipamOnly()));
        assertEquals(List.of("203.0.113.64/26"), text(intranet.zoneOnly()));
        var extranet = only(result, "Extranet");
        assertEquals(Status.NEW, extranet.status());
        assertEquals(List.of("203.0.113.0/25"), text(extranet.heldElsewhere()));
        assertEquals(List.of("203.0.113.128/25"), text(extranet.blocks()));
    }

    @Test
    void aNameThatCannotBeAZoneNameOrDiffersOnlyInCaseIsNotAddable() {
        String tooLong = "Z".repeat(65);
        Result result = ZoneMatrixIpamProposal.of(List.of(net("192.0.2.0/28", tooLong), net("192.0.2.16/28", "dmz"),
                net("192.0.2.32/28", "Unassigned")), List.of(zone("Dmz", "198.51.100.0/24")), true);
        assertEquals(Status.NAME_NOT_USABLE, only(result, tooLong).status());
        assertEquals(Status.NAME_NOT_USABLE, only(result, "Unassigned").status());
        assertEquals(Status.NAME_CLASH, only(result, "dmz").status());
    }

    // ------------------------------------------------------------------------------------------------ the route

    private static Network row(String block, String zone, boolean person) {
        return new Network(UUID.nameUUIDFromBytes(block.getBytes()).toString(), IpamNetworkRepository.SOURCE_CSV,
                new ImportRow("default", block, false, null, null,
                        new Attributes(zone, null, null, null, null, null, null, null, null, null)),
                person ? new Assigned(zone, "actor-person", IMPORTED) : Assigned.NONE, Assigned.NONE, Assigned.NONE,
                zone, null, null, null, IMPORTED, null);
    }

    private final ZoneMatrixServiceTest.Memory store = new ZoneMatrixServiceTest.Memory();
    private final ZoneMatrixService service = new ZoneMatrixService(store, new ZoneMatrixService.Principals() {
        @Override public boolean holdsComplianceAdmin(String actor) { return false; }
        @Override public boolean isRoot(String actor) { return false; }
    }, new ObjectMapper(), Clock.fixed(IMPORTED, ZoneOffset.UTC));

    private MockHttpServletResponse read(boolean replayViewer, String roleToken, List<Network> networks) throws Exception {
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).contains(roleToken) ? permitted : denied);
        var controller = new ZoneMatrixController(service, mock(ZoneMatrixRunService.class), rbac, new ActionRegistry());
        IpamNetworkRepository repository = mock(IpamNetworkRepository.class);
        when(repository.all()).thenReturn(networks);
        controller.setIpamNetworks(repository);
        var request = get("/api/v2/zone-matrix/ipam-proposal")
                .requestAttr(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-one");
        if (replayViewer) request.requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return MockMvcBuilders.standaloneSetup(controller).build().perform(request).andReturn().getResponse();
    }

    private static Map<?, ?> json(MockHttpServletResponse response) throws Exception {
        return new ObjectMapper().readValue(response.getContentAsString(), Map.class);
    }

    @Test
    void theRouteComparesWithTheDraftIsOnRecordAndWritesNothing() throws Exception {
        service.createZone("security-1", null, new ZoneMatrixService.ZoneInput("Dmz", null, null, List.of("192.0.2.0/25")));
        int revisions = store.revisions.size();
        var response = read(false, RoleToken.SECURITY_ADMIN,
                List.of(row("192.0.2.0/24", "Dmz", false), row("198.51.100.0/24", "Intranet", true)));
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        var body = json(response);
        assertEquals("DRAFT", body.get("compared_with"));
        assertEquals(2, body.get("draft_revision"));
        assertEquals("2026-12-23T08:00:00Z", body.get("last_import_at"));
        assertEquals(List.of("CSV"), body.get("import_sources"));
        var zones = (List<?>) body.get("zones");
        assertEquals("DIFFERS", ((Map<?, ?>) zones.get(0)).get("status"));
        assertEquals(List.of("192.0.2.128/25"), ((Map<?, ?>) zones.get(0)).get("ipam_only"));
        assertEquals("NEW", ((Map<?, ?>) zones.get(1)).get("status"));
        assertEquals(List.of("198.51.100.0/24"), ((Map<?, ?>) zones.get(1)).get("blocks"));
        assertEquals(1, ((Map<?, ?>) body.get("counts")).get("person_zone"));
        assertEquals(List.of("BLOCKS_VIEW"), store.access);
        assertEquals(revisions, store.revisions.size(), "a preview writes no draft revision");
    }

    @Test
    void theMaskedPersonaGetsCountsAndMaskedValuesAndNoBlock() throws Exception {
        service.createZone("security-1", null, new ZoneMatrixService.ZoneInput("Dmz", null, null, List.of("192.0.2.0/25")));
        var response = read(true, RoleToken.REPLAY_VIEWER, List.of(row("192.0.2.0/24", "Dmz", false),
                row("198.51.100.0/24", "Bank Text Zone", false), row("203.0.113.0/24", "Dmz", false),
                row("203.0.113.0/24", "Intranet", false), row("192.0.2.64/26", null, false)));
        assertEquals(200, response.getStatus());
        String text = response.getContentAsString();
        assertFalse(text.contains("192.0.2.") || text.contains("198.51.100.") || text.contains("203.0.113."), "no block");
        assertFalse(text.contains("Bank Text Zone"));
        var body = json(response);
        assertNull(body.get("compared_with"));
        assertNull(body.get("draft_revision"));
        assertEquals(1, body.get("conflict_count"));
        assertEquals(List.of("Other", "Dmz", "Intranet"),
                ((List<?>) body.get("zones")).stream().map(z -> ((Map<?, ?>) z).get("value")).toList());
        assertTrue(((List<?>) body.get("zones")).stream().allMatch(z -> "NOT_COMPARED".equals(((Map<?, ?>) z).get("status"))));
        assertEquals(1, ((Map<?, ?>) body.get("counts")).get("unzoned"));
        assertEquals(List.of(), store.access);
    }

    @Test
    void aCallerWithoutTheBlocksRightIsRefusedAndAFailedAuditRefusesTheView() throws Exception {
        var refused = read(false, RoleToken.VIEWER, List.of(row("192.0.2.0/24", "Dmz", false)));
        assertEquals(403, refused.getStatus());
        assertEquals("ZONE_BLOCKS_NOT_PERMITTED", json(refused).get("error"));
        store.failAccess = true;
        var unaudited = read(false, RoleToken.SECURITY_ADMIN, List.of(row("192.0.2.0/24", "Dmz", false)));
        assertEquals(503, unaudited.getStatus());
        assertFalse(unaudited.getContentAsString().contains("192.0.2."));
    }
}
