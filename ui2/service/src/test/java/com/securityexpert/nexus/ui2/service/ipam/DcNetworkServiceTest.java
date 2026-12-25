package com.securityexpert.nexus.ui2.service.ipam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTarget;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTargets;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.routes.PlatformRoutes;

/** The data center network table over in-memory rows. Synthetic values only (documentation address ranges). */
class DcNetworkServiceTest {

    private static final String ENGLISH = "VLAN id,VLAN name,network,VRF,VLAN group,tenant,second-site network\n";
    private static final String TURKISH = "VLAN ID;VLAN Adı;Ağ;VRF;VLAN Grubu;Kiracı;İkinci Site Ağı\n";
    private static final String ACTOR = "actor-synthetic";

    private final Store store = new Store();
    private List<PolicyTarget> known = List.of(
            new PolicyTarget("policy-1", "source-1", "FW-TANGO-04-policy", "container-1", "PAN", List.of()),
            new PolicyTarget("policy-2", "source-1", "FW-JULIET-06-policy", "container-2", "CP", List.of()));
    private final DcNetworkService service = new DcNetworkService(store, () -> new PolicyTargets(known, true),
            Clock.fixed(Instant.parse("2026-12-24T10:00:00Z"), ZoneOffset.UTC));

    private static byte[] english(String... rows) {
        return (ENGLISH + String.join("\n", rows) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] turkish(String... rows) {
        return ("\uFEFF" + TURKISH + String.join("\r\n", rows) + "\r\n").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] sample() {
        return english(
                "100,synthetic-app,192.0.2.0/24,VRF-ALPHA,group-a,tenant-a,198.51.100.0/24",
                "101,synthetic-db,192.0.2.64/26,VRF-BRAVO,group-a,tenant-a,",
                "102,synthetic-mgmt,203.0.113.0/25,VRF-CHARLIE,group-b,tenant-a,-",
                "103,synthetic-twice,203.0.113.128/25,VRF-ALPHA,group-b,tenant-a,",
                "104,synthetic-twice,203.0.113.128/25,VRF-BRAVO,group-b,tenant-a,");
    }

    private Map<String, Object> commit(byte[] file) {
        return service.commit(ACTOR, file, (String) service.preview(file).get("fileSha256"));
    }

    /** A first target for the rows of a VRF with tenant {@code tenant}; the second target stays as stored. */
    private void map(String vrf, String tenant, String target, String policy) {
        save(new DcNetworkService.VrfInput(vrf, tenant, target, policy, null, null));
    }

    private void map(String vrf, String target, String policy) {
        map(vrf, "tenant-a", target, policy);
    }

    private void second(String vrf, String tenant, String target, String policy, String secondTarget, String secondPolicy) {
        save(new DcNetworkService.VrfInput(vrf, tenant, target, policy, secondTarget, secondPolicy));
    }

    private Map<String, Object> save(DcNetworkService.VrfInput... inputs) {
        return service.saveMapping(ACTOR, List.of(inputs));
    }

    private Object policyId(String query) {
        @SuppressWarnings("unchecked")
        Map<String, Object> policy = (Map<String, Object>) lookup(query).get("policy");
        return policy == null ? null : policy.get("id");
    }

    private static Map<String, Object> key(String vrf, String tenant, int rows) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("vrf", vrf);
        entry.put("tenant", tenant);
        entry.put("rows", rows);
        return entry;
    }

    private Map<String, Object> lookup(String query) {
        return service.lookupAnswer(query, true, false);
    }

    private Object status(String query) {
        return lookup(query).get("status");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> answer, String key) {
        return (List<Map<String, Object>>) answer.get(key);
    }

    @Test
    void semicolonsAndTurkishHeadersReadLikeCommasAndEnglishOnes() {
        commit(turkish("100;synthetic-app;192.0.2.0/255.255.255.0;VRF-ALPHA;group-a;tenant-a;198.51.100.0/24",
                "101;\"synthetic; quoted\";203.0.113.0/24;VRF-BRAVO;group-a;tenant-a;"));
        var turkishRows = store.rows.stream().map(DcNetworkRepository.Stored::row).toList();

        Map<String, Object> preview = service.preview(english(
                "100,synthetic-app,192.0.2.0/24,VRF-ALPHA,group-a,tenant-a,198.51.100.0/24",
                "101,\"synthetic; quoted\",203.0.113.0/24,VRF-BRAVO,group-a,tenant-a,"));

        assertEquals(2, turkishRows.size());
        assertEquals("192.0.2.0/24", turkishRows.get(0).network());
        assertEquals("198.51.100.0/24", turkishRows.get(0).secondSiteNetwork());
        assertEquals("synthetic; quoted", turkishRows.get(1).vlanName());
        assertEquals(2L, preview.get("networksUnchanged"));
        assertEquals(0L, preview.get("networksChanged"));
        assertEquals(List.of(), preview.get("missingColumns"));
    }

    @Test
    void anUnreadableNetworkIsListedByRowAndTheRestIsLoaded() {
        Map<String, Object> committed = commit(english(
                "1,a,192.0.2.0/24,VRF-ALPHA,g,t,",
                "2,b,192.0.2.5/24,VRF-ALPHA,g,t,",
                "3,c,not a network,VRF-ALPHA,g,t,",
                "4,d,192.0.2.0,VRF-ALPHA,g,t,",
                "5,e,198.51.100.0/24,VRF-BRAVO,g,t,somewhere"));

        assertEquals(5, committed.get("rows"));
        assertEquals(2, committed.get("accepted"));
        assertEquals(3L, committed.get("skipped"));
        assertEquals(List.of(Map.of("row", 3, "reason", "NETWORK", "loaded", false),
                Map.of("row", 4, "reason", "NETWORK", "loaded", false),
                Map.of("row", 5, "reason", "NETWORK", "loaded", false),
                Map.of("row", 6, "reason", "SECOND_SITE_NETWORK", "loaded", true)), list(committed, "unreadableRows"));
        assertFalse(committed.toString().contains("192.0.2"), "row numbers and words only");
        assertEquals(2, store.rows.size());
    }

    @Test
    void aFileWithoutTheNetworkOrVrfColumnIsRefusedWholeAndNothingChanges() {
        commit(sample());
        byte[] wrong = "VLAN id,network,tenant\n1,192.0.2.0/24,t\n".getBytes(StandardCharsets.UTF_8);

        var refusal = assertThrows(IpamNetworkService.Refusal.class, () -> service.preview(wrong));
        assertEquals("MISSING_COLUMN", refusal.body().get("error"));
        var none = assertThrows(IpamNetworkService.Refusal.class,
                () -> commit(english("1,a,nothing,VRF-ALPHA,g,t,")));
        assertEquals("NO_VALID_ROW", none.body().get("error"));
        assertEquals(5, store.rows.size());
    }

    @Test
    void aNewUploadReplacesTheTableAfterAPreviewWithCounts() {
        commit(sample());
        map("VRF-ALPHA", "POLICY", "policy-1");
        byte[] next = english(
                "100,synthetic-app,192.0.2.0/24,VRF-ALPHA,group-a,tenant-a,198.51.100.0/24",
                "101,synthetic-db,192.0.2.64/26,VRF-DELTA,group-a,tenant-a,",
                "200,synthetic-new,203.0.113.64/26,VRF-ALPHA,group-b,tenant-a,");

        Map<String, Object> preview = service.preview(next);
        assertEquals(5, store.rows.size(), "the dry run writes nothing");
        assertEquals(1L, preview.get("networksAdded"));
        assertEquals(2L, preview.get("networksRemoved"));
        assertEquals(1L, preview.get("networksChanged"));
        assertEquals(1L, preview.get("networksUnchanged"));
        assertEquals(List.of(key("VRF-DELTA", "tenant-a", 1)), preview.get("unmappedKeys"));
        assertEquals(List.of(key("VRF-ALPHA", "tenant-a", 1)), preview.get("unmappedSecondSiteKeys"));

        var refusal = assertThrows(IpamNetworkService.Refusal.class, () -> service.commit(ACTOR, next, "0".repeat(64)));
        assertEquals(409, refusal.status());

        commit(next);
        assertEquals(3, store.rows.size(), "the earlier table is gone as a whole");
        assertEquals("NOT_IN_TABLE", status("203.0.113.1"));
        assertEquals("POLICY", status("203.0.113.65"), "the mapping outlives the upload");
    }

    @Test
    void theLongestMatchingNetworkDecidesAndTheSecondSiteNeverTakesTheFirstTarget() {
        commit(sample());
        map("VRF-ALPHA", "POLICY", "policy-1");
        map("VRF-BRAVO", "SWITCH", null);

        assertEquals("POLICY", status("192.0.2.5"));
        assertEquals("SWITCH_NO_FIREWALL", status("192.0.2.70"));
        assertEquals("SWITCH_NO_FIREWALL", status("192.0.2.64/26"));
        assertEquals("FIRST", lookup("192.0.2.5").get("site"));
        Map<String, Object> unmapped = lookup("198.51.100.9");
        assertEquals("VRF_NOT_MAPPED_SECOND_SITE", unmapped.get("status"));
        assertEquals("SECOND", unmapped.get("site"));
        assertFalse(unmapped.containsKey("policy"), "never the first site's firewall");
        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "POLICY", "policy-2");
        Map<String, Object> second = lookup("198.51.100.9");
        assertEquals("POLICY", second.get("status"));
        assertEquals("SECOND", second.get("site"));
        assertEquals("policy-1", policyId("192.0.2.5"), "the first site keeps its own");
        assertEquals(true, list(second, "matches").get(0).get("secondSite"));
        assertEquals("198.51.100.0/24", list(second, "matches").get(0).get("network"));
        assertEquals(Map.of("id", "policy-2", "known", true, "name", "FW-JULIET-06-policy", "containerName", "container-2",
                "vendor", "CP"), second.get("policy"));
        assertEquals("2026-12-24T10:00:00Z", second.get("tableUploadedAt"));
    }

    @Test
    void aRangeIsAnsweredOnlyWhenAllOfItAnswersTheSame() {
        commit(sample());
        map("VRF-ALPHA", "POLICY", "policy-1");

        assertEquals("POLICY", status("192.0.2.1-192.0.2.63"));
        assertEquals("RANGE_SPANS_VRFS", status("192.0.2.0/24"), "a /26 inside belongs to another VRF");
        assertEquals("RANGE_SPANS_VRFS", status("192.0.2.60-192.0.2.70"));
        assertEquals("VRF_NOT_MAPPED", status("192.0.2.64-192.0.2.127"), "all of it is in the narrower network");
        Map<String, Object> partly = lookup("192.0.1.250-192.0.2.5");
        assertEquals("NOT_IN_TABLE", partly.get("status"));
        assertEquals(true, partly.get("partlyInTable"));
        assertEquals("NOT_IN_TABLE", status("10.0.0.1"));
        assertEquals(false, lookup("10.0.0.1").get("partlyInTable"));
        assertThrows(IpamNetworkService.Refusal.class, () -> lookup("192.0.2.9-192.0.2.1"));
        assertThrows(IpamNetworkService.Refusal.class, () -> lookup("synthetic"));
    }

    @Test
    void theSameNetworkWithTwoVrfsIsAConflictNeverOneOfThem() {
        commit(sample());
        map("VRF-ALPHA", "POLICY", "policy-1");
        map("VRF-BRAVO", "POLICY", "policy-1");

        Map<String, Object> conflict = lookup("203.0.113.200");
        assertEquals("CONFLICT", conflict.get("status"), "even when both VRFs name the same policy");
        assertEquals(List.of("VRF-ALPHA", "VRF-BRAVO"), conflict.get("vrfs"));
        assertFalse(conflict.containsKey("policy"));
        assertFalse(conflict.containsKey("site"));
        assertEquals(1, service.preview(sample()).get("conflictNetworks"));
    }

    @Test
    void theSameVrfOfTwoTenantsHasTwoPoliciesAndARowWithoutATenantIsItsOwnKey() {
        commit(english("1,a,192.0.2.0/24,VRF-ALPHA,g,tenant-a,", "2,b,198.51.100.0/24,VRF-ALPHA,g,tenant-b,",
                "3,c,203.0.113.0/25,VRF-ALPHA,g,,"));
        map("VRF-ALPHA", "tenant-a", "POLICY", "policy-1");
        map("VRF-ALPHA", "tenant-b", "POLICY", "policy-2");

        assertEquals("policy-1", policyId("192.0.2.1"));
        assertEquals("policy-2", policyId("198.51.100.1"));
        assertEquals("VRF_NOT_MAPPED", status("203.0.113.1"), "no tenant is a key of its own");
        map("VRF-ALPHA", null, "SWITCH", null);
        assertEquals("SWITCH_NO_FIREWALL", status("203.0.113.1"));
        map("VRF-ALPHA", "tenant-b", "NONE", null);
        assertEquals("VRF_NOT_MAPPED", status("198.51.100.1"));
        assertEquals("policy-1", policyId("192.0.2.1"), "only that key was removed");
    }

    @Test
    void aMappingFromBeforeTheTenantAnswersOnlyRowsWithoutOne() {
        commit(english("1,a,192.0.2.0/24,VRF-ALPHA,g,tenant-a,", "2,b,198.51.100.0/24,VRF-ALPHA,g,,203.0.113.0/24"));
        store.saveMappings(ACTOR, List.of(new DcNetworkRepository.VrfMapping("VRF-ALPHA", null,
                DcNetworkRepository.Target.POLICY, "policy-1", null, null)), List.of());

        assertEquals("VRF_NOT_MAPPED", status("192.0.2.1"));
        assertEquals("policy-1", policyId("198.51.100.1"));
        assertEquals("VRF_NOT_MAPPED_SECOND_SITE", status("203.0.113.1"));
    }

    @Test
    void theSecondTargetIsSetKeptAndRemovedApartFromTheFirst() {
        commit(english("1,a,192.0.2.0/24,VRF-ALPHA,g,tenant-a,198.51.100.0/24"));
        second("VRF-ALPHA", "tenant-a", "SWITCH", null, "POLICY", "policy-2");

        assertEquals("SWITCH_NO_FIREWALL", status("192.0.2.1"), "a switch at one site");
        assertEquals("policy-2", policyId("198.51.100.1"), "a firewall at the other");
        map("VRF-ALPHA", "POLICY", "policy-1");
        assertEquals("policy-2", policyId("198.51.100.1"), "a change that leaves secondTarget out keeps it");
        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "SWITCH", null);
        assertEquals("SWITCH_NO_FIREWALL", status("198.51.100.1"));
        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "NONE", null);
        assertEquals("VRF_NOT_MAPPED_SECOND_SITE", status("198.51.100.1"));

        for (DcNetworkService.VrfInput wrong : new DcNetworkService.VrfInput[] {
                new DcNetworkService.VrfInput("VRF-ALPHA", "tenant-a", "SWITCH", null, "POLICY", null),
                new DcNetworkService.VrfInput("VRF-ALPHA", "tenant-a", "SWITCH", null, null, "policy-1"),
                new DcNetworkService.VrfInput("VRF-ALPHA", "tenant-a", "SWITCH", null, "SWITCH", "policy-1"),
                new DcNetworkService.VrfInput("VRF-ALPHA", "tenant-a", "NONE", null, "SWITCH", null)}) {
            assertThrows(IpamNetworkService.Refusal.class, () -> save(wrong), wrong.toString());
        }
        var twice = new DcNetworkService.VrfInput("VRF-ALPHA", "tenant-a", "SWITCH", null, null, null);
        assertThrows(IpamNetworkService.Refusal.class, () -> save(twice, twice));
        assertEquals("policy-1", policyId("192.0.2.1"), "a refused request changes nothing");
    }

    @Test
    void aSecondSiteNetworkThatIsARowOfItsOwnIsDecidedByThatRow() {
        commit(english("1,a,192.0.2.0/24,VRF-ALPHA,g,tenant-a,198.51.100.0/24",
                "2,b,198.51.100.0/24,VRF-CHARLIE,g,tenant-b,"));
        map("VRF-ALPHA", "tenant-a", "POLICY", "policy-1");

        assertEquals("VRF_NOT_MAPPED", status("198.51.100.1"), "the own row's key is not mapped");
        map("VRF-CHARLIE", "tenant-b", "POLICY", "policy-2");
        assertEquals("policy-2", policyId("198.51.100.1"), "no second target: nothing to differ from");
        assertEquals("FIRST", lookup("198.51.100.1").get("site"));
        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "POLICY", "policy-2");
        assertEquals("policy-2", policyId("198.51.100.1"), "the two targets agree");
        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "POLICY", "policy-1");
        assertEquals("CONFLICT", status("198.51.100.1"));
        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "SWITCH", null);
        assertEquals("CONFLICT", status("198.51.100.1"));
        assertEquals("policy-1", policyId("192.0.2.1"));
        assertEquals(1, service.preview(english("1,a,192.0.2.0/24,VRF-ALPHA,g,tenant-a,198.51.100.0/24",
                "2,b,198.51.100.0/24,VRF-CHARLIE,g,tenant-b,")).get("conflictNetworks"));
        Map<String, Object> first = list(service.list(0, 100, true, false), "rows").get(0);
        assertEquals("192.0.2.0/24", first.get("network"));
        assertEquals("POLICY", first.get("status"));
        assertEquals("CONFLICT", first.get("secondSiteStatus"));
        assertEquals(true, first.get("conflict"));
    }

    @Test
    void rowsThatShareANetworkAndDoNotAgreeAreNeverAnsweredByOneOfThem() {
        commit(english("1,a,192.0.2.0/24,VRF-ALPHA,g,tenant-a,", "2,b,192.0.2.0/24,VRF-ALPHA,g,tenant-b,"));
        map("VRF-ALPHA", "tenant-a", "POLICY", "policy-1");
        assertEquals("VRF_NOT_MAPPED", status("192.0.2.1"), "one of the two keys is not mapped");
        map("VRF-ALPHA", "tenant-b", "POLICY", "policy-1");
        assertEquals("policy-1", policyId("192.0.2.1"));
        map("VRF-ALPHA", "tenant-b", "POLICY", "policy-2");
        assertEquals("CONFLICT", status("192.0.2.1"));
    }

    @Test
    void aRangeOverKeysThatAnswerDifferentlyIsNotAnswered() {
        commit(english("1,a,192.0.2.0/25,VRF-ALPHA,g,tenant-a,", "2,b,192.0.2.128/25,VRF-ALPHA,g,tenant-b,"));
        map("VRF-ALPHA", "tenant-a", "POLICY", "policy-1");
        assertEquals("RANGE_SPANS_VRFS", status("192.0.2.0/24"));
        map("VRF-ALPHA", "tenant-b", "POLICY", "policy-2");
        assertEquals("RANGE_SPANS_VRFS", status("192.0.2.0/24"));
        map("VRF-ALPHA", "tenant-b", "POLICY", "policy-1");
        assertEquals("policy-1", policyId("192.0.2.0/24"));
    }

    @Test
    void theUnmappedKeysAreCountedForEachSite() {
        byte[] file = english("1,a,192.0.2.0/26,VRF-ALPHA,g,tenant-a,198.51.100.0/26",
                "2,b,192.0.2.64/26,VRF-ALPHA,g,tenant-a,198.51.100.64/26",
                "3,c,192.0.2.128/26,VRF-ALPHA,g,tenant-b,",
                "4,d,192.0.2.192/26,VRF-BRAVO,g,,203.0.113.0/26",
                "5,e,203.0.113.64/26,VRF-BRAVO,g,,203.0.113.128/26",
                // its second-site network is a row of its own, which decides: no second target is needed for it
                "6,f,203.0.113.128/26,VRF-CHARLIE,g,tenant-a,203.0.113.64/26");
        commit(file);

        Map<String, Object> preview = service.preview(file);
        assertEquals(4, preview.get("keys"));
        assertEquals(List.of(key("VRF-ALPHA", "tenant-a", 2), key("VRF-ALPHA", "tenant-b", 1), key("VRF-BRAVO", null, 2),
                key("VRF-CHARLIE", "tenant-a", 1)), preview.get("unmappedKeys"));
        assertEquals(List.of(key("VRF-ALPHA", "tenant-a", 2), key("VRF-BRAVO", null, 1)),
                preview.get("unmappedSecondSiteKeys"));

        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "SWITCH", null);
        map("VRF-BRAVO", null, "SWITCH", null);
        Map<String, Object> mapping = service.mapping(true, true, false);
        assertEquals(2, mapping.get("unmapped"));
        assertEquals(1, mapping.get("unmappedSecondSite"));
        assertEquals(List.of(key("VRF-ALPHA", "tenant-b", 1), key("VRF-CHARLIE", "tenant-a", 1)), mapping.get("unmappedKeys"));
        assertEquals(List.of(key("VRF-BRAVO", null, 1)), mapping.get("unmappedSecondSiteKeys"));
        Map<String, Object> alpha = list(mapping, "entries").get(0);
        assertEquals(2, alpha.get("secondSiteRows"));
        assertEquals("POLICY", alpha.get("target"));
        assertEquals("SWITCH", alpha.get("secondTarget"));
    }

    @Test
    void anUnmappedVrfIsSaidAndNothingIsGuessedFromAName() {
        commit(english("1,a,192.0.2.0/24,FW-TANGO-04-policy,g,tenant-a,", "2,b,198.51.100.0/24,,g,tenant-a,"));

        assertEquals("VRF_NOT_MAPPED", status("192.0.2.1"), "a VRF named like a policy is not mapped to it");
        assertEquals("VRF_NOT_MAPPED", status("198.51.100.1"), "a row without a VRF");
        Map<String, Object> mapping = service.mapping(true, true, false);
        assertEquals(List.of(key("FW-TANGO-04-policy", "tenant-a", 1)), mapping.get("unmappedKeys"));
        assertEquals(2, list(mapping, "knownPolicies").size());

        var unknown = assertThrows(IpamNetworkService.Refusal.class, () -> map("FW-TANGO-04-policy", "POLICY", "policy-9"));
        assertEquals("POLICY_NOT_KNOWN", unknown.body().get("error"));
        assertThrows(IpamNetworkService.Refusal.class, () -> map("FW-TANGO-04-policy", "SWITCH", "policy-1"));

        map("fw-tango-04-policy", "SWITCH", null);
        assertEquals("VRF_NOT_MAPPED", status("192.0.2.1"), "a VRF is compared as written");
        map("FW-TANGO-04-policy", "POLICY", "policy-2");
        assertEquals("POLICY", status("192.0.2.1"));

        known = List.of();
        assertEquals(Map.of("id", "policy-2", "known", false), lookup("192.0.2.1").get("policy"),
                "a policy that is no longer stored is said so");
        map("FW-TANGO-04-policy", "NONE", null);
        assertEquals("VRF_NOT_MAPPED", status("192.0.2.1"));
    }

    @Test
    void aCallerWithoutPolicyReadGetsNoPolicyNames() {
        commit(sample());
        map("VRF-ALPHA", "POLICY", "policy-1");

        assertEquals(Map.of("id", "policy-1"), service.lookupAnswer("192.0.2.5", false, false).get("policy"));
        Map<String, Object> mapping = service.mapping(true, false, false);
        assertFalse(mapping.containsKey("knownPolicies"));
        assertFalse(mapping.toString().contains("FW-TANGO"));
    }

    @Test
    void theMaskedViewHoldsNoNetworkNameOrVrfAndAsksForNoAddress() {
        commit(sample());
        second("VRF-ALPHA", "tenant-a", "POLICY", "policy-1", "POLICY", "policy-2");

        Map<String, Object> list = service.list(0, 100, true, true);
        Map<String, Object> mapping = service.mapping(true, true, true);

        assertEquals(5, list.get("total"));
        assertEquals(false, list.get("canManage"));
        for (String text : new String[] {list.toString(), mapping.toString()}) {
            for (String secret : new String[] {"192.0.2", "198.51.100", "203.0.113", "VRF-", "synthetic", "group-", "tenant-",
                    "FW-TANGO", "FW-JULIET", "policy-1", "policy-2"}) {
                assertFalse(text.contains(secret), secret);
            }
        }
        assertEquals(2, mapping.get("unmapped"));
        assertEquals(0, mapping.get("unmappedSecondSite"));
        assertEquals(1L, mapping.get("toPolicy"));
        assertEquals(1L, mapping.get("secondSiteToPolicy"));
        var refusal = assertThrows(IpamNetworkService.Refusal.class, () -> service.lookupAnswer("192.0.2.5", true, true));
        assertEquals(403, refusal.status());

        List<Map<String, Object>> raw = list(service.list(0, 100, true, false), "rows");
        assertEquals("192.0.2.0/24", raw.get(0).get("network"));
        assertEquals("POLICY", raw.get(0).get("status"));
        assertEquals(2, raw.stream().filter(r -> r.get("status").equals("CONFLICT")).count());
        assertNull(list(list, "rows").get(0).get("network"));
    }

    @Test
    void theRightsAreThoseOfTheIpamUpload() {
        var routes = PlatformRoutes.ACTION_ID_BY_ROUTE;
        for (String write : new String[] {"POST /api/v2/ipam/dc-networks/preview", "POST /api/v2/ipam/dc-networks/commit",
                "PUT /api/v2/ipam/vrf-mapping"}) {
            assertEquals(routes.get("POST /api/v2/ipam/imports/commit"), routes.get(write), write);
            assertEquals(ActionRegistry.LABEL_WRITE, routes.get(write), write);
        }
        for (String read : new String[] {"GET /api/v2/ipam/dc-networks", "GET /api/v2/ipam/dc-networks/lookup",
                "GET /api/v2/ipam/vrf-mapping"}) {
            assertEquals(routes.get("GET /api/v2/ipam/networks"), routes.get(read), read);
        }
    }

    /** The table and the mapping in memory; the same contract as the database one. */
    private static final class Store implements DcNetworkRepository {
        private final List<Stored> rows = new ArrayList<>();
        private final Map<VrfKey, VrfMapping> mappings = new LinkedHashMap<>();

        @Override
        public List<Stored> rows() {
            return List.copyOf(rows);
        }

        @Override
        public void replace(String actor, Instant at, List<Row> next) {
            rows.clear();
            next.forEach(row -> rows.add(new Stored("row-" + rows.size(), row, at)));
        }

        @Override
        public List<VrfMapping> mappings() {
            return List.copyOf(mappings.values());
        }

        @Override
        public void saveMappings(String actor, List<VrfMapping> set, List<VrfKey> removed) {
            set.forEach(mapping -> mappings.put(mapping.key(), mapping));
            removed.forEach(mappings::remove);
        }
    }
}
