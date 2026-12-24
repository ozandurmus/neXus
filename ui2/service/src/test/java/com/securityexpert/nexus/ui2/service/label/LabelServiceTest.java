package com.securityexpert.nexus.ui2.service.label;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Field;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Mapping;
import com.securityexpert.nexus.ui2.persistence.label.ConnectedNetworkRepository.ConnectedAddress;
import com.securityexpert.nexus.ui2.persistence.label.ConnectedNetworkRepository.NetworkMatch;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.DeviceTarget;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTarget;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTargets;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** Suggestions, decisions, removal and the masked answers. Every name and address here is made up. */
class LabelServiceTest {

    private static final String ACTOR = "fp-admin";
    private static final byte[] KEY = "synthetic-label-service-test-key".getBytes(StandardCharsets.UTF_8);

    private final Store store = new Store();
    private final List<DeviceTarget> devices = new ArrayList<>();
    private final List<PolicyTarget> policies = new ArrayList<>();
    private boolean policiesComplete = true;
    private LabelService service;
    private static final Instant NOW = Instant.parse("2026-12-24T12:00:00Z");
    private static final Instant FRESH = NOW.minus(Duration.ofHours(5));
    private static final Instant OLD = NOW.minus(Duration.ofDays(3));
    private final List<ConnectedAddress> addresses = new ArrayList<>();

    @BeforeEach
    void setUp() {
        store.group("purpose", "Purpose", "PURPOSE");
        store.group("environment", "Environment", "ENVIRONMENT");
        store.label("app", "purpose", "App", "APP", "app", "apps");
        store.label("dmz", "purpose", "DMZ", "DMZ", "dmz");
        store.label("prod", "environment", "Production", "PRODUCTION", "prod", "prd");
        store.label("test", "environment", "Test/ODM", "TEST_ODM", "test", "tst");
        LabelTargets targets = new LabelTargets() {
            @Override
            public List<DeviceTarget> devices() {
                return List.copyOf(devices);
            }

            @Override
            public PolicyTargets policies() {
                return new PolicyTargets(policies, policiesComplete);
            }
        };
        store.label("mgmt", "purpose", "Management", "MANAGEMENT", "mgmt");
        List<Mapping> mapping = List.of(new Mapping(Field.ROLE, "App", "app"), new Mapping(Field.ZONE, "Dmz", "dmz"),
                new Mapping(Field.ROLE, "Management", "mgmt"), new Mapping(Field.ENVIRONMENT, "Production", "prod"),
                new Mapping(Field.ENVIRONMENT, "Test", "test"), new Mapping(Field.ZONE, "Kestrelzone", "dmz"));
        service = new LabelService(store, targets, new TopologyNamePseudonymizer(KEY), new SubnetPreservingIpMasker(KEY),
                ids -> addresses.stream().filter(a -> ids.contains(a.deviceId())).toList(), () -> mapping,
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static NetworkMatch network(String zone, String role, String environment) {
        return new NetworkMatch(zone, role, environment, List.of());
    }

    private void address(String deviceId, Instant at, String context, String interfaceName, String ip, NetworkMatch... matches) {
        addresses.add(new ConnectedAddress(deviceId, at, context, interfaceName,
                interfaceName.equals("lo") ? "loopback" : "physical", ip, List.of(matches)));
    }

    private void connected(String deviceId, String interfaceName, NetworkMatch... matches) {
        address(deviceId, FRESH, "physical", interfaceName, "198.51.100." + (addresses.size() + 1), matches);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> deviceRow(String id, boolean masked) {
        return list(service.targets(true, false, masked), "devices").stream().filter(r -> r.get("id").equals(id))
                .findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> counts(Map<String, Object> run) {
        return (Map<String, Object>) run.get("networkEvidence");
    }

    @Test
    void theConnectedNetworksGiveClusterMembersTheSameLabelsAndSayWhy() {
        firewall("d1", "tango-01", "tango-cluster");
        firewall("d2", "tango-02", "tango-cluster");
        connected("d1", "eth1", network("Dmz", "App", "Production"));
        connected("d2", "eth1", network("Dmz", "App", "Production"));
        address("d2", FRESH, "3", "eth2", "198.51.100.90", network(null, "App", null));

        Map<String, Object> run = service.suggestFromNetworks(ACTOR);

        assertEquals(Set.of("d1 app SUGGESTED", "d1 dmz SUGGESTED", "d1 prod SUGGESTED", "d2 app SUGGESTED",
                "d2 dmz SUGGESTED", "d2 prod SUGGESTED"), rows());
        assertEquals(6, run.get("added"));
        assertEquals(3, counts(run).get("suggesting"));
        assertTrue(store.assignments().stream().allMatch(a -> a.source().equals("NETWORK_SUGGESTION")));
        Map<String, Object> app = list(deviceRow("d1", false), "labels").stream()
                .filter(l -> l.get("labelId").equals("app")).findFirst().orElseThrow();
        Map<?, ?> reason = (Map<?, ?>) app.get("network");
        assertEquals(2, reason.get("interfaces"), "the same interface of two members is one");
        assertEquals(1, reason.get("virtualSystems"));
        assertEquals(List.of(Map.of("attribute", "ROLE", "value", "App")), reason.get("values"));
        assertEquals(FRESH.toString(), reason.get("collectedAt"));
        assertEquals(false, reason.get("stale"));
    }

    @Test
    void linksManagementSyncLoopbackAndUnmatchedAddressesGiveNothingAndAreCounted() {
        firewall("d1", "tango-01", null);
        NetworkMatch management = network(null, "Management", "Production");
        // The managed address (192.0.2.10) marks its interface, whatever its name; a name marks one too.
        address("d1", FRESH, "physical", "eth0", "192.0.2.10", management);
        connected("d1", "Mgmt", management);
        connected("d1", "eth1", network("Dmz", "Interface Net", null));
        connected("d1", "eth2", network("Dmz", "Nat", null));
        connected("d1", "eth3", network("Dmz", "node", null));
        connected("d1", "Sync", network("Dmz", null, null));
        address("d1", FRESH, "physical", "lo", "127.0.0.1", network("Dmz", null, null));
        address("d1", FRESH, "physical", "eth4", "169.254.3.4", network("Dmz", null, null));
        connected("d1", "eth5");
        connected("d1", "eth6", network(null, "App", null), network("Dmz", null, null));
        connected("d1", "eth7", network(null, null, null));

        Map<String, Object> run = service.suggestFromNetworks(ACTOR);

        assertEquals(Set.of(), rows());
        Map<String, Object> counts = counts(run);
        assertEquals(11, counts.get("addresses"));
        assertEquals(2, counts.get("management"));
        assertEquals(3, counts.get("linkNetwork"));
        assertEquals(1, counts.get("sync"));
        assertEquals(1, counts.get("loopback"));
        assertEquals(1, counts.get("linkLocal"));
        assertEquals(1, counts.get("noNetwork"));
        assertEquals(1, counts.get("viewsDisagree"));
        assertEquals(1, counts.get("noValue"));
    }

    @Test
    void aDataInterfaceOnAManagementNetworkStillGivesManagement() {
        firewall("d1", "tango-01", null);
        connected("d1", "eth3", network(null, "Management", null));
        service.suggestFromNetworks(ACTOR);
        assertEquals(Set.of("d1 mgmt SUGGESTED"), rows());
    }

    @Test
    void oldOrMissingInventoryGivesNoNewSuggestionWithdrawsNoneAndSaysSo() {
        firewall("d1", "tango-01", null);
        firewall("d2", "tango-02", null);
        connected("d1", "eth1", network("Dmz", null, null));
        service.suggestFromNetworks(ACTOR);
        addresses.clear();
        address("d1", OLD, "physical", "eth1", "198.51.100.7", network(null, "App", null));

        Map<String, Object> run = service.suggestFromNetworks(ACTOR);

        assertEquals(Set.of("d1 dmz SUGGESTED"), rows());
        assertEquals(1, counts(run).get("devicesStale"));
        assertEquals(1, counts(run).get("devicesMissing"));
        assertEquals("STALE", ((Map<?, ?>) deviceRow("d1", false).get("networkInventory")).get("state"));
        assertEquals("MISSING", ((Map<?, ?>) deviceRow("d2", false).get("networkInventory")).get("state"));

        addresses.clear();
        connected("d1", "eth1", network(null, "App", null));
        service.suggestFromNetworks(ACTOR);
        assertEquals(Set.of("d1 app SUGGESTED"), rows(), "fresh inventory withdraws what it no longer gives");
    }

    @Test
    void aClusterWithOneOldMemberSuggestsFromTheFreshOneAndWithdrawsNothing() {
        firewall("d1", "tango-01", "tango-cluster");
        firewall("d2", "tango-02", "tango-cluster");
        connected("d1", "eth1", network("Dmz", null, null));
        connected("d2", "eth1", network("Dmz", null, null));
        service.suggestFromNetworks(ACTOR);
        addresses.clear();
        connected("d1", "eth1", network(null, "App", null));
        address("d2", OLD, "physical", "eth1", "198.51.100.7", network("Dmz", null, null));

        service.suggestFromNetworks(ACTOR);

        assertEquals(Set.of("d1 dmz SUGGESTED", "d2 dmz SUGGESTED", "d1 app SUGGESTED", "d2 app SUGGESTED"), rows());
        assertEquals("PARTIAL", ((Map<?, ?>) deviceRow("d2", false).get("networkInventory")).get("state"));
    }

    @Test
    void decisionsStayAndTheNameRunLeavesNetworkSuggestionsAlone() {
        firewall("d1", "tango-app-01", null);
        connected("d1", "eth1", network("Dmz", "App", "Production"));
        service.suggest(ACTOR);
        service.suggestFromNetworks(ACTOR);
        reject("DEVICE", "d1", "dmz");
        approve("DEVICE", "d1", "app");

        service.suggest(ACTOR);
        Map<String, Object> again = service.suggestFromNetworks(ACTOR);

        assertEquals(0, again.get("added"));
        assertEquals(0, again.get("withdrawn"));
        assertEquals(Set.of("d1 app APPROVED", "d1 dmz REJECTED", "d1 prod SUGGESTED"), rows());
    }

    @Test
    void aNameAndTheNetworksThatDisagreeAreBothShownAsAConflict() {
        firewall("d1", "tango-test-01", null);
        connected("d1", "eth1", network(null, "App", "Production"));
        service.suggest(ACTOR);
        service.suggestFromNetworks(ACTOR);

        assertEquals(Set.of("d1 app SUGGESTED", "d1 prod SUGGESTED", "d1 test SUGGESTED"), rows(), "nothing is chosen");
        Map<String, Object> row = deviceRow("d1", false);
        assertEquals(List.of("Environment"), row.get("conflicts"));
        assertEquals(Set.of("prod", "test"), list(row, "labels").stream().filter(l -> Boolean.TRUE.equals(l.get("conflict")))
                .map(l -> l.get("labelId")).collect(Collectors.toSet()));
    }

    @Test
    void anAgreeingNameAndNetworkAreNoConflict() {
        firewall("d1", "tango-dmz-01", null);
        connected("d1", "eth1", network("Dmz", "App", null));
        service.suggest(ACTOR);
        service.suggestFromNetworks(ACTOR);

        Map<String, Object> row = deviceRow("d1", false);
        assertEquals(List.of(), row.get("conflicts"));
        Map<String, Object> dmz = list(row, "labels").stream().filter(l -> l.get("labelId").equals("dmz")).findFirst().orElseThrow();
        assertEquals("NAME_SUGGESTION", dmz.get("source"));
        assertTrue(dmz.containsKey("network"), "both reasons are shown");
    }

    @Test
    void theMaskedNetworkReasonHasCountsAndKnownWordsOnly() {
        firewall("d1", "kestrel-dmz-01", null);
        connected("d1", "eth-kestrel", network("Kestrelzone", "App", null));
        service.suggestFromNetworks(ACTOR);
        service.suggest(ACTOR);

        String body = service.targets(true, false, true).toString();

        assertFalse(body.toLowerCase().contains("kestrel"), body);
        assertFalse(body.contains("198.51.100."), body);
        assertFalse(body.contains("matchedPart"), body);
        assertTrue(body.contains("value=Other") && body.contains("value=App") && body.contains("interfaces=1"), body);
    }

    private void firewall(String id, String hostname, String cluster) {
        devices.add(new DeviceTarget(id, hostname, null, cluster, "checkpoint", "gateway", "192.0.2.10"));
    }

    private void policy(String id, String name, String... deviceIds) {
        policies.add(new PolicyTarget(id, "src-" + id, name, "container-zulu", "checkpoint", List.of(deviceIds)));
    }

    /** Live rows as "target label state". */
    private Set<String> rows() {
        return store.assignments().stream().map(a -> a.targetId() + " " + a.labelId() + " " + a.state())
                .collect(Collectors.toSet());
    }

    private void approve(String kind, String targetId, String labelId) {
        service.decide(ACTOR, List.of(new LabelService.DecisionInput(kind, targetId, labelId, "APPROVE")));
    }

    private void reject(String kind, String targetId, String labelId) {
        service.decide(ACTOR, List.of(new LabelService.DecisionInput(kind, targetId, labelId, "REJECT")));
    }

    @Test
    void clusterMembersShareTheSuggestionOfTheCluster() {
        firewall("d1", "tango-app-01", "tango-cluster");
        firewall("d2", "tango-02", "tango-cluster");
        firewall("d3", "bravo-03", "CLS-DMZ-01");
        devices.add(new DeviceTarget("m1", "romeo-app", null, null, "checkpoint", "management", "192.0.2.11"));

        service.suggest(ACTOR);

        assertEquals(Set.of("d1 app SUGGESTED", "d2 app SUGGESTED", "d3 dmz SUGGESTED"), rows());
        assertTrue(store.assignments().stream().filter(a -> a.targetId().equals("d3"))
                .allMatch(a -> a.reasonKind().equals("CLUSTER_NAME") && a.matchedPart().equals("dmz")));
    }

    @Test
    void aNameSayingProductionAndTestGivesNeither() {
        firewall("d1", "tango-prd-test-01", null);
        service.suggest(ACTOR);
        assertEquals(Set.of(), rows());
    }

    @Test
    void aRejectedSuggestionDoesNotComeBack() {
        firewall("d1", "tango-app-01", null);
        service.suggest(ACTOR);
        reject("DEVICE", "d1", "app");

        Map<String, Object> again = service.suggest(ACTOR);

        assertEquals(0, again.get("added"));
        assertEquals(Set.of("d1 app REJECTED"), rows());
        assertEquals(Map.of(), service.approved(false).get("devices"));
    }

    @Test
    void aSuggestionTheNameNoLongerGivesIsWithdrawnButADecisionStays() {
        firewall("d1", "tango-app-01", null);
        firewall("d2", "tango-dmz-02", null);
        service.suggest(ACTOR);
        approve("DEVICE", "d2", "dmz");
        devices.clear();
        firewall("d1", "tango-01", null);
        firewall("d2", "tango-02", null);

        service.suggest(ACTOR);

        assertEquals(Set.of("d2 dmz APPROVED"), rows());
    }

    @Test
    void onlyApprovedLabelsFilterAndAPolicyIsSuggestedItsFirewallsApprovedLabels() {
        firewall("d1", "tango-app-01", null);
        policy("p1", "romeo-policy", "d1");
        service.suggest(ACTOR);
        assertEquals(Set.of("d1 app SUGGESTED"), rows());
        assertEquals(Map.of(), service.approved(false).get("devices"));

        approve("DEVICE", "d1", "app");

        assertEquals(Set.of("d1 app APPROVED", "p1 app SUGGESTED"), rows());
        assertEquals(Map.of("d1", List.of("app")), service.approved(false).get("devices"));
        assertEquals(Map.of(), service.approved(false).get("policies"));
        assertTrue(store.assignments().stream().filter(a -> a.targetId().equals("p1"))
                .allMatch(a -> a.reasonKind().equals("INSTALLED_FIREWALL") && a.matchedPart() == null));
    }

    @Test
    void anUnreadablePolicyListWithdrawsNoPolicySuggestion() {
        policy("p1", "romeo-dmz");
        service.suggest(ACTOR);
        policies.clear();
        policiesComplete = false;

        service.suggest(ACTOR);

        assertEquals(Set.of("p1 dmz SUGGESTED"), rows());
    }

    @Test
    void aDecisionOnAnUnknownTargetOrLabelChangesNothing() {
        firewall("d1", "tango-01", null);
        LabelService.Refusal unknownTarget = assertThrows(LabelService.Refusal.class, () -> service.decide(ACTOR, List.of(
                new LabelService.DecisionInput("DEVICE", "d1", "app", "APPROVE"),
                new LabelService.DecisionInput("DEVICE", "gone", "app", "APPROVE"))));
        assertEquals(404, unknownTarget.status());
        LabelService.Refusal unknownLabel = assertThrows(LabelService.Refusal.class, () -> approve("DEVICE", "d1", "nothing"));
        assertEquals("LABEL_NOT_ACTIVE", unknownLabel.body().get("error"));
        assertEquals(Set.of(), rows());
    }

    @Test
    void removingAUsedLabelSaysHowManyCarryItAndRetiresOnlyWhenConfirmed() {
        firewall("d1", "tango-01", null);
        policy("p1", "romeo");
        approve("DEVICE", "d1", "app");
        approve("POLICY", "p1", "app");

        LabelService.Refusal inUse = assertThrows(LabelService.Refusal.class, () -> service.retireLabel(ACTOR, "app", false));

        assertEquals(409, inUse.status());
        assertEquals("IN_USE", inUse.body().get("error"));
        assertEquals(1, inUse.body().get("devices"));
        assertEquals(1, inUse.body().get("policies"));
        assertTrue(store.retired.isEmpty());

        service.retireLabel(ACTOR, "app", true);
        assertEquals(Set.of("app"), store.retired);
    }

    @Test
    void namePartsAreLettersSeparatedByCommasOrSpaces() {
        assertEquals(List.of("web", "front"), LabelService.checkParts("Web, front web"));
        assertEquals(List.of(), LabelService.checkParts(null));
        assertThrows(LabelService.Refusal.class, () -> LabelService.checkParts("a"));
        assertThrows(LabelService.Refusal.class, () -> LabelService.checkParts("web-01"));
    }

    @Test
    void unlabelledFirewallsComeFirstAndAListTheCallerMayNotReadIsAbsent() {
        firewall("d1", "alpha-01", null);
        firewall("d2", "bravo-inter-02", null);
        approve("DEVICE", "d1", "app");

        Map<String, Object> body = service.targets(true, false, false);

        assertEquals(List.of("d2", "d1"), list(body, "devices").stream().map(row -> row.get("id")).toList());
        assertEquals(List.of("inter"), list(body, "devices").get(0).get("ambiguousParts"));
        assertEquals(false, body.get("policiesReadable"));
        assertFalse(body.containsKey("policies"));
    }

    @Test
    void theMaskedAnswerCarriesNoRealNameAndNoNamePart() {
        store.label("secret", "purpose", "Kestrelbank", null, "kestrel");
        firewall("d1", "kestrel-app-inter-01", "kestrel-cluster");
        policy("p1", "kestrel-dmz-policy", "d1");
        service.suggest(ACTOR);

        String targets = service.targets(true, true, true).toString();
        Map<String, Object> catalog = service.catalog(true, true);

        for (String text : List.of(targets, catalog.toString(), service.approved(true).toString())) {
            assertFalse(text.toLowerCase().contains("kestrel"), "no real name, operator label or name part: " + text);
            assertFalse(text.contains("matchedPart"));
            assertFalse(text.contains("ambiguousParts"));
            assertFalse(text.contains("nameParts"));
        }
        assertTrue(catalog.toString().contains("Production"), "an unchanged seeded name is shown");
        assertEquals(false, catalog.get("canManage"));
        String open = service.targets(true, true, false).toString();
        assertTrue(open.contains("kestrel-app-inter-01"));
        assertTrue(open.contains("matchedPart"));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> body, String key) {
        return (List<Map<String, Object>>) body.get(key);
    }

    /** The repository's contract in memory: a decided pair is never overwritten by a suggestion. */
    private static final class Store implements LabelRepository {

        final Set<String> retired = new java.util.HashSet<>();
        private final List<Group> groups = new ArrayList<>();
        private final List<Label> labels = new ArrayList<>();
        private final List<Assignment> assignments = new ArrayList<>();
        private int next;

        void group(String id, String name, String seedKey) {
            groups.add(new Group(id, name, groups.size() + 1, seedKey, false));
        }

        void label(String id, String groupId, String name, String seedKey, String... parts) {
            labels.add(new Label(id, groupId, name, labels.size() + 1, seedKey, List.of(parts), false));
        }

        @Override
        public List<Group> groups() {
            return List.copyOf(groups);
        }

        @Override
        public List<Label> labels() {
            return labels.stream().map(l -> retired.contains(l.id())
                    ? new Label(l.id(), l.groupId(), l.name(), l.position(), l.seedKey(), l.nameParts(), true) : l).toList();
        }

        @Override
        public List<Assignment> assignments() {
            return assignments.stream().filter(a -> !retired.contains(a.labelId()) && !a.targetKind().equals(NETWORK)).toList();
        }

        @Override
        public List<Assignment> networkAssignments() {
            return assignments.stream().filter(a -> !retired.contains(a.labelId()) && a.targetKind().equals(NETWORK)).toList();
        }

        @Override
        public List<Assignment> networkAssignments(List<String> networkIds) {
            return networkAssignments().stream().filter(a -> networkIds.contains(a.targetId())).toList();
        }

        @Override
        public Map<String, Integer> networkApprovedCounts() {
            return networkAssignments().stream().filter(a -> a.state().equals(APPROVED))
                    .collect(Collectors.toMap(Assignment::labelId, a -> 1, Integer::sum));
        }

        @Override
        public int decideNetworkSuggestions(String actor, List<String> networkIds, String labelId, String state) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void decide(String actor, List<Decision> decisions) {
            for (Decision d : decisions) {
                assignments.removeIf(a -> a.labelId().equals(d.labelId()) && a.targetId().equals(d.targetId())
                        && a.targetKind().equals(d.targetKind()));
                assignments.add(new Assignment("a" + next++, d.labelId(), d.targetKind(), d.targetId(), d.state(), OPERATOR,
                        null, null));
            }
        }

        @Override
        public void reconcile(String actor, List<Suggestion> added, List<String> staleAssignmentIds) {
            assignments.removeIf(a -> staleAssignmentIds.contains(a.id()) && a.state().equals(SUGGESTED));
            for (Suggestion s : added) {
                boolean known = assignments.stream().anyMatch(a -> a.labelId().equals(s.labelId())
                        && a.targetId().equals(s.targetId()) && a.targetKind().equals(s.targetKind()));
                if (!known) {
                    assignments.add(new Assignment("a" + next++, s.labelId(), s.targetKind(), s.targetId(), SUGGESTED,
                            CONNECTED_NETWORK.equals(s.reasonKind()) ? NETWORK_SUGGESTION : NAME_SUGGESTION, s.reasonKind(),
                            s.matchedPart()));
                }
            }
        }

        @Override
        public boolean retireLabel(String actor, String labelId) {
            return retired.add(labelId);
        }

        @Override
        public String createGroup(String actor, String name) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean renameGroup(String actor, String groupId, String name) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean retireGroup(String actor, String groupId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean restoreGroup(String actor, String groupId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void reorderGroups(String actor, List<String> groupIds) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<String> createLabel(String actor, String groupId, String name, List<String> nameParts) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean updateLabel(String actor, String labelId, String name, List<String> nameParts) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean restoreLabel(String actor, String labelId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void reorderLabels(String actor, String groupId, List<String> labelIds) {
            throw new UnsupportedOperationException();
        }
    }
}
