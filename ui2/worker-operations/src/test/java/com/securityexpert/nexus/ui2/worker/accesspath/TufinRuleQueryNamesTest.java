package com.securityexpert.nexus.ui2.worker.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BiFunction;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedManagementGet;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

/** Names that are not Tufin names, and the own networks of the firewalls behind a policy. Synthetic names and addresses. */
class TufinRuleQueryNamesTest {

    private static final String API = "/securetrack/api/devices";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant SEEN = Instant.parse("2026-01-02T00:00:00Z");

    private final TufinRuleQueryRunnerTest.Store store = new TufinRuleQueryRunnerTest.Store();
    private final List<DeviceSummaryRecord> devices = new ArrayList<>();
    private final Map<String, InventoryRun> runs = new HashMap<>();
    private final Map<String, DeviceDeclaredNameRepository.DeclaredName> declared = new HashMap<>();
    private final List<String> metadata = new ArrayList<>();
    private final Map<String, List<PolicyCollectionRepository.TargetBinding>> bindings = new HashMap<>();
    private final Map<String, String> answers = new LinkedHashMap<>();

    // ------------------------------------------------------------------ the synthetic estate

    private void device(String id, String vendor, String hostname, String cluster, String address) {
        devices.add(new DeviceSummaryRecord(id, "gateway", vendor, DeviceEnrollmentState.values()[0], Optional.of(hostname),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.ofNullable(cluster), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.ofNullable(address), Optional.empty()));
    }

    private static InventoryContext context(String name, String zone, String address, String exitZone) {
        List<InventoryInterface> interfaces = new ArrayList<>();
        interfaces.add(iface("eth1", exitZone, null));
        if (address != null) interfaces.add(iface("eth2-" + name, zone, address));
        return new InventoryContext(name, interfaces, List.of(new InventoryRoute("r-" + name, "0.0.0.0/0", Optional.empty(),
                Optional.of("eth1"), InventoryRoute.PROTOCOL_DEFAULT, Optional.empty())));
    }

    private static InventoryInterface iface(String name, String zone, String address) {
        return new InventoryInterface("if-" + name, name, Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                InventoryInterface.STATE_UP, address == null ? List.of()
                        : List.of(new InventoryAddress("a-" + name, address, InventoryAddress.FAMILY_IPV4,
                                InventoryAddress.ROLE_MEMBER)),
                Optional.empty(), Optional.empty(), Optional.ofNullable(zone));
    }

    private void inventory(String deviceId, InventoryContext... contexts) {
        runs.put(deviceId, new InventoryRun("run-" + deviceId, deviceId, "job-1", SEEN, contexts.length, List.of(contexts)));
    }

    /** A gateway's inventory with the virtual systems it reports. */
    private void vsInventory(String deviceId, String virtualSystems, InventoryContext... contexts) {
        runs.put(deviceId, new InventoryRun("run-" + deviceId, deviceId, "job-1", SEEN, contexts.length, List.of(contexts),
                List.of(), Optional.of(virtualSystems)));
    }

    /** A stored policy; a target is {@code deviceId} or {@code deviceId/context}. */
    private void policy(String vendor, String name, String container, String... targets) {
        List<Map<String, String>> list = new ArrayList<>();
        for (String target : targets) {
            String[] parts = target.split("/", 2);
            list.add(Map.of("deviceId", parts[0], "name", "synthetic-target", "context", parts.length > 1 ? parts[1] : "",
                    "syncStatus", "UNKNOWN"));
        }
        metadata.add(write(Map.of("id", "policy-" + metadata.size(), "vendor", vendor, "name", name, "containerName",
                container, "targets", list)));
    }

    @SuppressWarnings("unchecked")
    private static <T> T stub(Class<T> type, BiFunction<String, Object[], Object> answer) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (proxy, method, args) -> answer.apply(method.getName(), args));
    }

    private InventoryEstateFacts estate() {
        DeviceDeclaredNameRepository names = new DeviceDeclaredNameRepository() {
            @Override
            public Optional<DeclaredName> find(String deviceId) {
                return Optional.ofNullable(declared.get(deviceId));
            }

            @Override
            public Map<String, DeclaredName> findAll() {
                return declared;
            }
        };
        return new InventoryEstateFacts(stub(DeviceReadRepository.class, (method, args) -> devices),
                stub(DeviceInventoryRepository.class, (method, args) -> Optional.ofNullable(runs.get((String) args[0]))),
                stub(DevicePolicyInstallRepository.class, (method, args) -> Optional.empty()), names,
                new PolicyBindings(() -> metadata, id -> bindings.getOrDefault(id, List.of())));
    }

    // ------------------------------------------------------------------ the synthetic server

    private static String tufin(String id, String name, String vendor, String model, String parent, String address) {
        Map<String, String> out = new LinkedHashMap<>();
        out.put("id", id);
        out.put("name", name);
        out.put("vendor", vendor);
        out.put("model", model);
        if (parent != null) out.put("parent_id", parent);
        if (address != null) out.put("ip", address);
        if (model.equals("cp_gateway")) out.put("installed_policy", "synthetic-policy");
        return write(out);
    }

    private void listed(String... entries) {
        answers.put(API, "{\"devices\":{\"device\":[" + String.join(",", entries) + "]}}");
    }

    private static String rule(String name, String destination, String destinationZone) {
        String dst = destination == null ? "{\"display_name\":\"Any\"}" : "{\"uid\":\"u-" + destination + "\",\"name\":\""
                + destination + "\"}";
        return "{\"id\":\"" + name + "\",\"uid\":\"uid-" + name + "\",\"name\":\"" + name + "\",\"action\":\"Accept\","
                + "\"binding\":[{\"policy\":{\"name\":\"synthetic-policy\"}}],\"src_network\":[{\"display_name\":\"Any\"}],"
                + (destinationZone == null ? "" : "\"dst_zone\":[\"" + destinationZone + "\"],")
                + "\"dst_network\":[" + dst + "],\"dst_service\":[{\"uid\":\"u-https\",\"name\":\"https\"}]}";
    }

    private void rulebase(String deviceId, Map<String, String> hosts, String... rules) {
        answers.put(API + "/" + deviceId + "/rules?", "{\"rules\":{\"rule\":[" + String.join(",", rules) + "]}}");
        List<String> objects = hosts.entrySet().stream().map(h -> "{\"uid\":\"u-" + h.getKey() + "\",\"name\":\"" + h.getKey()
                + "\",\"type\":\"host\",\"class_name\":\"host_plain\",\"ip\":\"" + h.getValue() + "\"}").toList();
        answers.put(API + "/" + deviceId + "/network_objects?",
                "{\"network_objects\":{\"network_object\":[" + String.join(",", objects) + "]}}");
        answers.put(API + "/" + deviceId + "/services?",
                "{\"services\":{\"service\":{\"uid\":\"u-https\",\"name\":\"https\",\"type\":\"tcp_service\",\"min\":443,\"max\":443}}}");
    }

    private PinnedManagementGet.Reply reply(String path) {
        for (var answer : answers.entrySet()) {
            boolean match = answer.getKey().endsWith("?") ? path.startsWith(answer.getKey()) : path.equals(answer.getKey());
            if (match) {
                return new PinnedManagementGet.Reply(200, answer.getValue().getBytes(StandardCharsets.UTF_8), false, null);
            }
        }
        // A device without rules of its own.
        return new PinnedManagementGet.Reply(200, "{\"rules\":\"\"}".getBytes(StandardCharsets.UTF_8), false, null);
    }

    private void run(String type, String... targets) {
        run(RuleQueryInput.of(type, List.of(targets), List.of(), List.of(), null, null, false, false, false, null));
    }

    private void run(RuleQueryInput input) {
        store.reset();
        store.kind = input.type().name();
        store.input = write(input);
        AccessPathStore connection = stub(AccessPathStore.class, (method, args) -> Optional.of(
                new AccessPathStore.Settings("tufin.example.invalid", 443, true, "synthetic-reference", Instant.EPOCH)));
        String secret = UUID.randomUUID().toString();
        InventoryEstateFacts facts = estate();
        new TufinRuleQueryRunner(connection, store,
                settings -> new TufinRuleReader(new TufinPathClient((path, headers, timeout, maxBytes) -> reply(path),
                        () -> new PanCredentialMaterial("synthetic-reader", secret.toCharArray()))),
                () -> facts, Clock.fixed(Instant.parse("2026-01-02T04:00:00Z"), ZoneOffset.UTC)).runOnce();
        assertEquals("DONE", store.state, store.failure);
    }

    private static String write(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (IOException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static JsonNode read(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (IOException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private JsonNode summary(int firewallNo) {
        return read(store.firewalls.get(firewallNo).summaryJson());
    }

    private List<String> ruleNames(int firewallNo) {
        return store.rows.get(firewallNo).stream().map(r -> read(r.ruleJson()).path("ruleName").asText()).toList();
    }

    private List<String> firewallNames() {
        return store.firewalls.values().stream().map(f -> f.name()).toList();
    }

    // ------------------------------------------------------------------ device groups

    private void deviceGroup(String... targets) {
        listed(tufin("10", "DG-SYNTHETIC", "PaloAltoNetworks", "Panorama_device_group", null, null));
        rulebase("10", Map.of("in-first", "198.51.100.10", "in-second", "203.0.113.10", "in-other-vsys", "192.0.2.200"),
                rule("to-first", "in-first", null), rule("to-second", "in-second", null),
                rule("to-other-vsys", "in-other-vsys", null), rule("to-outside-zone", null, "untrust"));
        device("d1", "palo_alto", "FW-JULIET-01", null, null);
        device("d2", "palo_alto", "FW-JULIET-02", null, null);
        inventory("d1", context("1", "trust", "198.51.100.1/24", "untrust"), context("2", "trust", "192.0.2.193/26", "untrust"));
        if (targets.length > 0) policy("PAN", "DG-SYNTHETIC", "DG-SYNTHETIC", targets);
    }

    @Test
    void aDeviceGroupsOwnNetworksAreThoseOfItsBoundFirewallsInTheBoundVirtualSystem() {
        deviceGroup("d1/vsys1", "d2");
        inventory("d2", context("physical", "trust", "203.0.113.1/24", "untrust"));

        run("OPEN_FROM_INTERNET", "DG-SYNTHETIC");

        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        // The other virtual system's subnet is not own, and the rule to the outside zone is left out again.
        assertEquals(List.of("to-first", "to-second"), ruleNames(1));
        assertEquals(2, summary(1).path("boundFirewalls").asInt());
        assertEquals(0, summary(1).path("ownNetworksUnknown").asInt());
        assertEquals("[\"198.51.100.0/24\",\"203.0.113.0/24\"]", summary(1).path("interfaceNetworks").toString());
    }

    @Test
    void aMemberWithoutASnapshotIsCountedAndAGroupWithoutABindingIsNotRead() {
        deviceGroup("d1/vsys1", "d2");

        run("OPEN_FROM_INTERNET", "DG-SYNTHETIC");
        assertEquals("DONE", store.firewalls.get(1).state());
        assertEquals(2, summary(1).path("boundFirewalls").asInt());
        assertEquals(1, summary(1).path("ownNetworksUnknown").asInt());
        assertEquals(List.of("to-first"), ruleNames(1));

        metadata.clear();
        run("OPEN_FROM_INTERNET", "DG-SYNTHETIC");
        assertEquals("NOT_READ", store.firewalls.get(1).state());
        assertEquals("NO_INTERFACE_NETWORKS", store.firewalls.get(1).notReadReason());
        assertEquals(0, summary(1).path("boundFirewalls").asInt());
    }

    @Test
    void aZoneThatIsExternalOnOneMemberAndInternalOnAnotherIsNotKnown() {
        device("d1", "palo_alto", "FW-JULIET-01", null, null);
        device("d2", "palo_alto", "FW-JULIET-02", null, null);
        inventory("d1", context("physical", "dmz", "198.51.100.1/24", "untrust"));
        inventory("d2", context("physical", "untrust", "203.0.113.1/24", "dmz"));
        policy("PAN", "DG-SYNTHETIC", "DG-SYNTHETIC", "d1", "d2", "not-enrolled");

        EstateFacts.Holder holder = estate().holder(List.of("DG-SYNTHETIC"), FirewallContext.Family.PALO_ALTO);

        assertEquals(Map.of(), holder.facts().externalZones());
        assertEquals(3, holder.bound());
        assertEquals(1, holder.unknown());
    }

    @Test
    void aVirtualSystemsOwnNetworksAreFoundByItsNameAndAnotherIsJudgedWithThePublicNetworksOnly() {
        listed(tufin("1", "DOM-SYNTHETIC", "Checkpoint", "cp_mds", null, null),
                tufin("2", "FW-JULIET-VS1", "Checkpoint", "cp_gateway", "1", null),
                tufin("3", "FW-JULIET-VS9", "Checkpoint", "cp_gateway", "1", null));
        rulebase("1", Map.of("in-first", "198.51.100.10", "in-second", "203.0.113.10"),
                rule("to-first", "in-first", null), rule("to-second", "in-second", null));
        device("d1", "check_point", "FW-TANGO-04", "CLS-ROMEO-01", null);
        device("d2", "check_point", "FW-TANGO-08", "CLS-ROMEO-01", null);
        for (String id : List.of("d1", "d2")) {
            vsInventory(id, "FW-JULIET-VS1 (VSID 3), FW-JULIET-VS2 (VSID 4)",
                    context("physical", null, "192.0.2.1/24", null), context("3", null, "198.51.100.1/24", null),
                    context("4", null, "203.0.113.1/24", null));
        }

        run("OPEN_FROM_INTERNET", "FW-JULIET-VS1", "FW-JULIET-VS9");

        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        assertEquals(List.of("to-first"), ruleNames(1));
        assertTrue(summary(1).path("networksByVirtualSystemName").asBoolean());
        assertEquals("[\"198.51.100.0/24\"]", summary(1).path("interfaceNetworks").toString());
        assertEquals("NOT_READ", store.firewalls.get(2).state());
        assertEquals("NOT_IN_INVENTORY", store.firewalls.get(2).notReadReason());

        run(RuleQueryInput.of("OPEN_FROM_INTERNET", List.of("FW-JULIET-VS1", "FW-JULIET-VS9"), List.of(),
                List.of("203.0.113.0/24"), null, null, false, false, false, null));

        assertEquals(List.of("to-first", "to-second"), ruleNames(1));
        assertEquals("DONE", store.firewalls.get(2).state(), store.firewalls.get(2).notReadReason());
        assertEquals(List.of("to-second"), ruleNames(2));
        assertEquals("NOT_IN_INVENTORY", summary(2).path("ownNetworksMissing").asText());
        assertFalse(summary(2).has("networksByVirtualSystemName"));
        assertFalse(summary(1).has("ownNetworksMissing"));
    }

    @Test
    void aVirtualSystemsAddressWithoutAMaskTakesTheNetworkOfItsRouteWithoutANextHop() {
        listed(tufin("1", "DOM-SYNTHETIC", "Checkpoint", "cp_mds", null, null),
                tufin("2", "FW-JULIET-VS1", "Checkpoint", "cp_gateway", "1", null));
        rulebase("1", Map.of("in-wide", "198.51.100.200"), rule("to-wide", "in-wide", null));
        device("d1", "check_point", "FW-TANGO-04", "CLS-ROMEO-01", null);
        InventoryInterface vip = new InventoryInterface("if-eth3", "eth3", Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                InventoryInterface.STATE_UP, List.of(new InventoryAddress("a-eth3", "198.51.100.1",
                        InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_CLUSTER_VIRTUAL)),
                Optional.empty(), Optional.empty(), Optional.empty());
        List<InventoryRoute> routes = List.of(
                new InventoryRoute("r-1", "203.0.113.0/28", Optional.empty(), Optional.of("eth3"),
                        InventoryRoute.PROTOCOL_CONNECTED, Optional.empty()),
                new InventoryRoute("r-2", "198.51.100.0/24", Optional.empty(), Optional.of("eth3"),
                        InventoryRoute.PROTOCOL_STATIC, Optional.empty()));
        vsInventory("d1", "FW-JULIET-VS1 (VSID 3)", new InventoryContext("3", List.of(vip), routes));

        run("OPEN_FROM_INTERNET", "FW-JULIET-VS1");

        assertEquals("[\"198.51.100.0/24\"]", summary(1).path("interfaceNetworks").toString());
        assertEquals(List.of("to-wide"), ruleNames(1));
    }

    @Test
    void aCheckPointVirtualSystemBindingProvesNoInventoryContext() {
        device("d1", "check_point", "FW-TANGO-04", null, null);
        inventory("d1", context("physical", null, "198.51.100.1/24", null), context("3", null, "203.0.113.1/24", null));
        policy("CP", "synthetic-policy", "DOM-SYNTHETIC", "d1/synthetic-virtual-system");

        EstateFacts.Holder holder = estate().holder(List.of("DOM-SYNTHETIC"), FirewallContext.Family.CHECK_POINT);

        assertEquals(1, holder.unknown());
        assertEquals(List.of(), holder.facts().interfaceNetworks());
    }

    @Test
    void aPolicyBoundVirtualSystemHoldsTheNetworksItsGatewaysReportForItsName() {
        device("d1", "check_point", "FW-TANGO-04", null, null);
        vsInventory("d1", "synthetic-target (VSID 3)", context("physical", null, "198.51.100.1/24", null),
                context("3", null, "203.0.113.1/24", null));
        policy("CP", "synthetic-policy", "DOM-SYNTHETIC", "vs-object/synthetic-virtual-system");

        EstateFacts.Holder holder = estate().holder(List.of("DOM-SYNTHETIC"), FirewallContext.Family.CHECK_POINT);

        assertEquals(0, holder.unknown());
        assertEquals(List.of("203.0.113.0/24"), holder.facts().interfaceNetworks());
        assertEquals(SEEN, holder.facts().collectedAt());
    }

    // ------------------------------------------------------------------ names

    private void twoGateways() {
        listed(tufin("1", "DOM-SYNTHETIC", "Checkpoint", "cp_mds", null, null),
                tufin("2", "FW-TANGO-04", "Checkpoint", "cp_gateway", "1", null),
                tufin("3", "FW-TANGO-08", "Checkpoint", "cp_gateway", "1", null));
        rulebase("1", Map.of("web-host", "198.51.100.10"), rule("synthetic-web", "web-host", null));
        device("d1", "check_point", "FW-TANGO-04", null, null);
        device("d2", "check_point", "FW-TANGO-08", null, null);
        inventory("d1", context("physical", null, "198.51.100.1/24", null));
        inventory("d2", context("physical", null, "198.51.100.2/24", null));
    }

    @Test
    void aPolicyNameInAnyCaseTakesItsBoundFirewallsAndListsARuleOnce() {
        twoGateways();
        policy("CP", "Synthetic-Policy", "DOM-SYNTHETIC", "d1");
        bindings.put("policy-0", List.of(new PolicyCollectionRepository.TargetBinding("d2", "", "policy-0", null)));

        run("OPEN_FROM_INTERNET", "SYNTHETIC-POLICY");

        assertEquals(List.of("FW-TANGO-04", "FW-TANGO-08"), firewallNames());
        assertEquals(List.of("synthetic-web"), ruleNames(1));
        assertEquals(List.of(), ruleNames(2));
        assertEquals(1, summary(2).path("sameRulesListedElsewhere").asInt());
        assertEquals(0, summary(2).path("counts").path("hits").path("ANY_SOURCE").asInt());
        JsonNode result = read(store.result);
        assertEquals("[]", result.path("unknownTargets").toString());
        assertEquals("POLICY", result.path("resolutions").path(0).path("via").asText());
        assertEquals("[1,2]", result.path("resolutions").path(0).path("firewallNos").toString());
        assertEquals(2, result.path("resolutions").path(0).path("bound").asInt());
        assertEquals(0, result.path("resolutions").path(0).path("notInTufin").asInt());

        // Two asked names that differ from the policy only in case both work.
        run("ANY_ANY", "SYNTHETIC-POLICY", "synthetic-policy");
        assertEquals("[]", read(store.result).path("unknownTargets").toString());
        assertEquals(List.of("FW-TANGO-04", "FW-TANGO-08"), firewallNames());

        // A firewall asked for by its own name lists all of its rules.
        run("OPEN_FROM_INTERNET", "FW-TANGO-04", "FW-TANGO-08");
        assertEquals(List.of("synthetic-web"), ruleNames(2));
    }

    @Test
    void anAsaIsFoundByItsOverwatchNameThroughTheManagementAddress() {
        listed(tufin("7", "asa-in-tufin", "Cisco", "asa", null, "192.0.2.20"));
        rulebase("7", Map.of(), rule("synthetic-any", null, null));
        device("d9", "cisco_asa", "FW-BRAVO-02", null, "192.0.2.20");
        inventory("d9", context("physical", null, "198.51.100.1/24", null));

        run("ANY_ANY", "fw-bravo-02");

        assertEquals(List.of("asa-in-tufin"), firewallNames());
        JsonNode resolution = read(store.result).path("resolutions").path(0);
        assertEquals("DEVICE_NAME", resolution.path("via").asText());
        assertTrue(resolution.path("byAddress").asBoolean());
        assertFalse(store.result.contains("192.0.2.20"), "no management address is kept: " + store.result);

        // The Tufin name finds the same inventory.
        InventoryEstateFacts estate = estate();
        estate.listed(List.of(new TufinDevice("7", "asa-in-tufin", "Cisco", "asa", null, null, null, null, "192.0.2.20")));
        EstateFacts.Facts known = estate.find("asa-in-tufin", FirewallContext.Family.CISCO);
        assertNull(known.problem());
        assertEquals(List.of("198.51.100.0/24"), known.interfaceNetworks());
    }

    @Test
    void anAddressTwoDevicesCarryJoinsNothing() {
        listed(tufin("7", "asa-in-tufin", "Cisco", "asa", null, "192.0.2.20"),
                tufin("8", "asa-other", "Cisco", "asa", null, "192.0.2.20"));
        device("d9", "cisco_asa", "FW-BRAVO-02", null, "192.0.2.20");

        run("ANY_ANY", "FW-BRAVO-02");

        assertTrue(store.firewalls.isEmpty());
        assertEquals("[\"FW-BRAVO-02\"]", read(store.result).path("unknownTargets").toString());
    }

    @Test
    void aDeclaredNameAndAClusterNameAreResolved() {
        twoGateways();
        devices.clear();
        device("d1", "check_point", "FW-TANGO-04", "CLS-ROMEO-01", null);
        device("d2", "check_point", "FW-TANGO-08", "CLS-ROMEO-01", null);
        declared.put("d1", new DeviceDeclaredNameRepository.DeclaredName("d1", "FW-DECLARED-03", "synthetic"));

        run("ANY_ANY", "FW-DECLARED-03");
        assertEquals(List.of("FW-TANGO-04"), firewallNames());

        run("ANY_ANY", "cls-romeo-01");
        assertEquals(List.of("FW-TANGO-04", "FW-TANGO-08"), firewallNames());
        assertEquals("CLUSTER_NAME", read(store.result).path("resolutions").path(0).path("via").asText());
    }

    @Test
    void anUnknownNameGetsCloseNamesThatAreNotUsed() {
        twoGateways();
        policy("CP", "synthetic-edge-policy", "DOM-SYNTHETIC", "not-enrolled");

        run("ANY_ANY", "FW-TANGO-4", "synthetic-edge-polic", "synthetic-edge-policy");

        assertTrue(store.firewalls.isEmpty());
        JsonNode result = read(store.result);
        assertEquals(3, result.path("unknownTargets").size());
        assertEquals("FW-TANGO-04", result.path("suggestions").path(0).path("close").path(0).path("name").asText());
        assertTrue(result.path("suggestions").path(0).path("close").size() <= 3);
        assertEquals("synthetic-edge-policy", result.path("suggestions").path(1).path("close").path(0).path("name").asText());
        assertEquals("POLICY", result.path("suggestions").path(1).path("close").path(0).path("kind").asText());
        // The exact policy name has one bound target that is no enrolled firewall: said, not silently empty.
        JsonNode gap = result.path("resolutions").path(0);
        assertEquals("synthetic-edge-policy", gap.path("asked").asText());
        assertEquals(1, gap.path("notInTufin").asInt());
        assertEquals("[]", gap.path("firewallNos").toString());
    }

    // ------------------------------------------------------------------ targets that are no enrolled device

    /** A stored policy whose targets are no enrolled device; each is a reference and a name. */
    private void unenrolled(String policyName, String... names) {
        List<Map<String, String>> list = new ArrayList<>();
        for (String name : names) {
            list.add(Map.of("deviceId", "ref-" + name, "name", name, "context", "", "syncStatus", "UNKNOWN"));
        }
        metadata.add(write(Map.of("id", "policy-" + metadata.size(), "vendor", "CP", "name", policyName, "containerName",
                "DOM-SYNTHETIC", "targets", list)));
    }

    private static String virtual(String id, String name, String vendor, String model, String parent) {
        return tufin(id, name, vendor, model, parent, null);
    }

    private JsonNode firstResolution() {
        return read(store.result).path("resolutions").path(0);
    }

    @Test
    void aPolicyBoundToOneVirtualSystemIsFoundByTheTargetsName() {
        listed(virtual("5", "VS-TANGO-04", "Checkpoint", "module", null));
        unenrolled("synthetic-policy", "vs-tango-04");

        run("ANY_ANY", "synthetic-policy");

        assertEquals(List.of("VS-TANGO-04"), firewallNames());
        assertEquals(1, firstResolution().path("bound").asInt());
        assertEquals(0, firstResolution().path("notInTufin").asInt());
        assertEquals("[1]", firstResolution().path("byTargetName").toString());
    }

    @Test
    void aVirtualClusterIsReadAloneBesideAStandaloneVirtualSystem() {
        listed(virtual("5", "VSC-ROMEO-01", "Checkpoint", "module_cluster", null),
                virtual("6", "VSC-ROMEO-01", "Checkpoint", "module", "5"),
                virtual("7", "VSC-ROMEO-01", "Checkpoint", "module", "5"),
                virtual("8", "VS-TANGO-08", "Checkpoint", "module", null));
        unenrolled("synthetic-policy", "VSC-ROMEO-01", "VS-TANGO-08");

        run("ANY_ANY", "synthetic-policy");

        assertEquals(List.of("5", "8"), store.firewalls.values().stream().map(f -> f.tufinDeviceId()).toList());
        assertEquals(2, firstResolution().path("bound").asInt());
        assertEquals(0, firstResolution().path("notInTufin").asInt());
    }

    @Test
    void aTargetTufinDoesNotListOrListsTwiceOrForAnotherVendorIsCounted() {
        listed(virtual("5", "VS-TANGO-04", "Checkpoint", "module", null),
                virtual("6", "VS-TWICE", "Checkpoint", "module", null), virtual("7", "VS-TWICE", "Checkpoint", "module", null),
                virtual("8", "VS-OTHER-VENDOR", "Cisco", "asa", null));
        unenrolled("synthetic-policy", "VS-TANGO-04", "VS-TWICE", "VS-OTHER-VENDOR", "VS-NOWHERE", "VS-TANGO-0");

        run("ANY_ANY", "synthetic-policy");

        assertEquals(List.of("VS-TANGO-04"), firewallNames());
        assertEquals(5, firstResolution().path("bound").asInt());
        assertEquals(4, firstResolution().path("notInTufin").asInt());
    }

    @Test
    void enrolledAndOtherTargetsAreCountedTogetherAndSayHowEachWasFound() {
        listed(virtual("2", "FW-TANGO-04", "Checkpoint", "cp_gateway", null),
                virtual("5", "VS-TANGO-04", "Checkpoint", "module", null));
        device("d1", "check_point", "FW-TANGO-04", null, null);
        device("d2", "check_point", "FW-TANGO-08", null, null);
        policy("CP", "synthetic-policy", "DOM-SYNTHETIC", "d1", "d2");
        unenrolled("synthetic-policy", "VS-TANGO-04", "VS-NOWHERE");

        run("ANY_ANY", "synthetic-policy");

        assertEquals(List.of("FW-TANGO-04", "VS-TANGO-04"), firewallNames());
        assertEquals("POLICY", firstResolution().path("via").asText());
        assertEquals("[1,2]", firstResolution().path("firewallNos").toString());
        assertEquals("[2]", firstResolution().path("byTargetName").toString());
        assertEquals(4, firstResolution().path("bound").asInt());
        assertEquals(2, firstResolution().path("notInTufin").asInt());
    }

    @Test
    void aCloseNameOfAnOverwatchDeviceOrClusterIsSuggestedAndNotUsed() {
        listed(virtual("2", "other-in-tufin", "Checkpoint", "cp_gateway", null));
        device("d1", "check_point", "FW-TANGO-04", "CLS-ROMEO-01", null);

        run("ANY_ANY", "FW-TANGO-4", "CLS-ROMEO-1");

        assertTrue(store.firewalls.isEmpty());
        JsonNode suggestions = read(store.result).path("suggestions");
        assertEquals("FW-TANGO-04", suggestions.path(0).path("close").path(0).path("name").asText());
        assertEquals("DEVICE", suggestions.path(0).path("close").path(0).path("kind").asText());
        assertEquals("CLS-ROMEO-01", suggestions.path(1).path("close").path(0).path("name").asText());
        assertEquals("CLUSTER", suggestions.path(1).path("close").path(0).path("kind").asText());
    }
}
