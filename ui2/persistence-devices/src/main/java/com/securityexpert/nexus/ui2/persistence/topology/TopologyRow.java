package com.securityexpert.nexus.ui2.persistence.topology;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Key;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;

/**
 * One parsed row of a topology source (V439 and V451 tables). Names enter only as {@link Sealed} or {@link Key}; a closed word is the
 * word the schema lists, and a value the parser does not know is {@code UNKNOWN} (yes/no columns: {@code unknown}). Null is
 * unknown, never a default. In the contract detail columns (the migration after V439 that adds them) null means the answer
 * did not have the property, or the row has none. The shorter constructors leave those columns null.
 */
public sealed interface TopologyRow {

    String table();

    /** Column name to value: a String, an Integer, a String[] or null. */
    Map<String, Object> columns();

    /**
     * An ACI VRF, bridge domain, L3Out, EPG, external EPG or vzAny. {@code enforcementDirection} is a VRF's, the application
     * profile and {@code shutDown} are an EPG's.
     */
    record AciObject(String kind, Sealed object, Sealed tenant, Key parent, String enforcement, String preferredGroup,
            String attributeBased, String unicastRouting, String enforcementDirection, Key appProfile, String shutDown)
            implements TopologyRow {
        public AciObject(String kind, Sealed object, Sealed tenant, Key parent, String enforcement, String preferredGroup,
                String attributeBased, String unicastRouting) {
            this(kind, object, tenant, parent, enforcement, preferredGroup, attributeBased, unicastRouting, null, null, null);
        }

        public String table() {
            return "ts_aci_object";
        }

        public Map<String, Object> columns() {
            return map("kind", kind, "object_key", hex(object), "label", label(object), "tenant_key", hex(tenant),
                    "tenant_label", label(tenant), "parent_key", hex(parent), "enforcement", enforcement,
                    "preferred_group", preferredGroup, "attribute_based", attributeBased, "unicast_routing", unicastRouting,
                    "enforcement_direction", enforcementDirection, "app_profile_key", hex(appProfile), "shut_down", shutDown);
        }
    }

    /** A gateway subnet of a bridge domain or EPG, or a prefix of an external EPG ({@code gateway} null). */
    record AciSubnet(String ownerKind, Key owner, String network, String gateway, List<String> scopeFlags)
            implements TopologyRow {
        public String table() {
            return "ts_aci_subnet";
        }

        public Map<String, Object> columns() {
            return map("owner_kind", ownerKind, "owner_key", hex(owner), "network", network, "gateway", gateway,
                    "scope_flags", scopeFlags.toArray(String[]::new));
        }
    }

    /** An address the source owns. A VIP or SNIP carries its prefix length in {@code address}. */
    record Address(String role, Key owner, String address, Integer td, Integer vlanId) implements TopologyRow {
        public String table() {
            return "ts_address";
        }

        public Map<String, Object> columns() {
            return map("role", role, "owner_key", hex(owner), "address", address, "td", td, "vlan_id", vlanId);
        }
    }

    /** One member address of a redirect destination set. The SNIP sets are written by the repository from the addresses. */
    record RedirectDestination(Key policy, String address) implements TopologyRow {
        /** {@code 0.0.0.0} or {@code ::}: no address is configured. Rows stored before D145 may hold it; readers skip them. */
        public static boolean unspecified(String address) {
            return address != null && address.matches("[0.:]+");
        }

        public String table() {
            return "ts_address_set";
        }

        public Map<String, Object> columns() {
            return map("set_kind", "PBR_DESTINATION", "set_key", hex(policy), "td", null, "address", address);
        }
    }

    /** One SNIP address of a traffic domain; written by the repository, never by a parser. */
    record SnipSetMember(Integer td, String address) implements TopologyRow {
        public String table() {
            return "ts_address_set";
        }

        public Map<String, Object> columns() {
            return map("set_kind", "LB_SNIP", "set_key", null, "td", td, "address", address);
        }
    }

    /** {@code distance} and {@code state} are read for a Citrix route (N7) only; the shorter constructor leaves them null. */
    record Route(Key owner, Integer td, String destination, String nextHopKind, String nextHop, Integer vlanId,
            Integer distance, String state) implements TopologyRow {
        public Route(Key owner, Integer td, String destination, String nextHopKind, String nextHop, Integer vlanId) {
            this(owner, td, destination, nextHopKind, nextHop, vlanId, null, null);
        }

        public String table() {
            return "ts_route";
        }

        public Map<String, Object> columns() {
            return map("owner_key", hex(owner), "td", td, "destination", destination, "next_hop_kind", nextHopKind,
                    "next_hop", nextHop, "vlan_id", vlanId, "distance", distance, "route_state", state);
        }
    }

    record Contract(Sealed contract, Key name, Sealed tenant, String scope) implements TopologyRow {
        public String table() {
            return "ts_contract";
        }

        public Map<String, Object> columns() {
            return map("contract_key", hex(contract), "name_key", hex(name), "label", label(contract),
                    "tenant_key", hex(tenant), "tenant_label", label(tenant), "scope", scope);
        }
    }

    /** {@code matchType} is a provider's {@code matchT}. */
    record ContractRelation(Key group, String relation, Key contract, String matchType) implements TopologyRow {
        public ContractRelation(Key group, String relation, Key contract) {
            this(group, relation, contract, null);
        }

        public String table() {
            return "ts_contract_relation";
        }

        public Map<String, Object> columns() {
            return map("group_key", hex(group), "relation", relation, "contract_key", hex(contract), "match_type", matchType);
        }
    }

    /** {@code priorityOverride} is a filter reference's; the two match types are the subject's. */
    record ContractClause(Key contract, Key subject, String kind, String direction, Key filter, String action,
            String reversePorts, Key graph, String priorityOverride, String consumerMatch, String providerMatch)
            implements TopologyRow {
        public ContractClause(Key contract, Key subject, String kind, String direction, Key filter, String action,
                String reversePorts, Key graph) {
            this(contract, subject, kind, direction, filter, action, reversePorts, graph, null, null, null);
        }

        public String table() {
            return "ts_contract_clause";
        }

        public Map<String, Object> columns() {
            return map("contract_key", hex(contract), "subject_key", hex(subject), "kind", kind, "direction", direction,
                    "filter_key", hex(filter), "action", action, "reverse_ports", reversePorts, "graph_key", hex(graph),
                    "priority_override", priorityOverride, "consumer_match", consumerMatch, "provider_match", providerMatch);
        }
    }

    record FilterEntry(Key filter, String etherType, String protocol, String sourceFrom, String sourceTo,
            String destinationFrom, String destinationTo, List<String> tcpRules, String stateful, String applyToFragments,
            String icmpv4Type, String icmpv6Type, String dscp) implements TopologyRow {
        public FilterEntry(Key filter, String etherType, String protocol, String sourceFrom, String sourceTo,
                String destinationFrom, String destinationTo) {
            this(filter, etherType, protocol, sourceFrom, sourceTo, destinationFrom, destinationTo, null, null, null, null,
                    null, null);
        }

        public String table() {
            return "ts_filter_entry";
        }

        public Map<String, Object> columns() {
            return map("filter_key", hex(filter), "ether_type", etherType, "protocol", protocol, "source_from", sourceFrom,
                    "source_to", sourceTo, "destination_from", destinationFrom, "destination_to", destinationTo,
                    "tcp_rules", tcpRules == null ? null : tcpRules.toArray(String[]::new), "stateful", stateful,
                    "apply_to_fragments", applyToFragments, "icmpv4_type", icmpv4Type, "icmpv6_type", icmpv6Type, "dscp", dscp);
        }
    }

    record GraphNode(Sealed graph, Key graphName, Key node, Key nodeName, Key contract, String funcType, String routingMode,
            String renderedState) implements TopologyRow {
        public String table() {
            return "ts_graph_node";
        }

        public Map<String, Object> columns() {
            return map("graph_key", hex(graph), "graph_name_key", hex(graphName), "graph_label", label(graph),
                    "node_key", hex(node), "node_name_key", hex(nodeName), "contract_key", hex(contract),
                    "func_type", funcType, "routing_mode", routingMode, "rendered_state", renderedState);
        }
    }

    record DeviceSelection(Key selection, Key contractName, Key graphName, Key nodeName, String connector, Key redirectPolicy,
            Key bridgeDomain, Key externalGroup, Key logicalDevice) implements TopologyRow {
        public String table() {
            return "ts_device_selection";
        }

        public Map<String, Object> columns() {
            return map("selection_key", hex(selection), "contract_name_key", hex(contractName),
                    "graph_name_key", hex(graphName), "node_name_key", hex(nodeName), "connector", connector,
                    "redirect_policy_key", hex(redirectPolicy), "bridge_domain_key", hex(bridgeDomain),
                    "external_group_key", hex(externalGroup), "logical_device_key", hex(logicalDevice));
        }
    }

    record RedirectPolicy(Sealed policy, String hashing, String resilientHash, String thresholdEnabled, String downAction,
            String destinationType) implements TopologyRow {
        public String table() {
            return "ts_redirect_policy";
        }

        public Map<String, Object> columns() {
            return map("policy_key", hex(policy), "label", label(policy), "hashing", hashing, "resilient_hash", resilientHash,
                    "threshold_enabled", thresholdEnabled, "down_action", downAction, "destination_type", destinationType);
        }
    }

    record VirtualServer(Sealed server, String kind, Integer td, String address, String ipPattern, String ipMask,
            Integer addressRange, Integer port, String serviceType, String redirectionMode, String enabled,
            String listenPolicy, String backupServer, String contentSwitching, String netProfile) implements TopologyRow {
        public String table() {
            return "ts_virtual_server";
        }

        public Map<String, Object> columns() {
            return map("server_key", hex(server), "label", label(server), "kind", kind, "td", td, "address", address,
                    "ip_pattern", ipPattern, "ip_mask", ipMask, "address_range", addressRange, "port", port,
                    "service_type", serviceType, "redirection_mode", redirectionMode, "enabled", enabled,
                    "listen_policy", listenPolicy, "backup_server", backupServer, "content_switching", contentSwitching,
                    "net_profile", netProfile);
        }
    }

    record Binding(Key server, String targetKind, Key target) implements TopologyRow {
        public String table() {
            return "ts_binding";
        }

        public Map<String, Object> columns() {
            return map("server_key", hex(server), "target_kind", targetKind, "target_key", hex(target));
        }
    }

    record BackendGroup(String groupKind, Sealed group, Integer td, String serviceType, String useSourceIp)
            implements TopologyRow {
        public String table() {
            return "ts_backend_group";
        }

        public Map<String, Object> columns() {
            return map("group_kind", groupKind, "group_key", hex(group), "label", label(group), "td", td,
                    "service_type", serviceType, "use_source_ip", useSourceIp);
        }
    }

    /** A {@code MEMBER} of a group, or a {@code SERVER} object that members name. */
    record Backend(String entryKind, Key group, Key realServer, String address, Integer port, Integer td, String dnsNamed)
            implements TopologyRow {
        public String table() {
            return "ts_backend";
        }

        public Map<String, Object> columns() {
            return map("entry_kind", entryKind, "group_key", hex(group), "real_server_key", hex(realServer),
                    "address", address, "port", port, "td", td, "dns_named", dnsNamed);
        }
    }

    /** The shorter constructor leaves the Layer 2 mode and MAC-based forwarding words null (the N5 row has none). */
    record LbSetting(String useSourceIp, String useSubnetIp, String layer3Mode, String clusterAddress, String layer2Mode,
            String macBasedForwarding) implements TopologyRow {
        public LbSetting(String useSourceIp, String useSubnetIp, String layer3Mode, String clusterAddress) {
            this(useSourceIp, useSubnetIp, layer3Mode, clusterAddress, null, null);
        }

        public String table() {
            return "ts_lb_setting";
        }

        public Map<String, Object> columns() {
            return map("use_source_ip", useSourceIp, "use_subnet_ip", useSubnetIp, "layer3_mode", layer3Mode,
                    "cluster_address", clusterAddress, "layer2_mode", layer2Mode,
                    "mac_based_forwarding", macBasedForwarding);
        }
    }

    // ---- F5 BIG-IP (V451). Pools and their members use BackendGroup-shaped tables; the virtual server's pool is a Binding
    // of kind SERVICE_GROUP, a SNAT pool's members are Bindings of kind SNAT_TRANSLATION. ---------------------------------

    /** S1: the major.minor number of the software, nothing else of the version table. */
    record SoftwareVersion(String majorMinor) implements TopologyRow {
        public String table() {
            return "ts_lb_setting";
        }

        public Map<String, Object> columns() {
            return map("software_version", majorMinor);
        }
    }

    /** S3. {@code vlans} null: unknown; empty: none listed. */
    record RouteDomain(Integer td, Integer parentTd, String strict, List<Key> vlans) implements TopologyRow {
        public String table() {
            return "ts_route_domain";
        }

        public Map<String, Object> columns() {
            return map("td", td, "parent_td", parentTd, "strict", strict, "vlan_keys", hexes(vlans));
        }
    }

    /** S4. {@code address} carries its prefix length, or is null: a host address is never read as a /32 by default. */
    record SelfAddress(String address, Integer td, String floating, Key vlan, Key trafficGroup) implements TopologyRow {
        public SelfAddress {
            if (address != null && address.indexOf('/') < 0) {
                throw new IllegalArgumentException("a self address is stored with its prefix length");
            }
        }

        public String table() {
            return "ts_address";
        }

        public Map<String, Object> columns() {
            return map("role", "LB_SELF", "address", address, "td", td, "floating", floating, "vlan_key", hex(vlan),
                    "traffic_group_key", hex(trafficGroup));
        }
    }

    /** S6: a route of the device's own table. A configured route (S5) is a {@link Route}. */
    record DeviceTableRoute(Integer td, String destination, String nextHopKind, String nextHop) implements TopologyRow {
        public String table() {
            return "ts_route";
        }

        public Map<String, Object> columns() {
            return map("td", td, "destination", destination, "next_hop_kind", nextHopKind, "next_hop", nextHop,
                    "evidence_grade", "DEVICE_TABLE");
        }
    }

    /**
     * S7. {@code protocol} is stored in {@code service_type} ({@code ANY}: the word any). The {@code ...Any} words say that
     * the address, port, mask or sender is any ({@code yes}: the value column is null), a value ({@code no}) or unknown.
     * {@code unmodelledSetting}: the server has a setting the parser does not model; its name is not kept. These five are
     * null in the shorter constructor, the shape of a row read before V483.
     */
    record F5VirtualServer(Sealed server, String kind, Integer td, String address, String mask, Integer port, String protocol,
            String sourceNetwork, String enabled, String translateAddress, String translatePort, String vlanMode,
            List<Key> vlans, String poolPresent, String sourceTranslation, Key snatPool, String rulesPresent,
            String policiesPresent, String addressAny, String portAny, String maskAny, String sourceAny,
            String unmodelledSetting) implements TopologyRow {
        public F5VirtualServer(Sealed server, String kind, Integer td, String address, String mask, Integer port,
                String protocol, String sourceNetwork, String enabled, String translateAddress, String translatePort,
                String vlanMode, List<Key> vlans, String poolPresent, String sourceTranslation, Key snatPool,
                String rulesPresent, String policiesPresent) {
            this(server, kind, td, address, mask, port, protocol, sourceNetwork, enabled, translateAddress, translatePort,
                    vlanMode, vlans, poolPresent, sourceTranslation, snatPool, rulesPresent, policiesPresent, null, null,
                    null, null, null);
        }

        public String table() {
            return "ts_virtual_server";
        }

        public Map<String, Object> columns() {
            Map<String, Object> columns = map("server_key", hex(server), "label", label(server), "kind", kind, "td", td,
                    "address", address, "ip_mask", mask, "port", port, "service_type", protocol,
                    "source_network", sourceNetwork, "enabled", enabled, "translate_address", translateAddress,
                    "translate_port", translatePort, "vlan_mode", vlanMode, "vlan_keys", hexes(vlans),
                    "pool_present", poolPresent, "source_translation", sourceTranslation, "snat_pool_key", hex(snatPool),
                    "rules_present", rulesPresent, "policies_present", policiesPresent);
            columns.putAll(map("address_any", addressAny, "port_any", portAny, "mask_any", maskAny,
                    "source_any", sourceAny, "unmodelled_setting", unmodelledSetting));
            // What V439 requires of a virtual server and no F5 row reads.
            columns.putAll(map("listen_policy", "unknown", "backup_server", "unknown", "content_switching", "unknown",
                    "net_profile", "unknown"));
            return columns;
        }
    }

    /** S8: one pool; its members are {@link Backend} entries of the same key. */
    record F5Pool(Sealed pool, String allowSnat) implements TopologyRow {
        public String table() {
            return "ts_backend_group";
        }

        public Map<String, Object> columns() {
            return map("group_kind", "SERVICE_GROUP", "group_key", hex(pool), "label", label(pool), "allow_snat", allowSnat);
        }
    }

    /** S10: the address of one SNAT translation object. */
    record SnatTranslation(Key translation, Integer td, String address) implements TopologyRow {
        public String table() {
            return "ts_address_set";
        }

        public Map<String, Object> columns() {
            return map("set_kind", "LB_SNAT_TRANSLATION", "set_key", hex(translation), "td", td, "address", address);
        }
    }

    private static String[] hexes(List<Key> keys) {
        return keys == null ? null : keys.stream().map(Key::hex).toArray(String[]::new);
    }

    private static String hex(Key key) {
        return key == null ? null : key.hex();
    }

    private static String hex(Sealed sealed) {
        return sealed == null ? null : sealed.key().hex();
    }

    private static String label(Sealed sealed) {
        return sealed == null ? null : sealed.label();
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> columns = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            columns.put((String) pairs[i], pairs[i + 1]);
        }
        return columns;
    }
}
