package com.securityexpert.nexus.ui2.persistence.topology;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Key;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;

/**
 * One parsed row of a topology source (V439 tables). Names enter only as {@link Sealed} or {@link Key}; a closed word is the
 * word the schema lists, and a value the parser does not know is {@code UNKNOWN} (yes/no columns: {@code unknown}). Null is
 * unknown, never a default.
 */
public sealed interface TopologyRow {

    String table();

    /** Column name to value: a String, an Integer, a String[] or null. */
    Map<String, Object> columns();

    /** An ACI VRF, bridge domain, L3Out, EPG, external EPG or vzAny. */
    record AciObject(String kind, Sealed object, Sealed tenant, Key parent, String enforcement, String preferredGroup,
            String attributeBased, String unicastRouting) implements TopologyRow {
        public String table() {
            return "ts_aci_object";
        }

        public Map<String, Object> columns() {
            return map("kind", kind, "object_key", hex(object), "label", label(object), "tenant_key", hex(tenant),
                    "tenant_label", label(tenant), "parent_key", hex(parent), "enforcement", enforcement,
                    "preferred_group", preferredGroup, "attribute_based", attributeBased, "unicast_routing", unicastRouting);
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

    record Route(Key owner, Integer td, String destination, String nextHopKind, String nextHop, Integer vlanId)
            implements TopologyRow {
        public String table() {
            return "ts_route";
        }

        public Map<String, Object> columns() {
            return map("owner_key", hex(owner), "td", td, "destination", destination, "next_hop_kind", nextHopKind,
                    "next_hop", nextHop, "vlan_id", vlanId);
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

    record ContractRelation(Key group, String relation, Key contract) implements TopologyRow {
        public String table() {
            return "ts_contract_relation";
        }

        public Map<String, Object> columns() {
            return map("group_key", hex(group), "relation", relation, "contract_key", hex(contract));
        }
    }

    record ContractClause(Key contract, Key subject, String kind, String direction, Key filter, String action,
            String reversePorts, Key graph) implements TopologyRow {
        public String table() {
            return "ts_contract_clause";
        }

        public Map<String, Object> columns() {
            return map("contract_key", hex(contract), "subject_key", hex(subject), "kind", kind, "direction", direction,
                    "filter_key", hex(filter), "action", action, "reverse_ports", reversePorts, "graph_key", hex(graph));
        }
    }

    record FilterEntry(Key filter, String etherType, String protocol, String sourceFrom, String sourceTo,
            String destinationFrom, String destinationTo) implements TopologyRow {
        public String table() {
            return "ts_filter_entry";
        }

        public Map<String, Object> columns() {
            return map("filter_key", hex(filter), "ether_type", etherType, "protocol", protocol, "source_from", sourceFrom,
                    "source_to", sourceTo, "destination_from", destinationFrom, "destination_to", destinationTo);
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

    record LbSetting(String useSourceIp, String useSubnetIp, String layer3Mode, String clusterAddress) implements TopologyRow {
        public String table() {
            return "ts_lb_setting";
        }

        public Map<String, Object> columns() {
            return map("use_source_ip", useSourceIp, "use_subnet_ip", useSubnetIp, "layer3_mode", layer3Mode,
                    "cluster_address", clusterAddress);
        }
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
