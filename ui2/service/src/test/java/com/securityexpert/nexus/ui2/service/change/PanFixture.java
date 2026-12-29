package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects;
import com.securityexpert.nexus.ui2.policy.PanScopeInventory;
import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicyXml;

/**
 * A synthetic Panorama with Shared, the device group DG-ALPHA, its child DG-ALPHA-CHILD and the sibling DG-BRAVO, mapped and
 * inventoried by the production mapper. Masked names and documentation addresses only.
 */
public final class PanFixture {

    public static final String SOURCE = "mgr-1", AT = "2026-12-28T06:00:00Z", GROUP = "DG-ALPHA", CHILD = "DG-ALPHA-CHILD";
    public static final String ANCHOR = "11111111-0000-4000-8000-000000000001";

    private static final Map<String, String> PARENTS = Map.of(GROUP, "", CHILD, GROUP, "DG-BRAVO", "");
    private static final List<String> OBJECT_TAGS =
            List.of("address", "address-group", "service", "service-group", "external-list", "region");

    /** The object elements of a scope by their tag, each a list of entries. */
    private final Map<String, Map<String, String>> scopes = new LinkedHashMap<>();
    private final Map<String, String> rules = new LinkedHashMap<>();

    public List<String> source = List.of("NET-USERS"), destination = List.of("NET-SERVERS"), service = List.of("SVC-LOW");
    public String action = "allow", ruleExtra = "", description = "old text", phase = "pre-rulebase";
    public boolean lastReadWhole = true;
    /** The scope whose last read failed, or whose stored definitions are old; null: none. */
    public String unreadScope, oldScope;

    public PanFixture() {
        for (String scope : List.of("Shared", GROUP, CHILD, "DG-BRAVO")) scopes.put(scope, new LinkedHashMap<>());
        address(GROUP, "NET-USERS", "198.51.100.0/24");
        address(GROUP, "NET-SERVERS", "192.0.2.0/24");
        tcp(GROUP, "SVC-LOW", "1-1024");
        tcp("Shared", "SVC-HTTPS", "443");
    }

    public PanFixture object(String scope, String tag, String name, String body) {
        scopes.get(scope).merge(tag, "<entry name='" + name + "'>" + body + "</entry>", String::concat);
        return this;
    }

    public PanFixture address(String scope, String name, String netmask) {
        return object(scope, "address", name, "<ip-netmask>" + netmask + "</ip-netmask>");
    }

    public PanFixture tcp(String scope, String name, String port) {
        return object(scope, "service", name, "<protocol><tcp><port>" + port + "</port></tcp></protocol>");
    }

    /** Further rule entries of a scope and phase, placed before the anchor when the scope and phase are its own. */
    public PanFixture rules(String scope, String path, String entries) {
        rules.merge(scope + "/" + path, entries, String::concat);
        return this;
    }

    private static String members(List<String> names) {
        StringBuilder out = new StringBuilder();
        for (String name : names) out.append("<member>").append(name).append("</member>");
        return out.toString();
    }

    public static String rule(String uuid, String name, List<String> source, List<String> destination, List<String> service,
            String action, String description, String extra) {
        return "<entry name='" + name + "' uuid='" + uuid + "'><from><member>ZONE-IN</member></from>"
                + "<to><member>ZONE-OUT</member></to><source>" + members(source) + "</source><destination>"
                + members(destination) + "</destination><service>" + members(service) + "</service>"
                + "<application><member>any</member></application><action>" + action + "</action><log-end>yes</log-end>"
                + "<description>" + description + "</description>" + extra + "</entry>";
    }

    private String body(String scope) {
        StringBuilder out = new StringBuilder();
        for (String tag : OBJECT_TAGS) {
            String entries = scopes.get(scope).get(tag);
            if (entries != null) out.append('<').append(tag).append('>').append(entries).append("</").append(tag).append('>');
        }
        for (String phaseName : List.of("pre-rulebase", "post-rulebase")) {
            String security = rules.getOrDefault(scope + "/" + phaseName + "/security", "");
            if (scope.equals(GROUP) && phaseName.equals(phase)) {
                security += rule(ANCHOR, "wide-rule", source, destination, service, action, description, ruleExtra);
            }
            String nat = rules.getOrDefault(scope + "/" + phaseName + "/nat", "");
            if (security.isEmpty() && nat.isEmpty()) continue;
            out.append('<').append(phaseName).append('>');
            if (!security.isEmpty()) out.append("<security><rules>").append(security).append("</rules></security>");
            if (!nat.isEmpty()) out.append("<nat><rules>").append(nat).append("</rules></nat>");
            out.append("</").append(phaseName).append('>');
        }
        return out.toString();
    }

    private Element config() {
        StringBuilder groups = new StringBuilder();
        for (String group : List.of(GROUP, CHILD, "DG-BRAVO")) {
            groups.append("<entry name='").append(group).append("'>").append(body(group)).append("</entry>");
        }
        return PolicyXml.parse("<config><shared>" + body("Shared") + "</shared><devices><entry name='localhost.localdomain'>"
                + "<device-group>" + groups + "</device-group></entry></devices></config>").getDocumentElement();
    }

    public static String groupRef(String group) {
        return PolicySnapshot.ref(SOURCE, "device-group", group);
    }

    /** The stored policy of a device group, as the collector maps it. */
    public PolicySnapshot snapshot(String group) {
        var metadata = new PolicySnapshot.Metadata(PolicySnapshot.ref(groupRef(group), "policy"), SOURCE, "MGR-ALPHA", "PAN",
                groupRef(group), group, group, AT, "", List.of());
        return new PanoramaPolicyMapper().mapUnverifiedPrecedence(metadata, config(), group, PARENTS);
    }

    public PolicySnapshot snapshot() {
        return snapshot(GROUP);
    }

    /** The anchor in a mapped policy; the first section need not be the one that holds it. */
    public static PolicySnapshot.Rule anchor(PolicySnapshot snapshot) {
        return snapshot.sections().stream().flatMap(section -> section.rules().stream())
                .filter(rule -> ANCHOR.equals(rule.uuid())).findFirst().orElseThrow();
    }

    public PanoramaObjects objects() {
        Element config = config();
        var mapper = new PanoramaPolicyMapper();
        List<PanoramaObjects.Scope> out = new ArrayList<>();
        for (String name : scopes.keySet()) {
            boolean shared = name.equals("Shared");
            String ref = shared ? PanScopeInventory.sharedRef(SOURCE) : groupRef(name);
            String parent = shared ? null : PARENTS.get(name).isEmpty() ? PanScopeInventory.sharedRef(SOURCE)
                    : groupRef(PARENTS.get(name));
            Element element = shared ? PolicyXml.selectRelative(config, "shared").get(0)
                    : PolicyXml.selectRelative(config, "devices/entry/device-group/entry").stream()
                            .filter(e -> e.getAttribute("name").equals(name)).findFirst().orElseThrow();
            out.add(new PanoramaObjects.Scope(ref, parent, name, shared,
                    name.equals(oldScope) ? "2026-12-01T06:00:00Z" : AT, !name.equals(unreadScope),
                    mapper.scopeItems(SOURCE, ref, element)));
        }
        return new PanoramaObjects(out, lastReadWhole);
    }
}
