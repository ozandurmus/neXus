package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.platform.policyedit.ResolvedObject;
import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;

/**
 * The objects of Shared, of the device group's parents, of the group and of the groups below it as the manager gave them
 * now, in the candidate and in the running configuration, and what a name of a rule stands for in them (request list
 * section 3, "Name resolution"). A name counts only when every scope that holds it, in both views, holds the same thing;
 * anything else is unknown. A predefined service that no scope holds counts as the product's fixed list says
 * (request list, amendment of 2026-12-29).
 */
final class PanLiveObjects {

    private static final int DEPTH = 32;
    private static final Pattern LITERAL = Pattern.compile("[0-9]{1,3}(?:\\.[0-9]{1,3}){3}(?:/[0-9]{1,2}|-[0-9]{1,3}(?:\\.[0-9]{1,3}){3})?");
    /** Fields of an entry that do not change what it stands for. */
    private static final Set<String> WORDS_ONLY = Set.of("description", "tag", "disable-override", "color");

    /** What one scope holds: per view, per kind, the objects by name. */
    private record Scope(Map<PanRuleChangeClient.View, Map<PanObjectKind, Map<String, PanObject>>> views) {
    }

    private record Definition(PanObjectKind kind, PanObject object, boolean inLine, boolean bothViews) {
    }

    /** The scopes of the line (an empty name: Shared), then those below. */
    private final Map<Optional<String>, Scope> scopes = new java.util.LinkedHashMap<>();
    private final Set<Optional<String>> line = new LinkedHashSet<>();

    void put(Optional<String> deviceGroup, boolean inLine, PanRuleChangeClient.View view, PanObjectKind kind,
            List<PanObject> objects) {
        if (inLine) {
            line.add(deviceGroup);
        }
        Map<String, PanObject> byName = new java.util.LinkedHashMap<>();
        objects.forEach(object -> byName.put(object.name(), object));
        scopes.computeIfAbsent(deviceGroup, group -> new Scope(new HashMap<>()))
                .views().computeIfAbsent(view, v -> new HashMap<>()).put(kind, byName);
    }

    private static Map<String, PanObject> in(Scope scope, PanRuleChangeClient.View view, PanObjectKind kind) {
        return scope.views().getOrDefault(view, Map.of()).getOrDefault(kind, Map.of());
    }

    private List<Definition> definitions(String name, boolean address) {
        List<Definition> found = new ArrayList<>();
        scopes.forEach((group, scope) -> {
            for (PanObjectKind kind : PanObjectKind.values()) {
                if (kind.address() != address) {
                    continue;
                }
                PanObject candidate = in(scope, PanRuleChangeClient.View.CANDIDATE, kind).get(name);
                PanObject running = in(scope, PanRuleChangeClient.View.RUNNING, kind).get(name);
                if (candidate == null && running == null) {
                    continue;
                }
                boolean both = candidate != null && running != null && meaning(candidate).equals(meaning(running));
                found.add(new Definition(kind, candidate != null ? candidate : running, line.contains(group), both));
            }
        });
        return found;
    }

    /** No scope, in either view, holds the name as an object or a group of this family. */
    boolean free(String name, boolean address) {
        return definitions(name, address).isEmpty();
    }

    /**
     * Every scope that holds the name holds an object with exactly this value in both views, and a scope of the line holds
     * it.
     *
     * @param wanted as {@link #value(String, String)} writes it
     */
    boolean holds(String name, String wanted, boolean address) {
        List<Definition> found = definitions(name, address);
        return found.stream().anyMatch(Definition::inLine) && found.stream().allMatch(definition ->
                definition.bothViews() && wanted.equals(value(definition.kind(), definition.object())));
    }

    /** A planned value as a definition is compared with it: {@code type} is the plan's object type. */
    static String value(String type, String planned) {
        return switch (type) {
            case "host" -> "ip-netmask:" + planned + "/32";
            case "network" -> "ip-netmask:" + planned;
            case "address-range" -> "ip-range:" + planned;
            case "service-tcp" -> "tcp:" + planned;
            case "service-udp" -> "udp:" + planned;
            default -> throw new IllegalArgumentException("not a kind of object");
        };
    }

    /** The one value of an address or of a service that is its port alone; null for anything else. */
    private static String value(PanObjectKind kind, PanObject object) {
        List<Element> fields = PanXml.children(object.entry()).stream()
                .filter(field -> !WORDS_ONLY.contains(field.getTagName())).toList();
        if (fields.size() != 1) {
            return null;
        }
        Element field = fields.get(0);
        if (kind == PanObjectKind.ADDRESS) {
            String text = field.getTextContent().strip();
            if ("ip-netmask".equals(field.getTagName())) {
                return "ip-netmask:" + (text.indexOf('/') < 0 ? text + "/32" : text);
            }
            return "ip-range".equals(field.getTagName()) ? "ip-range:" + text : null;
        }
        if (kind != PanObjectKind.SERVICE || !"protocol".equals(field.getTagName())) {
            return null;
        }
        List<Element> protocols = PanXml.children(field);
        if (protocols.size() != 1) {
            return null;
        }
        String protocol = protocols.get(0).getTagName();
        String port = null;
        for (Element child : PanXml.children(protocols.get(0))) {
            if ("port".equals(child.getTagName())) {
                port = child.getTextContent().strip();
            } else if (!"override".equals(child.getTagName())) {
                return null;
            }
        }
        return port == null || !("tcp".equals(protocol) || "udp".equals(protocol)) ? null : protocol + ":" + port;
    }

    /** What an entry stands for, without the fields that are only words. */
    private static String meaning(PanObject object) {
        StringBuilder out = new StringBuilder();
        PanXml.children(object.entry()).stream().filter(field -> !WORDS_ONLY.contains(field.getTagName()))
                .map(PanXml::canonical).sorted().forEach(out::append);
        return out.toString();
    }

    /** What a name in a source, destination or service list of a rule of the group stands for. */
    ResolvedObject resolve(String name, boolean address) {
        return resolve(name, address, new HashSet<>());
    }

    private ResolvedObject resolve(String name, boolean address, Set<String> open) {
        if ("any".equals(name)) {
            return ResolvedObject.ANY;
        }
        List<Definition> found = definitions(name, address);
        if (found.isEmpty()) {
            if (address) {
                return LITERAL.matcher(name).matches() ? address(name) : ResolvedObject.UNKNOWN;
            }
            return PanoramaPolicyMapper.predefinedServiceTcpPorts(name).map(ports -> ports(true, ports))
                    .orElse(ResolvedObject.UNKNOWN);
        }
        Definition first = found.get(0);
        if (found.stream().noneMatch(Definition::inLine) || !found.stream().allMatch(definition -> definition.bothViews()
                && definition.kind() == first.kind() && meaning(definition.object()).equals(meaning(first.object())))) {
            return ResolvedObject.UNKNOWN;
        }
        if (first.kind() == PanObjectKind.ADDRESS_GROUP || first.kind() == PanObjectKind.SERVICE_GROUP) {
            String list = first.kind() == PanObjectKind.ADDRESS_GROUP ? "static" : "members";
            List<String> members = PanXml.child(first.object().entry(), list)
                    .map(holder -> PanXml.children(holder).stream().map(Element::getTextContent).toList())
                    .orElse(List.of());
            if (members.isEmpty() || open.size() >= DEPTH || !open.add(name)) {
                return ResolvedObject.UNKNOWN;
            }
            var group = new ResolvedObject.Group(members.stream().map(member -> resolve(member, address, open)).toList());
            open.remove(name);
            return group;
        }
        String value = value(first.kind(), first.object());
        if (value == null) {
            return ResolvedObject.UNKNOWN;
        }
        String text = value.substring(value.indexOf(':') + 1);
        if (value.startsWith("ip-netmask:")) {
            return address(text);
        }
        if (value.startsWith("ip-range:")) {
            return address(text);
        }
        return ports(value.startsWith("tcp:"), text);
    }

    private static ResolvedObject address(String text) {
        int dash = text.indexOf('-');
        if (dash >= 0) {
            return ResolvedObject.range(text.substring(0, dash), text.substring(dash + 1));
        }
        return text.indexOf('/') < 0 ? ResolvedObject.host(text) : ResolvedObject.network(text);
    }

    /** A port, a range, or a comma list of them. */
    private static ResolvedObject ports(boolean tcp, String text) {
        List<ResolvedObject> ports = new ArrayList<>();
        for (String part : text.split(",", -1)) {
            ResolvedObject one = tcp ? ResolvedObject.tcp(part) : ResolvedObject.udp(part);
            if (one == ResolvedObject.UNKNOWN) {
                return one;
            }
            ports.add(one);
        }
        return ports.size() == 1 ? ports.get(0) : new ResolvedObject.Group(ports);
    }
}
