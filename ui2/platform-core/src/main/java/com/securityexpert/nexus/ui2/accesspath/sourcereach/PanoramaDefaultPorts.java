package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.ApplicationDefaultPorts;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;

/**
 * The application default ports of the latest stored Palo Alto snapshots, read with the same port reader the stored policies
 * are judged with. Fails closed: a name any policy defines itself (custom application, group or filter) is not the vendor's;
 * Panorama sources that name different ports, or ports that cannot all be read, leave the name unknown.
 */
public final class PanoramaDefaultPorts {

    /** The mapper's object type for the vendor content's entry of one application. */
    public static final String DEFAULTS = "application-defaults";
    /** The object types a policy defines itself under an application name. */
    public static final Set<String> OWN_DEFINITIONS = Set.of("application", "application-group", "application-filter");

    /**
     * One object of one stored snapshot; {@code collectedAt} is an ISO instant of one fixed form, {@code sourceId} the
     * management server the snapshot was read from.
     */
    public record Entry(String sourceId, String collectedAt, String name, String type, List<String> values) {
    }

    private PanoramaDefaultPorts() {
    }

    public static ApplicationDefaultPorts of(List<Entry> entries) {
        Set<String> own = new HashSet<>();
        // Name, then source: the entries of that source's newest read which carries the name.
        Map<String, Map<String, Latest>> read = new HashMap<>();
        for (Entry entry : entries) {
            if (entry.name() == null) continue;
            if (OWN_DEFINITIONS.contains(entry.type())) own.add(entry.name());
            if (!DEFAULTS.equals(entry.type())) continue;
            read.computeIfAbsent(entry.name(), n -> new LinkedHashMap<>()).merge(
                    Objects.requireNonNullElse(entry.sourceId(), ""), new Latest(entry.collectedAt(), ports(entry.values())),
                    Latest::newer);
        }
        Map<String, ApplicationDefaultPorts.Known> known = new HashMap<>();
        read.forEach((name, sources) -> {
            if (own.contains(name)) return;
            PortSet agreed = null;
            String oldest = null;
            for (Latest latest : sources.values()) {
                if (latest.ports() == null || latest.collectedAt() == null || agreed != null && !agreed.equals(latest.ports())) {
                    return;
                }
                agreed = latest.ports();
                if (oldest == null || latest.collectedAt().compareTo(oldest) < 0) oldest = latest.collectedAt();
            }
            known.put(name, new ApplicationDefaultPorts.Known(agreed, oldest));
        });
        return name -> Optional.ofNullable(known.get(name));
    }

    /** An application the content also identifies by IP protocol or ICMP type has no complete port list. */
    private static PortSet ports(List<String> values) {
        return values.stream().anyMatch(v -> v.startsWith("default/ident-by-")) ? null : PolicyObjects.defaultPortSet(values);
    }

    private record Latest(String collectedAt, PortSet ports) {
        static Latest newer(Latest a, Latest b) {
            int order = Objects.requireNonNullElse(a.collectedAt(), "")
                    .compareTo(Objects.requireNonNullElse(b.collectedAt(), ""));
            if (order != 0) return order > 0 ? a : b;
            // The same read names it twice: only equal ports are known.
            return Objects.equals(a.ports(), b.ports()) ? a : new Latest(a.collectedAt(), null);
        }
    }
}
