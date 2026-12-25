package com.securityexpert.nexus.ui2.worker.accesspath;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.RouteNetworks;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress;

/**
 * The inventory side of a rule query. A Tufin firewall is found by its exact name: the device's observed hostname, else the
 * cluster of that name (all its members), else the declared name, else the management address the Tufin device list carries
 * for it. A name or address two unrelated devices carry finds none. A Check Point virtual system none of these finds is found
 * by the name its gateways report for it. The firewalls of a policy are those
 * {@link PolicyBindings} names, each in the virtual system it is bound in. Lives for one run.
 */
final class InventoryEstateFacts implements EstateFacts {

    /** One part of {@code device_inventory_run.virtual_systems}: {@code Name (VSID n)}; a part without a name is no match. */
    private static final Pattern VIRTUAL_SYSTEM = Pattern.compile("([^,]+) \\(VSID ([0-9]{1,9})\\)");

    /** A virtual system as one gateway reports it; {@code owner} is its cluster, or the gateway when it has none. */
    private record Reported(String owner, String vsid, InventoryRun run) {
    }

    private final DeviceReadRepository devices;
    private final DeviceInventoryRepository inventory;
    private final DevicePolicyInstallRepository installs;
    private final DeviceDeclaredNameRepository declaredNames;
    private final PolicyBindings bindings;
    private List<DeviceSummaryRecord> all;
    private Map<String, DeviceDeclaredNameRepository.DeclaredName> declared;
    private Map<String, Integer> addressUse;
    private List<TufinDevice> listed = List.of();
    private Map<String, List<Reported>> virtualSystems;

    InventoryEstateFacts(DeviceReadRepository devices, DeviceInventoryRepository inventory,
            DevicePolicyInstallRepository installs, DeviceDeclaredNameRepository declaredNames, PolicyBindings bindings) {
        this.devices = devices;
        this.inventory = inventory;
        this.installs = installs;
        this.declaredNames = declaredNames;
        this.bindings = bindings;
    }

    @Override
    public void listed(List<TufinDevice> tufin) {
        this.listed = List.copyOf(tufin);
    }

    @Override
    public Facts find(String name, FirewallContext.Family family) {
        List<DeviceSummaryRecord> ofVendor = all().stream().filter(d -> vendor(d.vendorHint(), family)).toList();
        List<DeviceSummaryRecord> found = ofVendor.stream()
                .filter(d -> d.observedHostname().filter(name::equals).isPresent()).toList();
        if (several(found)) return Facts.missing("AMBIGUOUS_IN_INVENTORY");
        if (found.isEmpty()) {
            found = ofVendor.stream().filter(d -> d.clusterMemberRef().filter(name::equals).isPresent()).toList();
        }
        if (found.isEmpty()) {
            found = ofVendor.stream().filter(d -> name.equals(declaredName(d))).toList();
            if (several(found)) return Facts.missing("AMBIGUOUS_IN_INVENTORY");
        }
        if (found.isEmpty()) found = byAddress(name, family, ofVendor);
        if (found.isEmpty()) {
            return family == FirewallContext.Family.CHECK_POINT ? virtualSystem(name, ofVendor)
                    : Facts.missing("NOT_IN_INVENTORY");
        }
        return facts(found);
    }

    /**
     * The networks of inventory context {@code n}, when the exact name is reported by the members of exactly one cluster or
     * standalone gateway, each with VSID {@code n}. The installed policy stays unknown: what is stored of a gateway is its own,
     * not its virtual system's.
     */
    private Facts virtualSystem(String name, List<DeviceSummaryRecord> checkPoint) {
        List<Reported> reported = reported(checkPoint).getOrDefault(name, List.of());
        if (reported.stream().map(Reported::owner).distinct().count() != 1
                || reported.stream().map(Reported::vsid).distinct().count() != 1) {
            return Facts.missing("NOT_IN_INVENTORY");
        }
        Set<String> networks = new LinkedHashSet<>();
        Set<String> outside = new LinkedHashSet<>();
        outside.add("outside");
        Map<String, Boolean> zones = new HashMap<>();
        Instant oldest = null;
        for (Reported member : reported) {
            for (InventoryContext context : member.run().contexts()) {
                if (!member.vsid().equals(context.context())) continue;
                context(context, networks, outside, zones);
                Instant at = member.run().collectedAt();
                if (oldest == null || at.isBefore(oldest)) oldest = at;
            }
        }
        if (oldest == null) return Facts.missing("NOT_IN_INVENTORY");
        return new Facts(null, new ArrayList<>(networks), outside, zones, null, oldest, true);
    }

    /** Every virtual system name of the Check Point gateways' latest runs; read once per run of a query. */
    private Map<String, List<Reported>> reported(List<DeviceSummaryRecord> checkPoint) {
        if (virtualSystems != null) return virtualSystems;
        virtualSystems = new HashMap<>();
        for (DeviceSummaryRecord device : checkPoint) {
            InventoryRun run = inventory.findLatestRun(device.deviceId()).orElse(null);
            if (run == null || run.virtualSystems().isEmpty()) continue;
            String owner = device.clusterMemberRef().map(c -> "cluster " + c).orElse("device " + device.deviceId());
            for (String part : run.virtualSystems().get().split(", ")) {
                Matcher m = VIRTUAL_SYSTEM.matcher(part);
                if (!m.matches()) continue;
                virtualSystems.computeIfAbsent(m.group(1), k -> new ArrayList<>()).add(new Reported(owner, m.group(2), run));
            }
        }
        return virtualSystems;
    }

    private static boolean several(List<DeviceSummaryRecord> found) {
        return found.size() > 1 && found.stream().map(d -> d.clusterMemberRef().orElse(d.deviceId())).distinct().count() > 1;
    }

    /**
     * The one firewall that carries the management address of the one Tufin device of this name, when no Tufin name is its
     * own. Compared here only.
     */
    private List<DeviceSummaryRecord> byAddress(String name, FirewallContext.Family family,
            List<DeviceSummaryRecord> ofVendor) {
        List<TufinDevice> tufin = listed.stream()
                .filter(d -> d.name().equals(name) && TufinRuleQueryRunner.family(d) == family).toList();
        if (tufin.size() != 1 || tufin.get(0).address() == null) return List.of();
        String address = tufin.get(0).address();
        if (listed.stream().filter(d -> address.equals(d.address())).count() != 1) return List.of();
        Set<String> names = new HashSet<>();
        listed.forEach(d -> names.add(d.name()));
        return ofVendor.stream().filter(d -> address.equals(uniqueAddress(d))).filter(d -> {
            String declaredName = declaredName(d);
            return d.observedHostname().filter(names::contains).isEmpty() && d.clusterMemberRef().filter(names::contains).isEmpty()
                    && (declaredName == null || !names.contains(declaredName));
        }).toList();
    }

    @Override
    public List<Named> named(String name) {
        List<Named> out = new ArrayList<>();
        List<PolicyBindings.Policy> policies = bindings.policies().stream().filter(p -> p.name().equalsIgnoreCase(name))
                .filter(p -> p.allFirewalls() || !bindings.targets(p).isEmpty()).toList();
        if (!policies.isEmpty()) {
            Map<String, DeviceSummaryRecord> byId = byId();
            Map<String, Firewall> found = new LinkedHashMap<>();
            Set<String> notEnrolled = new HashSet<>();
            Map<String, TargetName> targetNames = new LinkedHashMap<>();
            boolean everywhere = false;
            for (PolicyBindings.Policy policy : policies) {
                everywhere |= policy.allFirewalls();
                for (PolicyBindings.Target target : bindings.targets(policy)) {
                    DeviceSummaryRecord device = byId.get(target.deviceId());
                    Firewall firewall = device == null ? null : firewall(device);
                    if (firewall != null) {
                        found.put(device.deviceId(), firewall);
                        continue;
                    }
                    FirewallContext.Family family = family(policy.vendor());
                    if (device == null && family != null && !target.name().isBlank()) {
                        targetNames.put(target.deviceId(), new TargetName(family, target.name()));
                    } else {
                        notEnrolled.add(target.deviceId());
                    }
                }
            }
            // A target another policy of the name carries without a name is still looked up by the name.
            notEnrolled.removeAll(targetNames.keySet());
            out.add(new Named("POLICY", List.copyOf(found.values()), notEnrolled.size(), List.copyOf(targetNames.values()),
                    everywhere));
        }
        addDevices(out, "DEVICE_NAME", d -> d.observedHostname().filter(name::equalsIgnoreCase).isPresent()
                || name.equalsIgnoreCase(declaredName(d)));
        addDevices(out, "CLUSTER_NAME", d -> d.clusterMemberRef().filter(name::equalsIgnoreCase).isPresent());
        return out;
    }

    private void addDevices(List<Named> out, String via, Predicate<DeviceSummaryRecord> matches) {
        List<Firewall> found = all().stream().filter(matches).map(this::firewall).filter(f -> f != null).toList();
        if (!found.isEmpty()) out.add(new Named(via, found, 0, List.of(), false));
    }

    @Override
    public List<String> policyNames() {
        TreeSet<String> names = new TreeSet<>();
        bindings.policies().stream().filter(p -> p.allFirewalls() || !p.targets().isEmpty()).forEach(p -> names.add(p.name()));
        return List.copyOf(names);
    }

    @Override
    public List<String> deviceNames() {
        TreeSet<String> names = new TreeSet<>();
        for (DeviceSummaryRecord device : all()) {
            Firewall firewall = firewall(device);
            if (firewall != null) names.addAll(firewall.names());
        }
        return List.copyOf(names);
    }

    @Override
    public List<String> clusterNames() {
        TreeSet<String> names = new TreeSet<>();
        all().stream().map(this::firewall).filter(f -> f != null && f.cluster() != null).forEach(f -> names.add(f.cluster()));
        return List.copyOf(names);
    }

    @Override
    public Holder holder(List<String> names, FirewallContext.Family family) {
        String vendor = switch (family) {
            case CHECK_POINT -> "CP";
            case PALO_ALTO -> "PAN";
            case CISCO -> "ASA";
        };
        List<PolicyBindings.Policy> ofVendor = bindings.policies().stream().filter(p -> vendor.equals(p.vendor())).toList();
        Map<PolicyBindings.Policy, Boolean> policies = new LinkedHashMap<>();
        for (String name : names) {
            matching(ofVendor, name).forEach(p -> policies.put(p, true));
        }
        Set<PolicyBindings.Target> targets = new LinkedHashSet<>();
        boolean everywhere = false;
        for (PolicyBindings.Policy policy : policies.keySet()) {
            everywhere |= policy.allFirewalls();
            targets.addAll(bindings.targets(policy));
        }
        Map<String, DeviceSummaryRecord> byId = byId();
        Set<String> networks = new LinkedHashSet<>();
        Set<String> outside = new LinkedHashSet<>();
        outside.add("outside");
        Map<String, Boolean> zones = new HashMap<>();
        Set<String> disputed = new HashSet<>();
        Instant oldest = null;
        int unknown = 0;
        for (PolicyBindings.Target target : targets) {
            InventoryRun run = byId.containsKey(target.deviceId())
                    ? inventory.findLatestRun(target.deviceId()).orElse(null) : null;
            Set<String> own = new LinkedHashSet<>();
            Set<String> exits = new LinkedHashSet<>();
            Map<String, Boolean> memberZones = new HashMap<>();
            if (run != null) {
                for (InventoryContext context : run.contexts()) {
                    if (bound(context.context(), target.context(), family)) context(context, own, exits, memberZones);
                }
            }
            if (own.isEmpty()) unknown++;
            else if (oldest == null || run.collectedAt().isBefore(oldest)) oldest = run.collectedAt();
            networks.addAll(own);
            outside.addAll(exits);
            memberZones.forEach((zone, external) -> {
                Boolean other = zones.putIfAbsent(zone, external);
                if (other != null && !other.equals(external)) disputed.add(zone);
            });
        }
        // External on one firewall and internal on another: not known.
        disputed.forEach(zones::remove);
        return new Holder(new Facts(null, new ArrayList<>(networks), outside, zones, null, oldest), targets.size(), unknown,
                everywhere);
    }

    /** {@code null}: a policy vendor whose rules are not evaluated. */
    private static FirewallContext.Family family(String policyVendor) {
        return switch (policyVendor) {
            case "CP" -> FirewallContext.Family.CHECK_POINT;
            case "PAN" -> FirewallContext.Family.PALO_ALTO;
            case "ASA" -> FirewallContext.Family.CISCO;
            default -> null;
        };
    }

    /** The policies of a management domain or device group of this name, else the policies of this name; exact case first. */
    private static List<PolicyBindings.Policy> matching(List<PolicyBindings.Policy> policies, String name) {
        List<Function<PolicyBindings.Policy, Boolean>> tries = List.of(p -> p.container().equals(name),
                p -> p.container().equalsIgnoreCase(name), p -> p.name().equals(name), p -> p.name().equalsIgnoreCase(name));
        for (Function<PolicyBindings.Policy, Boolean> test : tries) {
            List<PolicyBindings.Policy> found = policies.stream().filter(test::apply).toList();
            if (!found.isEmpty()) return found;
        }
        return List.of();
    }

    /**
     * Whether an inventory context is the one a policy target binds. A target without a virtual system is the whole Palo
     * Alto firewall, and the physical context of the others. A Palo Alto {@code vsysN} is the inventory's {@code N} (the
     * configured-interface parser writes it so) or {@code vsysN}. A Check Point virtual-system reference has no proven
     * relation to a VSID, so it binds no context (AGENTS.md identity law).
     */
    static boolean bound(String inventoryContext, String targetContext, FirewallContext.Family family) {
        if (family == FirewallContext.Family.PALO_ALTO) {
            return targetContext.isEmpty() || inventoryContext.equals(targetContext)
                    || targetContext.equals("vsys" + inventoryContext);
        }
        return targetContext.isEmpty() && InventoryContext.PHYSICAL.equals(inventoryContext);
    }

    private List<DeviceSummaryRecord> all() {
        if (all == null) all = devices.listAll();
        return all;
    }

    private Map<String, DeviceSummaryRecord> byId() {
        Map<String, DeviceSummaryRecord> out = new HashMap<>();
        all().forEach(d -> out.put(d.deviceId(), d));
        return out;
    }

    /** Presentation only elsewhere; here it only finds the device an operator's typed name or a Tufin name means. */
    private String declaredName(DeviceSummaryRecord device) {
        if (declared == null) declared = declaredNames.findAll();
        DeviceDeclaredNameRepository.DeclaredName name = declared.get(device.deviceId());
        return name == null ? null : name.name();
    }

    /** {@code null}: a vendor whose rules are not evaluated. */
    private Firewall firewall(DeviceSummaryRecord device) {
        for (FirewallContext.Family family : FirewallContext.Family.values()) {
            if (!vendor(device.vendorHint(), family)) continue;
            List<String> names = new ArrayList<>();
            device.observedHostname().ifPresent(names::add);
            String declaredName = declaredName(device);
            if (declaredName != null) names.add(declaredName);
            return new Firewall(family, names, device.clusterMemberRef().orElse(null), uniqueAddress(device));
        }
        return null;
    }

    /** The management host of a device; {@code null} when it has none or another device has it too. */
    private String uniqueAddress(DeviceSummaryRecord device) {
        if (addressUse == null) {
            addressUse = new HashMap<>();
            all().forEach(d -> {
                String host = host(d);
                if (host != null) addressUse.merge(host, 1, Integer::sum);
            });
        }
        String host = host(device);
        return host != null && addressUse.get(host) == 1 ? host : null;
    }

    private static String host(DeviceSummaryRecord device) {
        String address = device.managementIp().orElse(null);
        if (address == null || address.isBlank()) return null;
        try {
            return EndpointAddress.host(address);
        } catch (IllegalArgumentException unreadable) {
            return null;
        }
    }

    private static boolean vendor(String hint, FirewallContext.Family family) {
        String value = hint == null ? "" : hint.toLowerCase(Locale.ROOT);
        return switch (family) {
            case CHECK_POINT -> value.contains("check");
            case PALO_ALTO -> value.contains("palo") || value.startsWith("pan");
            case CISCO -> value.contains("cisco") || value.contains("asa");
        };
    }

    private Facts facts(List<DeviceSummaryRecord> members) {
        Set<String> networks = new LinkedHashSet<>();
        Set<String> outside = new LinkedHashSet<>();
        outside.add("outside");
        Map<String, Boolean> zones = new HashMap<>();
        Set<String> policies = new LinkedHashSet<>();
        Instant oldest = null;
        boolean snapshot = false;
        for (DeviceSummaryRecord member : members) {
            installs.find(member.deviceId()).flatMap(DevicePolicyInstall::policyName).ifPresent(policies::add);
            InventoryRun run = inventory.findLatestRun(member.deviceId()).orElse(null);
            if (run == null) continue;
            snapshot = true;
            if (oldest == null || run.collectedAt().isBefore(oldest)) oldest = run.collectedAt();
            for (InventoryContext context : run.contexts()) context(context, networks, outside, zones);
        }
        if (!snapshot) {
            return new Facts("NO_SNAPSHOT", List.of(), Set.of(), Map.of(), policies.size() == 1 ? policies.iterator().next() : null,
                    null);
        }
        return new Facts(null, new ArrayList<>(networks), outside, zones, policies.size() == 1 ? policies.iterator().next() : null,
                oldest);
    }

    /**
     * The interface networks of one context, and which of its interfaces and zones face the internet: the ones a default route
     * leaves through. Without a default route no zone is called external or internal.
     */
    private static void context(InventoryContext context, Set<String> networks, Set<String> outside, Map<String, Boolean> zones) {
        Set<String> defaults = new LinkedHashSet<>();
        for (InventoryRoute route : context.routes()) {
            if (InventoryRoute.PROTOCOL_DEFAULT.equals(route.protocol()) || "0.0.0.0/0".equals(route.destination())) {
                route.interfaceName().filter(i -> !i.isBlank()).ifPresent(defaults::add);
            }
        }
        defaults.forEach(i -> outside.add(i.toLowerCase(Locale.ROOT)));
        boolean knownExit = context.interfaces().stream().anyMatch(i -> defaults.contains(i.name()));
        for (InventoryInterface iface : context.interfaces()) {
            for (InventoryAddress address : iface.addresses()) {
                String network = network(context, iface.name(), address);
                if (network != null) networks.add(network);
            }
            if (knownExit) {
                iface.zone().ifPresent(zone -> zones.merge(zone, defaults.contains(iface.name()), Boolean::logicalOr));
            }
        }
    }

    /** As below; an address collected without a mask takes the network its routes prove ({@link RouteNetworks}). */
    private static String network(InventoryContext context, String interfaceName, InventoryAddress address) {
        String own = network(address);
        if (own == null || address.address().contains("/")) return own;
        return RouteNetworks.find(context, interfaceName, address.address()).map(RouteNetworks.Found::cidr).orElse(own);
    }

    /** {@code a.b.c.d/len} of an IPv4 interface address as its network; {@code null} for loopback, link-local and unset. */
    static String network(InventoryAddress address) {
        if (!InventoryAddress.FAMILY_IPV4.equals(address.family())) return null;
        String[] parts = address.address().split("/", -1);
        if (parts.length > 2) return null;
        String[] octets = parts[0].split("\\.", -1);
        if (octets.length != 4) return null;
        long value = 0;
        for (String octet : octets) {
            if (!octet.matches("[0-9]{1,3}") || Integer.parseInt(octet) > 255) return null;
            value = value * 256 + Integer.parseInt(octet);
        }
        int length = parts.length == 1 ? 32 : parts[1].matches("[0-9]{1,2}") ? Integer.parseInt(parts[1]) : 33;
        // A /0 on an interface would make every address this firewall's own.
        if (length < 1 || length > 32 || value == 0 || value >>> 24 == 127 || value >>> 16 == 0xA9FE) return null;
        long size = 1L << (32 - length);
        long first = value - value % size;
        return (first >> 24 & 255) + "." + (first >> 16 & 255) + "." + (first >> 8 & 255) + "." + (first & 255) + "/" + length;
    }
}
