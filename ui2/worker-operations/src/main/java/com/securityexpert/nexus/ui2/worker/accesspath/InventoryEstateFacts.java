package com.securityexpert.nexus.ui2.worker.accesspath;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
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

/**
 * The inventory side of a rule query. A Tufin firewall is found by its exact name: the device's observed hostname, else the
 * cluster of that name (all its members). A name two unrelated devices carry finds none. Lives for one run.
 */
final class InventoryEstateFacts implements EstateFacts {

    private final DeviceReadRepository devices;
    private final DeviceInventoryRepository inventory;
    private final DevicePolicyInstallRepository installs;
    private List<DeviceSummaryRecord> all;

    InventoryEstateFacts(DeviceReadRepository devices, DeviceInventoryRepository inventory, DevicePolicyInstallRepository installs) {
        this.devices = devices;
        this.inventory = inventory;
        this.installs = installs;
    }

    @Override
    public Facts find(String name, FirewallContext.Family family) {
        if (all == null) all = devices.listAll();
        List<DeviceSummaryRecord> ofVendor = all.stream().filter(d -> vendor(d.vendorHint(), family)).toList();
        List<DeviceSummaryRecord> found = ofVendor.stream()
                .filter(d -> d.observedHostname().filter(name::equals).isPresent()).toList();
        if (found.size() > 1 && found.stream().map(d -> d.clusterMemberRef().orElse(d.deviceId())).distinct().count() > 1) {
            return Facts.missing("AMBIGUOUS_IN_INVENTORY");
        }
        if (found.isEmpty()) {
            found = ofVendor.stream().filter(d -> d.clusterMemberRef().filter(name::equals).isPresent()).toList();
        }
        if (found.isEmpty()) return Facts.missing("NOT_IN_INVENTORY");
        return facts(found);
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
                String network = network(address);
                if (network != null) networks.add(network);
            }
            if (knownExit) {
                iface.zone().ifPresent(zone -> zones.merge(zone, defaults.contains(iface.name()), Boolean::logicalOr));
            }
        }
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
