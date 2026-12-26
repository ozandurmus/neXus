package com.securityexpert.nexus.ui2.persistence.device.switchread;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * The stored facts of one switch, for showing them (V442 and the inventory tables). Each class (the command row that fills it)
 * comes from the newest run whose row is {@code OK}, with that run's age; a class never read has no entry in
 * {@link Facts#classes}, which is not the same as read and empty. Reads only.
 */
public interface SwitchFactsReader {

    /** When one class was read and how many entries of the answer could not be stored. */
    record ClassRead(Instant readAt, int skipped, boolean notApplicable) {
        public ClassRead(Instant readAt, int skipped) {
            this(readAt, skipped, false);
        }
    }

    record Interface(String vrf, String name, String kind, String state, List<String> addresses) {
        public Interface {
            addresses = List.copyOf(addresses);
        }
    }

    /** One route path. A null component was not established. */
    record Route(String vrf, String destination, String nextHop, String nextHopKind, String outInterface, String source,
            Long preference, Long metric, String nextHopVrf, Boolean ecmp) {}

    /**
     * {@code classes} is keyed by the command row: {@code N4}, {@code N5}, {@code N6}, {@code N7}, {@code N10}; a router also
     * has {@code N8}, the routes of its other tables.
     */
    record Facts(Map<String, ClassRead> classes, List<SwitchReadRepository.Vrf> vrfs,
            List<SwitchReadRepository.Feature> features, List<SwitchReadRepository.HsrpGroup> hsrpGroups,
            List<Interface> interfaces, List<Route> routes) {
        public static final Facts NEVER = new Facts(Map.of(), List.of(), List.of(), List.of(), List.of(), List.of());
    }

    Facts facts(String deviceId);
}
