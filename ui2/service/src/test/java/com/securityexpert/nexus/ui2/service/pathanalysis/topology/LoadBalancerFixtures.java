package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/** Synthetic BIG-IP and NetScaler reads as the store would hold them. Documentation addresses and pseudonym names only. */
public final class LoadBalancerFixtures {

    private LoadBalancerFixtures() {
    }

    /** One unit under construction. */
    public static final class Balancer {
        private final String deviceId;
        private final String vendor;
        private final String name;
        private final Map<Request, LoadBalancerTopologyReads.ClassState> classes = new EnumMap<>(Request.class);
        private final List<LoadBalancerTopologyReads.OwnAddress> addresses = new ArrayList<>();
        private final List<LoadBalancerTopologyReads.RouteRow> routes = new ArrayList<>();
        private final List<String> cluster = new ArrayList<>();
        private final List<Integer> domains = new ArrayList<>();
        private final List<LoadBalancerTopologyReads.VirtualServerRow> servers = new ArrayList<>();
        private final List<LoadBalancerTopologyReads.ServiceRow> services = new ArrayList<>();
        private final List<LoadBalancerTopologyReads.VirtualAddress> virtualAddresses = new ArrayList<>();
        private final List<LoadBalancerTopologyReads.ForwardingSetting> settings = new ArrayList<>();
        private DeviceEnrollmentState state = DeviceEnrollmentState.ENROLLED;

        private Balancer(String deviceId, String vendor, String name) {
            this.deviceId = deviceId;
            this.vendor = vendor;
            this.name = name;
        }

        /** A BIG-IP with every needed class read at {@code at}, one partition and route domain 0. */
        public static Balancer f5(String deviceId, String name, Instant at) {
            Balancer unit = new Balancer(deviceId, TopologyInput.VENDOR_F5_BIGIP, name);
            for (Request r : List.of(Request.S2, Request.S3, Request.S4, Request.S6, Request.S7)) {
                unit.read(r, at, r == Request.S2 ? 1 : 0);
            }
            unit.domains.add(0);
            return unit;
        }

        /** A NetScaler with every needed class read at {@code at} and no cluster address. */
        public static Balancer netscaler(String deviceId, String name, Instant at) {
            Balancer unit = new Balancer(deviceId, TopologyInput.VENDOR_CITRIX_ADC, name);
            for (Request r : List.of(Request.N5, Request.N6, Request.N7, Request.N9, Request.N12a, Request.N12b,
                    Request.N12c, Request.N12d, Request.N13a, Request.N15)) {
                unit.read(r, at, 0);
            }
            unit.cluster.add("no");
            return unit;
        }

        public Balancer read(Request request, Instant at, int objects) {
            classes.put(request, new LoadBalancerTopologyReads.ClassState(
                    "run-" + deviceId + "-" + request + "-" + at.getEpochSecond(), at, objects, objects));
            return this;
        }

        public Balancer without(Request request) {
            classes.remove(request);
            return this;
        }

        public Balancer neverRead() {
            classes.clear();
            return this;
        }

        public Balancer draft() {
            state = DeviceEnrollmentState.DRAFT;
            return this;
        }

        public Balancer self(String address, String floating) {
            return address(address, 0, floating);
        }

        public Balancer snip(String address, Integer td) {
            return address(address, td, null);
        }

        public Balancer server(Server server) {
            servers.add(server.row());
            return this;
        }

        /** A NetScaler virtual server; {@code address} null: none stored. */
        public Balancer vserver(String address, Integer port, String type) {
            servers.add(new LoadBalancerTopologyReads.VirtualServerRow(Request.N9, "LB", 0, address, null, null, 1, port,
                    type, null, "yes", null, null, null, null, null, null, null, null, null, null));
            return this;
        }

        public Balancer service(String address, Integer port, String type) {
            services.add(new LoadBalancerTopologyReads.ServiceRow(0, address, port, type));
            return this;
        }

        public Balancer vip(String host) {
            virtualAddresses.add(new LoadBalancerTopologyReads.VirtualAddress(host, 0));
            return this;
        }

        public Balancer modes(String useSourceIp, String layer3Mode) {
            settings.clear();
            settings.add(new LoadBalancerTopologyReads.ForwardingSetting(useSourceIp, layer3Mode));
            return this;
        }

        /** A self address on the named VLAN. */
        public Balancer selfOn(String address, String floating, String vlan) {
            int slash = address.indexOf('/');
            addresses.add(new LoadBalancerTopologyReads.OwnAddress(address.substring(0, slash),
                    Integer.parseInt(address.substring(slash + 1)), 0, floating, vlan));
            return this;
        }

        private Balancer address(String address, Integer td, String floating) {
            if (address == null) {
                addresses.add(new LoadBalancerTopologyReads.OwnAddress(null, null, td, floating));
                return this;
            }
            int slash = address.indexOf('/');
            addresses.add(new LoadBalancerTopologyReads.OwnAddress(address.substring(0, slash),
                    Integer.parseInt(address.substring(slash + 1)), td, floating));
            return this;
        }

        public Balancer route(String destination, String nextHop) {
            return route(destination, "IP", nextHop, 0);
        }

        public Balancer route(String destination, String kind, String nextHop, Integer td) {
            Request from = TopologyInput.VENDOR_CITRIX_ADC.equals(vendor) ? Request.N7
                    : classes.containsKey(Request.S6) ? Request.S6 : Request.S5;
            routes.add(new LoadBalancerTopologyReads.RouteRow(from, destination, kind, nextHop, td));
            return this;
        }

        public Balancer clusterAddress(String word) {
            cluster.clear();
            cluster.add(word);
            return this;
        }

        public Balancer routeDomain(int id) {
            domains.add(id);
            return this;
        }
    }

    /**
     * One {@code S7} row. {@link #forwarding()} is an IP forwarding server for every address, port, protocol, sender and
     * VLAN, with nothing attached; each method changes one thing.
     */
    public static final class Server {
        private String kind = "FORWARDING";
        private String address = "0.0.0.0";
        private String mask = "0.0.0.0";
        private Integer port;
        private String protocol = "ANY";
        private String sourceNetwork;
        private String enabled = "yes";
        private String vlanMode = "disabled";
        private List<String> vlans = List.of();
        private String sourceTranslation = "none";
        private String rules = "no";
        private String policies = "no";
        private String addressAny = "no";
        private String portAny = "yes";
        private String maskAny = "no";
        private String sourceAny = "yes";
        private String unmodelled = "no";

        public static Server forwarding() {
            return new Server();
        }

        /** An ordinary server: no type word names it. */
        public Server ordinary(String address, String mask, int port) {
            this.kind = "UNKNOWN";
            return to(address, mask).port(port);
        }

        public Server to(String address, String mask) {
            this.address = address;
            this.mask = mask;
            return this;
        }

        public Server port(int number) {
            this.port = number;
            this.portAny = "no";
            return this;
        }

        public Server protocol(String word) {
            this.protocol = word;
            return this;
        }

        public Server from(String network) {
            this.sourceNetwork = network;
            this.sourceAny = network == null ? "unknown" : "no";
            return this;
        }

        public Server disabled() {
            this.enabled = "no";
            return this;
        }

        public Server vlans(String mode, List<String> listed) {
            this.vlanMode = mode;
            this.vlans = listed;
            return this;
        }

        public Server translation(String word) {
            this.sourceTranslation = word;
            return this;
        }

        public Server rules(String word) {
            this.rules = word;
            return this;
        }

        public Server policies(String word) {
            this.policies = word;
            return this;
        }

        public Server unmodelled() {
            this.unmodelled = "yes";
            return this;
        }

        /** A server defined by an address or port list: no address is stored. */
        public Server noAddress() {
            this.address = null;
            this.mask = null;
            this.addressAny = "unknown";
            this.maskAny = "unknown";
            return this;
        }

        /** As stored before V483: the {@code ...any} words and the unmodelled word are NULL. */
        public Server beforeV483() {
            this.addressAny = null;
            this.portAny = null;
            this.maskAny = null;
            this.sourceAny = null;
            this.unmodelled = null;
            return this;
        }

        LoadBalancerTopologyReads.VirtualServerRow row() {
            return new LoadBalancerTopologyReads.VirtualServerRow(Request.S7, kind, 0, address, null, mask, null, port,
                    protocol, sourceNetwork, enabled, vlanMode, vlans, sourceTranslation, rules, policies, addressAny,
                    portAny, maskAny, sourceAny, unmodelled);
        }
    }

    public static StoredLoadBalancerTopologySource source(Balancer... units) {
        DeviceRepository devices = mock(DeviceRepository.class);
        DeviceDeclaredNameRepository declared = mock(DeviceDeclaredNameRepository.class);
        List<DeviceSummaryRecord> listed = new ArrayList<>();
        Map<String, DeviceDeclaredNameRepository.DeclaredName> names = new LinkedHashMap<>();
        for (Balancer unit : units) {
            listed.add(summary(unit.deviceId, unit.vendor, unit.state));
            names.put(unit.deviceId, new DeviceDeclaredNameRepository.DeclaredName(unit.deviceId, unit.name, "operator"));
        }
        when(devices.listGeneric()).thenReturn(listed);
        when(declared.findAll()).thenReturn(names);
        return new StoredLoadBalancerTopologySource(devices, declared, reads(units));
    }

    public static DeviceSummaryRecord summary(String id, String vendor, DeviceEnrollmentState state) {
        return new DeviceSummaryRecord(id, "generic", vendor, state, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty());
    }

    private static LoadBalancerTopologyReads reads(Balancer... units) {
        return new LoadBalancerTopologyReads() {
            @Override
            public Map<String, Map<Request, ClassState>> classes(List<String> deviceIds) {
                Map<String, Map<Request, ClassState>> out = new LinkedHashMap<>();
                for (Balancer unit : units) {
                    if (deviceIds.contains(unit.deviceId) && !unit.classes.isEmpty()) {
                        out.put(unit.deviceId, Map.copyOf(unit.classes));
                    }
                }
                return out;
            }

            @Override
            public Map<String, Unit> read(List<String> deviceIds) {
                Map<String, Unit> out = new LinkedHashMap<>();
                for (Balancer unit : units) {
                    if (deviceIds.contains(unit.deviceId) && !unit.classes.isEmpty()) {
                        out.put(unit.deviceId, new Unit(unit.classes, unit.addresses, unit.routes, unit.cluster,
                                unit.domains, unit.servers, unit.services, unit.virtualAddresses, unit.settings));
                    }
                }
                return out;
            }
        };
    }
}
