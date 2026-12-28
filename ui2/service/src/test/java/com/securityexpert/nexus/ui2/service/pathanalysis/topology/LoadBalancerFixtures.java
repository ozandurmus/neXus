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
            for (Request r : List.of(Request.N5, Request.N6, Request.N7, Request.N9, Request.N13a, Request.N15)) {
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
                                unit.domains));
                    }
                }
                return out;
            }
        };
    }
}
