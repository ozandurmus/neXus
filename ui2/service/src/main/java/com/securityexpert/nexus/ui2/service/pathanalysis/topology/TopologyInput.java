package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;

/**
 * Everything one build reads: enrolled Check Point / Palo Alto / Cisco ASA / FortiGate devices with their newest
 * inventory run, and the overrides. The builder never reads anything else and never contacts a device.
 *
 * @param idSalt per-snapshot secret for the opaque ids; never persisted, logged or returned
 * @param managementVs Check Point Virtual System management objects whose interface addresses may give a VSX VIP its
 *                     prefix (PO decision 2026-11-06, amended 2026-11-07); already filtered to fresh RESOLVED
 *                     inventories and discovery-proven UIDs by the loader
 * @param interfaceNames per Cisco ASA device id, its configured interface name ({@code interface <name>}) to that
 *                       interface's {@code nameif}, from the device's stored configuration (ASA policy step 8). The
 *                       ASA inventory reads interfaces by interface name but routes and access groups by nameif; the
 *                       builder renames an ASA interface only when this table names it, never by guessing
 * @param switches Cisco NX-OS switches whose routes were read and Cisco IOS XR / IOS routers with a complete stored
 *                 read, as routing-only units (switch-nodes amendment 2026-12-24, DRAFT); empty unless the server setting
 *                 is on, and then the graph is unchanged by it
 * @param fabrics ACI fabrics whose APIC was read, one routing-only unit per VRF (ACI-nodes amendment 2026-12-24,
 *                DRAFT); empty unless its own server setting is on
 * @param loadBalancers every BIG-IP and NetScaler unit with what its stored reads say, entered or not (load balancer path
 *                      hop contract section 1, DRAFT); {@link Optional#empty} when its server setting is off, and then
 *                      nothing is said about load balancers
 */
public record TopologyInput(String snapshotId, Instant builtAt, List<DeviceFacts> devices,
        List<TopologyLinkOverride> overrides, byte[] idSalt, List<ManagementVs> managementVs,
        Map<String, Map<String, String>> interfaceNames, List<SwitchFacts> switches, List<FabricModel.Facts> fabrics,
        Optional<List<LoadBalancerFacts>> loadBalancers) {

    public TopologyInput(String snapshotId, Instant builtAt, List<DeviceFacts> devices, List<TopologyLinkOverride> overrides,
            byte[] idSalt, List<ManagementVs> managementVs, Map<String, Map<String, String>> interfaceNames,
            List<SwitchFacts> switches, List<FabricModel.Facts> fabrics) {
        this(snapshotId, builtAt, devices, overrides, idSalt, managementVs, interfaceNames, switches, fabrics,
                Optional.empty());
    }

    public TopologyInput(String snapshotId, Instant builtAt, List<DeviceFacts> devices, List<TopologyLinkOverride> overrides,
            byte[] idSalt, List<ManagementVs> managementVs, Map<String, Map<String, String>> interfaceNames,
            List<SwitchFacts> switches) {
        this(snapshotId, builtAt, devices, overrides, idSalt, managementVs, interfaceNames, switches, List.of());
    }

    public static final String VENDOR_CHECK_POINT = "check_point";
    public static final String VENDOR_PALO_ALTO = "palo_alto";
    public static final String VENDOR_CISCO_ASA = "cisco_asa";
    public static final String VENDOR_FORTINET = "fortinet";
    /** A switch is never one of {@link #supportedVendor}: it enters only through {@link #switches}. */
    public static final String VENDOR_CISCO_NXOS = "cisco_nxos";
    /** Routers enter like switches, only through {@link #switches}. */
    public static final String VENDOR_CISCO_IOSXR = "cisco_iosxr";
    public static final String VENDOR_CISCO_IOS = "cisco_ios";

    /** Load balancers enter only through {@link #loadBalancers}. */
    public static final String VENDOR_F5_BIGIP = "f5_bigip";
    public static final String VENDOR_CITRIX_ADC = "citrix_adc";

    public static boolean loadBalancerVendor(String vendor) {
        return VENDOR_F5_BIGIP.equals(vendor) || VENDOR_CITRIX_ADC.equals(vendor);
    }

    public static boolean routerVendor(String vendor) {
        return VENDOR_CISCO_IOSXR.equals(vendor) || VENDOR_CISCO_IOS.equals(vendor);
    }

    /** The vendors a topology is built from. */
    public static boolean supportedVendor(String vendor) {
        return VENDOR_CHECK_POINT.equals(vendor) || VENDOR_PALO_ALTO.equals(vendor)
                || VENDOR_CISCO_ASA.equals(vendor) || VENDOR_FORTINET.equals(vendor);
    }

    /**
     * @param clusterMemberRef the enrolled {@code devices.cluster_member_ref} (peer-follow PF-2); the only cluster
     *                         identity -- a hostname or a VIP never identifies a unit (design §3)
     */
    public record DeviceFacts(String deviceId, String vendor, Optional<String> hostname, Optional<String> clusterMemberRef,
            Optional<InventoryRun> latestRun) {
        public DeviceFacts {
            Objects.requireNonNull(deviceId, "deviceId");
            Objects.requireNonNull(vendor, "vendor");
            hostname = hostname == null ? Optional.empty() : hostname;
            clusterMemberRef = clusterMemberRef == null ? Optional.empty() : clusterMemberRef.filter(r -> !r.isBlank());
            latestRun = latestRun == null ? Optional.empty() : latestRun;
        }
    }

    /**
     * One management Virtual System object: its UID and its interface addresses as {@code a.b.c.d/len}. A UID is
     * identity only for the loader; the builder binds by the whole address set, never by a name.
     */
    public record ManagementVs(String uid, Set<String> addresses) {
        public ManagementVs {
            Objects.requireNonNull(uid, "uid");
            addresses = Set.copyOf(addresses);
        }
    }

    /** The NX-OS HSRP states that make a member the holder of the virtual address, or its standby. */
    public static final String HSRP_ACTIVE = "active";
    public static final String HSRP_STANDBY = "standby";

    /** One IPv4 HSRP group as the switch itself reports it; only its own state decides "active". */
    public record HsrpGroup(String interfaceName, int group, String state, String virtualAddress) {
        public HsrpGroup {
            Objects.requireNonNull(interfaceName, "interfaceName");
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(virtualAddress, "virtualAddress");
        }
    }

    /**
     * One switch or router.
     *
     * @param name         the name the device list shows (observed host name, else declared name); never an identity
     * @param evidenceAt   the oldest read time of the classes used (interfaces, routes, HSRP)
     * @param contexts     one per VRF, as the switch read stored them (context = VRF name)
     * @param routeSources route id to the vendor's source class ({@code direct}, {@code local}, {@code hsrp}, ...)
     * @param flags        facts about what was not read; subset of the switch {@link TopologyGraph.NodeFlag}s
     * @param stamp        the identity of the read runs used, for the inventory fingerprint
     * @param vendor       {@code cisco_nxos}, {@code cisco_iosxr} or {@code cisco_ios}
     */
    public record SwitchFacts(String deviceId, Optional<String> name, Instant evidenceAt, List<InventoryContext> contexts,
            Map<String, String> routeSources, List<HsrpGroup> hsrp, Set<TopologyGraph.NodeFlag> flags, String stamp,
            String vendor) {
        /** A Nexus switch. */
        public SwitchFacts(String deviceId, Optional<String> name, Instant evidenceAt, List<InventoryContext> contexts,
                Map<String, String> routeSources, List<HsrpGroup> hsrp, Set<TopologyGraph.NodeFlag> flags, String stamp) {
            this(deviceId, name, evidenceAt, contexts, routeSources, hsrp, flags, stamp, VENDOR_CISCO_NXOS);
        }

        public SwitchFacts {
            Objects.requireNonNull(deviceId, "deviceId");
            Objects.requireNonNull(evidenceAt, "evidenceAt");
            Objects.requireNonNull(stamp, "stamp");
            Objects.requireNonNull(vendor, "vendor");
            name = name == null ? Optional.empty() : name;
            contexts = List.copyOf(contexts);
            routeSources = Map.copyOf(routeSources);
            hsrp = List.copyOf(hsrp);
            flags = Set.copyOf(flags);
        }
    }

    /** Why a load balancer is not a node; the names are the words the map's counts use. */
    public enum LoadBalancerRefusal {
        /** No class of the unit was ever read completely. */
        LB_NEVER_READ,
        /** A class the node needs has no complete read. */
        LB_CLASS_MISSING,
        /** Not exactly one partition and route domain (BIG-IP), a cluster address or an unread domain (NetScaler). */
        LB_CONTEXT_UNPROVEN
    }

    /**
     * One routing context of a load balancer.
     *
     * @param context             the context label ({@code rd0}, {@code td0}), its connected and read routes, and one
     *                            interface holding the self or subnet addresses that may be next hops
     * @param sharedAddresses     the addresses a partner unit would hold too (BIG-IP floating self addresses, every
     *                            NetScaler subnet address); empty when there is none or when one cannot be judged, and
     *                            then the unit is answered alone
     * @param configDerivedRoutes the routes are configuration, not the device's own table
     * @param rules               the stored rows the hop rules read
     */
    public record LoadBalancerContext(InventoryContext context, Set<String> sharedAddresses, boolean configDerivedRoutes,
            LoadBalancerRows rules) {
        public LoadBalancerContext {
            Objects.requireNonNull(context, "context");
            Objects.requireNonNull(rules, "rules");
            sharedAddresses = Set.copyOf(sharedAddresses);
        }
    }

    /**
     * One BIG-IP or NetScaler unit.
     *
     * @param name           the name the device list shows; never an identity
     * @param notEntered     why the unit is not a node; empty: it is one
     * @param missingClasses the needed classes without a complete read
     * @param evidenceAt     the oldest read time of the needed classes; empty when the unit is not entered
     * @param stamp          the identity of the class reads, for the inventory fingerprint; empty when nothing was read
     */
    public record LoadBalancerFacts(String deviceId, String vendor, Optional<String> name,
            Optional<LoadBalancerRefusal> notEntered, List<String> missingClasses, Optional<Instant> evidenceAt, String stamp,
            List<LoadBalancerContext> contexts) {
        public LoadBalancerFacts {
            Objects.requireNonNull(deviceId, "deviceId");
            Objects.requireNonNull(vendor, "vendor");
            Objects.requireNonNull(stamp, "stamp");
            name = name == null ? Optional.empty() : name;
            missingClasses = List.copyOf(missingClasses);
            contexts = List.copyOf(contexts);
        }
    }

    public TopologyInput(String snapshotId, Instant builtAt, List<DeviceFacts> devices, List<TopologyLinkOverride> overrides,
            byte[] idSalt, List<ManagementVs> managementVs, Map<String, Map<String, String>> interfaceNames) {
        this(snapshotId, builtAt, devices, overrides, idSalt, managementVs, interfaceNames, List.of());
    }

    public TopologyInput(String snapshotId, Instant builtAt, List<DeviceFacts> devices, List<TopologyLinkOverride> overrides,
            byte[] idSalt) {
        this(snapshotId, builtAt, devices, overrides, idSalt, List.of());
    }

    public TopologyInput(String snapshotId, Instant builtAt, List<DeviceFacts> devices, List<TopologyLinkOverride> overrides,
            byte[] idSalt, List<ManagementVs> managementVs) {
        this(snapshotId, builtAt, devices, overrides, idSalt, managementVs, Map.of());
    }

    public TopologyInput {
        Objects.requireNonNull(snapshotId, "snapshotId");
        Objects.requireNonNull(builtAt, "builtAt");
        devices = List.copyOf(devices);
        overrides = List.copyOf(overrides);
        managementVs = managementVs == null ? List.of() : List.copyOf(managementVs);
        switches = switches == null ? List.of() : List.copyOf(switches);
        fabrics = fabrics == null ? List.of() : List.copyOf(fabrics);
        loadBalancers = loadBalancers == null ? Optional.empty() : loadBalancers.map(List::copyOf);
        interfaceNames = interfaceNames == null ? Map.of() : interfaceNames.entrySet().stream()
                .collect(java.util.stream.Collectors.toUnmodifiableMap(Map.Entry::getKey, e -> Map.copyOf(e.getValue())));
        Objects.requireNonNull(idSalt, "idSalt");
        if (idSalt.length < 16) {
            throw new IllegalArgumentException("id salt too short");
        }
        idSalt = idSalt.clone();
    }

    @Override
    public byte[] idSalt() {
        return idSalt.clone();
    }
}
