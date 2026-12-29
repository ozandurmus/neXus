package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.IntFunction;
import java.util.function.Supplier;
import java.util.stream.Stream;

import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.FillPatternType;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.usermodel.XSSFCellStyle;
import org.apache.poi.xssf.usermodel.XSSFColor;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachEvaluator;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachInput;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.CellValue;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RuleRef;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.RouteNetworks;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.accesspath.AccessPathService;
import com.securityexpert.nexus.ui2.service.accesspath.TufinFirewallTie;
import com.securityexpert.nexus.ui2.service.ipam.DcNetworkLookup;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.TargetContexts;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.VirtualSystemTie;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyZeroHits;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Column;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Kpi;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * SRC-01 (PO 2026-12-24), "Source reach across firewalls": the pasted source addresses, the destinations the entry policy
 * permits each of them to reach, and what every other firewall policy's rules would decide for the same traffic
 * ({@link SourceReachEvaluator}). Stored policy snapshots and stored inventory only; management intent from the rules,
 * never observed reachability.
 *
 * <p>The first sheet, "Path results", follows the collected routes from the entry firewall ({@link SourceReachPaths}): per
 * destination the firewalls crossed in order, where the walk ends and what the crossed firewalls' rules decide. The other
 * four are the rule views over every firewall. "Summary": one row per entry rule and second-firewall result. "Firewall matrix": one row per rule and
 * destination, one column per firewall policy. "Port by port": every port result with the rule that decided it. "How it
 * was computed": snapshot times, what was left out and how many, and the limit of the answer.</p>
 *
 * <p>Names are pseudonymized here for a masked view ({@link Masking}), because the policy, rule and object names of this
 * report are known to the masker by no other route; the document pass keeps those cells as they are. Addresses written in
 * notices stay as they are here and are masked by the document pass.</p>
 */
public final class SourceReachReportBuilder implements ReportBuilder {

    /** What the report reads; every value is stored evidence. */
    public interface Source {
        /** Metadata of every stored policy, targets included. */
        List<PolicySnapshot.Metadata> catalog();

        Optional<PolicySnapshot> find(String policyId);

        /** The newest inventory run of each of these devices that has one. */
        List<InventoryRun> latestInventory(List<String> deviceIds);

        /** The members' latest inventory runs of every cluster, for the bound of a cluster object. */
        default List<ClusterMemberRun> clusterMemberRuns() {
            return List.of();
        }

        /** The pseudonyms of a masked view. */
        Masking masking();

        /** The topology the service holds now, built from stored inventory; empty when none is held. */
        default Optional<TopologyGraph> topology() {
            return Optional.empty();
        }

        /** The data center network table; empty when none is stored. */
        default Optional<DcNetworkLookup> dataCenterTable() {
            return Optional.empty();
        }

        /** The stored pairs of these access path runs, the questions already asked in Tufin. */
        default List<AccessPathStore.Pair> tufinAnswers(List<String> runIds) {
            return List.of();
        }

        /** Over the stored policies and inventory; {@code null} without both (the answer then fails closed). */
        static Source of(PolicyQueryService policies, DeviceInventoryRepository inventory, TopologyNamePseudonymizer names,
                SubnetPreservingIpMasker addresses) {
            if (policies == null || inventory == null) return null;
            return new Source() {
                @Override
                public List<PolicySnapshot.Metadata> catalog() {
                    return policies.catalog();
                }

                @Override
                public Optional<PolicySnapshot> find(String policyId) {
                    return policies.find(policyId);
                }

                @Override
                public List<InventoryRun> latestInventory(List<String> deviceIds) {
                    return deviceIds.isEmpty() ? List.of() : inventory.findLatestRuns(deviceIds);
                }

                @Override
                public List<ClusterMemberRun> clusterMemberRuns() {
                    return inventory.findClusterMemberRuns();
                }

                @Override
                public Masking masking() {
                    return Masking.of(names, addresses);
                }
            };
        }

        /**
         * The same with what the path results need. Without a topology no path is followed and without the data center
         * network table none is checked; the report says so. Without the access path report no Tufin answer is read.
         */
        static Source of(PolicyQueryService policies, DeviceInventoryRepository inventory, TopologyNamePseudonymizer names,
                SubnetPreservingIpMasker addresses, TopologyService topology, DcNetworkRepository dataCenterNetworks,
                AccessPathService accessPath) {
            Source stored = of(policies, inventory, names, addresses);
            if (stored == null) return null;
            return new Source() {
                @Override
                public List<PolicySnapshot.Metadata> catalog() {
                    return stored.catalog();
                }

                @Override
                public Optional<PolicySnapshot> find(String policyId) {
                    return stored.find(policyId);
                }

                @Override
                public List<InventoryRun> latestInventory(List<String> deviceIds) {
                    return stored.latestInventory(deviceIds);
                }

                @Override
                public List<ClusterMemberRun> clusterMemberRuns() {
                    return stored.clusterMemberRuns();
                }

                @Override
                public Masking masking() {
                    return stored.masking();
                }

                @Override
                public Optional<TopologyGraph> topology() {
                    return topology == null ? Optional.empty() : topology.current();
                }

                @Override
                public List<AccessPathStore.Pair> tufinAnswers(List<String> runIds) {
                    return accessPath == null || runIds.isEmpty() ? List.of() : accessPath.answeredPairs(runIds);
                }

                @Override
                public Optional<DcNetworkLookup> dataCenterTable() {
                    if (dataCenterNetworks == null) return Optional.empty();
                    var rows = dataCenterNetworks.rows();
                    return rows.isEmpty() ? Optional.empty() : Optional.of(new DcNetworkLookup(
                            rows.stream().map(DcNetworkRepository.Stored::row).toList(), dataCenterNetworks.mappings()));
                }
            };
        }
    }

    /** How a name or an address is written. */
    public interface Masking {
        String policy(String name);

        String rule(String name);

        String section(String name);

        String object(String name);

        String address(String address);

        String firewall(String name, String clusterRef, String deviceId);

        /** The real values (a RAW view). */
        Masking NONE = new Masking() {
            public String policy(String name) {
                return name;
            }

            public String rule(String name) {
                return name;
            }

            public String section(String name) {
                return name;
            }

            public String object(String name) {
                return name;
            }

            public String address(String address) {
                return address;
            }

            public String firewall(String name, String clusterRef, String deviceId) {
                return name;
            }
        };

        /** The pseudonyms the policy and device screens give the same values. */
        static Masking of(TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
            Objects.requireNonNull(names, "names");
            Objects.requireNonNull(ips, "ips");
            return new Masking() {
                public String policy(String name) {
                    return names.maskPolicyName("policy", name);
                }

                public String rule(String name) {
                    return names.maskPolicyName("rule", name);
                }

                public String section(String name) {
                    return names.maskPolicyName("section", name);
                }

                public String object(String name) {
                    return isAddress(name) ? ips.mask(name) : names.maskPolicyName("address", name);
                }

                public String address(String address) {
                    return isAddress(address) ? ips.mask(address) : "withheld";
                }

                public String firewall(String name, String clusterRef, String deviceId) {
                    return names.maskDeviceName(name, clusterRef, deviceId);
                }
            };
        }
    }

    static final String TEMPLATE_ID = "SRC-01";
    static final String SUMMARY = "source_reach_summary";
    static final String MATRIX = "source_reach_matrix";
    static final String PORTS = "source_reach_ports";
    static final String METHOD = "source_reach_method";
    static final String PATHS = "source_reach_paths";
    static final int PATH_CAP = 5_000;
    /**
     * Rule and destination rows the report computes per source address (the screen keeps
     * {@link SourceReachEvaluator#MAX_ROWS}); one source at the limit fills {@link #MATRIX_CAP}. Time and memory grow with
     * rows times firewall policies.
     */
    static final int REPORT_ROWS = 5_000;
    /** Route walks of one report, so that the walk limit does not end it before the row limit does. */
    static final int REPORT_WALKS = 5_000;
    private static final String FIREWALL_COLUMN = "fw_";
    /** The column that tells the two groups apart; present only where some row needs a user. */
    private static final String GROUP_COLUMN = "applies_to";
    private static final String GROUP_LABEL = "Applies to";
    /** Sources one run takes. */
    public static final int MAX_SOURCES = 20;
    static final int SUMMARY_CAP = 10_000;

    /** The words of the codes only a load balancer hop carries; every other code is written as its own words. */
    private static final Map<String, String> LOAD_BALANCER_WORDS = Map.ofEntries(
            Map.entry(PathReasons.LB_VIRTUAL_SERVER_NOT_EVALUATED,
                    "the destination is a virtual address of the load balancer and what stands behind it is not evaluated: run a member's address"),
            Map.entry(PathReasons.LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN,
                    "what the load balancer does with traffic it only routes is not proven: check it there"),
            Map.entry(PathReasons.LB_VS_MATCH_AMBIGUOUS,
                    "a virtual server or service may take the traffic and which one wins is not decided: check the matching one"),
            Map.entry(PathReasons.LB_DISABLED_VS_PRECEDENCE,
                    "a disabled virtual server may still win and reject the traffic: check it"),
            Map.entry(PathReasons.LB_PROGRAMMABLE_LOGIC,
                    "a matching virtual server may have an iRule, policy or setting that is not modelled: check it"),
            Map.entry(PathReasons.LB_SOURCE_TRANSLATION_UNKNOWN,
                    "the sender address after the load balancer is not proven unchanged: check its SNAT and NAT"),
            Map.entry(PathReasons.LB_PAIR_DIFFERS,
                    "the two load balancers of the pair would not handle the traffic alike: compare them"),
            Map.entry(PathReasons.LB_FILTERS_NOT_READ,
                    "the load balancer's packet filter, firewall module, profiles and limits are not read"),
            Map.entry(PathReasons.LB_STANDALONE_SNAT_NOT_READ,
                    "the load balancer's separate SNAT and NAT objects are not read"),
            Map.entry(PathReasons.LB_ROUTED_SOURCE_FROM_GLOBAL_SETTING,
                    "the unchanged sender is read from the global use source IP setting: confirm it at the server"),
            Map.entry(PathReasons.LB_RNAT_PBR_ACL_NOT_READ,
                    "RNAT, policy routes, access lists, srcnat and partitions of the load balancer are not read"),
            Map.entry(PathReasons.LB_PAIR_SYNC_NOT_READ,
                    "whether the load balancer is in step with a partner unit is not read"),
            Map.entry(PathReasons.TOPOLOGY_SOURCE_STALE,
                    "the load balancer was read more than 24 hours ago: read it again"),
            Map.entry(PathReasons.CONFIG_DERIVED,
                    "the load balancer's routes come from its configuration"));

    static final int MATRIX_CAP = 5_000;
    static final int PORT_CAP = 20_000;
    static final int PAGE_CAP = 2_000;
    /** Threads that read, prepare and compare policies for one screen answer; each holds one policy snapshot at a time. */
    static final int THREADS = 4;
    private static final int CELL_CAP = 4000;
    private static final int NAMED = 20;
    private static final String NOT_KNOWN = "not known from the inventory";

    static ReportService.Refusal notFound() {
        return new ReportService.Refusal(404, "POLICY_NOT_FOUND", "No stored policy has this id");
    }

    // ------------------------------------------------------------------ the pasted list

    /**
     * @param sources     readable entries, each address set once, in the pasted order, at most {@link #MAX_SOURCES}
     * @param unreadable  entries that are no address, by their position in the list (from 1)
     * @param beyondLimit readable entries after the first {@link #MAX_SOURCES}
     */
    record Pasted(List<String> sources, Map<Integer, String> unreadable, List<String> beyondLimit) {
    }

    /** Any layout: entries are separated by spaces, commas, semicolons or line breaks. */
    static Pasted parse(String text) {
        List<String> sources = new ArrayList<>();
        Map<Integer, String> unreadable = new LinkedHashMap<>();
        List<String> beyond = new ArrayList<>();
        Set<Intervals> seen = new LinkedHashSet<>();
        int position = 0;
        for (String entry : (text == null ? "" : text).split("[\\s,;]+")) {
            if (entry.isEmpty()) continue;
            position++;
            Optional<Intervals> set = Intervals.network(entry);
            if (set.isEmpty()) unreadable.put(position, entry.length() > 60 ? entry.substring(0, 60) + "..." : entry);
            else if (seen.add(set.get())) (sources.size() < MAX_SOURCES ? sources : beyond).add(entry);
        }
        return new Pasted(sources, unreadable, beyond);
    }

    // ------------------------------------------------------------------ what the inventory says

    /** A connected network of an interface of one of a policy's targets. */
    record Network(String policyId, Intervals set, int length) {
    }

    /** The holders of the most specific connected network that contains the whole set. */
    record Holders(Set<String> policies, Intervals network, int length) {
        static Holders of(List<Network> networks, Intervals asked) {
            Set<String> policies = new LinkedHashSet<>();
            Intervals found = null;
            int best = -1;
            for (Network n : networks) {
                if (n.length() < best || !n.set().covers(asked)) continue;
                if (n.length() > best) {
                    policies.clear();
                    best = n.length();
                    found = n.set();
                }
                policies.add(n.policyId());
            }
            return new Holders(policies, found, best);
        }
    }

    /** The one policy whose interface network holds the destination; {@code null} where the inventory does not prove it. */
    static String behind(List<Network> networks, String addresses) {
        Intervals set = intervals(addresses);
        if (set.isEmpty()) return null;
        Holders holders = Holders.of(networks, set);
        if (holders.policies().size() != 1) return null;
        String policy = holders.policies().iterator().next();
        // A narrower network of another firewall inside the destination puts a part of it elsewhere.
        boolean partElsewhere = networks.stream().anyMatch(n -> n.length() > holders.length() && !n.policyId().equals(policy)
                && n.set().intersects(set));
        return partElsewhere ? null : policy;
    }

    /** The text the engine writes for an address set, read back. */
    static Intervals intervals(String text) {
        List<Intervals> out = new ArrayList<>();
        for (String part : text.split(", ")) {
            String[] range = part.split(" - ", -1);
            if (range.length == 2) {
                var first = Intervals.address(range[0]);
                var last = Intervals.address(range[1]);
                if (first.isPresent() && last.isPresent()) {
                    out.add(Intervals.of(Intervals.ADDRESS_MAX, first.get(), last.get()));
                }
            } else {
                Intervals.network(part).ifPresent(out::add);
            }
        }
        return Intervals.union(Intervals.ADDRESS_MAX, out);
    }

    /**
     * @param carried        per target device id whose networks are a virtual system's: the oldest run of the gateways that
     *                       carry it, which is the age of that evidence
     * @param virtualSystems {@code null} when no target may be a virtual system
     */
    private record Networks(List<Network> list, Map<String, Instant> carried, VirtualSystemLookup virtualSystems) {
    }

    /**
     * The interface networks of every policy's targets. A target that {@link VirtualSystemTie#mayBeVirtualSystem} takes the networks its gateways hold for the virtual system of exactly its name
     * ({@link VirtualSystemLookup}); a name not found there adds nothing.
     */
    private static Networks networks(Source source, List<PolicySnapshot.Metadata> policies,
            List<DeviceSummaryRecord> listed, Map<String, InventoryRun> runs) {
        List<Network> out = new ArrayList<>();
        Map<String, Instant> carried = new HashMap<>();
        VirtualSystemLookup[] virtualSystems = new VirtualSystemLookup[1];
        Supplier<VirtualSystemLookup> lookup = () -> {
            if (virtualSystems[0] == null) virtualSystems[0] = virtualSystems(source, listed, runs);
            return virtualSystems[0];
        };
        for (PolicySnapshot.Metadata policy : policies) {
            for (PolicySnapshot.Target target : policy.targets()) {
                InventoryRun run = target.deviceId() == null ? null : runs.get(target.deviceId());
                for (TargetContexts.Held held : TargetContexts.of(policy.vendor(), target, run, lookup)) {
                    add(out, policy.id(), held.context());
                    if (held.virtualSystem() && target.deviceId() != null && held.collectedAt() != null) {
                        carried.merge(target.deviceId(), held.collectedAt(), (a, b) -> a.isBefore(b) ? a : b);
                    }
                }
            }
        }
        return new Networks(out, carried, virtualSystems[0]);
    }

    /** The gateways' latest runs, those of policy targets not read a second time. */
    private static VirtualSystemLookup virtualSystems(Source source, List<DeviceSummaryRecord> listed,
            Map<String, InventoryRun> runs) {
        Map<String, InventoryRun> all = new HashMap<>(runs);
        source.latestInventory(listed.stream().filter(VirtualSystemLookup::checkPoint).map(DeviceSummaryRecord::deviceId)
                .filter(id -> !runs.containsKey(id)).toList()).forEach(run -> all.put(run.deviceId(), run));
        return new VirtualSystemLookup(listed, id -> Optional.ofNullable(all.get(id)));
    }

    private static void add(List<Network> out, String policyId, InventoryContext context) {
        for (InventoryInterface face : context.interfaces()) {
            for (InventoryAddress address : face.addresses()) {
                network(policyId, context, face.name(), address).ifPresent(out::add);
            }
        }
    }

    /** {@link TargetContexts#sameContext}. */
    static boolean sameContext(String vendor, InventoryRun run, String inventory, String target) {
        return TargetContexts.sameContext(vendor, run, inventory, target);
    }

    private static Optional<Network> network(String policyId, InventoryContext context, String interfaceName,
            InventoryAddress address) {
        // An address without a mask takes the network its routes prove, else it stays a /32.
        String text = RouteNetworks.find(context, interfaceName, address.address()).map(RouteNetworks.Found::cidr)
                .orElse(address.address().strip());
        int slash = text.indexOf('/');
        String length = slash < 0 ? "32" : text.substring(slash + 1);
        // A /0 is no connected network of anything.
        return Intervals.network(text).filter(set -> !length.equals("0"))
                .map(set -> new Network(policyId, set, Integer.parseInt(length)));
    }

    // ------------------------------------------------------------------ build

    @Override
    public ReportTemplate template() {
        return ReportTemplate.SRC_01;
    }

    /**
     * The sources of one entry policy that have the same matching rules and results. The {@code user} numbers are the
     * part of the rules that also need a user; {@code rowsLeftOut} counts the other ones only.
     */
    record Group(List<String> sources, PolicySnapshot entry, List<Row> rows, int entryRules, int destinationAny,
            int rowsLeftOut, int userEntryRules, int userDestinationAny, int userRowsLeftOut) {
    }

    /** What makes two sources one group; {@code previous}: the group an earlier part of the answer put the source in. */
    private record Answer(SourceReachResult.SourceAnswer counts, List<Row> rows, int previous) {
    }

    /**
     * A screen answer of every firewall that may stop part way.
     *
     * @param answered       policies an earlier part compared; read again only where a row's firewall path needs them
     * @param previousGroups per source the group of the earlier part; empty for the first part
     * @param late           whether the time for comparing is over; a part always compares at least one more policy
     */
    record Partial(Set<String> answered, Map<String, Integer> previousGroups, BooleanSupplier late) {
    }

    /** The sources of one group that the routes lead the same way. */
    record Followed(List<String> sources, Group group, List<SourceReachPaths.Line> lines) {
    }

    /**
     * A source that has no answer: why, and the policies that could be its entry (for {@code POLICY_UNREADABLE} the chosen
     * one; empty when the inventory names none).
     */
    record NoEntry(String source, Why why, List<String> candidates) {
        enum Why {
            SEVERAL_OWNERS, NO_OWNER, PARTLY_OWNED, POLICY_UNREADABLE
        }
    }

    /** The answer of one run before it is written: the report and the screen are two writings of this. */
    record Computed(Pasted pasted, List<PolicySnapshot.Metadata> catalog, List<PolicySnapshot.Metadata> firewalls,
            Map<String, DeviceSummaryRecord> devices, List<String> targets, Map<String, InventoryRun> runs,
            Map<String, Instant> carried, VirtualSystemLookup virtualSystems, List<Network> networks, List<NoEntry> noEntry,
            Map<String, PolicySnapshot.Metadata> used, Set<String> unavailable, List<Group> groups, int evaluated,
            List<String> notEvaluated, long comparisons, Set<String> compared) {

        /** When the inventory behind a target's networks was collected; {@code null}: none is stored. */
        Instant inventoryAt(String deviceId) {
            Instant virtualSystem = carried.get(deviceId);
            if (virtualSystem != null) return virtualSystem;
            InventoryRun run = runs.get(deviceId);
            return run == null ? null : run.collectedAt();
        }

        boolean hasInventory(String deviceId) {
            return carried.containsKey(deviceId) || runs.containsKey(deviceId);
        }

        /**
         * The firewall policies no interface network is known of: an address or destination behind them is found nowhere,
         * which is not the same as no firewall holding it.
         */
        List<String> withoutNetworks() {
            Set<String> known = new java.util.HashSet<>();
            networks.forEach(n -> known.add(n.policyId()));
            return firewalls.stream().map(PolicySnapshot.Metadata::id).filter(id -> !known.contains(id)).toList();
        }
    }

    /** What is known before a rule is read: the pasted list, the inventory and which policy each source enters. */
    record Located(Pasted pasted, List<PolicySnapshot.Metadata> catalog, List<PolicySnapshot.Metadata> firewalls,
            Map<String, DeviceSummaryRecord> devices, List<String> targets, Map<String, InventoryRun> runs,
            Map<String, Instant> carried, VirtualSystemLookup virtualSystems, List<Network> networks, List<NoEntry> noEntry,
            Map<String, List<String>> byEntry, Map<String, List<Intervals>> subnets) {
    }

    /** Which firewall policies beside the entry one each row of one source is compared with, one set per row. */
    interface Needs {
        List<Set<String>> of(String entry, String source, List<Row> rows);
    }

    /**
     * Which policy the traffic of each source enters, and what that and every other firewall policy decide: the whole
     * matrix, on the caller's thread.
     *
     * @param given      the chosen entry policy; {@code null}: the one the inventory names per source
     * @param rowLimit   rule and destination rows computed per source address; the rows beyond are counted, not computed
     * @param checkpoint run between the steps; a caller with a time limit throws from it
     */
    static Computed compute(Source source, String sourceAddresses, String given, List<DeviceSummaryRecord> listed,
            Instant now, int rowLimit, Runnable checkpoint) {
        return evaluate(source, locate(source, sourceAddresses, given, listed, checkpoint), now, rowLimit, null, 1,
                checkpoint, null);
    }

    static Located locate(Source source, String sourceAddresses, String given, List<DeviceSummaryRecord> listed,
            Runnable checkpoint) {
        Pasted pasted = parse(sourceAddresses);

        List<PolicySnapshot.Metadata> catalog = source.catalog();
        List<PolicySnapshot.Metadata> firewalls = catalog.stream().filter(p -> !p.targets().isEmpty())
                .sorted(Comparator.comparing((PolicySnapshot.Metadata p) -> p.name()).thenComparing(p -> p.id())).toList();
        if (given != null && catalog.stream().noneMatch(p -> p.id().equals(given))) throw notFound();

        Map<String, DeviceSummaryRecord> devices = new HashMap<>();
        listed.forEach(d -> devices.put(d.deviceId(), d));
        List<String> targets = firewalls.stream().flatMap(p -> p.targets().stream()).map(PolicySnapshot.Target::deviceId)
                .filter(id -> id != null && devices.containsKey(id)).distinct().toList();
        Map<String, InventoryRun> runs = new HashMap<>();
        checkpoint.run();
        source.latestInventory(targets).forEach(run -> runs.put(run.deviceId(), run));
        Networks found = networks(source, firewalls, listed, runs);
        List<Network> networks = found.list();

        // Which policy the traffic of each source enters.
        Map<String, List<String>> byEntry = new LinkedHashMap<>();
        Map<String, List<Intervals>> subnets = new HashMap<>();
        List<NoEntry> noEntry = new ArrayList<>();
        for (String text : pasted.sources()) {
            Intervals asked = Intervals.network(text).orElseThrow();
            Holders holders = Holders.of(networks, asked);
            String entry = given;
            if (entry == null && holders.policies().size() == 1) entry = holders.policies().iterator().next();
            if (entry == null) {
                noEntry.add(noEntry(text, asked, holders, networks));
                continue;
            }
            byEntry.computeIfAbsent(entry, k -> new ArrayList<>()).add(text);
            if (holders.network() != null) subnets.computeIfAbsent(entry, k -> new ArrayList<>()).add(holders.network());
        }
        return new Located(pasted, catalog, firewalls, devices, targets, runs, found.carried(), found.virtualSystems(),
                networks, noEntry, byEntry, subnets);
    }

    /** The sources of one entry policy while its rows are compared. */
    private record Entered(String id, List<String> sources, PolicySnapshot snapshot, SourceReachEvaluator.Reach reach,
            List<List<Set<String>>> needs) {

        /** {@code needs} of {@code null}: every row is compared with every other firewall. */
        boolean asks(int source, int row, String policyId) {
            return !id.equals(policyId) && reach.questions().get(source).get(row) != null
                    && (needs == null || needs.get(source).get(row).contains(policyId));
        }
    }

    /** One other policy's cells: per entry, source and row, {@code null} where the row was not asked. */
    private record Compared(PolicySnapshot.Metadata metadata, List<SourceReachResult.Cell[][]> cells, long comparisons) {
    }

    /**
     * The entry policies first; then each other policy that is needed is read once and compared with the rows that need it,
     * {@code threads} policies at a time. The answer is the same for any number of threads.
     *
     * @param needs   {@code null}: every row is compared with every firewall policy
     * @param partial not {@code null}: every row is compared with every firewall policy as far as the time goes, the
     *                policies {@code needs} names first; {@code notEvaluated} are the ones the time did not reach
     */
    static Computed evaluate(Source source, Located located, Instant now, int rowLimit, Needs needs, int threads,
            Runnable checkpoint, Partial partial) {
        List<PolicySnapshot.Metadata> firewalls = located.firewalls();
        List<NoEntry> noEntry = new ArrayList<>(located.noEntry());
        Set<String> unavailable = new LinkedHashSet<>();
        Map<SourceReachResult.Cell, SourceReachResult.Cell> cells = new ConcurrentHashMap<>();
        SourceReachClusterBounds clusters = new SourceReachClusterBounds(source::clusterMemberRuns, now);

        List<Entered> entered = new ArrayList<>();
        for (var chosen : located.byEntry().entrySet()) {
            checkpoint.run();
            Optional<PolicySnapshot> entry = source.find(chosen.getKey());
            if (entry.isEmpty()) {
                unavailable.add(chosen.getKey());
                chosen.getValue().forEach(text -> noEntry.add(
                        new NoEntry(text, NoEntry.Why.POLICY_UNREADABLE, List.of(chosen.getKey()))));
                continue;
            }
            List<String> subnets = located.subnets().getOrDefault(chosen.getKey(), List.of()).stream().map(Intervals::text)
                    .distinct().toList();
            var reach = SourceReachEvaluator.reach(new SourceReachInput(chosen.getValue(),
                    clusters.input(entry.get()), List.of(), subnets, now, SourceReachInput.DEFAULT_WORK,
                    rowLimit), checkpoint);
            List<List<Set<String>>> wanted = null;
            if (needs != null && partial == null) {
                wanted = new ArrayList<>();
                for (int s = 0; s < chosen.getValue().size(); s++) {
                    wanted.add(needs.of(chosen.getKey(), chosen.getValue().get(s), reach.sources().get(s).rows()));
                }
            }
            entered.add(new Entered(chosen.getKey(), chosen.getValue(), entry.get(), reach, wanted));
        }

        // What the result of a row depends on; known before the first policy is compared, so it is compared first.
        Set<String> onPath = new LinkedHashSet<>();
        if (partial != null && needs != null) {
            for (Entered e : entered) {
                for (int s = 0; s < e.sources().size(); s++) {
                    needs.of(e.id(), e.sources().get(s), e.reach().sources().get(s).rows()).forEach(onPath::addAll);
                }
            }
        }
        List<PolicySnapshot.Metadata> others = firewalls.stream().filter(p -> entered.stream().anyMatch(e -> e.needs() == null
                ? !e.id().equals(p.id())
                : e.needs().stream().anyMatch(rows -> rows.stream().anyMatch(set -> set.contains(p.id())))
                        && !e.id().equals(p.id())))
                .filter(p -> partial == null || onPath.contains(p.id()) || !partial.answered().contains(p.id()))
                .sorted(Comparator.comparing((PolicySnapshot.Metadata p) -> !onPath.contains(p.id()))).toList();
        // An entry policy that is also another entry's second firewall is already read.
        Map<String, PolicySnapshot> held = new HashMap<>();
        entered.forEach(e -> held.put(e.id(), e.snapshot()));
        Set<String> stopped = ConcurrentHashMap.newKeySet();
        AtomicInteger added = new AtomicInteger();
        List<Optional<Compared>> compared = each(others.size(), threads, i -> {
            String id = others.get(i).id();
            if (partial == null) return compare(source, id, held, entered, now, clusters, cells, checkpoint);
            try {
                var found = compare(source, id, held, entered, now, clusters, cells, () -> {
                    if (added.get() > 0 && partial.late().getAsBoolean()) throw new SourceReachView.TimeUp();
                    checkpoint.run();
                });
                if (found.isPresent() && !partial.answered().contains(id)) added.incrementAndGet();
                return found;
            } catch (SourceReachView.TimeUp late) {
                stopped.add(id);
                return Optional.empty();
            }
        });
        // A part that added nothing is no answer.
        if (!stopped.isEmpty() && added.get() == 0) throw new SourceReachView.TimeUp();

        Map<String, Compared> byPolicy = new LinkedHashMap<>();
        Map<String, Optional<Compared>> read = new HashMap<>();
        for (int i = 0; i < others.size(); i++) read.put(others.get(i).id(), compared.get(i));
        // In the order of the policies, whichever was compared first.
        for (PolicySnapshot.Metadata policy : firewalls) {
            var column = read.get(policy.id());
            if (column == null || stopped.contains(policy.id())) continue;
            column.ifPresentOrElse(c -> byPolicy.put(policy.id(), c), () -> unavailable.add(policy.id()));
        }

        Map<String, PolicySnapshot.Metadata> used = new LinkedHashMap<>();
        List<Group> groups = new ArrayList<>();
        int evaluated = 0;
        for (int e = 0; e < entered.size(); e++) {
            Entered entry = entered.get(e);
            used.put(entry.id(), entry.snapshot().metadata());
            byPolicy.forEach((id, column) -> {
                if (!id.equals(entry.id())) used.put(id, column.metadata());
            });
            Map<Answer, List<String>> same = new LinkedHashMap<>();
            for (int s = 0; s < entry.sources().size(); s++) {
                var answer = entry.reach().sources().get(s);
                List<Row> rows = new ArrayList<>();
                for (int r = 0; r < answer.rows().size(); r++) {
                    Row row = answer.rows().get(r);
                    var own = row.entry() == null ? null : cells.computeIfAbsent(row.entry(), c -> c);
                    List<SourceReachResult.Cell> second = new ArrayList<>();
                    for (Compared column : byPolicy.values()) {
                        var cell = column.cells().get(e) == null ? null : column.cells().get(e)[s][r];
                        if (cell != null) second.add(cell);
                    }
                    rows.add(new Row(row.entryRule(), row.sourceProven(), row.destination(), row.addresses(), row.services(),
                            row.state(), own, List.copyOf(second), row.needsUser()));
                }
                // The counts of the rules, without the source and its rows, which the key holds by themselves.
                var counts = new SourceReachResult.SourceAnswer("", null, answer.entryRules(), answer.destinationAnyLeftOut(),
                        List.of(), answer.rowsLeftOut(), answer.userEntryRules(), answer.userDestinationAnyLeftOut(),
                        answer.userRowsLeftOut());
                int previous = partial == null ? 0 : partial.previousGroups().getOrDefault(entry.sources().get(s), 0);
                same.computeIfAbsent(new Answer(counts, rows, previous), k -> new ArrayList<>()).add(entry.sources().get(s));
            }
            evaluated += entry.sources().size();
            same.forEach((answer, sources) -> groups.add(new Group(sources, entry.snapshot(), answer.rows(),
                    answer.counts().entryRules(), answer.counts().destinationAnyLeftOut(), answer.counts().rowsLeftOut(),
                    answer.counts().userEntryRules(), answer.counts().userDestinationAnyLeftOut(),
                    answer.counts().userRowsLeftOut())));
        }
        List<String> notEvaluated = partial != null
                ? firewalls.stream().map(PolicySnapshot.Metadata::id).filter(stopped::contains).toList()
                : needs == null || entered.isEmpty() ? List.of()
                        : firewalls.stream().map(PolicySnapshot.Metadata::id)
                                .filter(id -> !used.containsKey(id) && !unavailable.contains(id)).toList();
        return new Computed(located.pasted(), located.catalog(), firewalls, located.devices(), located.targets(),
                located.runs(), located.carried(), located.virtualSystems(), located.networks(), noEntry, used, unavailable,
                groups, evaluated, notEvaluated, byPolicy.values().stream().mapToLong(Compared::comparisons).sum(),
                Set.copyOf(byPolicy.keySet()));
    }

    /** Reads and prepares one other policy and compares it with the rows that ask it; empty: it could not be read. */
    private static Optional<Compared> compare(Source source, String policyId, Map<String, PolicySnapshot> held,
            List<Entered> entered, Instant now, SourceReachClusterBounds clusters,
            Map<SourceReachResult.Cell, SourceReachResult.Cell> cells, Runnable checkpoint) {
        checkpoint.run();
        PolicySnapshot snapshot = held.get(policyId);
        if (snapshot == null) snapshot = source.find(policyId).orElse(null);
        if (snapshot == null) return Optional.empty();
        checkpoint.run();
        var second = new SourceReachEvaluator.Second(clusters.input(snapshot), now);
        List<SourceReachResult.Cell[][]> out = new ArrayList<>();
        long comparisons = 0;
        for (Entered entry : entered) {
            if (entry.id().equals(policyId)) {
                out.add(null);
                continue;
            }
            SourceReachResult.Cell[][] found = new SourceReachResult.Cell[entry.sources().size()][];
            for (int s = 0; s < found.length; s++) {
                var questions = entry.reach().questions().get(s);
                found[s] = new SourceReachResult.Cell[questions.size()];
                for (int r = 0; r < questions.size(); r++) {
                    if (!entry.asks(s, r, policyId)) continue;
                    found[s][r] = cells.computeIfAbsent(
                            second.cell(questions.get(r), SourceReachInput.DEFAULT_WORK, checkpoint), c -> c);
                    comparisons++;
                }
            }
            out.add(found);
        }
        return Optional.of(new Compared(snapshot.metadata(), out, comparisons));
    }

    /**
     * {@code work} of {@code 0..size-1} on at most {@code threads} threads, the calling one among them; the answers in index
     * order. It returns or throws only when no thread is still at work, so a permit the caller holds covers all of it.
     */
    @SuppressWarnings("unchecked")
    static <T> List<T> each(int size, int threads, IntFunction<T> work) {
        Object[] out = new Object[size];
        AtomicInteger next = new AtomicInteger();
        AtomicReference<Throwable> failed = new AtomicReference<>();
        Runnable worker = () -> {
            for (int i; failed.get() == null && (i = next.getAndIncrement()) < size;) {
                try {
                    out[i] = work.apply(i);
                } catch (Throwable thrown) {
                    failed.compareAndSet(null, thrown);
                }
            }
        };
        int helpers = Math.min(threads, size) - 1;
        if (helpers < 1) worker.run();
        else {
            // Closing waits for the helpers.
            try (ExecutorService pool = Executors.newFixedThreadPool(helpers)) {
                for (int i = 0; i < helpers; i++) pool.execute(worker);
                worker.run();
            }
        }
        if (failed.get() instanceof Error error) throw error;
        if (failed.get() != null) throw (RuntimeException) failed.get();
        return (List<T>) Arrays.asList(out);
    }

    /** Each group split by what the routes make of its sources. */
    static List<Followed> follow(Computed computed, RouteFollower follower, Map<String, List<String>> unitPolicies) {
        return follow(computed, (entry, source, rows) -> lines(follower, unitPolicies, entry, source, rows));
    }

    /** The same with lines the caller already has or walks itself. */
    static List<Followed> follow(Computed computed, Walked walked) {
        List<Followed> followed = new ArrayList<>();
        for (Group group : computed.groups()) {
            String entry = group.entry().metadata().id();
            Map<List<SourceReachPaths.Line>, List<String>> same = new LinkedHashMap<>();
            for (String text : group.sources()) {
                same.computeIfAbsent(walked.lines(entry, text, group.rows()), k -> new ArrayList<>()).add(text);
            }
            same.forEach((lines, sources) -> followed.add(new Followed(sources, group, lines)));
        }
        return followed;
    }

    /** The lines of one source's rows; the walk reads a row's state and addresses only, never its cells. */
    interface Walked {
        List<SourceReachPaths.Line> lines(String entry, String source, List<Row> rows);
    }

    static List<SourceReachPaths.Line> lines(RouteFollower follower, Map<String, List<String>> unitPolicies, String entry,
            String source, List<Row> rows) {
        List<String> entryUnits = unitPolicies.entrySet().stream().filter(e -> e.getValue().contains(entry))
                .map(Map.Entry::getKey).toList();
        return SourceReachPaths.follow(follower, entryUnits, Intervals.network(source).orElseThrow(), rows,
                SourceReachReportBuilder::intervals);
    }

    /** The rule UIDs and names of every firewall policy, to tell which stored policy a firewall of Tufin runs. */
    static Map<String, TufinFirewallTie.Rules> tufinRules(Source source, List<PolicySnapshot.Metadata> firewalls, int threads,
            Runnable checkpoint) {
        List<Optional<TufinFirewallTie.Rules>> read = each(firewalls.size(), threads, i -> {
            checkpoint.run();
            return source.find(firewalls.get(i).id()).map(snapshot -> {
                List<String> uids = new ArrayList<>();
                List<String> names = new ArrayList<>();
                for (PolicySnapshot.Section section : snapshot.sections()) {
                    if (PolicySnapshot.rulebaseKind(snapshot.metadata(), section) == PolicySnapshot.RulebaseKind.NAT) continue;
                    section.rules().forEach(rule -> {
                        uids.add(rule.uuid());
                        names.add(rule.name());
                    });
                }
                return TufinFirewallTie.Rules.of("PAN".equals(snapshot.metadata().vendor()), uids, names);
            });
        });
        Map<String, TufinFirewallTie.Rules> out = new LinkedHashMap<>();
        for (int i = 0; i < firewalls.size(); i++) {
            String id = firewalls.get(i).id();
            read.get(i).ifPresent(rules -> out.put(id, rules));
        }
        return out;
    }

    @Override
    public ReportDocument build(Context ctx, ReportData data) {
        Source source = data.sourceReach();
        Masking mask = ctx.caller().maskedView() ? source.masking() : Masking.NONE;
        Computed computed = compute(source, ctx.parameters().sourceAddresses(), ctx.parameters().policyId(), data.devices(),
                ctx.now(), REPORT_ROWS, () -> { });
        Pasted pasted = computed.pasted();
        List<PolicySnapshot.Metadata> catalog = computed.catalog();
        List<PolicySnapshot.Metadata> firewalls = computed.firewalls();
        Map<String, DeviceSummaryRecord> devices = computed.devices();
        List<String> targets = computed.targets();
        Map<String, InventoryRun> runs = computed.runs();
        List<Network> networks = computed.networks();
        Map<String, PolicySnapshot.Metadata> used = computed.used();
        Set<String> unavailable = computed.unavailable();
        List<Group> groups = computed.groups();
        int evaluated = computed.evaluated();
        int noEntry = computed.noEntry().size();

        Map<String, PolicySnapshot.Metadata> byId = new LinkedHashMap<>();
        catalog.forEach(p -> byId.put(p.id(), p));
        Map<String, String> labels = labels(catalog, devices, mask);

        TopologyGraph graph = source.topology().orElse(null);
        RouteFollower follower = graph == null ? null : new RouteFollower(graph, ctx.now(), REPORT_WALKS);
        SourceReachPaths.UnitPolicies unitPolicies = graph == null ? SourceReachPaths.UnitPolicies.NONE
                : SourceReachPaths.unitPolicies(graph, firewalls, runs::get, computed.virtualSystems());

        List<String> notices = new ArrayList<>();
        notices.add("Path results follow the collected routes from the entry firewall; NAT is not applied to the walk. "
                + "The other sheets are from the rules only: the firewall matrix proves no path.");
        if (graph == null) {
            notices.add("No topology snapshot is held by the service, so no path was followed. Rebuild the topology and "
                    + "run the report again.");
        }
        DcNetworkLookup table = null;
        try {
            table = source.dataCenterTable().orElse(null);
        } catch (RuntimeException unreadable) {
            notices.add("The data center network table could not be read; no path was checked against it.");
        }
        pastedNotices(pasted, ctx.caller().maskedView(), notices);
        List<String> unknownNetworks = computed.withoutNetworks();
        if (!unknownNetworks.isEmpty()) {
            notices.add(unknownNetworks.size() + " of " + firewalls.size() + " firewall policies have no known network, so an "
                    + "address or destination behind them is not found; that is not proof that no firewall holds it: "
                    + named(unknownNetworks.stream().map(labels::get).sorted().toList()));
        }

        Map<String, List<String>> unread = new LinkedHashMap<>();
        for (NoEntry none : computed.noEntry()) {
            if (none.why() == NoEntry.Why.POLICY_UNREADABLE) {
                unread.computeIfAbsent(none.candidates().get(0), k -> new ArrayList<>()).add(none.source());
            } else {
                notices.add(noEntryNotice(none, firewalls.size(), labels));
            }
        }
        unread.values().forEach(sources -> notices.add("The entry policy of " + String.join(", ", sources)
                + " could not be read."));
        int compared = (int) used.keySet().stream().filter(id -> !byId.get(id).targets().isEmpty()).count();

        long userRows = groups.stream().flatMap(g -> g.rows().stream()).filter(Row::needsUser).count();
        if (userRows > 0) {
            notices.add(userRows + " rows come from rules that apply only to the named users; the address alone does not "
                    + "decide them. They are listed after the others and are not in the numbers of the others.");
        }
        for (Group group : groups) {
            String who = String.join(", ", group.sources());
            if (group.entryRules() == 0) notices.add(who + ": no permit rule of the entry policy matches.");
            if (group.destinationAny() > 0) {
                notices.add(who + ": " + group.destinationAny() + " entry rules permit destination ANY and are in no row"
                        + (group.userDestinationAny() > 0 ? "; " + group.userDestinationAny() + " of them apply only to named "
                                + "users." : "."));
            }
            if (group.rowsLeftOut() > 0) notices.add(who + ": +" + group.rowsLeftOut() + " more destinations were not computed.");
            if (group.userRowsLeftOut() > 0) {
                notices.add(who + ": +" + group.userRowsLeftOut() + " more destinations of rules for named users only were not "
                        + "computed.");
            }
        }

        if (!unavailable.isEmpty()) {
            notices.add("Stored policies that could not be read, their answers are not known: "
                    + named(unavailable.stream().map(labels::get).sorted().toList()));
        }

        List<Followed> followed = follow(computed, follower, unitPolicies.byUnit());

        List<String> tufinRuns = ctx.parameters().tufinRunIds();
        SourceReachTufin tufin = new SourceReachTufin(source.tufinAnswers(tufinRuns),
                () -> tufinRules(source, firewalls, 1, () -> { }));
        SourceReachFirewalls behindFirewalls = new SourceReachFirewalls(unitPolicies, networks, table, tufin, labels, mask);

        Writer writer = new Writer(mask, labels, networks);
        PathWriter pathWriter = new PathWriter(writer, graph, behindFirewalls, devices, table, ctx.now());
        Table paths = pathWriter.paths(followed, notices);
        if (!tufinRuns.isEmpty()) {
            notices.add("Tufin's answers are shown as Tufin's opinion; they are not fed back into the route walk. Accesses "
                    + "answered: " + tufin.answered() + ", not answered: " + tufin.failed() + ".");
        }
        if (!behindFirewalls.unasked().isEmpty()) {
            notices.add(behindFirewalls.unasked().size() + " accesses to destinations whose firewall is not known were not "
                    + "asked in Tufin.");
        }
        Table summary = writer.summary(groups, notices);
        Table matrix = writer.matrix(groups, used, notices);
        Table ports = writer.ports(groups, notices);

        List<PlaneAsOf> planes = new ArrayList<>();
        planes.add(plane("Policy snapshots", used.values().stream().map(p -> instant(p.collectedAt())).toList(),
                firewalls.size(), "firewall policies", ctx.now()));
        planes.add(plane("Inventory interfaces", targets.stream().map(computed::inventoryAt).toList(), targets.size(),
                "policy firewalls", ctx.now()));

        List<Kpi> kpis = new ArrayList<>();
        kpis.add(new Kpi("Source addresses evaluated", Integer.toString(evaluated), "INFO"));
        kpis.add(new Kpi("Source addresses without an entry policy", Integer.toString(noEntry), noEntry > 0 ? "UNKNOWN" : "INFO"));
        kpis.add(new Kpi("Entry rules that match", Integer.toString(groups.stream().mapToInt(Group::entryRules).sum()), "INFO"));
        kpis.add(new Kpi("Rule and destination rows", Long.toString(groups.stream().mapToInt(g -> g.rows().size()).sum()
                - userRows), "INFO"));
        if (userRows > 0) kpis.add(new Kpi("Rows for named users only", Long.toString(userRows), "INFO"));
        kpis.add(new Kpi("Firewall policies in the matrix", Integer.toString(compared), "INFO"));
        kpis.add(new Kpi("Firewall policies without a known network", Integer.toString(unknownNetworks.size()),
                unknownNetworks.isEmpty() ? "INFO" : "UNKNOWN"));
        Map<CellValue, Integer> values = new EnumMap<>(CellValue.class);
        groups.forEach(g -> g.rows().stream().filter(r -> !r.needsUser())
                .forEach(r -> r.others().forEach(c -> values.merge(c.value(), 1, Integer::sum))));
        for (CellValue value : CellValue.values()) {
            kpis.add(new Kpi("Second-firewall results " + value, Integer.toString(values.getOrDefault(value, 0)),
                    value == CellValue.UNKNOWN && values.containsKey(value) ? "UNKNOWN" : "INFO"));
        }

        for (SourceReachPaths.Result result : SourceReachPaths.Result.values()) {
            int lines = pathWriter.results.getOrDefault(result, 0);
            kpis.add(new Kpi("Path result lines " + result.status(), Integer.toString(lines),
                    lines > 0 && result == SourceReachPaths.Result.PATH_NOT_KNOWN ? "UNKNOWN" : "INFO"));
        }
        if (graph != null) {
            planes.add(plane("Routes of the walked units", new ArrayList<>(pathWriter.collected.values()),
                    pathWriter.collected.size(), pathWriter.collected.keySet().stream().anyMatch(pathWriter::loadBalancer)
                            ? "firewalls, switches and load balancers" : "firewalls and switches", ctx.now()));
        }

        int noTargets = catalog.size() - firewalls.size();
        Table method = writer.method(computed, noTargets, graph, follower == null ? 0 : follower.walks(), tufin,
                behindFirewalls.unasked().size());
        Section section = new Section("source_reach", "Source reach across firewalls", planes, kpis,
                List.of(paths, summary, matrix, ports, method), List.of());
        return ReportBuilder.document(ctx, planes, notices, List.of(section));
    }

    // ------------------------------------------------------------------ notices

    private static void pastedNotices(Pasted pasted, boolean masked, List<String> notices) {
        if (!pasted.unreadable().isEmpty()) {
            // A masked view names the place in the list: the text itself could be a name.
            notices.add("Not read as an address, the others were run: " + named(pasted.unreadable().entrySet().stream()
                    .map(e -> masked ? "entry " + e.getKey() : "entry " + e.getKey() + " (" + e.getValue() + ")").toList()));
        }
        if (!pasted.beyondLimit().isEmpty()) {
            notices.add("One run takes " + MAX_SOURCES + " addresses; " + pasted.beyondLimit().size()
                    + " more were not run: " + named(pasted.beyondLimit()));
        }
        if (pasted.sources().isEmpty()) notices.add("No entry of the pasted list is an IPv4 address or network.");
    }

    /** Why the inventory names no one entry policy for a source, and which policies hold its network or a part of it. */
    private static NoEntry noEntry(String text, Intervals asked, Holders holders, List<Network> networks) {
        Set<String> candidates = new LinkedHashSet<>(holders.policies());
        if (candidates.size() > 1) return new NoEntry(text, NoEntry.Why.SEVERAL_OWNERS, List.copyOf(candidates));
        networks.stream().filter(n -> n.set().intersects(asked)).forEach(n -> candidates.add(n.policyId()));
        return new NoEntry(text, candidates.isEmpty() ? NoEntry.Why.NO_OWNER : NoEntry.Why.PARTLY_OWNED,
                List.copyOf(candidates));
    }

    static String why(NoEntry.Why why) {
        return switch (why) {
            case SEVERAL_OWNERS -> "several policies have a firewall with an interface on its network";
            case NO_OWNER -> "no policy's firewall has an interface on its network, by the inventory";
            case PARTLY_OWNED -> "no single interface network holds all of it; these hold a part";
            case POLICY_UNREADABLE -> "the entry policy could not be read";
        };
    }

    private static String noEntryNotice(NoEntry none, int firewalls, Map<String, String> labels) {
        String listed = none.candidates().isEmpty() ? "any of the " + firewalls + " firewall policies"
                : named(none.candidates().stream().map(id -> labels.get(id) + " (policy id " + id + ")").toList());
        return none.source() + ": no entry policy was chosen (" + why(none.why()) + "). Choose one and run again: " + listed;
    }

    /** "Policy [FW-A +2 more]": a column needs the firewall, two policies may carry one name. */
    static Map<String, String> labels(List<PolicySnapshot.Metadata> catalog, Map<String, DeviceSummaryRecord> devices,
            Masking mask) {
        Map<String, String> out = new HashMap<>();
        Set<String> taken = new LinkedHashSet<>();
        for (var policy : catalog) {
            String label = mask.policy(policy.name());
            List<String> names = firewallNames(policy, devices, mask);
            if (!names.isEmpty()) {
                label += " [" + names.get(0) + (names.size() > 1 ? " +" + (names.size() - 1) + " more" : "") + "]";
            }
            String unique = label;
            for (int i = 2; !taken.add(unique); i++) unique = label + " #" + i;
            out.put(policy.id(), unique);
        }
        return out;
    }

    private static List<String> firewallNames(PolicySnapshot.Metadata policy, Map<String, DeviceSummaryRecord> devices,
            Masking mask) {
        Set<String> out = new LinkedHashSet<>();
        for (var target : policy.targets()) {
            DeviceSummaryRecord device = target.deviceId() == null ? null : devices.get(target.deviceId());
            String name = device == null ? target.name() : device.observedHostname().orElse(target.name());
            if (name == null || name.isEmpty()) continue;
            out.add(mask.firewall(name, device == null ? null : device.clusterMemberRef().orElse(null), target.deviceId()));
        }
        return List.copyOf(out);
    }

    private static PlaneAsOf plane(String name, List<Instant> times, int total, String unit, Instant now) {
        List<Instant> known = times.stream().filter(Objects::nonNull).toList();
        int stale = (int) known.stream().filter(t -> t.isBefore(now.minus(Freshness.STALE_AFTER))).count();
        return new PlaneAsOf(name, known.stream().max(Comparator.naturalOrder()).orElse(null),
                known.stream().min(Comparator.naturalOrder()).orElse(null), known.size(), Math.max(total, known.size()), stale,
                unit);
    }

    // ------------------------------------------------------------------ written the same way in the report and the screen

    /** The rows of each entry rule that does, or does not, also need a user; the rules in the order of their numbers. */
    static List<List<Integer>> byRule(Group group, boolean needsUser) {
        return byRule(group).values().stream()
                .map(indexes -> indexes.stream().filter(i -> group.rows().get(i).needsUser() == needsUser).toList())
                .filter(indexes -> !indexes.isEmpty()).toList();
    }

    /** The two groups of every table: what the source address decides first, then what needs a named user. */
    private static final boolean[] NEEDS_USER = {false, true};

    private static boolean anyNeedsUser(List<Group> groups) {
        return groups.stream().anyMatch(g -> g.rows().stream().anyMatch(Row::needsUser));
    }

    private static String appliesTo(Row row) {
        return row.needsUser() ? "named users only" : "the source address";
    }

    /** The rows of each entry rule, the rules in the order of their numbers. */
    static Map<String, List<Integer>> byRule(Group group) {
        Map<String, List<Integer>> found = new LinkedHashMap<>();
        for (int i = 0; i < group.rows().size(); i++) {
            found.computeIfAbsent(group.rows().get(i).entryRule().ruleId(), k -> new ArrayList<>()).add(i);
        }
        Map<String, List<Integer>> ordered = new LinkedHashMap<>();
        found.entrySet().stream()
                .sorted(Comparator.comparingLong(e -> number(group.rows().get(e.getValue().get(0)).entryRule().number())))
                .forEach(e -> ordered.put(e.getKey(), e.getValue()));
        return ordered;
    }

    static String destination(Masking mask, String name) {
        return name.startsWith("not ") ? "not " + mask.object(name.substring(4)) : mask.object(name);
    }

    /** {@code a}, {@code a.b.c.d/len} and {@code a - b}, as the engine writes them. */
    static String addresses(Masking mask, String text) {
        if (mask == Masking.NONE || text.isEmpty()) return text;
        return java.util.Arrays.stream(text.split(", ")).map(part -> java.util.Arrays.stream(part.split(" - "))
                .map(mask::address).collect(java.util.stream.Collectors.joining(" - ")))
                .collect(java.util.stream.Collectors.joining(", "));
    }

    /**
     * What each ordered layer says, where a later one is why the answer is not known: "Layer 1 permits by rule 5.
     * Layer 2 (name): not known, reason." Empty where the cell has no such layers.
     */
    static String layerWords(SourceReachResult.Cell cell, Masking mask) {
        List<String> out = new ArrayList<>();
        for (SourceReachResult.Layer layer : cell.layers()) {
            List<String> says = new ArrayList<>();
            if (!layer.permits().isEmpty()) says.add("permits by " + ruleNumbers(layer.permits()));
            if (!layer.drops().isEmpty()) says.add("drops by " + ruleNumbers(layer.drops()));
            if (layer.droppedNoRule()) says.add("drops what no rule matches");
            boolean unknown = !layer.unknown().isEmpty();
            String head = "Layer " + layer.number()
                    + (unknown && !layer.name().isBlank() ? " (" + mask.section(layer.name()) + ")" : "");
            if (unknown) says.add("not known, " + String.join(", ", layer.unknown().stream()
                    .map(r -> SourceReachResult.projectedReason(r, mask::section)).toList()));
            // Nothing dropped, nothing unknown and no rule named: the end of the layer accepted all of it.
            if (says.isEmpty()) says.add("permits what no rule matches");
            out.add(head + (unknown && says.size() == 1 ? ": " : " ") + String.join("; ", says) + ".");
        }
        return String.join(" ", out);
    }

    private static String ruleNumbers(List<RuleRef> rules) {
        return (rules.size() == 1 ? "rule " : "rules ")
                + rules.stream().map(RuleRef::number).collect(java.util.stream.Collectors.joining(", "));
    }

    // ------------------------------------------------------------------ tables

    /** What one firewall says about one row, by rule, without the addresses. */
    private record Outcome(CellValue entry, CellValue value, Map<String, Set<String>> passes, Map<String, Set<String>> drops,
            Map<String, Set<String>> unknown, String layers) {
    }

    private record SummaryKey(Outcome outcome, List<Integer> rows) {
    }

    private record PortKey(int row, PortVerdict verdict, List<String> ports, String addresses, String rule, String reason) {
    }

    private static final class Writer {
        private final Masking mask;
        private final Map<String, String> labels;
        private final List<Network> networks;
        private final Map<String, String> behind = new HashMap<>();

        Writer(Masking mask, Map<String, String> labels, List<Network> networks) {
            this.mask = mask;
            this.labels = labels;
            this.networks = networks;
        }

        private String behindId(Row row) {
            if (row.addresses().isEmpty()) return null;
            return behind.computeIfAbsent(row.addresses(), a -> Objects.requireNonNullElse(behind(networks, a), "")).isEmpty()
                    ? null : behind.get(row.addresses());
        }

        private String sources(Group group) {
            return join(group.sources().stream().map(mask::address).toList());
        }

        private String destination(Row row) {
            return SourceReachReportBuilder.destination(mask, row.destination());
        }

        private String addresses(String text) {
            return SourceReachReportBuilder.addresses(mask, text);
        }

        /** The port's reason; a layer name in it is projected like every other section name. */
        private String reason(PortResult result) {
            return com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.projectedReason(result.reason(), mask::section);
        }

        private String ruleText(RuleRef rule) {
            return "rule " + rule.number() + (rule.name() == null || rule.name().isEmpty() ? "" : " " + mask.rule(rule.name()));
        }

        // -------------------------------------------------------------- summary

        Table summary(List<Group> groups, List<String> notices) {
            List<Column> columns = ReportBuilder.columns("sources", "Source addresses", "entry_policy", "Entry policy",
                    "rule", "Rule", "rule_name", "Rule name", "destinations", "Destinations", "services", "Services of the rule",
                    "destination_count", "Number of destinations", "entry_result", "Entry policy itself", "result", "Result",
                    "firewalls", "Firewall policies with this result", "services_passing", "Services passing", "passing",
                    "Passing ports (permitting rule)", "dropped", "Dropped ports (dropping rule)", "unknown",
                    "Unknown ports (why)", "behind", "Destination is behind", "hits", "Rule hits", "last_hit", "Last hit",
                    "since", "Counters count since");
            boolean grouped = anyNeedsUser(groups);
            if (grouped) columns.add(2, new Column(GROUP_COLUMN, GROUP_LABEL));
            List<List<Cell>> rows = new ArrayList<>();
            int left = 0;
            for (boolean needsUser : NEEDS_USER) {
                for (Group group : groups) {
                    Map<String, PolicySnapshot.Rule> rules = new HashMap<>();
                    group.entry().sections().forEach(s -> s.rules().forEach(r -> rules.putIfAbsent(r.id(), r)));
                    String since = PolicyZeroHits.oldestFirstHit(group.entry());
                    for (List<Integer> indexes : byRule(group, needsUser)) {
                        for (List<Cell> found : ruleLines(group, indexes, rules, since)) {
                            List<Cell> line = new ArrayList<>(found);
                            if (grouped) line.add(2, projected(appliesTo(group.rows().get(indexes.get(0)))));
                            if (rows.size() < SUMMARY_CAP) rows.add(line);
                            else left++;
                        }
                    }
                }
            }
            if (left > 0) notices.add("Summary: +" + left + " more rows are not listed.");
            return new Table(SUMMARY, "Summary", columns, rows, "No permit rule of an entry policy matches the source addresses.");
        }

        private List<List<Cell>> ruleLines(Group group, List<Integer> indexes, Map<String, PolicySnapshot.Rule> rules,
                String since) {
            List<List<Cell>> out = new ArrayList<>();
            Map<RowState, List<Integer>> apart = new EnumMap<>(RowState.class);
            // Per firewall policy the destinations of each outcome; then the policies that agree on both share a row.
            Map<String, Map<Outcome, List<Integer>>> perPolicy = new LinkedHashMap<>();
            for (int index : indexes) {
                Row row = group.rows().get(index);
                if (row.state() != RowState.COMPARED) {
                    apart.computeIfAbsent(row.state(), k -> new ArrayList<>()).add(index);
                } else if (row.others().isEmpty()) {
                    perPolicy.computeIfAbsent("", k -> new LinkedHashMap<>())
                            .computeIfAbsent(outcome(row, null), k -> new ArrayList<>()).add(index);
                } else {
                    for (var cell : row.others()) {
                        perPolicy.computeIfAbsent(cell.policyId(), k -> new LinkedHashMap<>())
                                .computeIfAbsent(outcome(row, cell), k -> new ArrayList<>()).add(index);
                    }
                }
            }
            Map<SummaryKey, List<String>> merged = new LinkedHashMap<>();
            perPolicy.forEach((policy, outcomes) -> outcomes.forEach((outcome, at) -> {
                List<String> who = merged.computeIfAbsent(new SummaryKey(outcome, at), k -> new ArrayList<>());
                if (!policy.isEmpty()) who.add(labels.get(policy));
            }));
            merged.entrySet().stream()
                    .sorted(Comparator.comparing(e -> e.getKey().outcome().value() == null ? 9
                            : e.getKey().outcome().value().ordinal()))
                    .forEach(e -> {
                        Outcome outcome = e.getKey().outcome();
                        List<String> who = e.getValue().stream().sorted().toList();
                        out.add(line(group, e.getKey().rows(), rules, since, outcome.entry().name(),
                                outcome.value() == null ? Cell.text("no other firewall policy was read")
                                        : Cell.status(outcome.value().name()),
                                who, servicesPassing(group.rows().get(e.getKey().rows().get(0)).services(), outcome),
                                byRuleText(outcome.passes()), byRuleText(outcome.drops()),
                                join(Stream.of(byRuleText(outcome.unknown()), outcome.layers()).filter(t -> !t.isEmpty())
                                        .toList(), "; ")));
                    });
            apart.forEach((state, at) -> out.add(line(group, at, rules, since, "not compared",
                    Cell.text("not compared: " + words(state)), List.of(), "not compared", "", "", "")));
            return out;
        }

        private List<Cell> line(Group group, List<Integer> at, Map<String, PolicySnapshot.Rule> rules, String since,
                String entryResult, Cell result, List<String> who, String servicesPassing, String passing, String dropped,
                String unknown) {
            Row first = group.rows().get(at.get(0));
            List<String> destinations = at.stream().map(i -> destination(group.rows().get(i))).distinct().toList();
            Set<String> behinds = new LinkedHashSet<>();
            boolean some = false;
            for (int i : at) {
                String id = behindId(group.rows().get(i));
                if (id == null) some = true;
                else behinds.add(labels.get(id) + (id.equals(group.entry().metadata().id()) ? " (the entry policy)" : ""));
            }
            if (some) behinds.add(NOT_KNOWN);
            PolicySnapshot.Rule rule = rules.get(first.entryRule().ruleId());
            var counts = rule == null ? null : rule.hitCounts();
            return List.of(projected(sources(group)), projected(labels.get(group.entry().metadata().id())),
                    projected(first.entryRule().number() + (first.sourceProven() ? "" : " (source not proven)")),
                    projected(mask.rule(first.entryRule().name())), projected(join(destinations)),
                    projected(join(first.services())), Cell.number(destinations.size()), Cell.status(entryResult), result,
                    projected(join(who)), projected(servicesPassing), projected(passing), projected(dropped),
                    projected(unknown), projected(join(List.copyOf(behinds))),
                    counts == null || counts.hits() == null ? Cell.text("unknown") : Cell.number(counts.hits()),
                    projected(counts != null && PolicySnapshot.HitCounts.NOT_ON_FIREWALL.equals(counts.counterState()) ? "Not on the firewall yet"
                            : counts == null || counts.lastHit() == null ? "none recorded" : counts.lastHit()),
                    projected(since == null ? "unknown" : since));
        }

        private Outcome outcome(Row row, SourceReachResult.Cell cell) {
            Map<String, Set<String>> passes = new LinkedHashMap<>();
            Map<String, Set<String>> drops = new LinkedHashMap<>();
            Map<String, Set<String>> unknown = new LinkedHashMap<>();
            if (cell != null) {
                for (PortResult result : cell.ports()) {
                    String reason = reason(result);
                    String by = result.rule() == null ? "(" + reason + ")"
                            : ruleText(result.rule()) + (reason == null ? "" : " (" + reason + ")");
                    (result.verdict() == PortVerdict.PASSES ? passes
                            : result.verdict() == PortVerdict.DROPPED ? drops : unknown)
                            .computeIfAbsent(by, k -> new LinkedHashSet<>()).addAll(result.ports());
                }
                // A policy that is unknown as a whole has no port results.
                if (cell.ports().isEmpty()) {
                    unknown.put("(" + String.join(", ", cell.reasons()) + ")", new LinkedHashSet<>(row.services()));
                }
            }
            String entryLayers = layerWords(row.entry(), mask);
            String layers = join(Stream.of(entryLayers.isEmpty() ? "" : "the entry policy: " + entryLayers,
                    cell == null ? "" : layerWords(cell, mask)).filter(t -> !t.isEmpty()).toList(), " ");
            return new Outcome(row.entry().value(), cell == null ? null : cell.value(), passes, drops, unknown, layers);
        }

        private static String byRuleText(Map<String, Set<String>> byRule) {
            return join(byRule.entrySet().stream()
                    .map(e -> (e.getValue().isEmpty() ? "ports not known" : String.join(", ", e.getValue())) + " " + e.getKey())
                    .toList(), "; ");
        }

        private static String servicesPassing(List<String> services, Outcome outcome) {
            if (outcome.value() == null) return "not compared";
            if (services.isEmpty()) return "not known";
            boolean clean = outcome.drops().isEmpty() && outcome.unknown().isEmpty();
            if (services.equals(List.of("any"))) {
                return clean ? "any" : outcome.passes().isEmpty() ? "none of any" : "a part of any";
            }
            PortSet passes = union(outcome.passes());
            PortSet not = union(outcome.drops()).union(union(outcome.unknown()));
            long count = services.stream().map(SourceReachReportBuilder::ports)
                    .filter(s -> s.intersect(passes).equals(s) && s.intersect(not).equals(PortSet.NONE)).count();
            return count + " of " + services.size();
        }

        private static PortSet union(Map<String, Set<String>> byRule) {
            PortSet out = PortSet.NONE;
            for (Set<String> texts : byRule.values()) {
                for (String text : texts) out = out.union(SourceReachReportBuilder.ports(text));
            }
            return out;
        }

        // -------------------------------------------------------------- matrix

        Table matrix(List<Group> groups, Map<String, PolicySnapshot.Metadata> used, List<String> notices) {
            Set<String> entries = new LinkedHashSet<>();
            groups.forEach(g -> entries.add(g.entry().metadata().id()));
            List<String> policies = used.keySet().stream()
                    .sorted(Comparator.comparing((String id) -> !entries.contains(id)).thenComparing(labels::get)).toList();
            List<Column> columns = ReportBuilder.columns("sources", "Source addresses", "entry_policy", "Entry policy",
                    "rule", "Rule", "rule_name", "Rule name", "destination", "Destination", "addresses", "Addresses",
                    "services", "Services", "behind", "Destination is behind");
            for (int i = 0; i < policies.size(); i++) {
                columns.add(new Column(FIREWALL_COLUMN + i, labels.get(policies.get(i))));
            }
            boolean grouped = anyNeedsUser(groups);
            if (grouped) columns.add(2, new Column(GROUP_COLUMN, GROUP_LABEL));
            List<List<Cell>> rows = new ArrayList<>();
            int left = 0;
            for (boolean needsUser : NEEDS_USER) {
              for (Group group : groups) {
                String entry = group.entry().metadata().id();
                for (List<Integer> indexes : byRule(group, needsUser)) {
                    for (int index : indexes) {
                        if (rows.size() >= MATRIX_CAP) {
                            left++;
                            continue;
                        }
                        Row row = group.rows().get(index);
                        String sitsBehind = behindId(row);
                        Map<String, CellValue> values = new HashMap<>();
                        row.others().forEach(c -> values.put(c.policyId(), c.value()));
                        if (row.entry() != null) values.put(entry, row.entry().value());
                        List<Cell> line = new ArrayList<>(List.of(projected(sources(group)), projected(labels.get(entry)),
                                projected(row.entryRule().number()), projected(mask.rule(row.entryRule().name())),
                                projected(destination(row)), projected(addresses(row.addresses())),
                                projected(join(row.services())),
                                projected(sitsBehind == null ? NOT_KNOWN : labels.get(sitsBehind))));
                        for (String policy : policies) {
                            CellValue value = values.get(policy);
                            String text = row.state() != RowState.COMPARED ? "not compared: " + words(row.state())
                                    : value == null ? "not read" : value.name();
                            if (policy.equals(entry)) text += " (entry)";
                            if (policy.equals(sitsBehind)) text += " (destination behind)";
                            line.add(Cell.status(text));
                        }
                        if (grouped) line.add(2, projected(appliesTo(row)));
                        rows.add(line);
                    }
                }
              }
            }
            if (left > 0) notices.add("Firewall matrix: +" + left + " more rows are not listed.");
            return new Table(MATRIX, "Firewall matrix", columns, rows, "There is no destination to compare.");
        }

        // -------------------------------------------------------------- ports

        Table ports(List<Group> groups, List<String> notices) {
            List<Column> columns = ReportBuilder.columns("sources", "Source addresses", "entry_rule", "Entry rule",
                    "destination", "Destination", "addresses", "Addresses", "firewalls", "Firewall policies", "verdict",
                    "Verdict", "ports", "Ports", "rule", "Deciding rule", "reason", "Reason");
            boolean grouped = anyNeedsUser(groups);
            if (grouped) columns.add(1, new Column(GROUP_COLUMN, GROUP_LABEL));
            List<List<Cell>> rows = new ArrayList<>();
            int left = 0;
            for (boolean needsUser : NEEDS_USER) {
              for (Group group : groups) {
                for (List<Integer> indexes : byRule(group, needsUser)) {
                    for (int index : indexes) {
                        Row row = group.rows().get(index);
                        if (row.state() != RowState.COMPARED) continue;
                        Map<PortKey, List<String>> lines = new LinkedHashMap<>();
                        List<SourceReachResult.Cell> cells = new ArrayList<>(List.of(row.entry()));
                        cells.addAll(row.others());
                        for (int c = 0; c < cells.size(); c++) {
                            var cell = cells.get(c);
                            String who = labels.get(cell.policyId()) + (c == 0 ? " (entry)" : "");
                            if (cell.ports().isEmpty()) {
                                lines.computeIfAbsent(new PortKey(index, PortVerdict.UNKNOWN, row.services(), row.addresses(),
                                        "", String.join(", ", cell.reasons())), k -> new ArrayList<>()).add(who);
                            }
                            for (PortResult result : cell.ports()) {
                                String rule = result.rule() == null ? "" : ruleText(result.rule());
                                String reason = Objects.requireNonNullElse(reason(result), "");
                                String layers = result.verdict() == PortVerdict.UNKNOWN ? layerWords(cell, mask) : "";
                                if (!layers.isEmpty()) reason = reason + "; " + layers;
                                lines.computeIfAbsent(new PortKey(index, result.verdict(), result.ports(), result.addresses(),
                                        rule, reason), k -> new ArrayList<>()).add(who);
                            }
                        }
                        for (var line : lines.entrySet()) {
                            if (rows.size() >= PORT_CAP) {
                                left++;
                                continue;
                            }
                            PortKey key = line.getKey();
                            List<Cell> written = new ArrayList<>(List.of(projected(sources(group)),
                                    projected(row.entryRule().number()),
                                    projected(destination(row)), projected(addresses(key.addresses())),
                                    projected(join(line.getValue())), Cell.status(key.verdict().name()),
                                    projected(join(key.ports())), projected(key.rule().isEmpty() ? "no rule" : key.rule()),
                                    projected(key.reason())));
                            if (grouped) written.add(1, projected(appliesTo(row)));
                            rows.add(written);
                        }
                    }
                }
              }
            }
            if (left > 0) notices.add("Port by port: +" + left + " more rows are not listed.");
            return new Table(PORTS, "Port by port", columns, rows, "There is no destination to compare.");
        }

        // -------------------------------------------------------------- method

        Table method(Computed computed, int noTargets, TopologyGraph graph, int walks, SourceReachTufin tufin,
                int notAsked) {
            List<Group> groups = computed.groups();
            Map<String, PolicySnapshot.Metadata> used = computed.used();
            Map<String, DeviceSummaryRecord> devices = computed.devices();
            Pasted pasted = computed.pasted();
            int unavailable = computed.unavailable().size();
            int noEntry = computed.noEntry().size();
            List<List<Cell>> rows = new ArrayList<>();
            java.util.function.BiConsumer<String, String> add = (what, value) -> rows.add(List.of(Cell.text(what), projected(value)));
            add.accept("Basis", "From the rules only. The matrix is from the rules only and proves no path: whether traffic "
                    + "passes a firewall at all, routing and NAT are not part of that sheet.");
            add.accept("Path results", "The collected routes are followed from the entry firewall by longest prefix; the "
                    + "rules answer of each crossed firewall is its cell of the matrix. NAT, policy-based routing tables and "
                    + "zones are not applied to the walk. Works means the destination network is reached and every crossed "
                    + "firewall passes. Where the walk stays in the known topology the data center network table is only a "
                    + "cross-check.");
            add.accept("Destination firewall beyond the known topology", "Only where the routes leave the known topology (or "
                    + "none are held): the interface network of exactly one policy's firewalls, then the data center network "
                    + "table, then Tufin's path, which is Tufin's opinion and is not fed back into the walk. Two sources that "
                    + "disagree make the line TO BE CHECKED.");
            add.accept("Tufin accesses answered / not answered / not asked", tufin.answered() + " / " + tufin.failed() + " / "
                    + notAsked);
            add.accept("Topology snapshot built", graph == null ? "none held" : graph.builtAt().toString());
            add.accept("Route walks computed (limit " + REPORT_WALKS + ")", Integer.toString(walks));
            add.accept("Entry policy", "Chosen in the request, or the one policy whose firewall has an interface on the "
                    + "source's narrowest connected network in the inventory.");
            add.accept("Virtual systems", "A Check Point virtual firewall without an inventory of its own has the networks "
                    + "of the gateways that report a virtual system of exactly its name, and its policy belongs to their "
                    + "topology unit of that VSID; a name two unrelated gateways report is not used.");
            add.accept("Destination is behind", "Named only when the destination lies in the interface network of exactly one "
                    + "policy's firewalls.");
            add.accept("Unknown results", "Zone or interface limited rules are not resolved (zone networks are not read), and an "
                    + "install-on or target that the policy alone does not prove is UNKNOWN, never passing.");
            add.accept("Rules that take no part", "Disabled rules and rules whose every schedule is proven expired.");
            add.accept("Disabled rules in the entry policies", Long.toString(groups.stream().map(Group::entry).distinct()
                    .mapToLong(p -> p.sections().stream().flatMap(s -> s.rules().stream())
                            .filter(r -> Boolean.FALSE.equals(r.enabled())).count()).sum()));
            add.accept("Entry rules with destination ANY, in no row",
                    Integer.toString(groups.stream().mapToInt(Group::destinationAny).sum()));
            add.accept("Rows computed per source address, at most", Integer.toString(REPORT_ROWS));
            add.accept("Destinations beyond the limit, not computed",
                    Integer.toString(groups.stream().mapToInt(Group::rowsLeftOut).sum()));
            if (groups.stream().anyMatch(g -> g.userEntryRules() > 0)) {
                add.accept("Entry rules that apply only to named users", "their rows follow the others; destinations of "
                        + "them beyond the limit: " + groups.stream().mapToInt(Group::userRowsLeftOut).sum());
            }
            add.accept("Pasted entries that are no address", Integer.toString(pasted.unreadable().size()));
            add.accept("Addresses beyond the limit of " + MAX_SOURCES, Integer.toString(pasted.beyondLimit().size()));
            add.accept("Addresses without an entry policy", Integer.toString(noEntry));
            add.accept("Stored policies installed on no firewall, not in the matrix", Integer.toString(noTargets));
            add.accept("Stored policies that could not be read", Integer.toString(unavailable));
            add.accept("Firewall policies without a known network", Integer.toString(computed.withoutNetworks().size()));
            used.values().stream().sorted(Comparator.comparing((PolicySnapshot.Metadata p) -> labels.get(p.id())))
                    .forEach(p -> {
                        long enrolled = p.targets().stream().map(PolicySnapshot.Target::deviceId)
                                .filter(id -> id != null && devices.containsKey(id)).distinct().count();
                        long read = p.targets().stream().map(PolicySnapshot.Target::deviceId)
                                .filter(id -> id != null && computed.hasInventory(id)).distinct().count();
                        add.accept("Snapshot time: " + labels.get(p.id()), (p.collectedAt() == null ? "unknown" : p.collectedAt())
                                + "; inventory read for " + read + " of " + Math.max(enrolled, p.targets().size())
                                + " firewalls");
                    });
            return new Table(METHOD, "How it was computed", ReportBuilder.columns("what", "What", "value", "Value"), rows,
                    "Nothing was computed.");
        }
    }

    // ------------------------------------------------------------------ path results

    /** Writes the lines of {@link SourceReachPaths}: the firewalls in order, where the walk ends and what they decide. */
    private static final class PathWriter {
        private final Writer writer;
        private final TopologyGraph graph;
        private final SourceReachFirewalls firewalls;
        private final Map<String, DeviceSummaryRecord> devices;
        private final DcNetworkLookup table;
        private final Instant now;
        private final Map<String, TopologyGraph.Node> nodes = new HashMap<>();
        /** Lines written by result, and the route evidence time of every unit a line crosses. */
        private final Map<SourceReachPaths.Result, Integer> results = new EnumMap<>(SourceReachPaths.Result.class);
        private final Map<String, Instant> collected = new LinkedHashMap<>();

        PathWriter(Writer writer, TopologyGraph graph, SourceReachFirewalls firewalls,
                Map<String, DeviceSummaryRecord> devices, DcNetworkLookup table, Instant now) {
            this.writer = writer;
            this.graph = graph;
            this.firewalls = firewalls;
            this.devices = devices;
            this.table = table;
            this.now = now;
            if (graph != null) graph.nodes().forEach(n -> nodes.put(n.nodeId(), n));
        }

        /** What one line says, in the words of the report. */
        private record Said(SourceReachPaths.Result result, String answer, String path, String end, String decisions,
                String passing, String table, String routes, String behind) {
        }

        Table paths(List<Followed> followed, List<String> notices) {
            List<Column> columns = ReportBuilder.columns("sources", "Source addresses", "rule", "Rule", "rule_name",
                    "Rule name", "destination", "Destination", "addresses", "Addresses", "services", "Services",
                    "result", "Result", "answer", "Answer", "path", "Firewalls in order", "end", "Where the walk ends",
                    "decisions", "What the crossed firewalls decide", "passing", "Ports passing end to end", "table",
                    "Data center network table", "routes", "Routes collected", "firewall_by",
                    "Destination firewall and who says so");
            boolean grouped = anyNeedsUser(followed.stream().map(Followed::group).toList());
            if (grouped) columns.add(1, new Column(GROUP_COLUMN, GROUP_LABEL));
            List<List<Cell>> rows = new ArrayList<>();
            int left = 0;
            boolean notComputed = false;
            for (boolean needsUser : NEEDS_USER) {
              for (Followed same : followed) {
                Group group = same.group();
                // In the order of the rule numbers, as the other sheets.
                List<SourceReachPaths.Line> lines = same.lines().stream()
                        .filter(l -> group.rows().get(l.row()).needsUser() == needsUser)
                        .sorted(Comparator.comparingLong(l -> number(group.rows().get(l.row()).entryRule().number())))
                        .toList();
                for (SourceReachPaths.Line line : lines) {
                    if (rows.size() >= PATH_CAP) {
                        left++;
                        continue;
                    }
                    Row row = group.rows().get(line.row());
                    Said said = say(group, row, line, same.sources().get(0));
                    if (!needsUser) results.merge(said.result(), 1, Integer::sum);
                    notComputed |= said.result() == SourceReachPaths.Result.NOT_COMPUTED;
                    List<Cell> written = new ArrayList<>(List.of(projected(join(same.sources().stream().map(writer.mask::address).toList())), projected(row.entryRule().number()),
                            projected(writer.mask.rule(row.entryRule().name())), projected(writer.destination(row)),
                            projected(writer.addresses(line.addresses().isEmpty() ? row.addresses()
                                    : line.addresses().text())),
                            projected(join(row.services())), Cell.status(said.result().status()), projected(said.answer()),
                            projected(said.path()), projected(said.end()), projected(said.decisions()),
                            projected(said.passing()), projected(said.table()), projected(said.routes()),
                            projected(said.behind())));
                    if (grouped) written.add(1, projected(appliesTo(row)));
                    rows.add(written);
                }
              }
            }
            if (left > 0) notices.add("Path results: +" + left + " more lines are not listed.");
            if (notComputed) {
                notices.add("Path results: the walk limit of one run was reached; the lines marked NOT COMPUTED were not "
                        + "followed.");
            }
            return new Table(PATHS, "Path results", columns, rows, "There is no destination to follow.");
        }

        private Said say(Group group, Row row, SourceReachPaths.Line line, String source) {
            String entry = group.entry().metadata().id();
            String entryDecides = row.entry() == null ? "" : "the entry policy itself: " + SourceReachPaths
                    .decision(entry, row.entry(), line.addresses(), SourceReachReportBuilder::intervals).value();
            if (row.state() != RowState.COMPARED) {
                return new Said(SourceReachPaths.Result.NOT_COMPARED, "not compared: " + words(row.state()), "not followed",
                        "not followed", "", "", tableText(line, null), "not followed", "not compared");
            }
            SourceReachFirewalls.Resolved resolved = firewalls.resolve(group, source, line);
            SourceReachPaths.Result result = resolved.result();
            SourceReachFirewalls.Finding found = resolved.finding();
            List<SourceReachPaths.Judged> judged = resolved.judged();
            boolean walked = line.walk() != null;
            boolean limit = line.problem() == SourceReachPaths.Problem.NOT_COMPUTED;
            List<String> answers = judged.stream().map(this::answer).distinct().toList();
            String walkSays = answers.size() == 1 ? answers.get(0) : "the equal routes differ: " + join(answers, " | ");
            String problem = firewalls.problemWords(line.problem(), entry);
            String notWalked = (limit ? "not computed: " : "path not known: ") + problem;
            String tableSays = tableText(line, resolved.check());
            boolean contradicted = resolved.check() != null && resolved.check().contradicts();
            boolean otherReturn = walked && line.walk().returnDiffers() && result == SourceReachPaths.Result.TO_BE_CHECKED;
            boolean named = resolved.leftTopology() && (found.kind() == SourceReachFirewalls.Kind.FIREWALLS
                    || found.kind() == SourceReachFirewalls.Kind.NO_OTHER);

            String answer = walked ? walkSays : notWalked;
            if (named) {
                answer = (result == SourceReachPaths.Result.NO_OTHER_FIREWALL ? "no other firewall" : walkSays)
                        + "; destination firewall " + found.words();
            } else if (resolved.leftTopology() && found.kind() == SourceReachFirewalls.Kind.NOT_THROUGH_ENTRY) {
                answer = "does not pass the entry firewall (" + found.words() + ")";
            } else if (resolved.leftTopology() && found.kind() == SourceReachFirewalls.Kind.TO_BE_CHECKED) {
                answer = "to be checked: " + found.words();
            }
            if (contradicted) {
                answer = "to be checked: the walk says \"" + walkSays + "\" through "
                        + join(judged.stream().map(j -> path(j.way())).distinct().toList(), " | ")
                        + "; the data center table says " + tableSays;
            } else if (otherReturn) {
                answer = "to be checked: the routes back to the source cross other units; toward the destination it "
                        + answer;
            }

            String path = judged.isEmpty() ? "not followed"
                    : join(judged.stream().map(j -> path(j.way())).distinct().toList(), " | ");
            String end = walked ? join(line.walk().ways().stream().map(this::end).distinct().toList(), " | ")
                    : problem;
            String decisions = judged.isEmpty() ? entryDecides
                    : join(judged.stream().map(this::decisions).distinct().toList(), " | ");
            // Where a later ordered layer is why a crossed firewall is not known, what each of its layers says.
            Set<String> crossedPolicies = new LinkedHashSet<>();
            judged.forEach(j -> j.decisions().forEach(d -> crossedPolicies.add(d.policyId())));
            List<SourceReachResult.Cell> cells = new ArrayList<>(List.of(row.entry()));
            row.others().stream().filter(c -> crossedPolicies.contains(c.policyId())).forEach(cells::add);
            for (SourceReachResult.Cell cell : cells) {
                String layers = layerWords(cell, writer.mask);
                if (!layers.isEmpty()) {
                    decisions = join(List.of(decisions, writer.labels.get(cell.policyId()) + ": " + layers), "; ");
                }
            }
            boolean noWay = found.kind() == SourceReachFirewalls.Kind.TO_BE_CHECKED && resolved.leftTopology()
                    || found.kind() == SourceReachFirewalls.Kind.NOT_THROUGH_ENTRY;
            String passing = judged.isEmpty() ? "" : noWay ? "not known"
                    : join(judged.stream().map(j -> passing(row, j)).distinct().toList(), " | ");
            List<String> routes = walked ? line.walk().ways().stream().flatMap(w -> w.units().stream()).map(u -> u.nodeId())
                    .distinct().toList() : List.of();
            return new Said(result, answer, path, end, decisions, passing, tableSays,
                    walked ? routesAge(routes) : "not followed", behindText(resolved, entry, tableSays));
        }

        private String behindText(SourceReachFirewalls.Resolved resolved, String entry, String tableSays) {
            SourceReachFirewalls.Finding found = resolved.finding();
            if (found.by() != SourceReachFirewalls.By.ROUTE_WALK || found.kind() == SourceReachFirewalls.Kind.NOT_KNOWN) {
                return found.words();
            }
            List<String> last = resolved.judged().stream().map(j -> j.way().units().stream().filter(u -> !u.routingOnly())
                    .reduce((first, second) -> second).map(u -> unit(u.nodeId())).orElse("not known")).distinct().toList();
            String walk = join(last, " | ") + ", by the route walk";
            return resolved.check() != null && resolved.check().contradicts()
                    ? "to be checked: " + walk + "; the data center network table says " + tableSays : walk;
        }

        private String unit(String nodeId) {
            if (nodeId.startsWith(SourceReachFirewalls.POLICY_UNIT)) {
                return writer.labels.getOrDefault(nodeId.substring(SourceReachFirewalls.POLICY_UNIT.length()),
                        "a policy that is not stored");
            }
            TopologyGraph.Node node = nodes.get(nodeId);
            var member = node.members().stream()
                    .filter(m -> node.activeMemberDeviceId().map(m.deviceId()::equals).orElse(true))
                    .findFirst().orElse(node.members().get(0));
            DeviceSummaryRecord device = devices.get(member.deviceId());
            String name = device == null ? member.hostname().orElse(null)
                    : device.observedHostname().or(member::hostname).orElse(null);
            boolean routingOnly = node.kind().routingOnly();
            String forwards = switch (node.kind()) {
                case FABRIC_VRF -> "fabric";
                case LOAD_BALANCER -> "load balancer";
                default -> "switch";
            };
            String label = name == null ? "unnamed " + (routingOnly ? forwards : "firewall")
                    : writer.mask.firewall(name, node.clusterMemberRef().orElse(null), member.deviceId());
            // A switch's context is a VRF name, which the report does not carry.
            if (routingOnly) return name == null ? label : forwards + " " + label;
            return "physical".equals(node.context()) ? label : label + " (context " + node.context() + ")";
        }

        /** A policy unit of the walk is no node of the topology. */
        private boolean loadBalancer(String nodeId) {
            TopologyGraph.Node node = nodes.get(nodeId);
            return node != null && node.kind() == TopologyGraph.NodeKind.LOAD_BALANCER;
        }

        private String path(RouteFollower.Way way) {
            List<String> units = new ArrayList<>();
            for (var step : way.units()) {
                String label = unit(step.nodeId());
                if (units.isEmpty() || !units.get(units.size() - 1).equals(label)) units.add(label);
            }
            return units.isEmpty() ? "no firewall followed" : join(units, " > ");
        }

        private static String code(String code) {
            String words = LOAD_BALANCER_WORDS.get(code);
            return words != null ? words : code.toLowerCase(java.util.Locale.ROOT).replace('_', ' ');
        }

        private static String endWords(RouteFollower.Way way) {
            return switch (way.end()) {
                case REACHED -> "destination network reached";
                case DISCARDED -> "a discard route drops it";
                case LEAVES_TOPOLOGY -> way.byDefaultRoute() ? "leaves the known topology by the default route"
                        : "leaves the known topology";
                case AMBIGUOUS_NEXT_HOP -> "the next hop is held by more than one unit";
                case LOOP -> "routing loop";
                case LIMIT -> "walk limit: " + code(way.reason());
                case STOPPED -> code(way.reason());
            };
        }

        private String end(RouteFollower.Way way) {
            String text = endWords(way);
            if (!way.units().isEmpty()) text += " at " + unit(way.units().get(way.units().size() - 1).nodeId());
            List<String> notes = way.units().stream().flatMap(u -> java.util.stream.Stream
                    .concat(u.doubts().stream(), u.caveats().stream())).distinct().map(PathWriter::code).toList();
            return notes.isEmpty() ? text : text + " (" + join(notes) + ")";
        }

        private String decisions(SourceReachPaths.Judged judged) {
            List<String> out = new ArrayList<>();
            for (int i = 0; i < judged.decisions().size(); i++) {
                if (judged.way().units().get(i).routingOnly()) continue;
                var decision = judged.decisions().get(i);
                String text = unit(judged.way().units().get(i).nodeId()) + ": " + decision.value()
                        + (decision.reasons().isEmpty() ? "" : " (" + join(decision.reasons()) + ")");
                if (out.isEmpty() || !out.get(out.size() - 1).equals(text)) out.add(text);
            }
            return out.isEmpty() ? "no firewall followed" : join(out, "; ");
        }

        /** "rule 2 name (tcp/443)" for each rule of one unit's cell that gives the verdict. */
        private String rules(SourceReachPaths.Decision decision, PortVerdict verdict) {
            Map<String, Set<String>> byRule = new LinkedHashMap<>();
            for (PortResult result : decision.ports()) {
                if (result.verdict() != verdict) continue;
                String by = result.rule() == null ? "no matching rule" : writer.ruleText(result.rule());
                byRule.computeIfAbsent(by, k -> new LinkedHashSet<>()).addAll(result.ports());
            }
            return join(byRule.entrySet().stream().map(e -> e.getKey() + " (" + String.join(", ", e.getValue()) + ")")
                    .toList(), ", ");
        }

        private String answer(SourceReachPaths.Judged judged) {
            var way = judged.way();
            String at = judged.at() < 0 ? null : unit(way.units().get(judged.at()).nodeId());
            String unread = (way.units().stream().anyMatch(u -> u.routingOnly() && !loadBalancer(u.nodeId()))
                    ? "; switch access lists are not read" : "")
                    + (way.units().stream().anyMatch(u -> loadBalancer(u.nodeId()))
                            ? "; load balancer filters and access lists are not read" : "");
            return switch (judged.result()) {
                case WORKS -> "works" + unread;
                case BLOCKED -> judged.decisions().get(judged.at()).value() == CellValue.BLOCKED
                        || way.end() != RouteFollower.End.DISCARDED
                                ? "blocked at " + at + ", " + rules(judged.decisions().get(judged.at()), PortVerdict.DROPPED)
                                : "blocked at " + at + ", a discard route";
                case PARTLY -> {
                    List<String> dropped = new ArrayList<>();
                    for (int i = 0; i < judged.decisions().size(); i++) {
                        String rules = rules(judged.decisions().get(i), PortVerdict.DROPPED);
                        if (!rules.isEmpty()) dropped.add("at " + unit(way.units().get(i).nodeId()) + " by " + rules);
                    }
                    PortSet through = judged.passing();
                    yield "partly: passing " + (through.opensNothing() ? "for a part of the addresses only"
                            : join(through.texts())) + "; dropped " + join(dropped.stream().distinct().toList(), "; ")
                            + unread;
                }
                case RULES_UNKNOWN -> "rules not known at " + at + " (" + join(judged.reasons()) + ")";
                default -> "path not known" + (at == null ? "" : " beyond " + at) + ": "
                        + (judged.reasons().isEmpty() || way.units().stream().allMatch(u -> u.doubts().isEmpty())
                                ? endWords(way) : "the route is not proven, "
                                        + join(judged.reasons().stream().map(PathWriter::code).toList()))
                        + "; so far " + decisions(judged);
            };
        }

        private static String passing(Row row, SourceReachPaths.Judged judged) {
            return switch (judged.result()) {
                case WORKS -> join(row.services());
                case PARTLY -> judged.passing().opensNothing() ? "for a part of the addresses only"
                        : join(judged.passing().texts());
                case BLOCKED -> "none";
                default -> "not known";
            };
        }

        private String tableText(SourceReachPaths.Line line, SourceReachPaths.TableCheck known) {
            if (table == null) return "no table stored";
            SourceReachPaths.TableCheck check = known != null ? known : line.addresses().isEmpty() ? null
                    : SourceReachPaths.check(table, line.addresses(), null, (way, policy) -> false, way -> false);
            if (check == null) return "not asked";
            List<String> says = check.answers().stream().map(answer -> switch (answer.status()) {
                case POLICY -> "names " + writer.labels.getOrDefault(answer.policyId(), "a policy that is not stored");
                case SWITCH_NO_FIREWALL -> "switch, no firewall";
                case VRF_NOT_MAPPED -> "network listed, its VRF is not mapped";
                case VRF_NOT_MAPPED_SECOND_SITE -> "second-site network listed, its VRF is not mapped";
                case NOT_IN_TABLE -> "not in the table";
                case CONFLICT -> "the table's rows conflict";
                case RANGE_SPANS_VRFS -> "the range spans VRFs";
            }).distinct().toList();
            return join(says, "; ") + (check.rangesNotAsked() == 0 ? ""
                    : "; +" + check.rangesNotAsked() + " more ranges not checked");
        }

        private String routesAge(List<String> units) {
            Instant oldest = null;
            boolean unknown = units.isEmpty();
            for (String id : units) {
                Instant at = SourceReachPaths.routesCollected(nodes.get(id));
                collected.put(id, at);
                if (at == null) unknown = true;
                else if (oldest == null || at.isBefore(oldest)) oldest = at;
            }
            if (oldest == null) return "not known";
            long hours = java.time.Duration.between(oldest, now).toHours();
            return "oldest " + oldest + ", " + (hours < 48 ? hours + " h" : hours / 24 + " d") + " old"
                    + (unknown ? "; some not known" : "");
        }
    }

    // ------------------------------------------------------------------ values

    private static String words(RowState state) {
        return switch (state) {
            case ICMP_ONLY -> "ICMP only";
            case MULTICAST -> "multicast destination";
            case SOURCE_SUBNET -> "the source's own subnet";
            case COMPARED -> "compared";
        };
    }

    static long number(String text) {
        return text != null && text.matches("[0-9]{1,9}") ? Long.parseLong(text) : Long.MAX_VALUE;
    }

    /** One port text of the engine: {@code any}, {@code tcp/443}, {@code udp/1-9}, {@code icmp}, {@code other IP protocol}. */
    static PortSet ports(String text) {
        if (text.equals("any")) {
            return new PortSet(PortSet.ALL.tcp(), PortSet.ALL.udp(), false, false);
        }
        if (text.equals("icmp")) return PortSet.ICMP;
        if (text.equals("other IP protocol")) return PortSet.OTHER_PROTOCOL;
        int slash = text.indexOf('/');
        String[] range = text.substring(slash + 1).split("-", 2);
        long first = Long.parseLong(range[0]);
        long last = range.length == 2 ? Long.parseLong(range[1]) : first;
        return text.startsWith("udp") ? PortSet.udp(first, last) : PortSet.tcp(first, last);
    }

    private static boolean isAddress(String text) {
        if (text == null) return false;
        int slash = text.indexOf('/');
        if (slash < 0) return AccessPathInput.isIpv4(text);
        return text.substring(slash + 1).matches("[0-9]{1,2}") && AccessPathInput.isIpv4(text.substring(0, slash));
    }

    private static String named(List<String> names) {
        return names.size() <= NAMED ? String.join(", ", names)
                : String.join(", ", names.subList(0, NAMED)) + ", +" + (names.size() - NAMED) + " more";
    }

    private static String join(List<String> values) {
        return join(values, ", ");
    }

    private static String join(List<String> values, String separator) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            String next = String.valueOf(values.get(i));
            if (out.length() + next.length() > CELL_CAP) return out + separator + "+" + (values.size() - i) + " more";
            if (i > 0) out.append(separator);
            out.append(next);
        }
        return out.toString();
    }

    private static Cell projected(String value) {
        String text = value == null ? "" : value;
        return Cell.projected(text.isEmpty() ? "none" : text.length() > CELL_CAP ? text.substring(0, CELL_CAP) + " (cut)" : text);
    }

    static Instant instant(String text) {
        try {
            return text == null || text.isBlank() ? null : Instant.parse(text);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }

    // ------------------------------------------------------------------ page and workbook forms

    /**
     * A table as a printed page carries it: the summary with its main columns, the matrix as one list of firewalls per
     * result, the port results only counted. The XLSX and CSV files carry all of it.
     */
    static Table pageForm(Table table) {
        if (PATHS.equals(table.id())) {
            Set<String> kept = Set.of("sources", GROUP_COLUMN, "rule", "destination", "addresses", "result", "answer", "path",
                    "routes");
            List<Integer> at = new ArrayList<>();
            for (int i = 0; i < table.columns().size(); i++) {
                if (kept.contains(table.columns().get(i).key())) at.add(i);
            }
            return paged(table, at.stream().map(table.columns()::get).toList(),
                    table.rows().stream().map(row -> at.stream().map(row::get).toList()).toList());
        }
        if (PORTS.equals(table.id())) {
            return new Table(table.id(), table.title(), table.columns(), List.of(), table.rows().isEmpty() ? table.emptyText()
                    : table.rows().size() + " port result rows: see the XLSX or CSV file.");
        }
        if (SUMMARY.equals(table.id())) {
            Set<String> kept = Set.of("sources", GROUP_COLUMN, "rule", "destinations", "destination_count", "result",
                    "firewalls", "services_passing", "passing", "dropped", "unknown", "behind");
            List<Integer> at = new ArrayList<>();
            for (int i = 0; i < table.columns().size(); i++) {
                if (kept.contains(table.columns().get(i).key())) at.add(i);
            }
            return paged(table, at.stream().map(table.columns()::get).toList(),
                    table.rows().stream().map(row -> at.stream().map(row::get).toList()).toList());
        }
        if (!MATRIX.equals(table.id())) return table;
        List<Column> columns = new ArrayList<>(ReportBuilder.columns("sources", "Source addresses", "rule", "Rule",
                "destination", "Destination", "behind", "Destination is behind"));
        if (table.columns().stream().anyMatch(c -> GROUP_COLUMN.equals(c.key()))) {
            columns.add(1, new Column(GROUP_COLUMN, GROUP_LABEL));
        }
        int described = columns.size();
        for (CellValue value : CellValue.values()) columns.add(new Column(value.name(), value.name()));
        List<List<Cell>> rows = new ArrayList<>();
        for (List<Cell> row : table.rows()) {
            Map<String, List<String>> by = new HashMap<>();
            Map<String, Cell> first = new HashMap<>();
            for (int i = 0; i < table.columns().size(); i++) {
                Column column = table.columns().get(i);
                if (column.key().startsWith(FIREWALL_COLUMN)) {
                    String text = row.get(i).text();
                    int space = text.indexOf(' ');
                    by.computeIfAbsent(space < 0 ? text : text.substring(0, space), k -> new ArrayList<>()).add(column.label());
                } else {
                    first.put(column.key(), row.get(i));
                }
            }
            List<Cell> line = new ArrayList<>();
            for (Column column : columns.subList(0, described)) line.add(first.get(column.key()));
            for (CellValue value : CellValue.values()) line.add(projected(named(by.getOrDefault(value.name(), List.of()))));
            rows.add(line);
        }
        return paged(table, columns, rows);
    }

    private static Table paged(Table table, List<Column> columns, List<List<Cell>> rows) {
        if (rows.size() <= PAGE_CAP) return new Table(table.id(), table.title(), columns, rows, table.emptyText());
        List<List<Cell>> cut = new ArrayList<>(rows.subList(0, PAGE_CAP));
        List<Cell> more = new ArrayList<>();
        more.add(Cell.text("+" + (rows.size() - PAGE_CAP) + " more rows: see the XLSX or CSV file."));
        while (more.size() < columns.size()) more.add(Cell.projected(""));
        cut.add(more);
        return new Table(table.id(), table.title(), columns, cut, table.emptyText());
    }

    /** One sheet per table; the first sheet carries the header and the notices, result cells their colour. */
    static void writeWorkbook(XSSFWorkbook wb, CellStyle bold, ReportDocument d) {
        Map<String, CellStyle> fills = new HashMap<>();
        fills.put("PASSES", fill(wb, 0xC6, 0xEF, 0xCE));
        fills.put("PARTLY", fill(wb, 0xFF, 0xEB, 0x9C));
        fills.put("BLOCKED", fill(wb, 0xFF, 0xC7, 0xCE));
        fills.put("UNKNOWN", fill(wb, 0xD9, 0xD9, 0xD9));
        fills.put("NO OTHER FIREWALL", fills.get("PASSES"));
        for (Section section : d.sections()) {
            for (Table table : section.tables()) {
                XSSFSheet sheet = wb.createSheet(table.title());
                int[] r = {0};
                boolean first = table == section.tables().get(0);
                if (first) {
                    XlsxReportRenderer.put(sheet, r, bold, d.templateId() + " " + d.title());
                    XlsxReportRenderer.put(sheet, r, null, "Projection", ReportRenderer.projectionLabel(d));
                    XlsxReportRenderer.put(sheet, r, null, "Generated", d.generatedAt().toString());
                    for (PlaneAsOf p : d.dataAsOf()) {
                        XlsxReportRenderer.put(sheet, r, null, "Data as of: " + p.plane(), "newest "
                                + ReportRenderer.show(ReportJson.iso(p.newest())) + "; oldest "
                                + ReportRenderer.show(ReportJson.iso(p.oldest())) + "; " + p.covered() + " of " + p.total()
                                + " " + p.unit());
                    }
                    for (String notice : d.notices()) XlsxReportRenderer.put(sheet, r, null, "Notice", notice);
                    for (Kpi k : section.kpis()) XlsxReportRenderer.put(sheet, r, null, k.label(), k.value());
                    r[0]++;
                }
                int header = r[0];
                XlsxReportRenderer.put(sheet, r, bold, table.columns().stream().map(Column::label).toArray(String[]::new));
                if (table.rows().isEmpty()) XlsxReportRenderer.put(sheet, r, null, ReportRenderer.show(table.emptyText()));
                for (List<Cell> row : table.rows()) {
                    int at = r[0];
                    XlsxReportRenderer.put(sheet, r, null,
                            row.stream().map(c -> ReportRenderer.show(c.text())).toArray(String[]::new));
                    for (int i = 0; PATHS.equals(table.id()) && i < row.size(); i++) {
                        if (!table.columns().get(i).key().equals("result")) continue;
                        String result = row.get(i).text();
                        CellStyle style = fills.get("WORKS".equals(result) ? "PASSES"
                                : "PARTLY".equals(result) || "BLOCKED".equals(result) || "NO OTHER FIREWALL".equals(result)
                                        ? result : "UNKNOWN");
                        sheet.getRow(at).getCell(i).setCellStyle(style);
                    }
                    if (!MATRIX.equals(table.id())) continue;
                    for (int i = 0; i < row.size(); i++) {
                        if (!table.columns().get(i).key().startsWith(FIREWALL_COLUMN)) continue;
                        CellStyle style = fills.get(row.get(i).text().split(" ", 2)[0]);
                        if (style != null) sheet.getRow(at).getCell(i).setCellStyle(style);
                    }
                }
                XlsxReportRenderer.widths(sheet, table);
                // The label column of the header block is not narrowed by a short first table column.
                if (first) sheet.setColumnWidth(0, 40 * 256);
                if (!table.rows().isEmpty()) {
                    sheet.setAutoFilter(new CellRangeAddress(header, header + table.rows().size(), 0, table.columns().size() - 1));
                }
                sheet.createFreezePane(0, header + 1);
            }
        }
    }

    private static CellStyle fill(XSSFWorkbook wb, int red, int green, int blue) {
        XSSFCellStyle style = wb.createCellStyle();
        style.setFillForegroundColor(new XSSFColor(new byte[] {(byte) red, (byte) green, (byte) blue}, null));
        style.setFillPattern(FillPatternType.SOLID_FOREGROUND);
        return style;
    }
}
