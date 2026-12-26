package com.securityexpert.nexus.ui2.worker.accesspath;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine.Failure;
import com.securityexpert.nexus.ui2.accesspath.rulequery.ApplicationDefaultPorts;
import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryEvaluator;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PanoramaDefaultPorts;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinRuleQueryStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The background job of the Tufin rule queries in the general ui2-worker, next to the access path report and never at the same
 * time: one firewall after the other, its rules, objects and services read, judged and discarded. A firewall that cannot be
 * read in full is stored as not read with the reason. A firewall whose own networks are not known is judged with the given
 * public networks alone, and said so; without any it is not read. A Cisco ASA whose rule list binds no access list has its
 * lists bound by its interface list, and said so. A refused login or an unproven certificate ends the run. A name the
 * Tufin list does not have is looked up among Overwatch's policy, device and cluster names. It contacts no network device.
 */
public final class TufinRuleQueryRunner implements AutoCloseable {

    static final Duration LEASE = Duration.ofMinutes(10);
    static final int MAX_FIREWALLS = 1000;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final AccessPathStore connection;
    private final TufinRuleQueryStore store;
    private final Function<AccessPathStore.Settings, TufinRuleReader> readers;
    private final Supplier<EstateFacts> facts;
    private final Supplier<List<PanoramaDefaultPorts.Entry>> panoramaApplications;
    private final Clock clock;
    private volatile boolean stopping;
    private ScheduledExecutorService executor;

    TufinRuleQueryRunner(AccessPathStore connection, TufinRuleQueryStore store,
            Function<AccessPathStore.Settings, TufinRuleReader> readers, Supplier<EstateFacts> facts, Clock clock) {
        this(connection, store, readers, facts, List::of, clock);
    }

    TufinRuleQueryRunner(AccessPathStore connection, TufinRuleQueryStore store,
            Function<AccessPathStore.Settings, TufinRuleReader> readers, Supplier<EstateFacts> facts,
            Supplier<List<PanoramaDefaultPorts.Entry>> panoramaApplications, Clock clock) {
        this.panoramaApplications = panoramaApplications;
        this.connection = connection;
        this.store = store;
        this.readers = readers;
        this.facts = facts;
        this.clock = clock;
    }

    /** The production runner: the connection, certificate pin and credential of the access path report. */
    public static TufinRuleQueryRunner tufin(AccessPathStore connection, TufinRuleQueryStore store,
            HttpsCertificateTrustRepository trust, PanCredentialResolver credentials, DeviceReadRepository devices,
            DeviceInventoryRepository inventory, DevicePolicyInstallRepository installs,
            DeviceDeclaredNameRepository declaredNames, PolicySnapshotRepository snapshots,
            PolicyCollectionRepository targets) {
        Function<AccessPathStore.Settings, TufinPathClient> clients = AccessPathRunner.pinnedClients(trust, credentials);
        return new TufinRuleQueryRunner(connection, store, settings -> new TufinRuleReader(clients.apply(settings)),
                () -> new InventoryEstateFacts(devices, inventory, installs, declaredNames,
                        new PolicyBindings(snapshots::catalog, targets::targetBindings)),
                () -> snapshots.panApplicationObjects().stream().map(TufinRuleQueryRunner::entry).toList(),
                Clock.systemUTC());
    }

    public synchronized void start() {
        if (executor != null) return;
        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "tufin-rule-query");
            thread.setDaemon(true);
            return thread;
        });
        executor.scheduleWithFixedDelay(() -> {
            try {
                runOnce();
            } catch (RuntimeException failed) {
                // The run stays claimed until its lease passes and is then taken up again.
                System.getLogger(TufinRuleQueryRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "tufin_rule_query_error error_class=" + failed.getClass().getSimpleName());
            }
        }, 5, 5, TimeUnit.SECONDS);
    }

    /** Takes no further firewall; the one being read ends first. */
    @Override
    public synchronized void close() {
        stopping = true;
        if (executor != null) executor.shutdown();
    }

    void runOnce() {
        if (stopping) return;
        store.claim(LEASE).ifPresent(this::execute);
    }

    private void execute(TufinRuleQueryStore.Claim claim) {
        var settings = connection.settings().orElse(null);
        if (settings == null || settings.credentialReferenceId() == null) {
            store.finish(claim, "FAILED", "TUFIN_NOT_CONFIGURED");
            return;
        }
        if (!settings.enabled()) {
            store.finish(claim, "FAILED", "TUFIN_DISABLED");
            return;
        }
        TufinRuleReader reader;
        try {
            reader = readers.apply(settings);
        } catch (RuntimeException unusable) {
            store.finish(claim, "FAILED", "CREDENTIAL_UNAVAILABLE");
            return;
        }
        try (ScheduledExecutorService beat = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "tufin-rule-query-lease");
            thread.setDaemon(true);
            return thread;
        })) {
            beat.scheduleWithFixedDelay(() -> {
                try {
                    store.proceed(claim, LEASE);
                } catch (RuntimeException failed) {
                    System.getLogger(TufinRuleQueryRunner.class.getName()).log(System.Logger.Level.WARNING,
                            "tufin_rule_query_lease_error error_class=" + failed.getClass().getSimpleName());
                }
            }, LEASE.toSeconds() / 5, LEASE.toSeconds() / 5, TimeUnit.SECONDS);
            run(claim, reader);
        } catch (Failure failure) {
            store.finish(claim, "FAILED", failure.code());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            store.release(claim);
        } catch (RuntimeException unexpected) {
            System.getLogger(TufinRuleQueryRunner.class.getName()).log(System.Logger.Level.WARNING,
                    "tufin_rule_query_failed error_class=" + unexpected.getClass().getSimpleName());
            store.finish(claim, "FAILED", "EVALUATION_FAILED");
        }
    }

    private void run(TufinRuleQueryStore.Claim claim, TufinRuleReader reader) throws Failure, InterruptedException {
        RuleQueryInput input = input(claim.inputJson());
        List<TufinDevice> devices = reader.devices();
        Map<String, TufinDevice> byId = new LinkedHashMap<>();
        devices.forEach(d -> byId.put(d.id(), d));
        Set<String> parents = new HashSet<>();
        devices.forEach(d -> {
            if (d.parentId() != null) parents.add(d.parentId());
        });
        if (input.type() == RuleQueryInput.Type.DEVICES) {
            List<Map<String, Object>> rows = devices.stream().map(d -> deviceRow(d, parents)).toList();
            if (store.plan(claim, List.of(), json(Map.of("devices", rows)))) store.finish(claim, "DONE", null);
            return;
        }
        EstateFacts estate = facts.get();
        estate.listed(devices);
        // Resolved again on a taken-over run: which lines came through a policy name is needed while they are read.
        TufinTargetResolver.Resolution resolution = TufinTargetResolver.resolve(input.targets(), devices, parents, estate);
        plan(claim, input, resolution);
        Listed listed = new Listed();
        Lists lists = new Lists(reader);
        ApplicationDefaultPorts panorama = readOnce(panoramaApplications);
        for (TufinRuleQueryStore.Firewall firewall : store.firewalls(claim.runId())) {
            if (!"PENDING".equals(firewall.state())) continue;
            if (stopping) {
                store.release(claim);
                return;
            }
            if (!store.proceed(claim, LEASE)) {
                // Cancelled, or taken over by another worker (then this write matches nothing).
                store.finish(claim, "CANCELLED", null);
                return;
            }
            Outcome outcome;
            try {
                TufinDevice device = byId.get(firewall.tufinDeviceId());
                outcome = device == null ? Outcome.notRead("DEVICE_NOT_LISTED")
                        : evaluate(input, device, byId, parents, estate, lists, panorama);
            } catch (Failure failure) {
                if (!save(claim, firewall, Outcome.notRead(failure.code()), listed, List.of())) return;
                if (failure.stopsRun()) throw failure;
                continue;
            } catch (RuntimeException unexpected) {
                System.getLogger(TufinRuleQueryRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "tufin_rule_query_firewall_failed error_class=" + unexpected.getClass().getSimpleName());
                outcome = Outcome.notRead("EVALUATION_FAILED");
            }
            List<TufinTargetResolver.Reached> reached =
                    resolution.reached().getOrDefault(firewall.tufinDeviceId(), List.of());
            if (!save(claim, firewall, outcome, listed, reached)) return;
        }
        store.finish(claim, "DONE", null);
    }

    /**
     * The Panorama snapshots, read when a first rule asks and not again in the run. Snapshots that cannot be read say
     * nothing: the rules that needed them stay not evaluated.
     */
    private static ApplicationDefaultPorts readOnce(Supplier<List<PanoramaDefaultPorts.Entry>> entries) {
        return new ApplicationDefaultPorts() {
            private ApplicationDefaultPorts read;

            @Override
            public Optional<Known> of(String application) {
                if (read == null) {
                    try {
                        read = PanoramaDefaultPorts.of(entries.get());
                    } catch (RuntimeException unreadable) {
                        System.getLogger(TufinRuleQueryRunner.class.getName()).log(System.Logger.Level.WARNING,
                                "tufin_rule_query_panorama_ports_unread error_class=" + unreadable.getClass().getSimpleName());
                        read = NONE;
                    }
                }
                return read.of(application);
            }
        };
    }

    static PanoramaDefaultPorts.Entry entry(PolicySnapshotRepository.PanApplicationObject object) {
        try {
            List<String> values = object.valuesJson() == null ? List.of()
                    : MAPPER.readValue(object.valuesJson(), new TypeReference<List<String>>() { });
            return new PanoramaDefaultPorts.Entry(object.sourceId(), object.collectedAt(), object.name(), object.type(), values);
        } catch (IOException invalid) {
            throw new IllegalStateException("TUFIN_RULE_QUERY_APPLICATION_OBJECT_UNREADABLE");
        }
    }

    static RuleQueryInput input(String json) {
        try {
            return MAPPER.readValue(json, RuleQueryInput.class);
        } catch (IOException invalid) {
            throw new IllegalStateException("TUFIN_RULE_QUERY_INPUT_INVALID");
        }
    }

    private static Map<String, Object> deviceRow(TufinDevice d, Set<String> parents) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", d.id());
        row.put("name", d.name());
        row.put("vendor", d.vendor());
        row.put("model", d.model());
        row.put("domain", d.domain());
        row.put("parentId", d.parentId());
        row.put("policyHolder", holder(d, family(d), parents));
        row.put("managementAddress", d.address());
        return row;
    }

    /** The firewalls of the run and what is said of the asked names; written once. */
    private void plan(TufinRuleQueryStore.Claim claim, RuleQueryInput input, TufinTargetResolver.Resolution resolution) {
        if (!store.firewalls(claim.runId()).isEmpty()) return;
        List<TufinRuleQueryStore.Firewall> firewalls = new ArrayList<>();
        Map<String, Integer> numbers = new LinkedHashMap<>();
        for (TufinDevice device : resolution.chosen().values()) {
            if (firewalls.size() == MAX_FIREWALLS) break;
            numbers.put(device.id(), firewalls.size() + 1);
            firewalls.add(new TufinRuleQueryStore.Firewall(firewalls.size() + 1, device.id(), device.name(), device.vendor(),
                    device.domain(), "PENDING", null, null, null));
        }
        List<Map<String, Object>> resolutions = new ArrayList<>();
        for (TufinTargetResolver.Resolved name : resolution.resolved()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("asked", name.asked());
            row.put("via", name.via());
            row.put("firewallNos", name.deviceIds().stream().map(numbers::get).filter(Objects::nonNull).toList());
            row.put("bound", name.bound());
            row.put("notInTufin", name.notInTufin());
            row.put("allFirewalls", name.allFirewalls());
            row.put("byAddress", name.byAddress());
            row.put("byTargetName", name.byTargetName().stream().map(numbers::get).filter(Objects::nonNull).toList());
            resolutions.add(row);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("namesAsked", input.targets().size());
        result.put("unknownTargets", resolution.unknown());
        result.put("repeatedNames", resolution.repeated());
        result.put("resolutions", resolutions);
        result.put("suggestions", resolution.suggestions());
        result.put("targetsNotTaken", resolution.chosen().size() - firewalls.size());
        result.put("warnings", input.warnings());
        store.plan(claim, firewalls, json(result));
    }

    static FirewallContext.Family family(TufinDevice device) {
        String vendor = device.vendor() == null ? "" : device.vendor().toLowerCase(Locale.ROOT).replaceAll("[^a-z]", "");
        if (vendor.contains("checkpoint")) return FirewallContext.Family.CHECK_POINT;
        if (vendor.contains("paloalto")) return FirewallContext.Family.PALO_ALTO;
        return vendor.contains("cisco") ? FirewallContext.Family.CISCO : null;
    }

    /** A management domain or device group: it holds a policy and is no firewall itself. */
    static boolean holder(TufinDevice device, FirewallContext.Family family, Set<String> parents) {
        String virtual = device.virtualType() == null ? "" : device.virtualType().toLowerCase(Locale.ROOT);
        String model = device.model() == null ? "" : device.model().toLowerCase(Locale.ROOT);
        return virtual.equals("management") || virtual.equals("mdom") || model.contains("mds") || model.contains("smart")
                || model.contains("panorama") || model.contains("domain") || model.contains("device_group")
                || family == FirewallContext.Family.PALO_ALTO && parents.contains(device.id());
    }

    /** The device itself and, for Check Point and Palo Alto, the holders above it: where its rules may live. */
    private static List<TufinDevice> chain(TufinDevice device, Map<String, TufinDevice> byId, FirewallContext.Family family) {
        List<TufinDevice> out = new ArrayList<>(List.of(device));
        Set<String> seen = new LinkedHashSet<>(List.of(device.id()));
        if (family == FirewallContext.Family.CISCO) return out;
        for (String id = device.parentId(); id != null && byId.containsKey(id) && seen.add(id); id = byId.get(id).parentId()) {
            out.add(byId.get(id));
        }
        return out;
    }

    /** One firewall's outcome: not read, or evaluated; {@code owner} is the id of the device its rules were read from. */
    private record Outcome(String notReadReason, Map<String, Object> summary, RuleQueryResult result, String owner) {
        static Outcome notRead(String reason) {
            return notRead(reason, Map.of());
        }

        static Outcome notRead(String reason, Map<String, Object> summary) {
            return new Outcome(reason, summary, null, null);
        }
    }

    /**
     * The rules already listed under an asked policy name. A firewall that is in the run only through such a name does not
     * list the same rule of the same rulebase again; a firewall asked for by its own name lists all of its rules.
     */
    private static final class Listed {
        private final Set<String> rows = new HashSet<>();

        /** Remembers it under each policy name; false when the line is to leave it out. */
        boolean take(List<TufinTargetResolver.Reached> reached, String key) {
            boolean onlyByPolicy = !reached.isEmpty()
                    && reached.stream().allMatch(r -> TufinTargetResolver.throughPolicy(r.via()));
            boolean seen = false;
            for (TufinTargetResolver.Reached r : reached) {
                if (TufinTargetResolver.throughPolicy(r.via())) seen |= !rows.add(r.asked().toLowerCase(Locale.ROOT) + '\n' + key);
            }
            return !(onlyByPolicy && seen);
        }
    }

    /**
     * The rules of one holder and its objects. Only the last holder read is kept, so the gateways of one domain do not ask for
     * it again; it is dropped as soon as another holder is read and with the run.
     */
    private static final class Lists {
        private final TufinRuleReader reader;
        private final Set<String> empty = new HashSet<>();
        private String holder;
        private List<PolicyData.Rule> rules;
        private String objectsOf;
        private List<PolicyData.NetworkObject> networks;
        private List<PolicyData.ServiceObject> services;

        Lists(TufinRuleReader reader) {
            this.reader = reader;
        }

        List<PolicyData.Rule> rules(String deviceId) throws Failure, InterruptedException {
            if (deviceId.equals(holder)) return rules;
            if (empty.contains(deviceId)) return List.of();
            List<PolicyData.Rule> read = reader.rules(deviceId);
            if (read.isEmpty()) {
                empty.add(deviceId);
                return read;
            }
            holder = deviceId;
            rules = read;
            return read;
        }

        /**
         * The interface list of one device; a device is one line of a run, so it is read once. A list that cannot be read
         * binds nothing, and the rules are judged as without it; only a failure that ends the run is passed on.
         */
        List<TufinRuleReader.InterfaceAcl> interfaces(String deviceId) throws Failure, InterruptedException {
            try {
                return reader.interfaces(deviceId);
            } catch (Failure failure) {
                if (failure.stopsRun()) throw failure;
                System.getLogger(TufinRuleQueryRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "tufin_rule_query_interface_list_unread code=" + failure.code());
                return List.of();
            }
        }

        void objects(String deviceId) throws Failure, InterruptedException {
            if (deviceId.equals(objectsOf)) return;
            objectsOf = null;
            networks = null;
            services = null;
            List<PolicyData.NetworkObject> read = reader.networkObjects(deviceId);
            services = reader.serviceObjects(deviceId);
            networks = read;
            objectsOf = deviceId;
        }
    }

    private Outcome evaluate(RuleQueryInput input, TufinDevice device, Map<String, TufinDevice> byId, Set<String> parents,
            EstateFacts estate, Lists lists, ApplicationDefaultPorts panorama) throws Failure, InterruptedException {
        FirewallContext.Family family = family(device);
        // Listing judges nothing, so it needs no vendor semantics.
        if (family == null && input.type() != RuleQueryInput.Type.ALL_RULES) return Outcome.notRead("VENDOR_NOT_SUPPORTED");
        boolean internet = input.type() == RuleQueryInput.Type.OPEN_FROM_INTERNET
                || input.type() == RuleQueryInput.Type.OPEN_TO_INTERNET;
        boolean holder = holder(device, family, parents);
        // A management domain or device group: the own networks are those of the firewalls its policy is bound to.
        EstateFacts.Holder group = holder && internet ? estate.holder(holderNames(device, byId, parents), family) : null;
        EstateFacts.Facts known = family == null ? EstateFacts.Facts.missing(null)
                : !holder ? estate.find(device.name(), family)
                : group == null ? EstateFacts.Facts.missing(null) : group.facts();
        Map<String, Object> bound = new LinkedHashMap<>();
        if (group != null) {
            bound.put("kind", "POLICY");
            bound.put("boundFirewalls", group.bound());
            bound.put("ownNetworksUnknown", group.unknown());
            bound.put("boundToAll", group.allFirewalls());
            if (!input.leaveOutInterfaceNetworks() && known.interfaceNetworks().isEmpty()) {
                return Outcome.notRead("NO_INTERFACE_NETWORKS", bound);
            }
        }
        String policy = null;
        String policySource = null;
        boolean policyDiffers = false;
        String missing = null;
        if (!holder) {
            if (internet) {
                missing = known.problem() != null ? known.problem()
                        : !input.leaveOutInterfaceNetworks() && known.interfaceNetworks().isEmpty() ? "NO_INTERFACE_NETWORKS"
                        : null;
                if (missing != null && input.publicNetworks().isEmpty()) return Outcome.notRead(missing);
            }
            if (family == FirewallContext.Family.CHECK_POINT) {
                String listed = device.installedPolicy() == null || device.installedPolicy().isBlank() ? null
                        : device.installedPolicy();
                policy = listed != null ? listed : known.installedPolicy();
                if (policy == null) return Outcome.notRead("INSTALLED_POLICY_UNKNOWN");
                policySource = listed != null ? "TUFIN" : "OVERWATCH";
                policyDiffers = listed != null && known.installedPolicy() != null && !listed.equals(known.installedPolicy());
            }
        }
        TufinDevice owner = null;
        List<PolicyData.Rule> rules = List.of();
        boolean anyRules = false;
        for (TufinDevice candidate : chain(device, byId, family)) {
            List<PolicyData.Rule> read = lists.rules(candidate.id());
            anyRules |= !read.isEmpty();
            String wanted = policy;
            if (wanted == null ? !read.isEmpty()
                    : read.stream().anyMatch(r -> r.bindings().stream().anyMatch(b -> wanted.equals(b.policy())))) {
                owner = candidate;
                rules = read;
                break;
            }
        }
        if (owner == null) return Outcome.notRead(anyRules ? "INSTALLED_POLICY_RULES_NOT_FOUND" : "NO_RULES", bound);
        boolean boundByInterfaces = false;
        if (InterfaceBindings.wanted(device, rules)) {
            List<PolicyData.Rule> withInterfaces = InterfaceBindings.bind(rules, lists.interfaces(device.id()));
            boundByInterfaces = withInterfaces != rules;
            rules = withInterfaces;
        }
        lists.objects(owner.id());
        FirewallContext context = new FirewallContext(device.name(), device.vendor(), family, owner.name(), policy,
                input.leaveOutInterfaceNetworks() ? List.of() : known.interfaceNetworks(),
                // Empty: which interfaces face the internet is not known.
                missing == null ? known.outsideInterfaces() : Set.of(), known.externalZones());
        RuleQueryResult result = RuleQueryEvaluator.evaluate(input, context, rules, lists.networks, lists.services, panorama);
        if (result.notReadReason() != null) return Outcome.notRead(result.notReadReason(), bound);
        Map<String, Object> summary = new LinkedHashMap<>(bound);
        summary.put("kind", holder ? "POLICY" : "FIREWALL");
        summary.put("rulesFrom", owner.name());
        summary.put("installedPolicy", policy);
        summary.put("installedPolicySource", policySource);
        summary.put("installedPolicyDiffers", policyDiffers);
        if (boundByInterfaces) summary.put("accessListBindingsFrom", "TUFIN_INTERFACE_LIST");
        summary.put("inventoryCollectedAt", known.collectedAt() == null ? null : known.collectedAt().toString());
        summary.put("interfaceNetworks", context.interfaceNetworks());
        if (internet && !input.leaveOutInterfaceNetworks()) {
            if (missing != null) summary.put("ownNetworksMissing", missing);
            if (known.byVirtualSystemName()) summary.put("networksByVirtualSystemName", true);
        }
        summary.put("counts", result.summary());
        summary.put("addresses", result.addresses());
        return new Outcome(null, summary, result, owner.id());
    }

    /** The holder and the holders below it: a rule of a parent device group also applies to the firewalls of its children. */
    private static List<String> holderNames(TufinDevice holder, Map<String, TufinDevice> byId, Set<String> parents) {
        List<String> names = new ArrayList<>(List.of(holder.name()));
        for (TufinDevice device : byId.values()) {
            FirewallContext.Family family = family(device);
            if (family == null || !holder(device, family, parents)) continue;
            Set<String> seen = new HashSet<>(Set.of(device.id()));
            for (String id = device.parentId(); id != null && byId.containsKey(id) && seen.add(id); id = byId.get(id).parentId()) {
                if (id.equals(holder.id())) {
                    names.add(device.name());
                    break;
                }
            }
        }
        return names;
    }

    private boolean save(TufinRuleQueryStore.Claim claim, TufinRuleQueryStore.Firewall firewall, Outcome outcome,
            Listed listed, List<TufinTargetResolver.Reached> reached) {
        List<TufinRuleQueryStore.ResultRow> rows = new ArrayList<>();
        Map<String, Object> summary = outcome.summary();
        if (outcome.result() != null) {
            Map<String, Integer> hits = new LinkedHashMap<>(outcome.result().summary().hits());
            Map<String, Integer> nonWeb = new LinkedHashMap<>(outcome.result().summary().nonWeb());
            int notEvaluated = outcome.result().summary().notEvaluated();
            int same = 0;
            for (RuleQueryResult.Row r : outcome.result().hits()) {
                if (listed.take(reached, key(outcome.owner(), "HIT", r))) {
                    rows.add(new TufinRuleQueryStore.ResultRow("HIT", r.group(), json(r)));
                    continue;
                }
                same++;
                hits.merge(r.group(), -1, Integer::sum);
                if (Boolean.TRUE.equals(r.opensNonWeb())) nonWeb.merge(r.group(), -1, Integer::sum);
            }
            for (RuleQueryResult.Row r : outcome.result().notEvaluated()) {
                if (listed.take(reached, key(outcome.owner(), "NOT_EVALUATED", r))) {
                    rows.add(new TufinRuleQueryStore.ResultRow("NOT_EVALUATED", r.group(), json(r)));
                    continue;
                }
                same++;
                notEvaluated--;
            }
            List<RuleQueryResult.AddressAnswer> addresses = outcome.result().addresses().stream().map(answer -> {
                List<RuleQueryResult.RuleRef> kept = answer.rules().stream().filter(rule -> listed.take(reached,
                        String.join("\n", outcome.owner(), answer.side(), answer.address(), rule.policy(), rule.ruleNumber(),
                                rule.uid()))).toList();
                return new RuleQueryResult.AddressAnswer(answer.side(), answer.address(),
                        answer.matched() - (answer.rules().size() - kept.size()), kept, answer.uncertain());
            }).toList();
            if (same > 0) {
                Map<String, Object> counts = MAPPER.convertValue(outcome.result().summary(),
                        new TypeReference<LinkedHashMap<String, Object>>() { });
                counts.put("hits", hits);
                counts.put("nonWeb", nonWeb);
                counts.put("notEvaluated", notEvaluated);
                summary = new LinkedHashMap<>(summary);
                summary.put("counts", counts);
                summary.put("sameRulesListedElsewhere", same);
                summary.put("addresses", addresses);
            }
        }
        return store.save(claim, new TufinRuleQueryStore.Firewall(firewall.firewallNo(), firewall.tufinDeviceId(),
                firewall.name(), firewall.vendor(), firewall.domain(), outcome.notReadReason() == null ? "DONE" : "NOT_READ",
                outcome.notReadReason(), summary.isEmpty() ? null : json(summary), clock.instant()), rows);
    }

    /** One rule of one rulebase as it was judged; two firewalls that judge it alike give the same key. */
    private static String key(String owner, String section, RuleQueryResult.Row r) {
        return String.join("\n", owner, section, r.group(), String.valueOf(r.policy()), String.valueOf(r.ruleNumber()),
                String.valueOf(r.ruleUid()), String.valueOf(r.tufinRuleId()), String.valueOf(r.openPorts()),
                String.valueOf(r.askedSources()), String.valueOf(r.askedDestinations()));
    }

    private static String json(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException("TUFIN_RULE_QUERY_RESULT_NOT_WRITABLE");
        }
    }
}
