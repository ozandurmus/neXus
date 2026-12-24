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
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine.Failure;
import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryEvaluator;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryResult;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinRuleQueryStore;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The background job of the Tufin rule queries in the general ui2-worker, next to the access path report and never at the same
 * time: one firewall after the other, its rules, objects and services read, judged and discarded. A firewall that cannot be
 * read in full is stored as not read with the reason. A refused login or an unproven certificate ends the run. It contacts no
 * network device.
 */
public final class TufinRuleQueryRunner implements AutoCloseable {

    static final Duration LEASE = Duration.ofMinutes(10);
    static final int MAX_FIREWALLS = 1000;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final AccessPathStore connection;
    private final TufinRuleQueryStore store;
    private final Function<AccessPathStore.Settings, TufinRuleReader> readers;
    private final Supplier<EstateFacts> facts;
    private final Clock clock;
    private volatile boolean stopping;
    private ScheduledExecutorService executor;

    TufinRuleQueryRunner(AccessPathStore connection, TufinRuleQueryStore store,
            Function<AccessPathStore.Settings, TufinRuleReader> readers, Supplier<EstateFacts> facts, Clock clock) {
        this.connection = connection;
        this.store = store;
        this.readers = readers;
        this.facts = facts;
        this.clock = clock;
    }

    /** The production runner: the connection, certificate pin and credential of the access path report. */
    public static TufinRuleQueryRunner tufin(AccessPathStore connection, TufinRuleQueryStore store,
            HttpsCertificateTrustRepository trust, PanCredentialResolver credentials, DeviceReadRepository devices,
            DeviceInventoryRepository inventory, DevicePolicyInstallRepository installs) {
        Function<AccessPathStore.Settings, TufinPathClient> clients = AccessPathRunner.pinnedClients(trust, credentials);
        return new TufinRuleQueryRunner(connection, store, settings -> new TufinRuleReader(clients.apply(settings)),
                () -> new InventoryEstateFacts(devices, inventory, installs), Clock.systemUTC());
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
        plan(claim, input, devices);
        EstateFacts estate = facts.get();
        Lists lists = new Lists(reader);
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
                        : evaluate(input, device, byId, parents, estate, lists);
            } catch (Failure failure) {
                if (!save(claim, firewall, Outcome.notRead(failure.code()))) return;
                if (failure.stopsRun()) throw failure;
                continue;
            } catch (RuntimeException unexpected) {
                System.getLogger(TufinRuleQueryRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "tufin_rule_query_firewall_failed error_class=" + unexpected.getClass().getSimpleName());
                outcome = Outcome.notRead("EVALUATION_FAILED");
            }
            if (!save(claim, firewall, outcome)) return;
        }
        store.finish(claim, "DONE", null);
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
        return row;
    }

    /** The chosen names against the device list: an unknown one is reported, a name several devices carry takes all of them. */
    private void plan(TufinRuleQueryStore.Claim claim, RuleQueryInput input, List<TufinDevice> devices) {
        if (!store.firewalls(claim.runId()).isEmpty()) return;
        Map<String, TufinDevice> chosen = new LinkedHashMap<>();
        List<String> unknown = new ArrayList<>();
        List<String> repeated = new ArrayList<>();
        for (String target : input.targets()) {
            List<TufinDevice> found = devices.stream().filter(d -> d.name().equals(target)).toList();
            if (found.isEmpty()) found = devices.stream().filter(d -> d.name().equalsIgnoreCase(target)).toList();
            if (found.isEmpty()) unknown.add(target);
            if (found.size() > 1) repeated.add(target);
            found.forEach(d -> chosen.put(d.id(), d));
        }
        List<TufinRuleQueryStore.Firewall> firewalls = new ArrayList<>();
        for (TufinDevice device : chosen.values()) {
            if (firewalls.size() == MAX_FIREWALLS) break;
            firewalls.add(new TufinRuleQueryStore.Firewall(firewalls.size() + 1, device.id(), device.name(), device.vendor(),
                    device.domain(), "PENDING", null, null, null));
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("unknownTargets", unknown);
        result.put("repeatedNames", repeated);
        result.put("targetsNotTaken", chosen.size() - firewalls.size());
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

    /** One firewall's outcome: not read, or evaluated. */
    private record Outcome(String notReadReason, Map<String, Object> summary, RuleQueryResult result) {
        static Outcome notRead(String reason) {
            return new Outcome(reason, Map.of(), null);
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
            EstateFacts estate, Lists lists) throws Failure, InterruptedException {
        FirewallContext.Family family = family(device);
        if (family == null) return Outcome.notRead("VENDOR_NOT_SUPPORTED");
        boolean internet = input.type() == RuleQueryInput.Type.OPEN_FROM_INTERNET
                || input.type() == RuleQueryInput.Type.OPEN_TO_INTERNET;
        boolean holder = holder(device, family, parents);
        EstateFacts.Facts known = holder ? EstateFacts.Facts.missing(null) : estate.find(device.name(), family);
        String policy = null;
        String policySource = null;
        boolean policyDiffers = false;
        if (!holder) {
            if (internet && known.problem() != null) return Outcome.notRead(known.problem());
            if (internet && !input.leaveOutInterfaceNetworks() && known.interfaceNetworks().isEmpty()) {
                return Outcome.notRead("NO_INTERFACE_NETWORKS");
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
        if (owner == null) return Outcome.notRead(anyRules ? "INSTALLED_POLICY_RULES_NOT_FOUND" : "NO_RULES");
        lists.objects(owner.id());
        FirewallContext context = new FirewallContext(device.name(), device.vendor(), family, owner.name(), policy,
                input.leaveOutInterfaceNetworks() ? List.of() : known.interfaceNetworks(), known.outsideInterfaces(),
                known.externalZones());
        RuleQueryResult result = RuleQueryEvaluator.evaluate(input, context, rules, lists.networks, lists.services);
        if (result.notReadReason() != null) return Outcome.notRead(result.notReadReason());
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("kind", holder ? "POLICY" : "FIREWALL");
        summary.put("rulesFrom", owner.name());
        summary.put("installedPolicy", policy);
        summary.put("installedPolicySource", policySource);
        summary.put("installedPolicyDiffers", policyDiffers);
        summary.put("inventoryCollectedAt", known.collectedAt() == null ? null : known.collectedAt().toString());
        summary.put("interfaceNetworks", context.interfaceNetworks());
        summary.put("counts", result.summary());
        summary.put("addresses", result.addresses());
        return new Outcome(null, summary, result);
    }

    private boolean save(TufinRuleQueryStore.Claim claim, TufinRuleQueryStore.Firewall firewall, Outcome outcome) {
        List<TufinRuleQueryStore.ResultRow> rows = new ArrayList<>();
        if (outcome.result() != null) {
            outcome.result().hits().forEach(r -> rows.add(new TufinRuleQueryStore.ResultRow("HIT", r.group(), json(r))));
            outcome.result().notEvaluated()
                    .forEach(r -> rows.add(new TufinRuleQueryStore.ResultRow("NOT_EVALUATED", r.group(), json(r))));
        }
        return store.save(claim, new TufinRuleQueryStore.Firewall(firewall.firewallNo(), firewall.tufinDeviceId(),
                firewall.name(), firewall.vendor(), firewall.domain(), outcome.notReadReason() == null ? "DONE" : "NOT_READ",
                outcome.notReadReason(), outcome.summary().isEmpty() ? null : json(outcome.summary()), clock.instant()), rows);
    }

    private static String json(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException("TUFIN_RULE_QUERY_RESULT_NOT_WRITABLE");
        }
    }
}
