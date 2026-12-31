package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.platform.RuleLabel;
import com.securityexpert.nexus.ui2.policy.PolicyDistinctRules;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import org.springframework.stereotype.Service;
import java.util.*;

@Service
public final class PolicyQueryService {
    /** Rule extras whose values are object references the viewer must be able to resolve (NAT translations included). */
    private static final List<String> REF_EXTRAS = List.of("time", "schedule", "install-on", "vpn", "content",
            "translated-source", "translated-destination", "translated-service", "translated-source-fallback", "translated-destination-dynamic");
    private final TransactionBoundary transactionsForSearch;
    private final java.time.Clock scheduleClock;
    /** How far ahead a schedule end counts as "expiring"; read once per request through {@link #horizon()}, default 14 days. */
    private volatile java.util.function.Supplier<java.time.Duration> expiringHorizon = () -> PolicySchedule.DEFAULT_EXPIRING_HORIZON;
    /** The "unused for N days" threshold of a read that names none; read through {@link #unusedDays()}, default 180 days. */
    private volatile java.util.function.IntSupplier unusedDaysSource = () -> com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS;
    private final PolicySnapshotRepository repository;
    private final com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository panInventory;
    private final PanSnapshotHydrator hydrator;
    private final ObjectMapper mapper;
    private final TopologyNamePseudonymizer names;
    private final LocalFirewallPolicyService local;
    private volatile com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository ledger;
    private volatile PolicyInsightsUnusedMemberFacts.RuleKeys ledgerRuleKeys = PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS;
    private volatile java.time.Clock ledgerClock = java.time.Clock.systemUTC();
    /** Stored gateway timezones that Check Point schedules are read in (PO 2026-11-30 B10); absent without a database. */
    private final DeviceTimezones deviceTimezones;
    private final com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker ips;
    public PolicyQueryService(TransactionBoundary transactions, ObjectMapper mapper, TopologyNamePseudonymizer names) {
        this(transactions, mapper, names, null, new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]));
    }
    public PolicyQueryService(TransactionBoundary transactions, ObjectMapper mapper, TopologyNamePseudonymizer names,
            LocalFirewallPolicyService local) {
        this(transactions, mapper, names, local, new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]));
    }
    @org.springframework.beans.factory.annotation.Autowired
    public PolicyQueryService(TransactionBoundary transactions, ObjectMapper mapper, TopologyNamePseudonymizer names,
            LocalFirewallPolicyService local, com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker ips) {
        this(transactions, mapper, names, local, ips, java.time.Clock.systemUTC());
    }
    /** The clock that evaluates stored schedules (object list state); tests pin it. */
    public PolicyQueryService(TransactionBoundary transactions, ObjectMapper mapper, TopologyNamePseudonymizer names,
            LocalFirewallPolicyService local, com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker ips,
            java.time.Clock clock) {
        this(transactions, mapper, names, local, ips, clock, null);
    }
    /**
     * Test seam: {@code countingExecutor} runs the distinct-rule counting passes of the catalog (null: the repository's own
     * daemon thread). A test that reads the catalog body twice and compares the two passes {@link Runnable#run} here, so the
     * count is settled when the first read returns instead of whenever a background thread finishes.
     */
    PolicyQueryService(TransactionBoundary transactions, ObjectMapper mapper, TopologyNamePseudonymizer names,
            LocalFirewallPolicyService local, com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker ips,
            java.time.Clock clock, java.util.concurrent.Executor countingExecutor) {
        this.scheduleClock = clock;
        this.transactionsForSearch = transactions;
        this.ips = ips;
        this.local = local;
        this.repository = countingExecutor == null ? new PolicySnapshotRepository(transactions)
            : new PolicySnapshotRepository(transactions, countingExecutor, clock);
        this.panInventory = new com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository(transactions);
        this.hydrator = new PanSnapshotHydrator(panInventory);
        this.ledger = transactions == null ? null : new com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository(transactions);
        this.deviceTimezones = transactions == null ? null : new DeviceTimezones(transactions);
        this.mapper = mapper;
        this.names = names;
    }
    /** The members' latest inventory runs of every cluster; none until the inventory is wired. */
    private volatile java.util.function.Supplier<List<com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun>> clusterMemberRuns = List::of;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setDeviceInventory(com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository inventory) {
        if (inventory != null) this.clusterMemberRuns = inventory::findClusterMemberRuns;
    }
    /**
     * The cluster members' address bounds for one analysis at {@code now}: its runs are read at most once, and only when an
     * object needs them. A read that fails gives no bound, so the object stays unknown.
     */
    public ClusterMemberBounds clusterBounds(java.time.Instant now) {
        var read = clusterMemberRuns;
        return new ClusterMemberBounds(() -> {
            try { return read.get(); }
            catch (RuntimeException unavailable) {
                System.getLogger(PolicyQueryService.class.getName()).log(System.Logger.Level.WARNING,
                        "cluster member runs not read: " + unavailable.getClass().getSimpleName());
                return List.of();
            }
        }, now);
    }
    /** The bounds of one snapshot, for an analysis of that snapshot alone. */
    public Map<String, ClusterMemberBounds.Bound> memberBounds(PolicySnapshot snapshot) {
        return clusterBounds(scheduleClock.instant()).of(snapshot);
    }
    /** The stored expiring-horizon setting (production wiring); absent in unit tests, which keep the 14-day default. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setScheduleSettings(PolicyScheduleSettingsService settings) {
        if (settings != null) { this.expiringHorizon = settings::expiringHorizon; this.unusedDaysSource = settings::unusedDays; }
    }
    /** Tests and other wiring: the "unused for N days" threshold a read uses when the request names none (see {@link #unusedDays()}). */
    void setUnusedDays(java.util.function.IntSupplier supplier) {
        this.unusedDaysSource = Objects.requireNonNull(supplier);
    }
    /**
     * The "unused for N days" threshold a policy read starts from when the request names none: the stored operator setting when it is
     * a whole number from 1 to 3650, else the default 180. A failing or implausible read never fails a policy read.
     */
    int unusedDays() {
        try {
            int value = unusedDaysSource.getAsInt();
            if (value >= com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.MIN_UNUSED_DAYS
                    && value <= com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.MAX_UNUSED_DAYS) return value;
        } catch (RuntimeException unreadable) { /* the default below */ }
        return com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS;
    }
    /** Tests and other wiring: the supplier is read once per request and never fails a read (see {@link #horizon()}). */
    void setExpiringHorizon(java.util.function.Supplier<java.time.Duration> supplier) {
        this.expiringHorizon = Objects.requireNonNull(supplier);
    }
    /**
     * The expiring horizon for one request: the supplier's value when it is a whole number of days from 1 to 90, else
     * 14 days. A failing or implausible read never fails a policy read (the setting is a convenience, not evidence).
     */
    java.time.Duration horizon() {
        try {
            var value = expiringHorizon.get();
            if (value != null && !value.isNegative() && value.toDaysPart() * 86400L == value.getSeconds() && value.getNano() == 0
                    && value.toDays() >= PolicyHygiene.MIN_EXPIRING_DAYS && value.toDays() <= PolicyHygiene.MAX_EXPIRING_DAYS) return value;
        } catch (RuntimeException unreadable) { /* the default below */ }
        return PolicySchedule.DEFAULT_EXPIRING_HORIZON;
    }
    /** {@link #horizon()} for another package (path analysis): the stored expiring horizon, 14 days when unreadable; never fails. */
    public java.time.Duration expiringHorizon() { return horizon(); }
    /** The horizon in whole days, as the fleet summary fingerprints it. */
    int expiringHorizonDays() { return (int) horizon().toDays(); }
    /**
     * The source device's hostnames by device ID: a stored snapshot names its source "Panorama &lt;id&gt;" or "MDS &lt;id&gt;"
     * while the collection sources name it by the device's hostname, so the Policy tree and the container table
     * showed the same Panorama under two pseudonyms (UI review 2026-10-18, F-2). Every policy view now carries
     * {@link PolicySources#displayName} of the device's own hostname. Absent in unit tests that do not set it.
     */
    private volatile com.securityexpert.nexus.ui2.persistence.device.DeviceRepository devices;
    private volatile Map<String, String> sourceHostnames;
    private volatile java.time.Instant sourceHostnamesAt;
    /** Firewalls Panorama names by serial, shown by hostname (PO 2026-10-22); absent in unit tests that set no inventory. */
    private volatile PolicyFirewallNames firewalls;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setDeviceRepository(com.securityexpert.nexus.ui2.persistence.device.DeviceRepository devices) {
        this.devices = devices;
        this.sourceHostnamesAt = null;
        this.firewalls = devices == null ? null : new PolicyFirewallNames(devices);
    }

    /** The stored zone names of each Palo Alto firewall virtual system (V229); absent in unit tests that set none: every zone universe is then unknown. */
    private volatile com.securityexpert.nexus.ui2.persistence.device.PanVsysZoneRepository zoneSets;
    private volatile PolicyRecertificationBridge recertification = PolicyRecertificationBridge.UNWIRED;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setPanVsysZoneRepository(com.securityexpert.nexus.ui2.persistence.device.PanVsysZoneRepository zoneSets) {
        this.zoneSets = zoneSets;
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRecertificationBridge(PolicyRecertificationBridge bridge) {
        this.recertification = bridge == null ? PolicyRecertificationBridge.UNWIRED : bridge;
    }

    /** Reads the stored rule history for the insight change trace (S9); absent in unit tests that set none: the trace then reads UNKNOWN. */
    private volatile PolicyChangesService changeTrace;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setChangeTrace(PolicyChangesService changes) {
        this.changeTrace = changes;
    }

    /**
     * Reads the stored counter samples of the rules an insight names (Policy Insights S7). Absent in unit tests that set none: the detail
     * then carries the NOT_SAMPLING answer, never a claim. Switched by {@code ui2.policy-insights.counter-samples.enabled} (default off).
     */
    private volatile PolicyInsightCounterSamples counterSamples;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setCounterSamples(PolicyInsightCounterSamples samples) {
        this.counterSamples = samples;
    }

    /**
     * The stored Zone Matrix runs the Broad queue's risk ranking reads (Policy Insights cleanup step 3, Flow 9a): read only, the newest
     * COMPLETE run of the package. Absent in unit tests that set none: the ranking then says {@code NO_RUN}, never a verdict.
     */
    private volatile PolicyBroadRisk.ZoneEvidenceSource zoneEvidence = snapshot -> PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_NO_RUN);

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setZoneMatrixRuns(com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository runs) {
        this.zoneEvidence = runs == null ? snapshot -> PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_NO_RUN) : PolicyBroadRisk.over(runs);
    }

    /** Test seam for the Zone Matrix evidence of the Broad ranking. */
    PolicyQueryService useZoneEvidence(PolicyBroadRisk.ZoneEvidenceSource source) {
        this.zoneEvidence = Objects.requireNonNull(source);
        return this;
    }

    /** Test seam for {@link #setCounterSamples}. */
    public PolicyQueryService useCounterSamples(PolicyInsightCounterSamples samples) {
        setCounterSamples(samples);
        return this;
    }

    /** Test seam for {@link #setChangeTrace}. */
    public PolicyQueryService useChangeTrace(PolicyChangesService changes) {
        setChangeTrace(changes);
        return this;
    }

    /** Seam for wiring Rule Recertification when available (or in tests); null resets to {@link PolicyRecertificationBridge#UNWIRED}. */
    public PolicyQueryService useRecertificationBridge(PolicyRecertificationBridge bridge) {
        setRecertificationBridge(bridge);
        return this;
    }

    /**
     * The zones the snapshot's rules reach ({@link ZoneUniverse}), or {@link ZoneUniverse#UNKNOWN} for another vendor, a
     * target without a fresh stored zone set, or any failure reading them: a missing universe only leaves a verdict undecided.
     */
    ZoneUniverse zoneUniverse(PolicySnapshot snapshot, java.time.Instant now) {
        var repository = zoneSets;
        if (repository == null || !"PAN".equals(snapshot.metadata().vendor()) || snapshot.metadata().targets().isEmpty()) return ZoneUniverse.UNKNOWN;
        try {
            var ids = snapshot.metadata().targets().stream().map(Target::deviceId).distinct().toList();
            return ZoneUniverse.of(snapshot, repository.findForDevices(ids), now);
        } catch (RuntimeException unreadable) {
            return ZoneUniverse.UNKNOWN;
        }
    }

    private Map<String, String> sourceHostnames() {
        var repository = devices;
        if (repository == null) return null;
        var at = sourceHostnamesAt;
        var now = java.time.Instant.now();
        if (at != null && at.plusSeconds(30).isAfter(now)) return sourceHostnames;
        Map<String, String> names = new HashMap<>();
        repository.listNameIdentities().forEach(d -> d.hostname().filter(h -> !h.isBlank()).ifPresent(h -> names.put(d.deviceId(), h)));
        sourceHostnames = Map.copyOf(names);
        sourceHostnamesAt = now;
        return sourceHostnames;
    }

    private Metadata canonical(Metadata metadata, Map<String, String> hostnames) {
        if (hostnames == null || metadata.sourceId() == null) return metadata;
        String name = PolicySources.displayName(Optional.ofNullable(hostnames.get(metadata.sourceId())));
        var targets = firewallTargets(metadata);
        return name.equals(metadata.sourceName()) && targets == metadata.targets() ? metadata : new Metadata(metadata.id(), metadata.sourceId(), name,
            metadata.vendor(), metadata.containerId(), metadata.containerName(), metadata.name(), metadata.collectedAt(),
            metadata.artefactRef(), targets, metadata.inventoryProvenance(), metadata.layerEnds());
    }

    /** A PAN policy's firewall targets named by hostname, not by the serial Panorama lists them under. */
    private List<Target> firewallTargets(Metadata metadata) {
        var names = firewalls;
        if (names == null || !"PAN".equals(metadata.vendor())) return metadata.targets();
        boolean changed = false;
        var out = new ArrayList<Target>();
        for (var target : metadata.targets()) {
            String name = names.targetName(target.deviceId(), target.name());
            changed |= !name.equals(target.name());
            out.add(name.equals(target.name()) ? target : new Target(target.deviceId(), name, target.context(), target.syncStatus()));
        }
        return changed ? List.copyOf(out) : metadata.targets();
    }

    /** Independent type gaps remain visible even when there are no policy packages. */
    public Optional<PolicyResponse> domainInventory(String source, String domain, String view, int page) {
        var states = new LinkedHashMap<String, Map<String, Object>>();
        var objects = new ArrayList<Map<String, Object>>();
        int[] total = {0};
        long offset = (long) page * 200;
        inventoryChunks(source, domain, inventory -> {
            boolean selected = switch (view) {
                case "unused" -> inventory.type().equals("unused-objects");
                case "gateways" -> inventory.type().equals("gateways-and-servers");
                default -> !inventory.type().equals("unused-objects") && !inventory.type().equals("gateways-and-servers");
            };
            if (!selected) return;
            var state = states.computeIfAbsent(inventory.type(), type -> new LinkedHashMap<>(Map.of(
                "type", type, "status", inventory.status(), "reason", inventory.reason(), "collectedAt", inventory.collectedAt(),
                "pages", inventory.pages(), "objects", 0, "seconds", inventory.seconds())));
            state.put("objects", (int) state.get("objects") + inventory.objects().size());
            for (var item : inventory.objects()) {
                if (total[0] >= offset && objects.size() < 200) objects.add(map(item));
                total[0]++;
            }
        });
        if (states.isEmpty()) return Optional.empty();
        return Optional.of(new PolicyResponse(Map.of("sourceId", source, "containerId", domain, "types", List.copyOf(states.values()),
            "objects", objects, "total", total[0])));
    }

    /** The stored object lists of one Check Point domain and of the Global domain, as the edit planner reads them. */
    public List<com.securityexpert.nexus.ui2.policy.CpObjectInventory> objectInventories(String source, String domain) {
        var out = new ArrayList<com.securityexpert.nexus.ui2.policy.CpObjectInventory>();
        inventoryChunks(source, domain, out::add);
        if (!"Global".equals(domain)) inventoryChunks(source, "Global", out::add);
        return out;
    }

    /** The stored {@code gateways-and-servers} list of one domain, from the index the Installation view reads. */
    public Optional<com.securityexpert.nexus.ui2.policy.CpObjectInventory> gatewayInventory(String source, String domain) {
        return domainIndex(source, domain).inventories.stream().filter(i -> i.type().equals("gateways-and-servers")).findFirst();
    }

    /** The inventory links of a domain's firewall objects, as {@link #installations} matches them. */
    public List<PolicySnapshotRepository.InventoryLink> inventoryLinks(String source, String domain) {
        return repository.inventoryLinks(source, domain);
    }

    /** New inventories are parsed as bounded item batches; old JSON rows retain compatibility. */
    private void inventoryChunks(String source, String domain, java.util.function.Consumer<com.securityexpert.nexus.ui2.policy.CpObjectInventory> consume) {
        repository.streamInventoryChunks(source, domain, (metadata, reader) -> {
            try {
                if (metadata == null) {
                    consume.accept(mapper.readValue(reader, com.securityexpert.nexus.ui2.policy.CpObjectInventory.class));
                    return;
                }
                var header = read(metadata, com.securityexpert.nexus.ui2.policy.CpObjectInventory.class);
                var batch = new ArrayList<com.securityexpert.nexus.ui2.policy.CpObjectInventory.Item>();
                try (var parser = mapper.getFactory().createParser(reader)) {
                    if (parser.nextToken() != com.fasterxml.jackson.core.JsonToken.START_OBJECT)
                        throw new IllegalStateException("POLICY_INVENTORY_INVALID");
                    while (parser.nextToken() != com.fasterxml.jackson.core.JsonToken.END_OBJECT) {
                        if (parser.currentToken() != com.fasterxml.jackson.core.JsonToken.FIELD_NAME)
                            throw new IllegalStateException("POLICY_INVENTORY_INVALID");
                        String field = parser.currentName(); parser.nextToken();
                        if (!field.equals("objects")) { parser.skipChildren(); continue; }
                        if (parser.currentToken() != com.fasterxml.jackson.core.JsonToken.START_ARRAY)
                            throw new IllegalStateException("POLICY_INVENTORY_INVALID");
                        while (parser.nextToken() != com.fasterxml.jackson.core.JsonToken.END_ARRAY) {
                            batch.add(mapper.readValue(parser, com.securityexpert.nexus.ui2.policy.CpObjectInventory.Item.class));
                            if (batch.size() == 200) { consume.accept(inventoryBatch(header, batch)); batch.clear(); }
                        }
                    }
                }
                // An empty terminal batch also exposes metadata for inventories with zero objects.
                consume.accept(inventoryBatch(header, batch));
            } catch (java.io.IOException invalid) { throw new IllegalStateException("POLICY_INVENTORY_INVALID"); }
        });
    }
    private static com.securityexpert.nexus.ui2.policy.CpObjectInventory inventoryBatch(
            com.securityexpert.nexus.ui2.policy.CpObjectInventory header, List<com.securityexpert.nexus.ui2.policy.CpObjectInventory.Item> items) {
        return new com.securityexpert.nexus.ui2.policy.CpObjectInventory(header.sourceId(), header.containerId(), header.type(),
            header.collectedAt(), header.status(), header.reason(), items, header.pages(), header.seconds());
    }

    /** The derived-on-read policies of one source and domain (container). */
    static List<PolicySnapshot> localDomainSnapshots(List<PolicySnapshot> all, String source, String domain) {
        return all.stream().filter(s -> s.metadata().sourceId().equals(source) && s.metadata().containerId().equals(domain)).toList();
    }

    private record CachedDomain(String revision, PolicyDomainIndex index) {}
    private final Map<String, CachedDomain> domainCache = new LinkedHashMap<>(16, 0.75f, true);

    // ponytail: one lock for the bounded 32-domain cache; split locks only if stored-read contention is measured.
    synchronized PolicyDomainIndex domainIndex(String source, String domain) {
        var inventories = repository.inventoryRevision(source, domain);
        // Snapshot rows change only with a strictly newer collected_at (see PolicySnapshotRepository.save), so the
        // revision check no longer reads and hashes every full snapshot document on each request.
        var snapshotRevisions = repository.domainSnapshotRevisions(source, domain);
        // Policies derived on read (Cisco ASA, FortiGate, a Palo Alto firewall without Panorama) are never stored in
        // policy_snapshot, so a domain with no stored row is looked up among them; their ids never collide with a stored domain.
        List<PolicySnapshot> derived = List.of();
        if (inventories.isEmpty() && snapshotRevisions.isEmpty() && local != null) {
            derived = localDomainSnapshots(local.snapshots(), source, domain);
            snapshotRevisions = derived.stream().map(s -> s.metadata().id() + "|" + s.metadata().collectedAt() + "|" + s.metadata().artefactRef()).toList();
        }
        String revision;
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            for (var rows : List.of(inventories, snapshotRevisions)) for (String json : rows) {
                digest.update(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)); digest.update((byte) 0);
            }
            revision = HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
        String key = ref(source, domain);
        var cached = domainCache.get(key);
        if (cached != null && cached.revision().equals(revision)) return cached.index();
        var domainSnapshots = derived.isEmpty() ? domainParses(source, domain, snapshotRevisions) : derived;
        var index = new PolicyDomainIndex(consume -> inventoryChunks(source, domain, consume), domainSnapshots);
        if (domainSnapshots.stream().anyMatch(PanSnapshotHydrator::degraded)) return index;
        domainCache.put(key, new CachedDomain(revision, index));
        if (domainCache.size() > 32) domainCache.remove(domainCache.keySet().iterator().next());
        return index;
    }
    /**
     * The stored snapshots of a domain for its index. A row whose parse is already held for this very version is taken from the
     * parse cache, so the index and the viewer share one copy instead of parsing it a second time. The other rows are read
     * together in one statement, parsed, and not put into the cache.
     */
    private List<PolicySnapshot> domainParses(String source, String domain, List<String> revisions) {
        var rows = revisions.stream().flatMap(revision -> PolicySnapshotRepository.RevisionRow.of(revision).stream()).toList();
        var cache = snapshotCache;
        var held = new HashMap<String, PolicySnapshot>();
        for (var row : rows) {
            var parsed = cache.get(row.policyId(), row.version());
            if (parsed != null) held.put(row.policyId(), parsed);
        }
        if (held.isEmpty()) return repository.domainSnapshots(source, domain).stream().map(this::readSnapshot).toList();
        var others = held.size() < rows.size() ? repository.domainSnapshotsExcept(source, domain, held.keySet()) : Map.<String, String>of();
        return rows.stream().flatMap(row -> Optional.ofNullable(held.get(row.policyId())).map(this::zoned)
                .or(() -> Optional.ofNullable(others.get(row.policyId())).map(this::readSnapshot)).stream()).toList();
    }
    @SuppressWarnings("unchecked")
    private Map<String, Object> searchable(Map<String, Object> row, boolean masked) {
        return masked ? (Map<String, Object>) PolicyPrivacy.mask(row, "", names, ips) : row;
    }
    private boolean matches(Map<String, Object> row, String q, boolean masked) {
        var view = searchable(row, masked);
        return (view.getOrDefault("name", "") + " " + view.getOrDefault("policyName", "") + " " + view.getOrDefault("values", ""))
            .toLowerCase(Locale.ROOT).contains(q.toLowerCase(Locale.ROOT));
    }
    private List<Map<String, Object>> typeStates(PolicyDomainIndex index) {
        return index.inventories.stream().map(i -> Map.<String, Object>of("type", i.type(), "status", i.status(),
            "collectedAt", i.collectedAt(), "objects", index.objectCounts.getOrDefault(i.type(), 0))).toList();
    }
    static final Set<String> RULE_SORT_COLUMNS = Set.of("number", "name", "rule", "source", "destination", "service",
            "application", "action", "usage", "hits", "last_hit", "lastHit", "permissiveness", "hygiene", "flags", "time");
    static final Set<String> OBJECT_SORT_COLUMNS = Set.of("name", "type", "value", "values", "members", "hygiene",
            "where_used", "whereUsed", "usage");
    static final Set<String> INSTALLATION_SORT_COLUMNS = Set.of("policy", "policyName", "name", "gateway", "targeted", "installed");
    static final Set<String> USAGE_SORT_COLUMNS = Set.of("policy", "policyName", "package", "layer", "layerName", "number");
    private static final Comparator<String> STRING_ORDER = String.CASE_INSENSITIVE_ORDER.thenComparing(Comparator.naturalOrder());

    public static boolean validRuleSort(String sort, String order) { return validSort(sort, order, RULE_SORT_COLUMNS); }
    public static boolean validObjectSort(String sort, String order) { return validSort(sort, order, OBJECT_SORT_COLUMNS); }
    public static boolean validInstallationSort(String sort, String order) { return validSort(sort, order, INSTALLATION_SORT_COLUMNS); }
    public static boolean validUsageSort(String sort, String order) { return validSort(sort, order, USAGE_SORT_COLUMNS); }

    static boolean validSort(String sort, String order, Set<String> allowList) {
        String s = sort == null ? "" : sort.strip();
        String o = order == null ? "" : order.strip();
        if (s.isEmpty()) return o.isEmpty();
        if (!allowList.contains(s)) return false;
        if (o.isEmpty()) return true;
        String dir = o.toLowerCase(Locale.ROOT);
        return dir.equals("asc") || dir.equals("desc");
    }

    private static <T, K> Comparator<T> sortComparator(java.util.function.Function<T, K> extractor,
            Comparator<K> keyComparator, String order, Comparator<T> tiebreak) {
        boolean desc = "desc".equalsIgnoreCase(order == null ? "" : order.strip());
        Comparator<K> nonNull = desc ? keyComparator.reversed() : keyComparator;
        return Comparator.comparing(extractor, Comparator.nullsLast(nonNull)).thenComparing(tiebreak);
    }

    private static String blankToNull(Object value) {
        if (value == null) return null;
        String text = String.valueOf(value).strip();
        return text.isEmpty() ? null : text;
    }

    public Optional<PolicyResponse> domainObjects(String source, String domain, int page, String q, String type, String hygiene, boolean masked) {
        return domainObjects(source, domain, page, q, type, hygiene, masked, "", "");
    }
    public Optional<PolicyResponse> domainObjects(String source, String domain, int page, String q, String type, String hygiene, boolean masked, String sort, String order) {
        return domainObjects(source, domain, page, q, type, hygiene, masked, sort, order, "");
    }
    /** {@code scheduleState}: "" or one of {@link PolicyScheduleState#FILTERS} (active, upcoming, expired, expiring, unknown, recurring); it narrows before paging and the total follows. */
    public Optional<PolicyResponse> domainObjects(String source, String domain, int page, String q, String type, String hygiene, boolean masked,
            String sort, String order, String scheduleState) {
        var selection = selectObjects(source, domain, q, type, hygiene, masked, sort, order, scheduleState);
        if (selection.isEmpty()) return Optional.empty();
        var index = selection.get().index();
        var objects = index.objects;
        var items = selection.get().items();
        var scheduleStates = selection.get().scheduleStates();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("objects", items.stream().skip((long) page * 200).limit(200)
            .map(i -> withScheduleState(objects.get(i), scheduleStates.get(i))).toList());
        body.put("total", items.size()); body.put("page", page); body.put("pageSize", 200);
        body.put("expiringHorizonDays", selection.get().horizon().toDays());
        body.put("types", typeStates(index)); body.put("usageGaps", index.usageGaps);
        var inventory = panInventoryView(index);
        if (inventory != null) body.put("inventory", inventory);
        return Optional.of(new PolicyResponse(body));
    }
    /** The filtered, ordered object rows of one container (as indexes into {@code index.objects}) and each row's evaluated schedule state. */
    private record ObjectSelection(PolicyDomainIndex index, List<Integer> items, Map<Integer, Map<String, Object>> scheduleStates, java.time.Duration horizon) {}
    /** The filter-and-sort part both the paged object list and the CSV export run, so the file holds exactly the rows the list pages through. */
    private Optional<ObjectSelection> selectObjects(String source, String domain, String q, String type, String hygiene, boolean masked,
            String sort, String order, String scheduleState) {
        if (!validObjectSort(sort, order)) throw new IllegalArgumentException("Invalid object sort");
        if (!PolicyScheduleState.validFilter(scheduleState)) throw new IllegalArgumentException("Invalid schedule state");
        var index = domainIndex(source, domain);
        if (index.inventories.isEmpty() && index.snapshots.isEmpty()) return Optional.empty();
        var views = views(index, masked);
        String needle = q.toLowerCase(Locale.ROOT);
        var objects = index.objects;
        // One instant per request; each row with a schedule is evaluated at it (the cached rows are never changed).
        java.time.Instant evaluatedAt = PolicyScheduleState.truncate(scheduleClock.instant());
        var horizon = horizon();
        var scheduleStates = new HashMap<Integer, Map<String, Object>>();
        for (int i = 0; i < objects.size(); i++) {
            var state = PolicyScheduleState.of(objects.get(i).get("schedule"), evaluatedAt, horizon);
            if (state != null) scheduleStates.put(i, state);
        }
        String sortKey = sort == null ? "" : sort.strip();
        Comparator<Integer> comparator = sortKey.isEmpty()
            ? Comparator.comparing(i -> hygiene.equals("duplicates")
                ? String.valueOf(objects.get(i).get("duplicateId")) + objects.get(i).get("id") : views.sortKey()[i])
            : objectComparator(objects, views, sortKey, order);
        // The masked search/sort projection is built once per index; per request only filtering and sorting remain.
        var items = java.util.stream.IntStream.range(0, objects.size())
            .filter(i -> type.isEmpty() || objectTypeMatches(String.valueOf(objects.get(i).get("type")), type))
            .filter(i -> switch (hygiene) {
                case "unused" -> Boolean.TRUE.equals(objects.get(i).get("unused"));
                case "duplicates" -> objects.get(i).get("duplicateId") != null;
                case "empty" -> Boolean.TRUE.equals(objects.get(i).get("emptyGroup"));
                case "single" -> Boolean.TRUE.equals(objects.get(i).get("singleMember"));
                default -> true;
            }).filter(i -> PolicyScheduleState.matches(scheduleState, scheduleStates.get(i)))
            .filter(i -> needle.isEmpty() || views.text()[i].contains(needle)).boxed()
            .sorted(comparator).toList();
        return Optional.of(new ObjectSelection(index, items, scheduleStates, horizon));
    }
    /** The objects export: the file bytes and whether more objects matched than the file holds ({@code X-Rows-Capped}). */
    public record ObjectsCsv(byte[] body, boolean capped) {}
    /**
     * The object list of one container as a CSV file: every object the paged route would list for the same filters and sort,
     * unpaged, at most {@link PolicyObjectsCsv#MAX_ROWS}. The selection is {@link #selectObjects} (the list's own), each cell is
     * the list row's own field (usage unknown stays UNKNOWN, a time object carries its evaluated schedule state at one instant),
     * and a masked caller's body goes through {@link PolicyPrivacy#mask} before a cell is written. Empty for an unknown container;
     * an invalid sort or schedule state is an {@link IllegalArgumentException}, as for the list.
     */
    public Optional<ObjectsCsv> domainObjectsCsv(String source, String domain, String q, String type, String hygiene, boolean masked,
            String sort, String order, String scheduleState) {
        var selection = selectObjects(source, domain, q, type, hygiene, masked, sort, order, scheduleState);
        if (selection.isEmpty()) return Optional.empty();
        var objects = selection.get().index().objects;
        var items = selection.get().items();
        var scheduleStates = selection.get().scheduleStates();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i : items.subList(0, Math.min(items.size(), PolicyObjectsCsv.MAX_ROWS))) {
            var object = objects.get(i);
            var row = new LinkedHashMap<String, Object>();
            for (String key : List.of("name", "type", "status", "unused", "duplicateId", "ruleCount", "groupCount", "usageComplete", "emptyGroup", "singleMember"))
                row.put(key, object.get(key));
            var members = object.get("members") instanceof List<?> list ? list : List.of();
            if (!members.isEmpty()) row.put("memberCount", members.size());
            if (scheduleStates.get(i) != null) row.put("scheduleState", scheduleStates.get(i));
            rows.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        selection.get().index().snapshots.stream().map(s -> s.metadata().containerName()).filter(n -> n != null && !n.isEmpty()).findFirst()
            .ifPresent(n -> body.put("containerName", n));
        body.put("objects", rows);
        @SuppressWarnings("unchecked")
        Map<String, Object> projected = masked ? (Map<String, Object>) PolicyPrivacy.mask(body, "", names, ips) : body;
        var csv = PolicyObjectsCsv.render(projected, items.size(), PolicyObjectsCsv.MAX_ROWS);
        return Optional.of(new ObjectsCsv(csv.body(), csv.capped()));
    }
    /** The one closed reason a rule's time status "unknown" carries when only the device time zone is missing ({@code timeStatusReason}). */
    static final String TIME_STATUS_REASON_ZONE = "TIMEZONE_UNKNOWN";
    /** What the Palo Alto object counts count (contract 4.3: every list states what it counts). */
    static final String PAN_INVENTORY_NOTE = "Objects counted: the definitions this device group can see from Shared, its ancestors and itself, "
        + "one row per name (a descendant's definition replaces an ancestor's). Usage counts are references from this device group's rulebases.";
    /** The closed reasons of the inventory state; PolicyPrivacy passes only these. */
    static final Set<String> PAN_INVENTORY_REASONS = Set.of(PanSnapshotHydrator.UNREADABLE, "PAN_SCOPE_READ_FAILED", "PAN_SCOPE_NOT_STORED");
    /**
     * The per-scope ages behind a Palo Alto device group's object list: one row per chain scope (Shared first) with the age
     * of the evidence, the latest attempt and what was counted; the oldest age is the age of the list. Null when the
     * snapshot has no inventory links (stored before the inventory, or holding its full object map).
     */
    private Map<String, Object> panInventoryView(PolicyDomainIndex index) {
        var snapshot = index.snapshots.stream().filter(s -> "PAN".equals(s.metadata().vendor())).findFirst().orElse(null);
        if (snapshot == null || panInventory == null) return null;
        String source = snapshot.metadata().sourceId();
        List<com.securityexpert.nexus.ui2.policy.PanScopeLink> links;
        Map<String, com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeState> stored = new HashMap<>();
        try {
            links = panInventory.links(snapshot.metadata().id());
            panInventory.states(source, links.stream().map(com.securityexpert.nexus.ui2.policy.PanScopeLink::scopeRef).toList())
                .forEach(state -> stored.put(state.scopeRef(), state));
        } catch (RuntimeException unavailable) {
            return inventoryState("UNKNOWN", PanSnapshotHydrator.UNREADABLE, List.of(), null);
        }
        if (links.isEmpty()) return null;
        List<Map<String, Object>> scopes = new ArrayList<>();
        java.time.Instant oldest = null;
        boolean failed = false, missing = false;
        for (var link : links) {
            var state = stored.get(link.scopeRef());
            String collectedAt = state != null && state.generation().equals(link.generation())
                ? state.collectedAt().toInstant().toString() : snapshot.metadata().collectedAt();
            try {
                var at = java.time.Instant.parse(collectedAt);
                if (oldest == null || at.isBefore(oldest)) oldest = at;
            } catch (RuntimeException unparsable) { missing = true; }
            if (state == null) missing = true;
            else if ("COLLECTION_FAILED".equals(state.attemptStatus())) failed = true;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("scopeRef", link.scopeRef());
            row.put("scopeKind", link.depth() == 0 ? "SHARED" : "DEVICE_GROUP");
            row.put("scopeName", state != null ? state.scopeName() : link.depth() == 0 ? "Shared" : null);
            row.put("depth", link.depth());
            row.put("collectedAt", collectedAt);
            row.put("attemptedAt", state == null ? null : state.attemptedAt().toInstant().toString());
            row.put("attemptStatus", state == null ? "UNKNOWN" : state.attemptStatus());
            row.put("objectCount", state == null ? null : state.objectCount());
            scopes.add(row);
        }
        boolean degraded = index.snapshots.stream().anyMatch(PanSnapshotHydrator::degraded);
        String status = degraded || missing ? "UNKNOWN" : failed ? "COLLECTION_FAILED" : "RESOLVED";
        String reason = degraded ? PanSnapshotHydrator.UNREADABLE : missing ? "PAN_SCOPE_NOT_STORED" : failed ? "PAN_SCOPE_READ_FAILED" : null;
        return inventoryState(status, reason, scopes, oldest);
    }
    private static Map<String, Object> inventoryState(String status, String reason, List<Map<String, Object>> scopes, java.time.Instant oldest) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("inventoryStatus", status); view.put("inventoryReason", reason);
        view.put("scopes", scopes); view.put("oldestCollectedAt", oldest == null ? null : oldest.toString());
        view.put("inventoryNote", PAN_INVENTORY_NOTE);
        return view;
    }
    private static Map<String, Object> withScheduleState(Map<String, Object> row, Map<String, Object> state) {
        if (state == null) return row;
        var copy = new LinkedHashMap<String, Object>(row);
        copy.put("scheduleState", state);
        return copy;
    }
    private static Comparator<Integer> objectComparator(List<Map<String, Object>> objects, PolicyDomainIndex.Views views, String sort, String order) {
        Comparator<Integer> tiebreak = Comparator.comparing(i -> String.valueOf(objects.get(i).get("id")));
        return switch (sort) {
            case "name" -> sortComparator(i -> {
                String id = String.valueOf(objects.get(i).get("id"));
                String full = views.sortKey()[i];
                String name = full.endsWith(id) ? full.substring(0, full.length() - id.length()) : full;
                return blankToNull("null".equals(name) ? null : name);
            }, STRING_ORDER, order, tiebreak);
            case "type" -> sortComparator(i -> blankToNull(objects.get(i).get("type")), STRING_ORDER, order, tiebreak);
            case "value", "values" -> sortComparator(i -> {
                var row = objects.get(i);
                var vals = (List<?>) row.getOrDefault("values", List.of());
                if (!vals.isEmpty()) return blankToNull(vals.stream().map(String::valueOf).collect(java.util.stream.Collectors.joining("; ")));
                return blankToNull(row.get("schedule"));
            }, STRING_ORDER, order, tiebreak);
            case "members" -> sortComparator(i -> {
                var members = (List<?>) objects.get(i).get("members");
                return members == null ? null : members.size();
            }, Integer::compareTo, order, tiebreak);
            case "hygiene" -> sortComparator(i -> {
                var row = objects.get(i);
                int flags = (Boolean.TRUE.equals(row.get("unused")) ? 4 : 0)
                        + (Boolean.TRUE.equals(row.get("emptyGroup")) ? 2 : 0)
                        + (Boolean.TRUE.equals(row.get("singleMember")) ? 1 : 0)
                        + (row.get("duplicateId") != null ? 1 : 0);
                if (flags == 0 && row.get("unused") == null) return null;
                return flags;
            }, Integer::compareTo, order, tiebreak);
            case "where_used", "whereUsed", "usage" -> sortComparator(i -> {
                var row = objects.get(i);
                int count = ((Number) row.getOrDefault("ruleCount", 0)).intValue() + ((Number) row.getOrDefault("groupCount", 0)).intValue();
                if (count == 0 && !Boolean.TRUE.equals(row.get("usageComplete"))) return null;
                return count;
            }, Integer::compareTo, order, tiebreak);
            default -> throw new IllegalArgumentException("Unknown object sort: " + sort);
        };
    }
    private PolicyDomainIndex.Views views(PolicyDomainIndex index, boolean masked) {
        // Only the searched/sorted fields are projected; name masking depends on "type", never on the other row fields.
        return index.views(masked, row -> {
            var fields = new LinkedHashMap<String, Object>();
            for (String key : List.of("name", "type", "values")) if (row.containsKey(key)) fields.put(key, row.get(key));
            return searchable(fields, masked);
        });
    }
    /**
     * The closed set of Object type filter words the Objects list and its CSV accept. A word is either a filter word
     * {@link #objectType} produces from a stored type, or a stored type itself (the ASA and FortiGate policy mappers store
     * address, address-group, address-range, any, unresolved, schedule, zone, sdwan-zone and the two interface rows under those names).
     * The Objects tab dropdown offers exactly these words; an unknown word is refused, never passed through.
     */
    public static final List<String> OBJECT_TYPE_WORDS = List.of("host", "network", "range", "group", "service", "service-group", "time",
        "access-role", "dynamic", "dns-domain", "zone", "address", "schedule", "address-group", "address-range", "any", "unresolved",
        "sdwan-zone", "asa-interfaces", "fgt-interfaces");
    /** An empty type means no type filter; otherwise the word must be one of {@link #OBJECT_TYPE_WORDS}. */
    public static boolean validObjectType(String type) { return type != null && (type.isEmpty() || OBJECT_TYPE_WORDS.contains(type)); }
    /** A stored type matches a filter word when it is that word itself or maps to it. */
    static boolean objectTypeMatches(String storedType, String filter) { return storedType.equals(filter) || objectType(storedType).equals(filter); }
    static String objectType(String type) {
        if (type.startsWith("service-") && !type.equals("service-group")) return "service";
        return switch (type) {
            case "address-range" -> "range"; case "group-with-exclusion", "address-group" -> "group";
            case "time-group" -> "time"; case "dynamic-object" -> "dynamic"; case "security-zone" -> "zone";
            default -> type;
        };
    }
    public Optional<PolicyResponse> objectUsage(String source, String domain, String uid, int page) {
        return objectUsage(source, domain, uid, page, "", "");
    }
    public Optional<PolicyResponse> objectUsage(String source, String domain, String uid, int page, String sort, String order) {
        if (!validUsageSort(sort, order)) throw new IllegalArgumentException("Invalid usage sort");
        var index = domainIndex(source, domain);
        var object = index.objects.stream().filter(o -> o.get("uid").equals(uid)).findFirst();
        if (object.isEmpty()) return Optional.empty();
        var rules = index.rules.getOrDefault(uid, List.of()); var groups = index.groups.getOrDefault(uid, List.of());
        String sortKey = sort == null ? "" : sort.strip();
        if (!sortKey.isEmpty()) {
            Comparator<Map<String, Object>> tiebreak = Comparator.comparing(r -> r.get("policyId") + ":" + r.get("layerRef") + ":" + r.get("ruleId"));
            Comparator<Map<String, Object>> cmp = switch (sortKey) {
                case "policy", "policyName", "package" -> sortComparator(r -> blankToNull(r.get("policyName")), STRING_ORDER, order, tiebreak);
                case "layer", "layerName" -> sortComparator(r -> blankToNull(r.get("layerName")), STRING_ORDER, order, tiebreak);
                case "number" -> sortComparator(r -> {
                    Number n = (Number) r.get("number");
                    return n == null || n.intValue() <= 0 ? null : n.intValue();
                }, Integer::compareTo, order, tiebreak);
                default -> throw new IllegalArgumentException("Unknown usage sort: " + sortKey);
            };
            rules = rules.stream().sorted(cmp).toList();
        }
        // The object's own schedule state, evaluated as the Objects list does (one truncated clock reading, the same horizon); the cached index object is copied, never changed.
        var scheduleState = PolicyScheduleState.of(object.get().get("schedule"), PolicyScheduleState.truncate(scheduleClock.instant()), horizon());
        return Optional.of(new PolicyResponse(Map.of("object", withScheduleState(object.get(), scheduleState), "rules", rules.stream().skip((long) page * 200).limit(200).toList(),
            "groups", groups.stream().skip((long) page * 200).limit(200).toList(), "ruleCount", rules.size(), "groupCount", groups.size(), "page", page, "pageSize", 200,
            "usageComplete", object.get().get("usageComplete"), "managementInUse", object.get().get("managementInUse"),
            "usageReasons", object.get().get("usageReasons"))));
    }
    public Optional<PolicyResponse> objectDuplicates(String source, String domain, int page, String q, boolean masked) {
        var index = domainIndex(source, domain);
        if (index.inventories.isEmpty() && index.snapshots.isEmpty()) return Optional.empty();
        var views = views(index, masked);
        String needle = q.toLowerCase(Locale.ROOT);
        var matchingIds = java.util.stream.IntStream.range(0, index.objects.size()).filter(i -> needle.isEmpty() || views.text()[i].contains(needle))
            .mapToObj(i -> index.objects.get(i).get("id")).collect(java.util.stream.Collectors.toSet());
        var groups = index.duplicates.stream().filter(group -> ((List<?>) group.get("objects")).stream()
            .anyMatch(o -> matchingIds.contains(((Map<?, ?>) o).get("id")))).toList();
        var boundedGroups = groups.stream().skip((long) page * 200).limit(200).map(group -> {
            var members = (List<?>) group.get("objects");
            return Map.of("id", group.get("id"), "objects", members.stream().limit(200).toList(), "total", members.size());
        }).toList();
        return Optional.of(new PolicyResponse(Map.of("duplicates", boundedGroups, "total", groups.size(), "page", page, "pageSize", 200)));
    }
    public Optional<PolicyResponse> installations(String source, String domain, int page, String q, String policy, boolean masked) {
        return installations(source, domain, page, q, policy, masked, "", "");
    }
    public Optional<PolicyResponse> installations(String source, String domain, int page, String q, String policy, boolean masked, String sort, String order) {
        if (!validInstallationSort(sort, order)) throw new IllegalArgumentException("Invalid installation sort");
        var index = domainIndex(source, domain);
        if (index.snapshots.isEmpty()) return Optional.empty();
        var links = repository.inventoryLinks(source, domain);
        var gateways = index.inventories.stream().filter(i -> i.type().equals("gateways-and-servers"))
            .flatMap(i -> i.objects().stream()).toList();
        var rows = new ArrayList<Map<String, Object>>();
        for (var snapshot : index.snapshots) {
            var metadata = snapshot.metadata();
            var targets = firewallTargets(metadata);
            if (!policy.isEmpty() && !metadata.id().equals(policy)) continue;
            boolean all = targets.stream().anyMatch(t -> t.name().equals("ALL"));
            var seen = new HashSet<String>();
            for (var gateway : gateways) {
                var matchingLinks = links.stream().filter(l -> (!l.uid().isEmpty() && l.uid().equals(gateway.uid())) || (!l.name().isEmpty() && l.name().equals(gateway.name()))).toList();
                var target = targets.stream().filter(t -> (!t.name().isEmpty() && t.name().equals(gateway.name()))
                    || matchingLinks.stream().anyMatch(l -> l.deviceId().equals(t.deviceId()))).findFirst();
                var observed = gateway.policyInstallations().stream().filter(i -> i.policyName().equals(metadata.name())).toList();
                var installationStates = observed.stream().map(com.securityexpert.nexus.ui2.policy.CpObjectInventory.Installation::installed).distinct().toList();
                boolean allGateway = all && Set.of("simple-gateway", "simple-cluster", "cluster", "gateway", "vsx-cluster", "vsx-gateway", "vsx-cluster-member",
                    "CpmiGatewayCluster", "CpmiVsClusterNetobj", "CpmiVsxClusterNetobj", "CpmiVsxNetobj", "CpmiVsxClusterMember").contains(gateway.type());
                if (!allGateway && target.isEmpty() && observed.isEmpty()) continue;
                var uidMatches = matchingLinks.stream().filter(l -> l.uid().equals(gateway.uid())).toList();
                var ids = (uidMatches.isEmpty() ? matchingLinks : uidMatches).stream()
                    .map(PolicySnapshotRepository.InventoryLink::deviceId).distinct().toList();
                String deviceId = ids.size() == 1 ? ids.get(0) : "";
                var row = new LinkedHashMap<String, Object>();
                row.put("policyId", metadata.id()); row.put("policyName", metadata.name()); row.put("id", gateway.id());
                row.put("name", gateway.name()); row.put("type", gateway.type()); row.put("deviceId", deviceId);
                row.put("targeted", allGateway || target.isPresent()); row.put("allTargets", allGateway);
                row.put("installed", installationStates.size() == 1 ? installationStates.get(0) : null);
                rows.add(row); target.ifPresent(t -> seen.add(t.deviceId()));
            }
            for (var target : targets) {
                if (seen.contains(target.deviceId()) && !target.name().equals("ALL")) continue;
                if (target.name().equals("ALL") && rows.stream().anyMatch(r -> r.get("policyId").equals(metadata.id()) && Boolean.TRUE.equals(r.get("allTargets")))) continue;
                var row = new LinkedHashMap<String, Object>();
                row.put("policyId", metadata.id()); row.put("policyName", metadata.name()); row.put("id", target.deviceId());
                row.put("name", target.name().equals("ALL") ? "" : target.name()); row.put("deviceId", links.stream().anyMatch(l -> l.deviceId().equals(target.deviceId())) ? target.deviceId() : "");
                row.put("targeted", true); row.put("allTargets", target.name().equals("ALL")); row.put("installed", null);
                rows.add(row);
            }
            if (targets.isEmpty() && rows.stream().noneMatch(r -> r.get("policyId").equals(metadata.id()))) {
                var row = new LinkedHashMap<String, Object>();
                row.put("policyId", metadata.id()); row.put("policyName", metadata.name()); row.put("id", metadata.id());
                row.put("name", ""); row.put("deviceId", ""); row.put("targeted", null); row.put("allTargets", false); row.put("installed", null); rows.add(row);
            }
        }
        var matches = rows.stream().filter(r -> matches(r, q, masked)).toList();
        String sortKey = sort == null ? "" : sort.strip();
        if (!sortKey.isEmpty()) {
            Comparator<Map<String, Object>> tiebreak = Comparator.comparing(r -> r.get("policyId") + ":" + r.get("id"));
            Comparator<Map<String, Object>> cmp = switch (sortKey) {
                case "policy", "policyName" -> sortComparator(r -> blankToNull(searchable(r, masked).get("policyName")), STRING_ORDER, order, tiebreak);
                case "name", "gateway" -> sortComparator(r -> blankToNull(searchable(r, masked).get("name")), STRING_ORDER, order, tiebreak);
                case "targeted" -> sortComparator(r -> Boolean.TRUE.equals(r.get("allTargets")) ? 2 : r.get("targeted") == null ? null : Boolean.TRUE.equals(r.get("targeted")) ? 1 : 0, Integer::compareTo, order, tiebreak);
                case "installed" -> sortComparator(r -> (Boolean) r.get("installed"), Boolean::compare, order, tiebreak);
                default -> throw new IllegalArgumentException("Unknown installation sort: " + sortKey);
            };
            matches = matches.stream().sorted(cmp).toList();
        }
        return Optional.of(new PolicyResponse(Map.of("installations", matches.stream().skip((long) page * 200).limit(200).toList(),
            "total", matches.size(), "page", page, "pageSize", 200, "types", typeStates(index))));
    }

    public Optional<PolicyResponse> domainHits(String source, String domain, int page) {
        var snapshots = repository.domainSnapshots(source, domain).stream().map(json -> zoned(judged(parseSnapshot(json)))).toList();
        if (snapshots.isEmpty()) return Optional.empty();
        List<Map<String, Object>> hits = new ArrayList<>();
        for (var snapshot : snapshots) for (var section : snapshot.sections()) for (var rule : section.rules()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", rule.id()); row.put("ruleId", rule.id()); row.put("policyId", snapshot.metadata().id());
            row.put("hitCounts", rule.hitCounts() == null ? null : map(rule.hitCounts())); hits.add(row);
        }
        return Optional.of(new PolicyResponse(Map.of("sourceId", source, "containerId", domain,
            "hits", hits.stream().skip((long) page * 200).limit(200).toList(), "total", hits.size())));
    }

    record AddressScope(String source, String domain) {}
    private static final Comparator<AddressScope> ADDRESS_SCOPE_ORDER = Comparator
        .comparing(AddressScope::source, Comparator.nullsLast(Comparator.naturalOrder()))
        .thenComparing(AddressScope::domain, Comparator.nullsLast(Comparator.naturalOrder()));

    /** Scopes to search; {@code stored} are SQL-backed (failure is fatal), the rest are local-only; {@code localListFailed} if local.snapshots() threw. */
    record AddressScopeSet(List<AddressScope> scopes, Set<AddressScope> stored, boolean localListFailed) {}

    List<AddressScope> addressScopes() { return addressScopeSet().scopes(); }

    AddressScopeSet addressScopeSet() {
        var scopes = new TreeSet<>(ADDRESS_SCOPE_ORDER);
        for (var row : repositoryAddressScopes()) {
            scopes.add(new AddressScope(row.get("source_id", String.class), row.get("domain_ref", String.class)));
        }
        var stored = Set.copyOf(scopes);
        boolean localListFailed = false;
        if (local != null) {
            try {
                for (var snapshot : Objects.requireNonNullElse(local.snapshots(), List.<PolicySnapshot>of())) {
                    var metadata = snapshot.metadata();
                    if (metadata != null && metadata.sourceId() != null && metadata.containerId() != null) {
                        scopes.add(new AddressScope(metadata.sourceId(), metadata.containerId()));
                    }
                }
            } catch (RuntimeException unavailable) {
                localListFailed = true;
                System.getLogger(PolicyQueryService.class.getName()).log(System.Logger.Level.WARNING,
                    "POLICY_LOCAL_ADDRESS_SCOPES_UNAVAILABLE " + unavailable.getClass().getSimpleName());
            }
        }
        return new AddressScopeSet(List.copyOf(scopes), stored, localListFailed);
    }

    /**
     * Match bounded batches from the streamed index using the shared SQL address semantics.
     * A stored (SQL-backed) scope that cannot be read fails the whole search. An unreadable local snapshot scope is
     * skipped, but the result says so: {@code partial=true} and {@code unavailableScopes} (a count, no identities),
     * so a missing hit is never presented as "not present".
     */
    public Map<String, Object> searchAddresses(String query, int limit, int offset, boolean masked) {
        var scopeSet = addressScopeSet();
        int unavailableScopes = scopeSet.localListFailed() ? 1 : 0;
        var hits = new ArrayList<Map<String, Object>>();
        for (var scope : scopeSet.scopes()) {
            PolicyDomainIndex index;
            try {
                index = domainIndex(scope.source(), scope.domain());
            } catch (RuntimeException unavailable) {
                if (scopeSet.stored().contains(scope)) throw unavailable;
                unavailableScopes++;
                System.getLogger(PolicyQueryService.class.getName()).log(System.Logger.Level.WARNING,
                    "POLICY_ADDRESS_SCOPE_UNAVAILABLE " + unavailable.getClass().getSimpleName());
                continue;
            }
            var aliases = index.aliases;
            var objects = new LinkedHashMap<String, Map<String, Object>>();
            for (var object : index.objects) objects.put((String) object.get("uid"), object);
            var parents = new HashMap<String, Set<String>>();
            for (var entry : objects.entrySet()) {
                var object = entry.getValue();
                if (!Set.of("group", "address-group").contains(object.get("type"))
                        || object.containsKey("status") && !"RESOLVED".equals(object.get("status"))) continue;
                for (Object member : (List<?>) object.getOrDefault("members", List.of())) {
                    String id = aliases.getOrDefault((String) member, (String) member);
                    parents.computeIfAbsent(id, k -> new LinkedHashSet<>()).add(entry.getKey());
                }
            }
            var direct = addressMatches(index.objects, query);
            var matching = containingGroups(direct, parents);
            for (String id : new TreeSet<>(matching)) {
                var object = objects.get(id);
                if (object == null) continue;
                String name = (String) object.get("name");
                if (masked) name = String.valueOf(searchable(object, true).get("name"));
                var hit = new LinkedHashMap<String, Object>();
                hit.put("id", object.get("id")); hit.put("name", name);
                hit.put("type", object.get("type")); hit.put("rule_count", index.rules.getOrDefault(id, List.of()).stream().map(r -> ref((String) r.get("policyId"), (String) r.get("ruleId"))).distinct().count());
                String policy = index.snapshots.stream().map(s -> s.metadata().id()).sorted().findFirst().orElse("");
                hit.put("href", "?screen=policy&tab=objects&source_id=" + searchUrl(scope.source())
                    + "&container_id=" + searchUrl(scope.domain()) + "&policy_id=" + searchUrl(policy));
                hits.add(hit);
            }
        }
        return Map.of("items", hits.stream().skip(offset).limit(limit).toList(), "total", hits.size(),
            "partial", unavailableScopes > 0, "unavailableScopes", unavailableScopes);
    }
    private static String searchUrl(String id) {
        return java.net.URLEncoder.encode(id, java.nio.charset.StandardCharsets.UTF_8);
    }
    static Set<String> containingGroups(Set<String> leaves, Map<String, Set<String>> parents) {
        var matching = new LinkedHashSet<>(leaves);
        var queue = new ArrayDeque<>(leaves);
        while (!queue.isEmpty()) for (String parent : parents.getOrDefault(queue.removeFirst(), Set.of()))
            if (matching.add(parent)) queue.add(parent);
        return matching;
    }
    private List<org.jooq.Record> repositoryAddressScopes() {
        return transactionsForSearch.inTransaction(db -> new ArrayList<>(db.fetch("""
            select source_id, domain_ref from cp_policy_object_inventory
            where snapshot->>'status' = 'RESOLVED'
            union
            select metadata->>'sourceId', metadata->>'containerId' from policy_snapshot
            order by 1, 2
            """)));
    }
    private Set<String> addressMatches(List<Map<String, Object>> objects, String query) {
        var matching = new LinkedHashSet<String>();
        for (int offset = 0; offset < objects.size(); offset += 200) {
            String batch;
            try { batch = mapper.writeValueAsString(objects.subList(offset, Math.min(offset + 200, objects.size()))); }
            catch (com.fasterxml.jackson.core.JsonProcessingException invalid) { throw new IllegalStateException("POLICY_INVENTORY_INVALID"); }
            matching.addAll(transactionsForSearch.inTransaction(db -> db.fetch("""
                select o->>'uid' as uid from jsonb_array_elements({0}::jsonb) o
                where search_policy_address(o, {1}::inet)
                """, batch, query).map(row -> row.get("uid", String.class))));
        }
        return matching;
    }

    /** The policies derived from stored device configurations; a request that needs them twice reads them once. */
    List<PolicySnapshot> localSnapshots() { return local == null ? List.of() : local.snapshots(); }
    public List<Metadata> catalog() { return catalog(localSnapshots()); }
    List<Metadata> catalog(List<PolicySnapshot> localSnapshots) {
        var catalog = new ArrayList<>(repository.catalog().stream().map(json -> read(json, Metadata.class)).toList());
        localSnapshots.forEach(snapshot -> catalog.add(snapshot.metadata()));
        var hostnames = sourceHostnames();
        return hostnames == null ? catalog : new ArrayList<>(catalog.stream().map(m -> canonical(m, hostnames)).toList());
    }
    /**
     * Metadata of the snapshots stored in the database only (no local-firewall artefact): the rule-identity binding of an uploaded
     * log (ROU ledger amendment D17) reads exactly what is stored, never the effective-running view a firewall reports for itself.
     */
    public List<Metadata> storedCatalog() {
        return repository.catalog().stream().map(json -> read(json, Metadata.class)).toList();
    }
    public List<Map<String, Object>> catalogViews() { return catalogViews(localSnapshots()); }
    List<Map<String, Object>> catalogViews(List<PolicySnapshot> localSnapshots) {
        var hostnames = sourceHostnames();
        var entries = repository.catalogEntries();
        var deliveries = repository.delivery();
        var views = new ArrayList<>(entries.stream().map(entry -> {
            var listed = canonical(read(entry.metadataJson(), Metadata.class), hostnames);
            var view = metadata(listed, Optional.ofNullable(deliveries.get(listed.id())));
            view.put("ruleCount", entry.ruleCount());
            if (entry.counts() != null) putRuleCounts(view, entry.counts());
            return view;
        }).toList());
        localSnapshots.forEach(snapshot -> {
            var view = metadata(canonical(snapshot.metadata(), hostnames), Optional.empty());
            view.put("ruleCount", snapshot.sections().stream().mapToInt(s -> s.rules().size()).sum());
            putRuleCounts(view, snapshot.ruleCounts());
            views.add(view);
        });
        return views;
    }
    /**
     * Distinct rules per management server and rulebase kind (PO 2026-12-09, section 9 item 4; see {@link PolicyDistinctRules}).
     * Read after {@link #catalogViews()}, which tells the counting which snapshot versions are current; never waits for a count.
     */
    public Map<String, Object> distinctRules() { return PolicyDistinctRules.view(repository.distinctRules()); }
    /**
     * The rule counts of one policy by rulebase (PO 2026-12-09, section 9 item 4): access/security rules, of which in inline
     * layers, NAT rules, other (default, implicit, not-evaluated) rules, and of access and NAT (apart) the part a Palo Alto
     * device group carries from Shared or an ancestor. {@code ruleCount} stays for code that needs one number; no screen shows it.
     */
    static void putRuleCounts(Map<String, Object> view, PolicySnapshot.RuleCounts counts) {
        view.put("accessRuleCount", counts.access());
        view.put("inlineLayerRuleCount", counts.inlineLayer());
        view.put("natRuleCount", counts.nat());
        view.put("otherRuleCount", counts.other());
        view.put("inheritedAccessRuleCount", counts.inheritedAccess());
        view.put("inheritedNatRuleCount", counts.inheritedNat());
    }
    public PolicyResponse tree(String source, String container, String device) {
        var selected = catalog().stream().filter(p -> device.isEmpty() || p.targets().stream().anyMatch(t -> t.deviceId().equals(device)))
            .filter(p -> source.isEmpty() || p.sourceId().equals(source)).toList();
        if (!container.isEmpty()) {
            var deliveries = repository.delivery();
            return new PolicyResponse(Map.of("policies", selected.stream().filter(p -> p.containerId().equals(container))
                    .map(p -> metadata(p, Optional.ofNullable(deliveries.get(p.id())))).toList()));
        }
        Map<String, Map<String, Object>> nodes = new LinkedHashMap<>();
        for (var p : selected) {
            String id = source.isEmpty() ? p.sourceId() : p.containerId();
            nodes.putIfAbsent(id, source.isEmpty()
                ? Map.of("sourceId", id, "sourceName", p.sourceName(), "vendor", p.vendor())
                : Map.of("containerId", id, "containerName", p.containerName()));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(source.isEmpty() ? "sources" : "containers", List.copyOf(nodes.values()));
        if (source.isEmpty()) {
            Map<String, Target> devices = new LinkedHashMap<>();
            selected.forEach(p -> p.targets().forEach(target -> devices.putIfAbsent(target.deviceId(), target)));
            body.put("devices", devices.values().stream().map(this::map).toList());
        }
        return new PolicyResponse(body);
    }

    /**
     * One policy for the viewer. The same instance is returned for as long as the stored row (or local artefact) and the
     * source naming are unchanged, so callers and {@link #analysis} can tell "same policy" by identity.
     */
    public Optional<PolicySnapshot> find(String id) {
        var stored = storedSnapshot(id);
        var found = stored.isPresent() || local == null ? stored : local.snapshots().stream().filter(s -> s.metadata().id().equals(id)).findFirst();
        var hostnames = found.isPresent() ? sourceHostnames() : null;
        return hostnames == null ? found : found.map(s -> withCanonicalSource(id, s, hostnames));
    }
    /** Existence only; never reads or parses the snapshot document (history needs no more than this). */
    public boolean exists(String id) {
        return repository.exists(id) || local != null && local.snapshots().stream().anyMatch(s -> s.metadata().id().equals(id));
    }

    /** A source-named view of the cached snapshot, itself kept so repeated requests receive the same instance. */
    private record Canonical(java.lang.ref.WeakReference<PolicySnapshot> base, PolicySnapshot view) {}
    private final Map<String, Canonical> canonicalViews = new LinkedHashMap<>(16, 0.75f, true);
    private PolicySnapshot withCanonicalSource(String id, PolicySnapshot s, Map<String, String> hostnames) {
        var metadata = canonical(s.metadata(), hostnames);
        if (metadata == s.metadata()) return s;
        synchronized (canonicalViews) {
            var memo = canonicalViews.get(id);
            if (memo != null && memo.base().get() == s && memo.view().metadata().equals(metadata)) return memo.view();
            var view = new PolicySnapshot(metadata, s.sections(), s.objects(), s.failures());
            canonicalViews.put(id, new Canonical(new java.lang.ref.WeakReference<>(s), view));
            // The views share their sections with the cached parse; entries whose parse was evicted are released here.
            canonicalViews.values().removeIf(c -> c.base().get() == null);
            while (canonicalViews.size() > 64) canonicalViews.remove(canonicalViews.keySet().iterator().next());
            return view;
        }
    }

    /** Parse cache for stored snapshots, keyed by policy id and valid for one row version (collected_at and size). */
    private volatile VersionedWeightedCache<PolicySnapshot> snapshotCache = new VersionedWeightedCache<>(DEFAULT_SNAPSHOT_CACHE_WEIGHT);
    static final long DEFAULT_SNAPSHOT_CACHE_WEIGHT = 200_000;
    private final Map<String, java.util.concurrent.CompletableFuture<PolicySnapshot>> snapshotLoads = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.concurrent.atomic.AtomicLong snapshotParses = new java.util.concurrent.atomic.AtomicLong();
    /**
     * Total weight (rules plus objects) of parsed snapshots kept for reuse; about 200 000 holds a few large policies.
     * A single policy heavier than this is parsed on every request and never kept.
     */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void configureSnapshotCache(@org.springframework.beans.factory.annotation.Value("${ui2.policy.snapshot-cache.max-weight:200000}") long maxWeight) {
        this.snapshotCache = new VersionedWeightedCache<>(Math.max(1, maxWeight));
    }
    /** Number of full snapshot parses so far (cache misses and domain reads), for tests and diagnostics. */
    long snapshotParseCount() { return snapshotParses.get(); }
    VersionedWeightedCache<PolicySnapshot> snapshotCache() { return snapshotCache; }

    private Optional<PolicySnapshot> storedSnapshot(String id) {
        var cache = snapshotCache;
        var version = repository.version(id);
        if (version.isEmpty()) { cache.invalidate(id); return Optional.empty(); }
        var hit = cache.get(id, version.get());
        if (hit != null) return Optional.of(zoned(judged(hit)));
        // Single flight: concurrent first requests for one policy share one read and one parse.
        var mine = new java.util.concurrent.CompletableFuture<PolicySnapshot>();
        var running = snapshotLoads.putIfAbsent(id, mine);
        if (running != null) {
            try { return Optional.ofNullable(running.join()).map(parsed -> zoned(judged(parsed))); }
            catch (java.util.concurrent.CompletionException failed) {
                if (failed.getCause() instanceof RuntimeException cause) throw cause;
                if (failed.getCause() instanceof Error cause) throw cause;
                throw failed;
            }
        }
        try {
            var row = repository.findVersioned(id);
            if (row.isEmpty()) { cache.invalidate(id); mine.complete(null); return Optional.empty(); }
            var parsed = parseSnapshot(row.get().snapshotJson());
            long weight = parsed.objects().size();
            for (var section : parsed.sections()) weight += section.rules().size();
            if (!PanSnapshotHydrator.degraded(parsed)) cache.put(id, row.get().version(), parsed, weight);
            mine.complete(parsed);
            // Judged after the parse is handed on: judging reads the other groups' snapshots through this same method.
            return Optional.of(zoned(judged(parsed)));
        } catch (RuntimeException | Error failed) {
            mine.completeExceptionally(failed);
            throw failed;
        } finally { snapshotLoads.remove(id, mine); }
    }
    /** A parsed snapshot judged over its device-group tree; kept while that tree's stored snapshots stay the same. */
    private record JudgedView(java.lang.ref.WeakReference<PolicySnapshot> base, String tree, PolicySnapshot changed) {}
    private final Map<String, JudgedView> judgedViews = java.util.Collections.synchronizedMap(new LinkedHashMap<String, JudgedView>(16, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, JudgedView> eldest) { return size() > 16; }
    });
    /** The stored device-group tree of one snapshot: the scope parents, the tree's snapshots by container and their versions. */
    private record Tree(List<com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode> scopes,
            Map<String, PolicySnapshotRepository.SourceSnapshot> stored, String version) {}
    private Tree tree(Metadata metadata) {
        return tree(metadata, panInventory::sourceScopes, repository::panSnapshots);
    }
    private Tree tree(Metadata metadata,
            java.util.function.Function<String, List<com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode>> scopesOf,
            java.util.function.Function<String, List<PolicySnapshotRepository.SourceSnapshot>> snapshotsOf) {
        var read = scopesOf.apply(metadata.sourceId());
        var scopes = read == null ? List.<com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode>of() : read;
        var members = PanDescendantHits.trees(scopes).getOrDefault(metadata.containerId(), Set.of());
        Map<String, PolicySnapshotRepository.SourceSnapshot> stored = new TreeMap<>();
        if (members.size() > 1) for (var one : snapshotsOf.apply(metadata.sourceId()))
            if (members.contains(one.containerId())) stored.put(one.containerId(), one);
        var version = new StringBuilder();
        for (var scope : scopes) if (members.contains(scope.scopeRef())) version.append(scope.scopeRef()).append('<').append(scope.parentRef()).append(';');
        stored.values().forEach(one -> version.append(one.policyId()).append('|').append(one.version()).append(';'));
        return new Tree(scopes, stored, version.toString());
    }
    /** The device-group trees of a source ({@link PanDescendantHits#trees}); empty without a stored inventory. */
    Map<String, Set<String>> panTrees(String sourceId) {
        var scopes = panInventory == null ? null : panInventory.sourceScopes(sourceId);
        return PanDescendantHits.trees(scopes == null ? List.of() : scopes);
    }
    /**
     * The one place a Palo Alto rule's counters are widened to every firewall that runs it ({@link PanDescendantHits}):
     * every stored snapshot the viewer, the analyses, the cleanup gate and the reports read passes here. The same instance
     * is returned while the snapshot and its tree stay the same.
     */
    private PolicySnapshot judged(PolicySnapshot base) {
        var metadata = base.metadata();
        if (panInventory == null || metadata == null || !"PAN".equals(metadata.vendor())) return base;
        var tree = tree(metadata);
        var kept = judgedViews.get(metadata.id());
        if (kept != null && kept.base().get() == base && kept.tree().equals(tree.version())) return kept.changed() == null ? base : kept.changed();
        var view = PanDescendantHits.judge(base, tree.scopes(),
            container -> Optional.ofNullable(tree.stored().get(container)).flatMap(one -> parsedSnapshot(one.policyId())),
            (deviceId, name) -> firewalls == null ? name : firewalls.targetName(deviceId, name));
        // An unchanged snapshot is not held here: the parse cache alone decides how long it lives.
        judgedViews.put(metadata.id(), new JudgedView(new java.lang.ref.WeakReference<>(base), tree.version(), view == base ? null : view));
        return view;
    }
    /** Another group's snapshot as parsed, from the same cache; its own counters only. */
    private Optional<PolicySnapshot> parsedSnapshot(String id) {
        var cache = snapshotCache;
        var version = repository.version(id);
        if (version.isEmpty()) return Optional.empty();
        var hit = cache.get(id, version.get());
        if (hit != null) return Optional.of(hit);
        return repository.findVersioned(id).map(row -> {
            var parsed = parseSnapshot(row.snapshotJson());
            long weight = parsed.objects().size();
            for (var section : parsed.sections()) weight += section.rules().size();
            if (!PanSnapshotHydrator.degraded(parsed)) cache.put(id, row.version(), parsed, weight);
            return parsed;
        });
    }
    /** The stored snapshot, parsed and kept nowhere: the download of all policies must not fill the shared cache. */
    Optional<PolicySnapshot> parsedForExport(String id) {
        return repository.findVersioned(id).map(row -> parseSnapshot(row.snapshotJson()));
    }

    /** The reads of one download of all policies ({@link ExportReads}). */
    ExportReads exportReads() { return new ExportReads(); }

    /**
     * One download of all policies: the same view {@link #find} and {@link #rulesCsv} give, without keeping any policy in a
     * shared cache, and with everything that is equal for several policies read once: the local firewall policies, each
     * Palo Alto source's device-group tree, each Check Point domain's object inventory and the expiring horizon. Not
     * thread safe; dropped with the download.
     */
    final class ExportReads {
        private Map<String, PolicySnapshot> localById;
        private java.time.Duration horizon;
        private final Map<String, List<com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode>> scopes = new HashMap<>();
        private final Map<String, List<PolicySnapshotRepository.SourceSnapshot>> panRows = new HashMap<>();
        /** Object rows only (no rules, no snapshots), the least recently used domain dropped; an unreadable inventory is null. */
        private final Map<String, ExportInventory> inventories = new LinkedHashMap<>(16, 0.75f, true) {
            @Override protected boolean removeEldestEntry(Map.Entry<String, ExportInventory> eldest) { return size() > 16; }
        };

        Optional<PolicySnapshot> find(String id) {
            var found = parsedForExport(id).map(parsed -> zonedOnce(judgedOnce(parsed)));
            if (found.isEmpty() && local != null) {
                if (localById == null) {
                    localById = new HashMap<>();
                    for (var one : local.snapshots()) localById.putIfAbsent(one.metadata().id(), one);
                }
                found = Optional.ofNullable(localById.get(id));
            }
            var hostnames = found.isPresent() ? sourceHostnames() : null;
            return hostnames == null ? found : found.map(s -> {
                var metadata = canonical(s.metadata(), hostnames);
                return metadata == s.metadata() ? s : new PolicySnapshot(metadata, s.sections(), s.objects(), s.failures());
            });
        }

        private PolicySnapshot judgedOnce(PolicySnapshot base) {
            var metadata = base.metadata();
            if (panInventory == null || metadata == null || !"PAN".equals(metadata.vendor())) return base;
            var tree = tree(metadata, source -> scopes.computeIfAbsent(source, panInventory::sourceScopes),
                source -> panRows.computeIfAbsent(source, repository::panSnapshots));
            // A group below is read for its counters only; its objects are not held while the others are read.
            return PanDescendantHits.judge(base, tree.scopes(),
                container -> Optional.ofNullable(tree.stored().get(container)).flatMap(one -> parsedForExport(one.policyId()))
                    .map(s -> new PolicySnapshot(s.metadata(), s.sections(), Map.of(), s.failures())),
                (deviceId, name) -> firewalls == null ? name : firewalls.targetName(deviceId, name));
        }

        private PolicySnapshot zonedOnce(PolicySnapshot base) {
            try {
                var zone = scheduleZone(base);
                return zone == null ? base : base.withScheduleZone(zone);
            } catch (RuntimeException unavailable) { return base; }
        }

        private Reading reading(PolicySnapshot snapshot) {
            if (horizon == null) horizon = horizon();
            // The joined objects only feed the schedule columns: a policy that can hold no schedule needs no inventory.
            var inventory = snapshot.objects().values().stream().anyMatch(PolicyQueryService::mayCarrySchedule) ? lookup(snapshot) : null;
            return new Reading(breadthObjects(snapshot, inventory, scheduleZone(snapshot)), horizon);
        }

        /** {@link #evidenceIndex} as a lookup: Check Point only; the domain's inventory rows, read once per domain. */
        private java.util.function.Function<String, Map<String, Object>> lookup(PolicySnapshot snapshot) {
            var metadata = snapshot.metadata();
            var seam = inventoryIndexSource;
            if (!"CP".equals(metadata.vendor())) return null;
            if (seam != null) {
                var index = seam.apply(snapshot);
                return index == null ? null : index::inventoryObject;
            }
            String key = ref(metadata.sourceId(), metadata.containerId());
            if (!inventories.containsKey(key)) {
                ExportInventory read = null;
                try { read = new ExportInventory(consume -> inventoryChunks(metadata.sourceId(), metadata.containerId(), consume)); }
                catch (RuntimeException unavailable) {
                    System.getLogger(PolicyQueryService.class.getName()).log(System.Logger.Level.WARNING,
                        "POLICY_OBJECT_INVENTORY_UNAVAILABLE " + unavailable.getClass().getSimpleName());
                }
                inventories.put(key, read);
            }
            var inventory = inventories.get(key);
            return inventory == null ? null : inventory.forPolicy(metadata.id());
        }

        RulesCsv rulesCsv(PolicySnapshot snapshot, boolean masked, int days,
                java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger, boolean contents) {
            return PolicyQueryService.this.rulesCsv(snapshot, "", masked, "", days, "", "", ledger, "", contents, reading(snapshot));
        }
    }

    /**
     * The rows of one domain's inventory that {@link PolicyDomainIndex#inventoryObject} answers from, without its rules,
     * where-used counts and duplicates: the same references resolve (the object's id, its uid and the policy's own
     * object reference for that uid).
     */
    static final class ExportInventory {
        private final Map<String, com.securityexpert.nexus.ui2.policy.CpObjectInventory.Item> byUid = new LinkedHashMap<>();
        private final Map<String, String> aliases = new HashMap<>();

        ExportInventory(java.util.function.Consumer<java.util.function.Consumer<com.securityexpert.nexus.ui2.policy.CpObjectInventory>> stream) {
            stream.accept(inventory -> {
                if (!inventory.type().equals("unused-objects") && !inventory.type().equals("gateways-and-servers"))
                    inventory.objects().forEach(o -> byUid.put(o.uid(), o));
            });
            byUid.values().forEach(o -> { aliases.put(o.id(), o.uid()); aliases.put(o.uid(), o.uid()); });
        }

        java.util.function.Function<String, Map<String, Object>> forPolicy(String policyId) {
            var own = new HashMap<String, String>();
            return reference -> {
                if (own.isEmpty()) byUid.keySet().forEach(uid -> own.put(ref(policyId, "object", uid), uid));
                String uid = own.containsKey(reference) ? own.get(reference) : aliases.get(reference);
                var object = uid == null ? null : byUid.get(uid);
                if (object == null) return null;
                Map<String, Object> row = new HashMap<>();
                row.put("type", object.type()); row.put("name", object.name()); row.put("values", object.values());
                row.put("members", object.members()); row.put("schedule", object.schedule());
                return row;
            };
        }
    }

    /** The parsed snapshot as stored: schedules carry no device zone yet (the cache keeps this form; {@link #zoned} reads it in the zone). */
    private PolicySnapshot parseSnapshot(String json) {
        snapshotParses.incrementAndGet();
        // The one load boundary of a stored snapshot: a Palo Alto device group gets its full object map back here.
        return hydrator.hydrate(read(json, PolicySnapshot.class)).withPageSplitsMerged().withHitLevels();
    }
    private PolicySnapshot readSnapshot(String json) { return zoned(parseSnapshot(json)); }
    /** A parsed snapshot and the same snapshot with its schedules read in the zone it was last read with (the same instance while the zone stays). */
    private record ZonedView(PolicySnapshot base, java.time.ZoneId zone, PolicySnapshot view) {}
    private final Map<String, ZonedView> zonedViews = java.util.Collections.synchronizedMap(new LinkedHashMap<String, ZonedView>(16, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, ZonedView> eldest) { return size() > 16; }
    });
    /**
     * The snapshot with its schedules read in the gateways' stored zone. The zone comes from memory only ({@link #scheduleZone});
     * a zone that is not (yet) known leaves the snapshot as it is. The same instance is returned for as long as the base snapshot
     * and the zone stay the same, so analyses keyed to a snapshot instance are reused. Never fails: whatever goes wrong here
     * leaves the schedules UNKNOWN (PO 2026-11-30 B10, 2026-12-01).
     */
    private PolicySnapshot zoned(PolicySnapshot base) {
        try {
            var zone = scheduleZone(base);
            if (zone == null) return base;
            var id = base.metadata().id();
            var kept = zonedViews.get(id);
            if (kept != null && kept.base() == base && kept.zone().equals(zone)) return kept.view();
            var view = base.withScheduleZone(zone);
            zonedViews.put(id, new ZonedView(base, zone, view));
            return view;
        } catch (RuntimeException unavailable) { return base; }
    }
    /**
     * The zone a Check Point policy's schedules are read in: the one timezone every installation target's stored configuration
     * states, else null (the schedules stay UNKNOWN, expiry needs the 26 h margin). Reads only the in-memory map that the
     * background refresher fills ({@link DeviceTimezones}); it never touches the database and never waits.
     */
    public java.time.ZoneId scheduleZone(PolicySnapshot snapshot) {
        var zones = deviceTimezones;
        if (zones == null || snapshot == null) return null;
        try { return zones.commonZone(snapshot, () -> snapshot.objects().values().stream().anyMatch(PolicyQueryService::mayCarrySchedule)); }
        catch (RuntimeException unavailable) { return null; }
    }
    /** One background pass that loads the gateway timezones requests asked for; false when none was due or one was already running. */
    public boolean refreshScheduleZones() { var zones = deviceTimezones; return zones != null && zones.refresh(); }
    /** A schedule, a time object, a time-group stub or an unresolved reference (its schedule is joined from the domain inventory later). */
    private static boolean mayCarrySchedule(PolicyObject o) {
        return o.schedule() != null || "time".equals(o.type()) || "time-group".equals(o.type()) || "unresolved".equals(o.type()) || "UNRESOLVED".equals(o.status());
    }
    private <T> T read(String json, Class<T> type) {
        try { return mapper.readValue(json, type); }
        catch (Exception e) { throw new IllegalStateException("Stored policy is invalid"); }
    }
    public Map<String, Object> metadata(Metadata metadata) {
        return metadata(metadata, repository.delivery(metadata.id()));
    }
    private Map<String, Object> metadata(Metadata metadata, Optional<PolicySnapshotRepository.Delivery> delivery) {
        var view = map(metadata);
        delivery.ifPresent(d -> view.putAll(deliveryFields(d, metadata.collectedAt(), scheduleClock.instant())));
        // Stored evaluation detail; the rule viewer states each layer's end on its sections instead.
        view.remove("layerEnds");
        // The recorded serial is the operators' secondary field beside the hostname.
        if (firewalls != null && "PAN".equals(metadata.vendor())) view.put("targets", firewalls.targets(metadata.vendor(), view.get("targets")));
        return view;
    }
    /**
     * {@code delivery} (DELIVERED, NOT_DELIVERED, NOT_KNOWN) and, only for NOT_DELIVERED, {@code notDeliveredSince} and the one
     * sentence every screen and file shows. Empty for a policy no manager delivers. Nothing is hidden or removed by it.
     */
    public Map<String, Object> deliveryFields(Metadata metadata) {
        return repository.delivery(metadata.id()).map(d -> deliveryFields(d, metadata.collectedAt(), scheduleClock.instant())).orElse(Map.of());
    }
    static Map<String, Object> deliveryFields(PolicySnapshotRepository.Delivery delivery, String collectedAt, java.time.Instant now) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("delivery", delivery.status());
        if (delivery.notDelivered()) {
            out.put("notDeliveredSince", delivery.since());
            out.put("deliveryNote", notDeliveredSentence(collectedAt, now));
        }
        return out;
    }
    private static String notDeliveredSentence(String collectedAt, java.time.Instant now) {
        String read = "UNKNOWN";
        try {
            var zone = java.time.ZoneId.of(com.securityexpert.nexus.ui2.platform.JobWindowPolicy.ZONE);
            var day = java.time.Instant.parse(collectedAt).atZone(zone);
            read = java.time.format.DateTimeFormatter.ofPattern(day.getYear() == now.atZone(zone).getYear() ? "d MMM" : "d MMM yyyy",
                    java.util.Locale.ENGLISH).format(day);
        } catch (java.time.DateTimeException unreadable) { /* the time stays UNKNOWN */ }
        return "The manager no longer delivers this policy (last read " + read + ")";
    }
    public boolean notDelivered(String policyId) {
        return repository.delivery(policyId).map(PolicySnapshotRepository.Delivery::notDelivered).orElse(false);
    }
    /** By policy id: when a completed collection last confirmed a stored policy unchanged without reading it again. */
    public Map<String, java.time.Instant> confirmedUnchanged() {
        return repository.confirmedUnchanged();
    }
    public Optional<java.time.Instant> confirmedUnchanged(String policyId) {
        return repository.confirmedUnchanged(policyId);
    }
    /** How many stored policies their manager no longer delivers. */
    public long notDeliveredCount() {
        return repository.delivery().values().stream().filter(PolicySnapshotRepository.Delivery::notDelivered).count();
    }
    @SuppressWarnings("unchecked")
    private Map<String, Object> map(Object value) { return mapper.convertValue(value, Map.class); }

    private record CachedHygiene(PolicySnapshot snapshot, int days, java.time.Duration horizon, java.time.Instant at, java.util.concurrent.CompletableFuture<PolicyHygiene.Result> result) {}
    private final Map<String, CachedHygiene> hygieneCache = new LinkedHashMap<>(8, 0.75f, true);
    /** At most two analyses run at once (each is single-threaded and CPU bound; the service pod has 4 CPUs). */
    private final java.util.concurrent.Semaphore hygieneSlots = new java.util.concurrent.Semaphore(2, true);
    @FunctionalInterface
    interface HygieneComputer {
        PolicyHygiene.Result compute(PolicySnapshot snapshot, int days, java.time.Instant now);
    }

    /** A test override; null (production) means {@link #compute(PolicySnapshot, int, java.time.Instant, java.time.Duration)}. */
    private volatile HygieneComputer hygieneComputer;

    void setHygieneComputer(HygieneComputer hygieneComputer) {
        this.hygieneComputer = Objects.requireNonNull(hygieneComputer);
    }

    /**
     * Single flight per snapshot: the first request for a snapshot (and threshold) computes, concurrent requests for the
     * same one wait for that result, and other snapshots compute independently. The cache lock only guards the 4-entry
     * map, never the computation. A finished result is reused for 30 seconds; a failed one is dropped and rethrown.
     * The snapshot's identity is its version: {@link #find} returns the same instance until the stored row (or the source
     * naming) changes, so a replaced row arrives as a different instance and recomputes, and no whole-snapshot
     * comparison is needed on the hot path.
     */
    PolicyHygiene.Result analysis(PolicySnapshot snapshot, int days) { return analysis(snapshot, days, requestInstant()); }
    /** The one instant of a request, from the injected clock (truncated to the second like the object list's schedule state). */
    java.time.Instant requestInstant() { return PolicyScheduleState.truncate(scheduleClock.instant()); }
    /**
     * {@code now} is the request's instant: it decides whether a cached analysis is still fresh (within 30 seconds of the instant
     * it was computed at, either side) and is the instant a fresh computation evaluates schedules at. A request that needs a
     * schedule state at its own instant reads the schedules itself and never the cached {@code timeStatus}.
     */
    PolicyHygiene.Result analysis(PolicySnapshot snapshot, int days, java.time.Instant now) {
        String id = snapshot.metadata().id();
        // One horizon per request; a changed setting is a different analysis, never a reused one.
        var horizon = horizon();
        CachedHygiene entry; boolean compute = false;
        synchronized (hygieneCache) {
            entry = hygieneCache.get(id);
            if (entry == null || entry.days() != days || !entry.horizon().equals(horizon) || entry.result().isDone() && java.time.Duration.between(entry.at(), now).abs().compareTo(java.time.Duration.ofSeconds(30)) >= 0
                    || entry.snapshot() != snapshot) {
                entry = new CachedHygiene(snapshot, days, horizon, now, new java.util.concurrent.CompletableFuture<>()); compute = true;
                hygieneCache.put(id, entry);
                if (hygieneCache.size() > 4) hygieneCache.remove(hygieneCache.keySet().iterator().next());
            }
        }
        if (compute) {
            hygieneSlots.acquireUninterruptibly();
            try {
                var override = hygieneComputer;
                entry.result().complete(override != null ? override.compute(snapshot, days, now) : compute(snapshot, days, now, horizon));
            } catch (RuntimeException | Error failed) {
                entry.result().completeExceptionally(failed);
                synchronized (hygieneCache) { hygieneCache.remove(id, entry); }
            } finally { hygieneSlots.release(); }
        }
        try { return entry.result().join(); }
        catch (java.util.concurrent.CompletionException failed) {
            if (failed.getCause() instanceof RuntimeException cause) throw cause;
            if (failed.getCause() instanceof Error cause) throw cause;
            throw failed;
        }
    }
    /**
     * The instant (ISO, UTC) the cached analysis of this snapshot evaluated its schedules at, which is the instant every I9
     * sub-kind of the page rests on; null when no analysis of this very snapshot is cached (never the clock of the reply).
     */
    String analysisInstant(PolicySnapshot snapshot) {
        synchronized (hygieneCache) {
            var entry = hygieneCache.get(snapshot.metadata().id());
            return entry != null && entry.snapshot() == snapshot ? entry.at().toString() : null;
        }
    }
    PolicyHygiene.Result compute(PolicySnapshot snapshot, int days, java.time.Instant now) {
        return compute(snapshot, days, now, PolicySchedule.DEFAULT_EXPIRING_HORIZON);
    }
    PolicyHygiene.Result compute(PolicySnapshot snapshot, int days, java.time.Instant now, java.time.Duration horizon) {
        return PolicyHygiene.analyze(snapshot, days, now, PolicyHygiene.TOTAL_WORK, breadthObjects(snapshot, evidenceIndex(snapshot), scheduleZone(snapshot)), zoneUniverse(snapshot, now), horizon,
            memberBounds(snapshot));
    }
    /**
     * The per-class rule counts of one snapshot for the fleet summary: the same analysis the hygiene page runs, but computed
     * outside the four-entry interactive cache (a background pass must not evict what an operator is looking at) and counted
     * the way {@link #hygiene} counts ("rules carrying at least one finding of the class"). Takes one analysis slot, so it
     * never runs beside more than one interactive analysis.
     */
    Map<String, Integer> hygieneCounts(PolicySnapshot snapshot, int days) { return hygieneReport(snapshot, days).classes(); }
    /** The reason key of an UNKNOWN shadowing verdict (or of a blocker) that carries no reason literal. */
    static final String NO_REASON = "unknown reason";
    /**
     * What one snapshot's analysis says besides the per-class counts: how many rules are UNKNOWN for each shadowing reason,
     * and how many rules sit behind a named blocker per the blocker's own reason. Keys are the engine's fixed reason
     * literals ({@link PolicyHygiene#REASONS}) or {@link #NO_REASON}, never rule, object or address names.
     */
    record HygieneReport(Map<String, Integer> classes, Map<String, Integer> unknownReasons, Map<String, Integer> blockerReasons,
            int hitUnused, int hitOnlyUnknown, int expiredEnded, int expiringSoon, java.time.Instant asOf, int expiringHorizonDays) {
        HygieneReport(Map<String, Integer> classes, Map<String, Integer> unknownReasons, Map<String, Integer> blockerReasons,
                int hitUnused, int hitOnlyUnknown, int expiredEnded, int expiringSoon, java.time.Instant asOf) {
            this(classes, unknownReasons, blockerReasons, hitUnused, hitOnlyUnknown, expiredEnded, expiringSoon, asOf, (int) PolicySchedule.DEFAULT_EXPIRING_HORIZON.toDays());
        }
        HygieneReport(Map<String, Integer> classes, Map<String, Integer> unknownReasons, Map<String, Integer> blockerReasons,
                int hitUnused, int hitOnlyUnknown) {
            this(classes, unknownReasons, blockerReasons, hitUnused, hitOnlyUnknown, 0, 0, null);
        }
        HygieneReport(Map<String, Integer> classes, Map<String, Integer> unknownReasons, Map<String, Integer> blockerReasons) {
            this(classes, unknownReasons, blockerReasons, 0, 0);
        }
    }
    /** {@link #hygieneCounts} plus the UNKNOWN reasons, from the same single analysis (one slot, no second pass over the snapshot). */
    HygieneReport hygieneReport(PolicySnapshot snapshot, int days) {
        hygieneSlots.acquireUninterruptibly();
        PolicyHygiene.Result result;
        // One instant for the whole analysis: the schedules are evaluated at it and the report names it as "as of".
        var asOf = scheduleClock.instant();
        var horizon = horizon();
        try { result = compute(snapshot, days, asOf, horizon); }
        finally { hygieneSlots.release(); }
        Map<String, Integer> counts = new TreeMap<>(); PolicyHygiene.CLASSES.forEach(c -> counts.put(c, 0));
        Map<String, Integer> unknown = new TreeMap<>(), blockers = new TreeMap<>();
        int hitUnused = 0, hitOnlyUnknown = 0, ended = 0, endingSoon = 0;
        for (var a : result.rules().values()) {
            // The "expired" class mixes two facts; count them apart. A rule whose schedule is UNKNOWN is in neither.
            if ("expired".equals(a.timeStatus())) ended++;
            else if (a.expiring()) endingSoon++;
            // Member-specific (hit counter) evidence, kept apart so an HA pair never presents one member's counters as the pair's.
            if (a.findings().stream().anyMatch(f -> "unused".equals(f.findingClass()) && PolicyHygiene.HIT_EVIDENCE.contains(f.evidence()))) hitUnused++;
            // A rule with any hit-counter UNKNOWN finding is member-specific for that evidence, even if it also has a content UNKNOWN.
            if (a.findings().stream().anyMatch(f -> "unknown".equals(f.findingClass()) && PolicyHygiene.HIT_EVIDENCE.contains(f.evidence()))) hitOnlyUnknown++;
            a.findings().stream().map(PolicyHygiene.Finding::findingClass).distinct().forEach(c -> counts.merge(c, 1, Integer::sum));
            if (!"UNKNOWN".equals(a.shadowStatus())) continue;
            unknown.merge(reasonKey(a.shadowReason()), 1, Integer::sum);
            if (PolicyHygiene.EARLIER_UNSUPPORTED.equals(a.shadowReason()) && a.blockingRuleId() != null) {
                var blocker = result.rules().get(a.blockingRuleId());
                blockers.merge(reasonKey(blocker == null ? null : blocker.shadowReason()), 1, Integer::sum);
            }
        }
        return new HygieneReport(counts, unknown, blockers, hitUnused, hitOnlyUnknown, ended, endingSoon, asOf, (int) horizon.toDays());
    }
    private static String reasonKey(String reason) { return reason == null || reason.isBlank() ? NO_REASON : reason; }
    /** The objects a rule's schedules are read from: the joined map of the analysis (Check Point time stubs filled from the inventory). */
    private static Map<String, PolicyObject> joinedObjects(PolicySnapshot snapshot, PolicyHygiene.Result analysis) {
        return analysis.objects() == null ? snapshot.objects() : analysis.objects();
    }
    /** A rule's stored schedules read on the joined objects at {@code now}, with the analysis's expiring horizon: the one reading {@link #ruleView} and the hygiene rows share. */
    private PolicyRuleMetrics.Time ruleSchedules(Rule rule, PolicySnapshot snapshot, PolicyHygiene.Result analysis, java.time.Instant now) {
        return PolicyRuleMetrics.time(rule, joinedObjects(snapshot, analysis), now, snapshot.metadata().vendor(), analysis.expiringHorizon());
    }
    private static List<Map<String, Object>> scheduleStates(PolicyRuleMetrics.Time time, java.time.Instant now, PolicyHygiene.Result analysis) {
        return time.schedules().stream().map(schedule -> PolicyScheduleState.of(schedule, now, analysis.expiringHorizon())).toList();
    }
    /**
     * The rule as the table and the detail show it, its time restriction judged at {@code now} (the request's one instant) on the
     * joined objects: status, expiring flag and one {@code scheduleStates} entry per schedule alternative, in the order of
     * {@code schedules}. The cached assessment's {@code timeStatus} (computed up to 30 seconds earlier) is not read here.
     */
    private Map<String, Object> ruleView(Rule r, PolicySnapshot snapshot, PolicyHygiene.Result analysis, java.time.Instant now) {
        var rule = map(r); rule.put("identityFallback", r.uuid() == null || r.uuid().isEmpty());
        var assessment = analysis.rules().get(r.id());
        rule.put("hygiene", map(assessment));
        var time = PolicyRuleMetrics.time(r, joinedObjects(snapshot, analysis), now, snapshot.metadata().vendor(), analysis.expiringHorizon());
        rule.put("timeStatus", time.status()); rule.put("expiring", time.expiring());
        rule.put("expiringHorizonDays", analysis.expiringHorizonDays());
        if ("unknown".equals(time.status()) && time.zoneUnknown()) rule.put("timeStatusReason", TIME_STATUS_REASON_ZONE);
        rule.put("schedules", time.schedules().stream().map(this::map).toList());
        rule.put("scheduleStates", time.schedules().stream().map(schedule -> PolicyScheduleState.of(schedule, now, analysis.expiringHorizon())).toList());
        rule.put("permissiveness", assessment.permissiveness());
        // PAN target selectors are firewall serials; each carries the enrolled firewall's hostname when one matches exactly.
        var selectors = firewalls == null ? List.<Map<String, Object>>of() : firewalls.ruleSelectors(r.extras());
        if (!selectors.isEmpty()) rule.put("targetDevices", selectors);
        return rule;
    }
    /** The objects the rules' cells and reference extras name, as the rule viewer shows them: id, name, type and status, never members or values. */
    private List<Map<String, Object>> referencedObjects(PolicySnapshot snapshot, List<Rule> rules) {
        var refs = new LinkedHashSet<String>();
        for (var rule : rules) {
            for (var cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application())) refs.addAll(cell.refs());
            for (String key : REF_EXTRAS) refs.addAll(rule.extras().getOrDefault(key, List.of()));
        }
        return refs.stream().filter(snapshot.objects()::containsKey).map(ref -> {
            var o = snapshot.objects().get(ref);
            return map(new PolicyObject(o.id(), o.name(), o.type(), List.of(), List.of(), o.status(), o.schedule()));
        }).toList();
    }
    /** The metadata of one stored snapshot with the policy's {@link PolicyZeroHits#FIELD}, absent when no rule carries a first hit. */
    private Map<String, Object> snapshotMetadata(PolicySnapshot snapshot) {
        var out = new LinkedHashMap<>(metadata(snapshot.metadata()));
        withOldestFirstHit(out, snapshot);
        return out;
    }

    private static void withOldestFirstHit(Map<String, Object> target, PolicySnapshot snapshot) {
        String oldest = PolicyZeroHits.oldestFirstHit(snapshot);
        if (oldest != null) target.put(PolicyZeroHits.FIELD, oldest);
    }

    public Optional<PolicyResponse> rule(PolicySnapshot snapshot, String id, int days) {
        var now = requestInstant();
        for (var section : snapshot.sections()) for (var rule : section.rules()) if (rule.id().equals(id)) {
            var objects = referencedObjects(snapshot, List.of(rule));
            var sectionView = map(new Section(section.id(), section.name(), section.source(), section.parentRuleId(), List.of()));
            sectionView.put("total", section.rules().size());
            var analysis = analysis(snapshot, days, now);
            return Optional.of(new PolicyResponse(Map.of("metadata", snapshotMetadata(snapshot), "rule", ruleView(rule, snapshot, analysis, now),
                "section", sectionView, "objects", objects, "expiringHorizonDays", analysis.expiringHorizonDays())));
        }
        return Optional.empty();
    }
    /** The {@code unknown} evidence {@link PolicyHygiene} gives a rule whose hit counters were not stored at all (a collection gap, not an analysis limit). */
    static final Set<String> HITS_MISSING_EVIDENCE = Set.of("Hit counts were not collected or are invalid.", "Hit counts are missing for a target.", PolicyHygiene.NOT_ON_FIREWALL_YET);
    private static boolean unknownFinding(PolicyHygiene.Finding f) { return f.findingClass().equals("unknown"); }
    /**
     * The hygiene page plus the policy-wide coverage the page cannot show: how many rules the shadow analysis decided
     * and how many carry hit counters (two separate questions -- missing counters never make a proven shadow result
     * "not proven"), and the not-provable reasons counted over every rule, not the 200 on the page. The default view
     * (no class filter) lists only rules with a finding; a rule whose only result is "unknown" is a coverage gap, not
     * a finding, and is listed under the {@code unknown} class. Everything added here is numbers or fixed evidence
     * strings, so the AIView projection passes it unchanged.
     */
    public PolicyResponse hygiene(PolicySnapshot snapshot, int page, String cls, String severity, int days) {
        return hygiene(snapshot, page, cls, severity, days, requestInstant());
    }
    /**
     * {@link #hygiene(PolicySnapshot, int, String, String, int)} at the request's one instant {@code now}. A row of class
     * {@code expired} (ended or expiring), or whose cached assessment says its time status is {@code unknown}, also carries the
     * rule's {@code schedules} and one {@code scheduleStates} entry per schedule, evaluated at {@code now} on the joined objects
     * exactly like {@link #ruleView}; the answer names that instant as {@code schedulesAsOf}. The cached assessment's
     * {@code timeStatus} only selects the rows, it is never the state shown. Rows of other classes carry neither key.
     */
    PolicyResponse hygiene(PolicySnapshot snapshot, int page, String cls, String severity, int days, java.time.Instant now) {
        var analysis = analysis(snapshot, days, now);
        Map<String, Integer> counts = new TreeMap<>(); PolicyHygiene.CLASSES.forEach(c -> counts.put(c, 0));
        Map<String, Integer> reasons = new LinkedHashMap<>();
        int rules = 0, shadowProven = 0, hitsCollected = 0;
        List<Map<String, Object>> rows = new ArrayList<>();
        Map<String, int[]> blocked = new HashMap<>(); Map<String, Integer> blockerNumbers = new HashMap<>();
        for (var section : snapshot.sections()) for (var rule : section.rules()) {
            var assessment = analysis.rules().get(rule.id());
            rules++;
            if (assessment.blockingRuleId() != null) {
                blocked.computeIfAbsent(assessment.blockingRuleId(), k -> new int[1])[0]++;
                blockerNumbers.putIfAbsent(assessment.blockingRuleId(), assessment.blockingRuleNumber());
            }
            if (!"UNKNOWN".equals(assessment.shadowStatus())) shadowProven++;
            if (assessment.findings().stream().noneMatch(f -> unknownFinding(f) && HITS_MISSING_EVIDENCE.contains(f.evidence()))) hitsCollected++;
            assessment.findings().stream().filter(PolicyQueryService::unknownFinding).map(PolicyHygiene.Finding::evidence).distinct()
                .forEach(e -> reasons.merge(e, 1, Integer::sum));
            assessment.findings().stream().map(PolicyHygiene.Finding::findingClass).distinct().forEach(c -> counts.merge(c, 1, Integer::sum));
            var findings = assessment.findings().stream().filter(f -> cls.isEmpty() || f.findingClass().equals(cls))
                .filter(f -> severity.isEmpty() || f.severity().equals(severity)).toList();
            if (findings.isEmpty()) continue;
            if (cls.isEmpty() && findings.stream().allMatch(PolicyQueryService::unknownFinding)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", rule.id()); row.put("number", rule.number()); row.put("name", rule.name()); row.put("sectionId", section.id());
            row.put("findings", findings.stream().map(this::map).toList()); row.put("hygiene", map(assessment));
            if (findings.stream().anyMatch(f -> f.findingClass().equals("expired")) || "unknown".equals(assessment.timeStatus())) {
                var time = ruleSchedules(rule, snapshot, analysis, now);
                row.put("schedules", time.schedules().stream().map(this::map).toList());
                row.put("scheduleStates", scheduleStates(time, now, analysis));
            }
            rows.add(row);
        }
        Map<String, Object> coverage = new LinkedHashMap<>();
        coverage.put("rules", rules); coverage.put("shadowProven", shadowProven); coverage.put("shadowUnknown", rules - shadowProven);
        coverage.put("hitsCollected", hitsCollected); coverage.put("hitsMissing", rules - hitsCollected);
        List<Map<String, Object>> unknownReasons = reasons.entrySet().stream()
            .sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
            .map(e -> Map.<String, Object>of("evidence", e.getKey(), "rules", e.getValue())).toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rows", rows.stream().skip((long) page * 200).limit(200).toList()); body.put("total", rows.size());
        body.put("page", page); body.put("pageSize", 200); body.put("counts", counts); body.put("budgetReached", analysis.budgetReached()); body.put("days", days);
        body.put("expiringHorizonDays", analysis.expiringHorizonDays());
        body.put("schedulesAsOf", now.toString());
        body.put("coverage", coverage); body.put("unknownReasons", unknownReasons);
        body.put("blockers", blockersWithSplit(snapshot, blocked, blockerNumbers, analysis.memberBounds()));
        return new PolicyResponse(body);
    }
    /**
     * Policy Insights phase P1 (POLICY_INSIGHTS_DESIGN_2026_11_24.md): the package overview (section 3.2 counts, grade and
     * type totals) and one page of the insight list, for Check Point and (phase P2) Palo Alto packages
     * ({@link PolicyInsights#VENDORS}). Another vendor answers {@code supported=false}, never an empty list that reads as
     * "nothing found". {@code notEvaluable} names the insight types (or the rules of a type) the package cannot answer and
     * why; it is empty for Check Point. Built from the same cached hygiene analysis and the domain index the Hygiene and
     * Objects tabs read; nothing is stored and no device is contacted.
     */
    public PolicyResponse insights(PolicySnapshot snapshot, int page, String type, String grade, int days) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("vendor", snapshot.metadata().vendor());
        if (!PolicyInsights.VENDORS.contains(snapshot.metadata().vendor())) { body.put("supported", false); return new PolicyResponse(body); }
        var report = insightReport(snapshot, days);
        var rows = report.insights().stream().filter(i -> type.isEmpty() || i.type().equals(type)).filter(i -> grade.isEmpty() || i.grade().equals(grade)).toList();
        body.put("supported", true); body.put("days", days); body.put("page", page); body.put("pageSize", 200); body.put("total", rows.size());
        body.put("collectedAt", report.collectedAt()); body.put("complete", report.complete());
        withOldestFirstHit(body, snapshot);
        body.put("schedulesAsOf", analysisInstant(snapshot));
        body.put("counts", map(report.counts())); body.put("byType", report.byType()); body.put("byGrade", report.byGrade());
        body.put("byScheduleSubKind", report.byScheduleSubKind());
        body.put("timedInventory", report.timedInventory().stream().map(this::insightRow).toList());
        body.put("unusedObservation", report.unusedObservation() == null ? null : map(report.unusedObservation()));
        body.put("minimumUnusedDays", PolicyInsights.UNUSED_MINIMUM_DAYS);
        body.put("unionCover", map(report.unionCover())); body.put("partialShadow", map(report.partialShadow()));
        body.put("merge", map(report.merge())); body.put("safeReorder", map(report.safeReorder()));
        body.put("notEvaluable", report.notEvaluable().stream().map(this::notEvaluableRow).toList());
        if (report.panObjects() != null) body.put("panObjects", panObjectsView(report.panObjects()));
        if (PolicyCpUnusedCaveat.applies(snapshot.metadata().vendor()) && (type.isEmpty() || "I10".equals(type))) {
            body.put(PolicyCpUnusedCaveat.FIELD, PolicyCpUnusedCaveat.SENTENCES);
        }
        PolicyRecertificationBridge bridge = this.recertification;
        Map<String, PolicyRecertificationBridge.RuleBadge> recertBadges = bridge == PolicyRecertificationBridge.UNWIRED
                ? Map.of()
                : bridge.badgesForSnapshot(snapshot);
        Map<String, String> ruleKeysById = recertBadges.isEmpty() ? Map.of() : ruleKeysById(snapshot);
        body.put("recertification", bridge.seamView());
        var ranking = broadRanking(snapshot, report);
        var actions = ruleActions(snapshot);
        body.put("insights", rows.stream().skip((long) page * 200).limit(200)
                .map(i -> withAction(withBroadRisk(insightRow(i, bridge, recertBadges, ruleKeysById), ranking), i, actions)).toList());
        return new PolicyResponse(body);
    }
    /** The cap of the insight rows one POL-01 report lists; the rest is counted ({@code total}), never listed. */
    public static final int REPORT_MAX_INSIGHTS = 5000;

    /**
     * POL-01 (Part R lane R-6): the stored facts of one policy for the report, unmasked, in the shape of {@link #insights}:
     * {@code package} (name, source), {@code collectedAt}, {@code complete}, the package {@code counts}, the {@code notEvaluable}
     * reasons, {@code total} (insights of {@code types}; every type when empty) and at most {@code cap} of them in the list's
     * own order as {@code insights}. Another vendor answers {@code supported=false}, never an empty list. Built from the same
     * cached analysis the Insights screen reads; nothing is stored and no device is contacted.
     */
    public Map<String, Object> reportFacts(PolicySnapshot snapshot, int days, Set<String> types, int cap) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("vendor", snapshot.metadata().vendor());
        Map<String, Object> pkg = new LinkedHashMap<>();
        pkg.put("name", snapshot.metadata().name()); pkg.put("sourceId", snapshot.metadata().sourceId());
        pkg.put("sourceName", snapshot.metadata().sourceName());
        body.put("package", pkg);
        if (!PolicyInsights.VENDORS.contains(snapshot.metadata().vendor())) { body.put("supported", false); return body; }
        var report = insightReport(snapshot, days);
        var rows = report.insights().stream().filter(i -> types.isEmpty() || types.contains(i.type())).toList();
        body.put("supported", true); body.put("days", days); body.put("total", rows.size());
        body.put("collectedAt", report.collectedAt()); body.put("complete", report.complete());
        withOldestFirstHit(body, snapshot);
        body.put("counts", map(report.counts()));
        body.put("notEvaluable", report.notEvaluable().stream().map(this::notEvaluableRow).toList());
        // Flow 9a: the broad rules of a queue report list in risk order (rank 1 first), the other findings after them in list order.
        var ranking = broadRanking(snapshot, report);
        var ordered = rows;
        if (ranking.rankedRules() > 0) {
            var ranked = rows.stream().filter(i -> ranking.byInsight().containsKey(i.id()))
                .sorted(Comparator.comparingInt(i -> ranking.byInsight().get(i.id()).rank())).toList();
            var rest = rows.stream().filter(i -> !ranking.byInsight().containsKey(i.id())).toList();
            ordered = new ArrayList<>(ranked); ordered.addAll(rest);
        }
        // Cleanup step 1: the read-only timed-rule inventory (bounded, open-ended) rides in the same list when I9 is asked for; it is
        // not a finding and the report words it so.
        List<PolicyInsights.Insight> inventory = types.isEmpty() || types.contains("I9") ? report.timedInventory() : List.of();
        body.put("total", rows.size() + inventory.size());
        body.put("timedInventoryTotal", inventory.size());
        body.put("unusedObservation", report.unusedObservation() == null ? null : map(report.unusedObservation()));
        body.put("minimumUnusedDays", PolicyInsights.UNUSED_MINIMUM_DAYS);
        List<PolicyInsights.Insight> listed = new ArrayList<>(ordered);
        listed.addAll(inventory);
        var actions = ruleActions(snapshot);
        body.put("insights", listed.stream().limit(Math.max(0, cap)).map(i -> withAction(withBroadRisk(insightRow(i), ranking), i, actions)).toList());
        return body;
    }
    /** The screen route's projection of a report facts or proposal body for a masked view (the aiview projection). */
    @SuppressWarnings("unchecked")
    public Map<String, Object> maskedForReport(Map<String, Object> body) {
        return (Map<String, Object>) PolicyPrivacy.mask(body, "", names, ips);
    }
    /**
     * One insight with the rules and objects behind it, for the detail view; empty when the id is not one of this package's
     * insights. {@code objects} are the insight's own objects (I11, I12); {@code ruleObjects} are the objects the involved
     * rules' cells name, so the view can compare the rules cell by cell.
     */
    public Optional<PolicyResponse> insightDetail(PolicySnapshot snapshot, String insightId, int days) {
        if (!PolicyInsights.VENDORS.contains(snapshot.metadata().vendor())) return Optional.empty();
        var report = insightReport(snapshot, days);
        var found = report.insights().stream().filter(i -> i.id().equals(insightId)).findFirst();
        if (found.isEmpty()) return Optional.empty();
        var insight = found.get();
        var now = requestInstant();
        var analysis = analysis(snapshot, days, now);
        Map<String, Rule> byId = new HashMap<>();
        for (var section : snapshot.sections()) for (var rule : section.rules()) byId.put(rule.id(), rule);
        var involved = insight.rules().stream().map(r -> byId.get(r.ruleId())).filter(Objects::nonNull).toList();
        var rules = involved.stream().map(r -> ruleView(r, snapshot, analysis, now)).toList();
        var index = evidenceIndex(snapshot);
        var wanted = new HashSet<>(insight.objectIds());
        var objects = index == null ? List.<Map<String, Object>>of() : index.objects.stream().filter(o -> wanted.contains(String.valueOf(o.get("uid")))).toList();
        if (report.panObjects() != null) objects = insight.objectIds().stream().map(id -> report.panObjects().items().get(id)).filter(Objects::nonNull).map(item -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", item.id()); row.put("uid", item.id()); row.put("name", item.name()); row.put("type", item.type());
            // Member names are raw vendor object names, never opaque ids: only their count travels (AIView).
            row.put("values", item.values()); row.put("memberCount", item.members().size()); row.put("status", item.status());
            return (Map<String, Object>) row;
        }).toList();
        Map<String, Object> body = new LinkedHashMap<>();
        PolicyRecertificationBridge bridge = this.recertification;
        Map<String, PolicyRecertificationBridge.RuleBadge> recertBadges = bridge == PolicyRecertificationBridge.UNWIRED
                ? Map.of()
                : bridge.badgesForSnapshot(snapshot);
        Map<String, String> ruleKeysById = recertBadges.isEmpty() ? Map.of() : ruleKeysById(snapshot);
        body.put("insight", withAction(withBroadRisk(insightRow(insight, bridge, recertBadges, ruleKeysById), broadRanking(snapshot, report)), insight, ruleActions(snapshot))); body.put("rules", rules); body.put("objects", objects);
        // The comparison view names the objects in each rule's cells; the same projection the rule detail carries.
        body.put("ruleObjects", referencedObjects(snapshot, involved));
        body.put("days", days); body.put("collectedAt", report.collectedAt()); body.put("complete", report.complete());
        withOldestFirstHit(body, snapshot);
        body.put("schedulesAsOf", analysisInstant(snapshot));
        if (PolicyCpUnusedCaveat.applies(snapshot.metadata().vendor()) && "I10".equals(insight.type())) {
            body.put(PolicyCpUnusedCaveat.FIELD, PolicyCpUnusedCaveat.SENTENCES);
        }
        body.put("recertification", bridge.seamView());
        // The newest recorded change of each rule the insight names: stored history, one read (S9). Not a cause of the finding.
        body.put("changeTrace", changeTrace == null ? PolicyInsightChangeTrace.unknown()
            : PolicyInsightChangeTrace.build(changeTrace, snapshot, insight.rules()));
        // The counter samples of the same rules: stored samples only, sampling off by default (S7). The evaluation time is the request's.
        var samples = counterSamples;
        body.put("counterSamples", samples == null ? PolicyInsightCounterSamples.notSampling(PolicyInsightCounterSamples.DEFAULT_RETENTION_DAYS)
            : samples.build(snapshot, insight.rules(), now));
        return Optional.of(new PolicyResponse(body));
    }
    /**
     * The "Risky rules" lists of one stored package (PO 2026-12-23; {@link PolicyRiskyRules}): the six counts and one page of
     * the asked list. {@code masked} only decides which names {@code query} is matched against, so a masked caller cannot
     * probe real names; the response itself is projected like every other one.
     */
    public PolicyResponse riskyRules(PolicySnapshot snapshot, String list, String state, int page, String query, boolean masked) {
        Map<String, Object> body = new LinkedHashMap<>();
        String vendor = snapshot.metadata().vendor();
        body.put("vendor", vendor);
        if (!PolicyRiskyRules.VENDORS.contains(vendor)) { body.put("supported", false); return new PolicyResponse(body); }
        var risky = risky(snapshot);
        var rows = riskyRows(risky, list, state, query, masked);
        var shownRows = rows.stream().skip((long) page * PolicyRiskyRules.PAGE_SIZE).limit(PolicyRiskyRules.PAGE_SIZE).toList();
        body.put("supported", true);
        body.put("collectedAt", snapshot.metadata().collectedAt());
        body.put("complete", snapshot.ruleComplete());
        body.put("assessed", risky.result().assessed());
        body.put("notAssessed", risky.result().notAssessed());
        body.put("lists", risky.result().counts());
        body.put("riskList", list);
        body.put("riskState", state);
        body.put("page", page);
        body.put("pageSize", PolicyRiskyRules.PAGE_SIZE);
        body.put("total", rows.size());
        body.put("rows", shownRows.stream().map(PolicyRiskyRules::row).toList());
        body.put("objects", referencedObjects(risky.snapshot(), shownRows.stream().map(PolicyRiskyRules.Entry::rule).toList()));
        return new PolicyResponse(body);
    }
    /** The whole asked list (every page, the same text filter) as CSV; a masked caller gets the AIView projection of the rows. */
    public byte[] riskyRulesCsv(PolicySnapshot snapshot, String list, String state, String query, boolean masked) {
        if (!PolicyRiskyRules.VENDORS.contains(snapshot.metadata().vendor())) return PolicyRiskyRules.csv(List.of(), List.of());
        var risky = risky(snapshot);
        var rows = riskyRows(risky, list, state, query, masked);
        Map<String, Object> wrapper = new LinkedHashMap<>();
        wrapper.put("rows", rows.stream().map(PolicyRiskyRules::row).toList());
        wrapper.put("objects", referencedObjects(risky.snapshot(), rows.stream().map(PolicyRiskyRules.Entry::rule).toList()));
        Map<?, ?> safe = masked ? (Map<?, ?>) PolicyPrivacy.mask(wrapper, "", names, ips) : wrapper;
        return PolicyRiskyRules.csv((List<?>) safe.get("rows"), (List<?>) safe.get("objects"), PolicyZeroHits.oldestFirstHit(snapshot));
    }
    /** The snapshot with the objects the permissiveness verdict read, and what the risky lists say about it. */
    private record Risky(PolicySnapshot snapshot, PolicyRiskyRules.Result result) {}
    /**
     * One pass over the rules: the lists need each rule's permissiveness verdict and, to order them, the Broad ranking's points.
     * Neither needs the shadowing analysis or the insight report around it (on a policy of thousands of rules those take seconds).
     */
    private Risky risky(PolicySnapshot snapshot) {
        String vendor = snapshot.metadata().vendor();
        var joined = joinedForRisk(snapshot);
        // The ranking points order rules with the same number of marks; only a ranked (I6) rule of CP or PAN has them.
        var zone = PolicyInsights.VENDORS.contains(vendor) ? latestZoneEvidence(snapshot) : null;
        return new Risky(joined, PolicyRiskyRules.evaluate(joined,
            rule -> riskVerdict(joined, rule),
            (rule, verdict) -> zone == null || !"High".equals(PolicyInsights.permissivenessLevel(verdict)) ? -1
                : PolicyBroadRisk.points(snapshot, zone, rule, verdict.get("reasons") instanceof List<?> reasons ? reasons : List.of())));
    }
    /** One stored policy's risk marks for the monthly report: the lists' own pass, without the ranking points they order by. */
    record MonthlyRisk(PolicySnapshot snapshot, PolicyRiskyRules.Result result) {}
    MonthlyRisk monthlyRisk(PolicySnapshot snapshot) {
        var joined = joinedForRisk(snapshot);
        return new MonthlyRisk(joined, PolicyRiskyRules.evaluate(joined, rule -> riskVerdict(joined, rule), (rule, verdict) -> -1));
    }
    private PolicySnapshot joinedForRisk(PolicySnapshot snapshot) {
        return new PolicySnapshot(snapshot.metadata(), snapshot.sections(),
            breadthObjects(snapshot, evidenceIndex(snapshot), scheduleZone(snapshot)), snapshot.failures());
    }
    private static Map<String, Object> riskVerdict(PolicySnapshot joined, Rule rule) {
        return PolicyRuleMetrics.permissiveness(rule, joined.objects(), new int[]{PolicyRuleMetrics.RULE_BUDGET}, joined.metadata().vendor());
    }
    private List<PolicyRiskyRules.Entry> riskyRows(Risky risky, String list, String state, String query, boolean masked) {
        var entries = risky.result().list(list, state);
        if (query.isBlank()) return entries;
        return PolicyRiskyRules.filter(entries, PolicyRiskyRules.Entry::rule, query, masked
            ? maskedFilterView(risky.snapshot(), entries.stream().map(PolicyRiskyRules.Entry::rule).toList()) : risky.snapshot());
    }
    /**
     * The AIView projection of only what the text filter reads: the listed rules (number, name, four cells, user criteria) and the
     * objects their cells name. Masking the whole package for this took seconds on a policy of thousands of rules.
     */
    private PolicySnapshot maskedFilterView(PolicySnapshot snapshot, List<Rule> listed) {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        List<Rule> rules = new ArrayList<>(listed.size());
        for (var rule : listed) {
            for (var cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application()))
                for (String ref : cell.refs()) {
                    var o = snapshot.objects().get(ref);
                    if (o != null) objects.putIfAbsent(ref, new PolicyObject(o.id(), o.name(), o.type(), List.of(), List.of(), o.status()));
                }
            Map<String, List<String>> users = new LinkedHashMap<>();
            for (String key : PolicyRiskyRules.USER_EXTRAS) if (rule.extras().containsKey(key)) users.put(key, rule.extras().get(key));
            rules.add(new Rule(rule.id(), "", rule.number(), rule.name(), rule.enabled(), rule.source(), rule.destination(),
                rule.service(), rule.application(), "", "", "", users));
        }
        var view = new PolicySnapshot(snapshot.metadata(), List.of(new PolicySnapshot.Section("", "", "", null, rules)), objects);
        return mapper.convertValue(PolicyPrivacy.mask(map(view), "", names, ips), PolicySnapshot.class);
    }
    /**
     * The AIView projection of only what the rule query and the sort read, with the values {@link PolicyPrivacy#mask} gives them
     * in a whole snapshot. A rule or object field neither reads is left empty, never raw. The objects are masked in their stored order when the
     * query reads cells (an address pseudonym can depend on the networks masked before it); a sort by a cell reads only the
     * names of the objects that column names. {@code sort} is stripped, empty for none.
     */
    PolicySnapshot maskedSearchView(PolicySnapshot snapshot, String query, String sort) {
        var fields = PolicyRuleQuery.fieldsRead(query);
        boolean name = fields.contains("name") || sort.equals("name") || sort.equals("rule");
        boolean hits = fields.contains("hits") || fields.contains("lasthit.days");
        boolean cellTerms = !java.util.Collections.disjoint(fields, Set.of("source.ip", "destination.ip", "service", "application"));
        Set<String> extraKeys = new LinkedHashSet<>();
        if (fields.contains("zone.from")) extraKeys.add("from");
        if (fields.contains("zone.to")) extraKeys.add("to");
        if (fields.contains("user")) extraKeys.add("source-user");
        if (!java.util.Collections.disjoint(fields, Set.of("expired", "time", "schedule", "expiring", "recurring")))
            extraKeys.addAll(List.of("time", "schedule", "time-uncollected", "fgt-missing-default"));
        Set<String> sortRefs = new HashSet<>();
        List<PolicySnapshot.Section> sections = new ArrayList<>(snapshot.sections().size());
        for (var section : snapshot.sections()) {
            List<Rule> rules = new ArrayList<>(section.rules().size());
            for (var rule : section.rules()) {
                Cell column = switch (sort) {
                    case "source" -> rule.source(); case "destination" -> rule.destination();
                    case "service" -> rule.service(); case "application" -> rule.application(); default -> null;
                };
                if (column != null) sortRefs.addAll(column.refs());
                Map<String, List<String>> extras = new LinkedHashMap<>();
                for (String key : extraKeys) if (rule.extras().containsKey(key)) extras.put(key, rule.extras().get(key));
                @SuppressWarnings("unchecked")
                // With the policy's object ids, so a schedule reference stays readable and only a schedule name is replaced.
                var safeExtras = extras.isEmpty() ? extras : (Map<String, List<String>>) ((Map<?, ?>) PolicyPrivacy.mask(
                    Map.of("extras", extras), "", names, ips, snapshot.objects().keySet())).get("extras");
                PolicySnapshot.HitCounts counts = null;
                if (hits && rule.hitCounts() != null) counts = new PolicySnapshot.HitCounts(rule.hitCounts().hits(), null,
                    (String) maskedField("lastHit", rule.hitCounts().lastHit()), "", null, null, List.of());
                rules.add(new Rule(rule.id(), "", rule.number(), name ? maskedRuleName(rule) : "", rule.enabled(),
                    rule.source(), rule.destination(), rule.service(), rule.application(),
                    fields.contains("action") ? (String) maskedField("action", rule.action()) : "", "",
                    fields.contains("comment") ? (String) maskedField("comment", rule.comment()) : "", safeExtras, counts));
            }
            sections.add(new PolicySnapshot.Section(section.id(), "", "", section.parentRuleId(), rules));
        }
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        snapshot.objects().forEach((id, object) -> {
            if (cellTerms || sortRefs.contains(id)) objects.put(id, maskedObject(object, cellTerms));
        });
        return new PolicySnapshot(snapshot.metadata(), sections, objects);
    }
    private Object maskedField(String key, Object value) {
        return ((Map<?, ?>) PolicyPrivacy.mask(java.util.Collections.singletonMap(key, value), "", names, ips)).get(key);
    }
    /** The rule number beside the name is what makes it a rule's name to the projection. */
    private String maskedRuleName(Rule rule) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("number", rule.number()); row.put("name", rule.name());
        return (String) ((Map<?, ?>) PolicyPrivacy.mask(row, "", names, ips)).get("name");
    }
    /** {@code whole}: with the values and status a cell term reads; otherwise the name alone. The schedule is never read from it. */
    @SuppressWarnings("unchecked")
    private PolicyObject maskedObject(PolicyObject object, boolean whole) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("name", object.name()); row.put("type", object.type());
        if (whole) { row.put("values", object.values()); row.put("status", object.status()); }
        var safe = (Map<String, Object>) PolicyPrivacy.mask(row, "", names, ips);
        return new PolicyObject(object.id(), (String) safe.get("name"), (String) safe.get("type"), whole ? object.members() : List.of(),
            whole ? (List<String>) safe.get("values") : List.of(), (String) safe.get("status"));
    }
    /** The protected sites of the rule decisions; none is chosen until {@link ProtectedSitesService} feeds it. */
    private volatile java.util.function.Supplier<ProtectedSites> protectedSites = () -> ProtectedSites.NOT_SET;
    /** Production wiring of the V465 setting; absent in unit tests, which then read NOT_SET. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setProtectedSitesService(ProtectedSitesService sites) {
        if (sites != null) setProtectedSites(sites::current);
    }
    /** The source of the protected sites (the setting's wiring, and tests). A failing read reads as UNREADABLE. */
    void setProtectedSites(java.util.function.Supplier<ProtectedSites> supplier) {
        this.protectedSites = Objects.requireNonNull(supplier);
    }
    /**
     * One decision per rule of one stored package (PO 2026-12-26; {@link PolicyRuleDecisions}): the count of each decision and
     * one page of one list, or of every assessed rule for an empty {@code decision}. {@code masked} only decides which names
     * {@code query} is matched against, as for the risky rules; the response itself is projected like every other one.
     */
    public PolicyResponse ruleDecisions(PolicySnapshot snapshot, String decision, int page, String query, int days, boolean masked) {
        return ruleDecisions(snapshot, decision, page, query, days, PolicyRuleDecisions.ORDER_OPEN_SPACE, masked);
    }
    /** {@code order} is one of {@link PolicyRuleDecisions#ORDERS}. */
    public PolicyResponse ruleDecisions(PolicySnapshot snapshot, String decision, int page, String query, int days, String order,
            boolean masked) {
        Map<String, Object> body = new LinkedHashMap<>();
        String vendor = snapshot.metadata().vendor();
        body.put("vendor", vendor);
        if (!PolicyRuleDecisions.VENDORS.contains(vendor)) { body.put("supported", false); return new PolicyResponse(body); }
        var decided = decide(snapshot, days);
        var rows = decisionRows(decided, decision, order, query, masked);
        var shownRows = rows.stream().skip((long) page * PolicyRuleDecisions.PAGE_SIZE).limit(PolicyRuleDecisions.PAGE_SIZE).toList();
        body.put("supported", true);
        body.put("collectedAt", snapshot.metadata().collectedAt());
        body.put("complete", snapshot.ruleComplete());
        body.put("assessed", decided.result().assessed());
        body.put("notAssessed", decided.result().notAssessed());
        body.put("unusedDays", decided.unusedDays());
        body.put("recentDays", PolicyRuleDecisions.RECENT_DAYS);
        body.put("protectedSites", decided.sites().name());
        body.put("decisions", decided.result().counts());
        body.put("decision", decision);
        body.put("page", page);
        body.put("pageSize", PolicyRuleDecisions.PAGE_SIZE);
        body.put("total", rows.size());
        body.put("rows", shownRows.stream().map(PolicyRuleDecisions::row).toList());
        body.put("objects", referencedObjects(decided.snapshot(), shownRows.stream().map(PolicyRuleDecisions.Entry::rule).toList()));
        return new PolicyResponse(body);
    }
    /** One decision list (every page, the same text filter), or every assessed rule, as CSV; masked like the JSON rows. */
    public byte[] ruleDecisionsCsv(PolicySnapshot snapshot, String decision, String query, int days, boolean masked) {
        return ruleDecisionsCsv(snapshot, decision, query, days, PolicyRuleDecisions.ORDER_OPEN_SPACE, masked);
    }
    public byte[] ruleDecisionsCsv(PolicySnapshot snapshot, String decision, String query, int days, String order, boolean masked) {
        if (!PolicyRuleDecisions.VENDORS.contains(snapshot.metadata().vendor())) return PolicyRuleDecisions.csv(List.of(), List.of(), null);
        var decided = decide(snapshot, days);
        var rows = decisionRows(decided, decision, order, query, masked);
        Map<String, Object> wrapper = new LinkedHashMap<>();
        wrapper.put("rows", rows.stream().map(PolicyRuleDecisions::row).toList());
        wrapper.put("objects", referencedObjects(decided.snapshot(), rows.stream().map(PolicyRuleDecisions.Entry::rule).toList()));
        Map<?, ?> safe = masked ? (Map<?, ?>) PolicyPrivacy.mask(wrapper, "", names, ips) : wrapper;
        return PolicyRuleDecisions.csv((List<?>) safe.get("rows"), (List<?>) safe.get("objects"), PolicyZeroHits.oldestFirstHit(snapshot));
    }
    private record Decided(PolicySnapshot snapshot, PolicyRuleDecisions.Result result, int unusedDays, ProtectedSites.State sites) {}
    /** The decisions rest on the same cached analysis as the insight report of this snapshot, with the same unused window. */
    private Decided decide(PolicySnapshot snapshot, int requestedDays) {
        int days = Math.max(PolicyInsights.UNUSED_MINIMUM_DAYS, requestedDays);
        var hygiene = analysis(snapshot, days);
        var joined = hygiene.objects() == null ? snapshot
            : new PolicySnapshot(snapshot.metadata(), snapshot.sections(), hygiene.objects(), snapshot.failures());
        ProtectedSites sites;
        try { sites = protectedSites.get(); }
        catch (RuntimeException unreadable) { sites = ProtectedSites.UNREADABLE; }
        var dates = RuleReferenceDates.of(snapshot, () -> ruleHistory(snapshot));
        return new Decided(joined, PolicyRuleDecisions.evaluate(joined, hygiene.rules(), dates, sites, days,
            observationReader.apply(snapshot, hygiene)), days, sites.state());
    }
    private List<PolicyRuleDecisions.Entry> decisionRows(Decided decided, String decision, String order, String query, boolean masked) {
        var entries = decided.result().list(decision, order);
        if (query.isBlank()) return entries;
        return PolicyRiskyRules.filter(entries, PolicyRuleDecisions.Entry::rule, query, masked
            ? maskedFilterView(decided.snapshot(), entries.stream().map(PolicyRuleDecisions.Entry::rule).toList()) : decided.snapshot());
    }
    /** Cleanup runs (step 7) offer candidates from the same analysis the Insights screen reads. */
    PolicyInsights.Report cleanupInsights(PolicySnapshot snapshot, int days) { return insightReport(snapshot, days); }

    private PolicyInsights.Report insightReport(PolicySnapshot snapshot, int requestedDays) {
        // Cleanup Q19: the unused window is never below 90 days, whatever a pill or the setting says.
        int days = Math.max(PolicyInsights.UNUSED_MINIMUM_DAYS, requestedDays);
        var hygiene = analysis(snapshot, days);
        var union = unionCover(snapshot, hygiene);
        var partial = partialShadow(snapshot, hygiene, union);
        return PolicyInsights.analyze(snapshot, hygiene, evidenceIndex(snapshot), Map.of(), days, union, partial, merge(snapshot), reorder(snapshot, partial),
            unusedMembers(snapshot), panObjectsReader.apply(snapshot), disabledRulesReader.apply(snapshot), observedNarrower(snapshot, hygiene),
            observationReader.apply(snapshot, hygiene), () -> ruleHistory(snapshot));
    }
    /**
     * Policy Insights S4 (count storage contract sections 5 and 6, FROZEN 2026-12-17): the report of one stored collection for the count
     * writer, evaluated at the instant and ledger day the caller passes (the collection's own time and its UTC date), under the given
     * unused threshold and expiring horizon. Computed outside the interactive caches (a background pass must not evict what an operator
     * is looking at); each pass takes one analysis slot at a time, so a background caller never holds both. Reads no clock.
     */
    PolicyInsights.Report countReport(PolicySnapshot snapshot, int requestedDays, int expiringHorizonDays, java.time.Instant at, java.time.LocalDate ledgerDay) {
        int days = Math.max(PolicyInsights.UNUSED_MINIMUM_DAYS, requestedDays);
        var horizon = java.time.Duration.ofDays(expiringHorizonDays);
        var override = hygieneComputer;
        PolicyHygiene.Result hygiene = slot(() -> override != null ? override.compute(snapshot, days, at) : compute(snapshot, days, at, horizon));
        PolicyUnionCover.Result union = slot(() -> PolicyUnionCover.analyze(snapshot, hygiene));
        PolicyPartialShadow.Result partial = slot(() -> PolicyPartialShadow.analyze(snapshot, hygiene, union));
        PolicyMerge.Result merge = slot(() -> PolicyMerge.analyze(snapshot));
        PolicyReorder.Result reorder = slot(() -> PolicyReorder.analyze(snapshot, partial));
        return PolicyInsights.analyze(snapshot, hygiene, evidenceIndex(snapshot), Map.of(), days, union, partial, merge, reorder,
            unusedMembers(snapshot, ledgerDay), panObjectsReader.apply(snapshot), disabledRulesReader.apply(snapshot), observedNarrower(snapshot, hygiene, ledgerDay),
            observationReader.apply(snapshot, hygiene), () -> ruleHistory(snapshot));
    }
    /** One CPU-bound pass in one analysis slot. */
    private <T> T slot(java.util.function.Supplier<T> pass) {
        hygieneSlots.acquireUninterruptibly();
        try { return pass.get(); } finally { hygieneSlots.release(); }
    }
    /** Free analysis slots now (the contention test of the count writer). */
    int freeAnalysisSlots() { return hygieneSlots.availablePermits(); }
    /** Test seam: how long the package and each unused-counter rule have been observed (cleanup Q19); no store wired reads as not gated. */
    volatile java.util.function.BiFunction<PolicySnapshot, PolicyHygiene.Result, PolicyObservationFacts.Result> observationReader = this::observation;
    private PolicyObservationFacts.Result observation(PolicySnapshot snapshot, PolicyHygiene.Result hygiene) {
        return PolicyObservationFacts.read(transactionsForSearch, snapshot, PolicyObservationFacts.unusedCandidates(hygiene));
    }
    /** The policy change history the reference dates read ({@link RuleReferenceDates}); read only. */
    public RuleReferenceDates.History ruleHistory(PolicySnapshot snapshot) {
        return PolicyRuleChangeFacts.read(transactionsForSearch, snapshot);
    }
    /** Test seam: the read of V120 disabled-since evidence and V208 actor attribution for I8 rules. */
    volatile java.util.function.Function<PolicySnapshot, Map<String, PolicyInsights.DisabledFact>> disabledRulesReader = this::disabledRules;
    private Map<String, PolicyInsights.DisabledFact> disabledRules(PolicySnapshot snapshot) {
        return PolicyDisabledRuleFacts.read(transactionsForSearch, snapshot);
    }
    /**
     * The I13 inputs of one snapshot from the usage ledger (read only; {@link PolicyInsightsUnusedMemberFacts}). Without a
     * ledger (unit tests that set none) there are none; an unreadable ledger is reported by the Insights package, not hidden.
     */
    private PolicyInsightsUnusedMemberFacts.Result unusedMembers(PolicySnapshot snapshot) {
        return unusedMembers(snapshot, java.time.LocalDate.now(ledgerClock));
    }
    private PolicyInsightsUnusedMemberFacts.Result unusedMembers(PolicySnapshot snapshot, java.time.LocalDate day) {
        var reads = ledger;
        if (reads == null) return PolicyInsightsUnusedMemberFacts.Result.NONE;
        return PolicyInsightsUnusedMemberFacts.build(snapshot, PolicyInsightsUnusedMemberFacts.Ledger.of(reads), ledgerRuleKeys, day);
    }
    /**
     * The I14 inputs of one snapshot from the usage ledger's observed value sets (read only; {@link PolicyInsightsObservedNarrowerFacts}):
     * only the enabled rules whose stored permissiveness verdict is High (I6) are judged. Without a ledger (unit tests that set none)
     * there are none; an unreadable ledger is reported by the Insights package, not hidden. The day is the ledger day clock.
     */
    private PolicyInsightsObservedNarrowerFacts.Result observedNarrower(PolicySnapshot snapshot, PolicyHygiene.Result hygiene) {
        return observedNarrower(snapshot, hygiene, java.time.LocalDate.now(ledgerClock));
    }
    private PolicyInsightsObservedNarrowerFacts.Result observedNarrower(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, java.time.LocalDate day) {
        var reads = ledger;
        if (reads == null) return PolicyInsightsObservedNarrowerFacts.Result.NONE;
        Set<String> high = new HashSet<>();
        for (var section : snapshot.sections()) {
            for (var rule : section.rules()) {
                var assessment = hygiene.rules().get(rule.id());
                if (assessment != null && !Boolean.FALSE.equals(rule.enabled())
                        && "High".equals(PolicyInsights.permissivenessLevel(assessment.permissiveness()))) high.add(rule.id());
            }
        }
        return PolicyInsightsObservedNarrowerFacts.build(snapshot, high, PolicyInsightsObservedNarrowerFacts.Ledger.of(reads), valueSetSealers,
            ledgerRuleKeys, day, minValueSetDays.getAsInt());
    }
    /** The minimum covered days I14 needs: the operator setting of the usage ledger (default 30), read at each evaluation. */
    private volatile java.util.function.IntSupplier minValueSetDays = () -> LedgerEvidenceThresholds.DEFAULT_MIN_VALUE_SET_DAYS;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRouLedgerSettings(RouLedgerSettingsService settings) {
        if (settings != null) this.minValueSetDays = () -> settings.evidence().minValueSetDays();
    }
    /** Test seam: the minimum covered days of I14. */
    void useMinValueSetDays(java.util.function.IntSupplier days) {
        this.minValueSetDays = Objects.requireNonNull(days);
    }
    /** The artefact-cipher sealer that opens the stored observed value sets; empty (the default) when the pod has no artefact key. */
    private volatile java.util.function.Supplier<Optional<com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer>> valueSetSealers = Optional::empty;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setValueSetSealerSource(ObservedValueSetSealerSource source) {
        if (source != null) this.valueSetSealers = source::sealer;
    }
    /** Test seam: the sealer that opens the observed value sets. */
    void useValueSetSealer(java.util.function.Supplier<Optional<com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer>> sealers) {
        this.valueSetSealers = Objects.requireNonNull(sealers);
    }
    /** The usage ledger the Insights read path reads I13 from; test seam for a ledger and a day clock (the ledger day is UTC, D8). */
    void useLedger(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository repository, PolicyInsightsUnusedMemberFacts.RuleKeys keys, java.time.Clock clock) {
        this.ledger = repository; this.ledgerRuleKeys = keys; this.ledgerClock = clock;
    }
    /** The same seam with the production rule keys ({@link PolicyInsightsUnusedMemberFacts#SNAPSHOT_KEYS}, the default): a ledger and a day clock only. */
    void useLedger(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository repository, java.time.Clock clock) {
        this.ledger = repository; this.ledgerClock = clock;
    }
    /** Test seam: the read of a package's Palo Alto I11/I12 answer; production reads the stored inventory ({@link #panObjects}). */
    volatile java.util.function.Function<PolicySnapshot, PanObjectInsights.Result> panObjectsReader = this::panObjects;
    private static final org.slf4j.Logger PAN_LOG = org.slf4j.LoggerFactory.getLogger(PolicyQueryService.class);
    private record CachedPanSource(String revision, PanObjectInsights.Source source) {}
    private final Map<String, CachedPanSource> panSources = new LinkedHashMap<>(4, 0.75f, true);
    private record CachedPanRefs(String version, PanObjectInsights.Refs refs) {}
    private final Map<String, CachedPanRefs> panRefs = new LinkedHashMap<>(64, 0.75f, true);
    /**
     * Palo Alto I11/I12 of one package (contract 4): read from the stored object inventory of the package's chain scopes and of
     * every device group of its source. Null when the package holds no inventory links or any chain scope is not RESOLVED
     * and readable; the Insights then keep their package-level NOT_EVALUABLE rows. Any failure reading the inventory is the
     * same answer, logged, never an empty result.
     */
    private PanObjectInsights.Result panObjects(PolicySnapshot snapshot) {
        var meta = snapshot.metadata();
        if (!"PAN".equals(meta.vendor()) || panInventory == null || PanSnapshotHydrator.degraded(snapshot)) return null;
        try {
            var links = panInventory.links(meta.id());
            if (links == null || links.isEmpty()) return null;
            var source = panSource(snapshot.metadata().sourceId());
            return source == null ? null : PanObjectInsights.evaluate(source, links.stream().map(com.securityexpert.nexus.ui2.policy.PanScopeLink::scopeRef).toList());
        } catch (RuntimeException unavailable) {
            PAN_LOG.warn("Palo Alto object inventory could not be read for Insights; I11 and I12 stay not evaluable ({})", unavailable.getClass().getSimpleName());
            return null;
        }
    }
    /** The scope tree, readable items and device-group references of the package's source, cached by what the stored rows say changed. */
    private synchronized PanObjectInsights.Source panSource(String sourceId) {
        var nodes = panInventory.sourceScopes(sourceId);
        var snapshots = repository.panSnapshots(sourceId);
        if (nodes == null || nodes.isEmpty() || snapshots == null) return null;
        StringBuilder revision = new StringBuilder(sourceId);
        for (var node : nodes) revision.append('|').append(node.scopeRef()).append(',').append(node.generation()).append(',').append(node.collectedAt())
            .append(',').append(node.attemptStatus());
        for (var stored : snapshots) revision.append('|').append(stored.policyId()).append(',').append(stored.version());
        var cached = panSources.get(sourceId);
        if (cached != null && cached.revision().equals(revision.toString())) return cached.source();
        List<PanObjectInsights.Scope> scopes = new ArrayList<>();
        Map<String, List<com.securityexpert.nexus.ui2.policy.PanScopeItem>> items = new LinkedHashMap<>();
        for (var node : nodes) {
            scopes.add(new PanObjectInsights.Scope(node.scopeRef(), node.scopeKind(), node.parentRef(), node.depth(), node.scopeName(),
                node.collectedAt() == null ? null : node.collectedAt().toInstant(), node.attemptStatus()));
            try { items.put(node.scopeRef(), hydrator.items(new com.securityexpert.nexus.ui2.policy.PanScopeLink(node.depth(), node.scopeRef(), node.generation(), node.contentHash()))); }
            catch (RuntimeException unreadable) { /* an unreadable scope is absent: every object it could reference reads NOT_EVALUABLE */ }
        }
        Map<String, PanObjectInsights.Refs> groups = new LinkedHashMap<>();
        for (var stored : snapshots) {
            var refs = panRefs(stored);
            if (stored.containerId() != null) groups.put(stored.containerId(), refs);
        }
        var source = new PanObjectInsights.Source(List.copyOf(scopes), items, groups);
        panSources.put(sourceId, new CachedPanSource(revision.toString(), source));
        if (panSources.size() > 3) panSources.remove(panSources.keySet().iterator().next());
        return source;
    }
    private static PanObjectInsights.Refs panRefsOf(PolicySnapshot snapshot) {
        java.time.Instant at;
        try { at = java.time.Instant.parse(snapshot.metadata().collectedAt()); } catch (RuntimeException unparsable) { at = null; }
        return new PanObjectInsights.Refs(at, snapshot.failures().isEmpty() && at != null, PanObjectInsights.references(snapshot));
    }
    /** References of a stored device-group snapshot, read without rebuilding its object map (the rule closure is all they need). */
    private PanObjectInsights.Refs panRefs(com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.SourceSnapshot stored) {
        var held = panRefs.get(stored.policyId());
        if (held != null && held.version().equals(stored.version())) return held.refs();
        PanObjectInsights.Refs refs;
        try {
            var row = repository.findVersioned(stored.policyId());
            refs = row.isEmpty() ? unreadableRefs() : panRefsOf(read(row.get().snapshotJson(), PolicySnapshot.class));
            if (row.isPresent()) panRefs.put(stored.policyId(), new CachedPanRefs(row.get().version(), refs));
        } catch (RuntimeException unreadable) { refs = unreadableRefs(); }
        if (panRefs.size() > 400) panRefs.remove(panRefs.keySet().iterator().next());
        return refs;
    }
    private static PanObjectInsights.Refs unreadableRefs() { return new PanObjectInsights.Refs(null, false, Set.of()); }
    /**
     * The stored object definitions the Palo Alto write plan reads, scope by scope; null when they cannot be read at all, which
     * the plan refuses in words.
     */
    public com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects panoramaPlanObjects(PolicySnapshot snapshot) {
        var meta = snapshot.metadata();
        if (panInventory == null || PanSnapshotHydrator.degraded(snapshot)) return null;
        try {
            var nodes = panInventory.sourceScopes(meta.sourceId());
            boolean whole = new com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository(transactionsForSearch)
                    .latestStatus(meta.sourceId()).map(PanPlanObjects::readWhole).orElse(false);
            return PanPlanObjects.of(nodes, meta.containerId(), hydrator::items, whole);
        } catch (RuntimeException unavailable) {
            PAN_LOG.warn("Palo Alto object inventory could not be read for a write preview ({})", unavailable.getClass().getSimpleName());
            return null;
        }
    }
    /**
     * The object scopes a cleanup run can be started on from one package (design 2026-12-18 sections 7.1 and 12.2): its Check
     * Point domain, or the Palo Alto scopes of its chain, Shared first. Empty when the inventory is not stored or not readable.
     */
    List<PolicyCleanupObjects.ScopeRef> cleanupObjectScopes(PolicySnapshot snapshot) {
        var meta = snapshot.metadata();
        if ("CP".equals(meta.vendor())) {
            String name = meta.containerName() == null || meta.containerName().isEmpty() ? "UNKNOWN" : meta.containerName();
            return repository.inventoryRevision(meta.sourceId(), meta.containerId()).isEmpty() ? List.of()
                    : List.of(new PolicyCleanupObjects.ScopeRef("CP", meta.sourceId(), meta.containerId(), PolicyCleanupObjects.DOMAIN, name));
        }
        if (!"PAN".equals(meta.vendor()) || panInventory == null) return List.of();
        try {
            var links = panInventory.links(meta.id());
            var source = links == null || links.isEmpty() ? null : panSource(meta.sourceId());
            if (source == null) return List.of();
            List<PolicyCleanupObjects.ScopeRef> out = new ArrayList<>();
            for (var link : links) {
                source.scopes().stream().filter(s -> s.ref().equals(link.scopeRef())).findFirst()
                        .ifPresent(s -> out.add(new PolicyCleanupObjects.ScopeRef("PAN", meta.sourceId(), s.ref(), s.kind(), s.name())));
            }
            return out;
        } catch (RuntimeException unavailable) {
            PAN_LOG.warn("Palo Alto object scopes could not be read ({})", unavailable.getClass().getSimpleName());
            return List.of();
        }
    }

    /** The current evidence of one object scope, or empty when it cannot be read (never an empty scope). */
    Optional<PolicyCleanupObjects.Scope> cleanupObjectScope(String vendor, String sourceId, String containerId) {
        try {
            if ("CP".equals(vendor)) {
                if (repository.inventoryRevision(sourceId, containerId).isEmpty()) return Optional.empty();
                return Optional.of(PolicyCleanupObjects.checkPoint(domainIndex(sourceId, containerId), sourceId, containerId));
            }
            if (!"PAN".equals(vendor) || panInventory == null) return Optional.empty();
            var source = panSource(sourceId);
            if (source == null) return Optional.empty();
            Map<String, String> groups = new LinkedHashMap<>();
            for (var stored : repository.panSnapshots(sourceId)) {
                if (stored.containerId() != null) groups.put(stored.containerId(), stored.policyId());
            }
            return Optional.ofNullable(PolicyCleanupObjects.paloAlto(source, sourceId, containerId, groups, this::find));
        } catch (RuntimeException unavailable) {
            PAN_LOG.warn("An object scope could not be read for a cleanup run ({})", unavailable.getClass().getSimpleName());
            return Optional.empty();
        }
    }
    private record CachedMerge(PolicySnapshot snapshot, PolicyMerge.Result result) {}
    private final Map<String, CachedMerge> mergeCache = new LinkedHashMap<>(8, 0.75f, true);
    /**
     * The I5 pass ({@link PolicyMerge}) of one snapshot instance, cached exactly like {@link #reorder}: it reads only the
     * snapshot, which does not depend on the unused threshold or the clock.
     */
    private PolicyMerge.Result merge(PolicySnapshot snapshot) {
        String id = snapshot.metadata().id();
        synchronized (mergeCache) {
            var cached = mergeCache.get(id);
            if (cached != null && cached.snapshot() == snapshot) return cached.result();
        }
        PolicyMerge.Result result;
        hygieneSlots.acquireUninterruptibly();
        try { result = PolicyMerge.analyze(snapshot); } finally { hygieneSlots.release(); }
        synchronized (mergeCache) {
            mergeCache.put(id, new CachedMerge(snapshot, result));
            if (mergeCache.size() > 4) mergeCache.remove(mergeCache.keySet().iterator().next());
        }
        return result;
    }
    /** The pair behind one I5 insight of this snapshot, as the merge analysis found it; empty when it is no longer one. */
    Optional<PolicyMerge.Pair> mergeFinding(PolicySnapshot snapshot, String insightId) {
        return merge(snapshot).pairs().values().stream()
            .filter(pair -> PolicyMerge.OFFERED.contains(pair.result()) || PolicyMerge.NOT_PROVEN.equals(pair.result()))
            .filter(pair -> PolicyInsights.mergeId(snapshot.metadata(), pair).equals(insightId)).findFirst();
    }
    private record CachedReorder(PolicySnapshot snapshot, PolicyReorder.Result result) {}
    private final Map<String, CachedReorder> reorderCache = new LinkedHashMap<>(8, 0.75f, true);
    /**
     * The I7 pass ({@link PolicyReorder}) of one snapshot instance, cached exactly like {@link #unionCover} and
     * {@link #partialShadow}: it reads only the snapshot and the I4 result, neither of which depends on the unused threshold
     * or the clock.
     */
    private PolicyReorder.Result reorder(PolicySnapshot snapshot, PolicyPartialShadow.Result partial) {
        String id = snapshot.metadata().id();
        synchronized (reorderCache) {
            var cached = reorderCache.get(id);
            if (cached != null && cached.snapshot() == snapshot) return cached.result();
        }
        PolicyReorder.Result result;
        hygieneSlots.acquireUninterruptibly();
        try { result = PolicyReorder.analyze(snapshot, partial); } finally { hygieneSlots.release(); }
        synchronized (reorderCache) {
            reorderCache.put(id, new CachedReorder(snapshot, result));
            if (reorderCache.size() > 4) reorderCache.remove(reorderCache.keySet().iterator().next());
        }
        return result;
    }
    private record CachedPartialShadow(PolicySnapshot snapshot, PolicyPartialShadow.Result result) {}
    private final Map<String, CachedPartialShadow> partialShadowCache = new LinkedHashMap<>(8, 0.75f, true);
    /**
     * The I4 pass ({@link PolicyPartialShadow}) of one snapshot instance, cached exactly like {@link #unionCover}: it reads
     * only the shadow verdicts and the I3 result, neither of which depends on the unused threshold or the clock.
     */
    private PolicyPartialShadow.Result partialShadow(PolicySnapshot snapshot, PolicyHygiene.Result hygiene, PolicyUnionCover.Result union) {
        String id = snapshot.metadata().id();
        synchronized (partialShadowCache) {
            var cached = partialShadowCache.get(id);
            if (cached != null && cached.snapshot() == snapshot) return cached.result();
        }
        PolicyPartialShadow.Result result;
        hygieneSlots.acquireUninterruptibly();
        try { result = PolicyPartialShadow.analyze(snapshot, hygiene, union); } finally { hygieneSlots.release(); }
        synchronized (partialShadowCache) {
            partialShadowCache.put(id, new CachedPartialShadow(snapshot, result));
            if (partialShadowCache.size() > 4) partialShadowCache.remove(partialShadowCache.keySet().iterator().next());
        }
        return result;
    }
    private record CachedUnionCover(PolicySnapshot snapshot, PolicyUnionCover.Result result) {}
    private final Map<String, CachedUnionCover> unionCoverCache = new LinkedHashMap<>(8, 0.75f, true);
    /**
     * The I3 pass ({@link PolicyUnionCover}) of one snapshot instance, kept for the same four snapshots the hygiene cache
     * holds. It reads only which rules the shadow engine found REDUNDANT or CONFLICT, which does not depend on the unused
     * threshold or the clock, so the snapshot instance (its version, see {@link #analysis}) is the whole key. Computed in
     * one of the analysis slots: it is CPU bound like the hygiene analysis.
     */
    private PolicyUnionCover.Result unionCover(PolicySnapshot snapshot, PolicyHygiene.Result hygiene) {
        String id = snapshot.metadata().id();
        synchronized (unionCoverCache) {
            var cached = unionCoverCache.get(id);
            if (cached != null && cached.snapshot() == snapshot) return cached.result();
        }
        PolicyUnionCover.Result result;
        hygieneSlots.acquireUninterruptibly();
        try { result = PolicyUnionCover.analyze(snapshot, hygiene); } finally { hygieneSlots.release(); }
        synchronized (unionCoverCache) {
            unionCoverCache.put(id, new CachedUnionCover(snapshot, result));
            if (unionCoverCache.size() > 4) unionCoverCache.remove(unionCoverCache.keySet().iterator().next());
        }
        return result;
    }
    /**
     * What the Palo Alto object counts of a package count and how old the evidence is: one row per chain scope (Shared first)
     * with the objects it defines, how many are referenced, INDICATED, not evaluable and in a duplicate set, plus the fixed
     * sentence that says what is counted. The scope name travels as {@code scopeName} so AIView masks it.
     */
    private static Map<String, Object> panObjectsView(PanObjectInsights.Result result) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("countsNote", PolicyInsights.PAN_OBJECTS_NOTE);
        List<Map<String, Object>> scopes = new ArrayList<>();
        for (var summary : result.scopes()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("scopeRef", summary.scope().ref()); row.put("scopeKind", summary.scope().kind()); row.put("scopeName", summary.scope().name());
            row.put("depth", summary.scope().depth()); row.put("collectedAt", summary.scope().collectedAt() == null ? null : summary.scope().collectedAt().toString());
            row.put("objects", summary.objects()); row.put("referenced", summary.referenced()); row.put("indicated", summary.indicated());
            row.put("notEvaluable", summary.notEvaluable()); row.put("duplicateSets", summary.duplicateSets());
            scopes.add(row);
        }
        view.put("scopes", scopes);
        view.put("oldestCollectedAt", result.oldest() == null ? null : result.oldest().toString());
        return view;
    }
    private Map<String, Object> notEvaluableRow(PolicyInsights.NotEvaluable n) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("insightType", n.insightType()); row.put("evidenceGrade", "NOT_EVALUABLE"); row.put("evidence", List.of(n.evidence()));
        row.put("rules", n.rules());
        // A reason that applies to some objects of the package (not to the whole package): the number of objects it counts.
        if (n.objects() != null) row.put("objects", n.objects());
        row.put("raiseTo", Map.of("evidenceGrade", n.raiseGrade(), "insightNeeds", n.needs()));
        return row;
    }
    /**
     * The I6 ranking of one report (Flow 9a): empty when the package has no PROVEN I6 rule. A failure of the stored Zone Matrix evidence only
     * turns its reasons off (the ranking then carries {@code UNREADABLE}); it never fails the page.
     */
    private PolicyBroadRisk.Ranking broadRanking(PolicySnapshot snapshot, PolicyInsights.Report report) {
        boolean any = report.insights().stream().anyMatch(i -> "I6".equals(i.type()));
        if (!any) return new PolicyBroadRisk.Ranking(Map.of(), PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_NO_RUN), 0);
        return PolicyBroadRisk.rank(snapshot, report.insights(), latestZoneEvidence(snapshot));
    }
    private PolicyBroadRisk.ZoneEvidence latestZoneEvidence(PolicySnapshot snapshot) {
        try { return zoneEvidence.latest(snapshot); }
        catch (RuntimeException unreadable) { return PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_UNREADABLE); }
    }

    /** The row with the ranking of its I6 rule in its counter ({@code broadRisk}); every other row unchanged. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> withBroadRisk(Map<String, Object> row, PolicyBroadRisk.Ranking ranking) {
        var ranked = ranking.byInsight().get(String.valueOf(row.get("insightId")));
        if (ranked == null || !(row.get("counter") instanceof Map<?, ?> counter)) return row;
        Map<String, Object> withRisk = new LinkedHashMap<>((Map<String, Object>) counter);
        withRisk.put("broadRisk", PolicyBroadRisk.view(ranked, ranking));
        Map<String, Object> out = new LinkedHashMap<>(row);
        out.put("counter", Collections.unmodifiableMap(withRisk));
        return out;
    }

    private Map<String, Object> insightRow(PolicyInsights.Insight i) {
        return insightRow(i, PolicyRecertificationBridge.UNWIRED, Map.of(), Map.of());
    }

    private Map<String, Object> insightRow(PolicyInsights.Insight i, PolicyRecertificationBridge bridge,
            Map<String, PolicyRecertificationBridge.RuleBadge> badges, Map<String, String> ruleKeysById) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("insightId", i.id()); row.put("insightType", i.type()); row.put("evidenceGrade", i.grade()); row.put("insightScope", i.scope());
        row.put("rules", i.rules().stream().map(this::map).toList()); row.put("objectIds", i.objectIds());
        row.put("raiseTo", Map.of("evidenceGrade", i.raiseGrade(), "insightNeeds", i.needs())); row.put("insightCaveats", i.caveats());
        row.put("evidence", i.evidence()); row.put("counter", i.counter());
        if (!badges.isEmpty() && !i.rules().isEmpty()) {
            PolicyInsights.RuleRef subject = i.rules().stream()
                    .filter(r -> "subject".equals(r.insightRole()))
                    .findFirst()
                    .orElse(i.rules().get(0));
            String ruleId = subject.ruleId();
            String ruleKey = ruleKeysById.get(ruleId);
            bridge.badgeForRule(badges, ruleId, ruleKey).ifPresent(b -> row.put("recertificationBadge", b.toView()));
        }
        return row;
    }

    /** The queue types whose rows carry the rule's action (the Broad scope queue). */
    private static final Set<String> ACTION_ROW_TYPES = Set.of("I6", "I13", "I14");

    private static Map<String, String> ruleActions(PolicySnapshot snapshot) {
        Map<String, String> out = new HashMap<>();
        for (Section s : snapshot.sections()) for (Rule r : s.rules()) if (r.action() != null) out.putIfAbsent(r.id(), r.action());
        return out;
    }

    /** A Broad scope row with its subject rule's action: the vendor's own word ({@code UNKNOWN} when not stored) and its class. */
    private static Map<String, Object> withAction(Map<String, Object> row, PolicyInsights.Insight i, Map<String, String> actions) {
        if (!ACTION_ROW_TYPES.contains(i.type()) || i.rules().isEmpty()) return row;
        String ruleId = i.rules().stream().filter(r -> "subject".equals(r.insightRole())).findFirst().orElse(i.rules().get(0)).ruleId();
        String action = actions.get(ruleId);
        row.put("action", action == null || action.isBlank() ? "UNKNOWN" : action);
        row.put("actionClass", PolicyNormalization.actionClass(action));
        return row;
    }

    private static Map<String, String> ruleKeysById(PolicySnapshot snapshot) {
        Map<String, String> out = new HashMap<>();
        for (Section s : snapshot.sections()) {
            for (Rule r : s.rules()) {
                out.putIfAbsent(r.id(), PolicyDisabledRuleFacts.historyRuleKey(s, r));
            }
        }
        return out;
    }
    /** How many rules each earlier rule keeps from being proven ("earlier rule has unsupported constraints"): the distinct count and the five biggest, ids, rule numbers and counts only. */
    static final int TOP_BLOCKERS = 5;
    private static Map<String, Object> blockers(Map<String, int[]> blocked, Map<String, Integer> numbers) {
        List<Map<String, Object>> top = blocked.entrySet().stream()
            .sorted(Comparator.<Map.Entry<String, int[]>>comparingInt(e -> -e.getValue()[0])
                .thenComparing(e -> numbers.getOrDefault(e.getKey(), Integer.MAX_VALUE)).thenComparing(Map.Entry::getKey))
            .limit(TOP_BLOCKERS).map(e -> Map.<String, Object>of("ruleId", e.getKey(), "number", numbers.getOrDefault(e.getKey(), 0), "blocks", e.getValue()[0])).toList();
        return Map.of("distinct", blocked.size(), "top", top);
    }
    /** {@link #blockers} plus the counters-only split by blocking class (X0); a failure of the diagnostic never fails the page. */
    private static Map<String, Object> blockersWithSplit(PolicySnapshot snapshot, Map<String, int[]> blocked, Map<String, Integer> numbers,
            Map<String, ClusterMemberBounds.Bound> memberBounds) {
        Map<String, Object> out = new LinkedHashMap<>(blockers(blocked, numbers));
        try { out.put("split", PolicyBlockerSplit.split(snapshot, blocked, memberBounds)); } catch (RuntimeException diagnosticFailed) { /* split is optional */ }
        return out;
    }
    private static String shown(String stored, Object projected) {
        return stored == null || stored.isBlank() || projected == null ? "" : String.valueOf(projected);
    }
    /** Header of {@link #hygieneCsv}: the original nine columns in their original order, then the rule's time status and expiring flag, then the end and state of each stored schedule, then the four judgement columns of the rules CSV. */
    static final String HYGIENE_CSV_HEADER = "Rule,Number,Class,Severity,Evidence,Covering rule,Counter window,Hit source,Collected at,Time status,Expiring,Schedule end,Schedule state,Schedule days left,Schedule time zone known,Schedule evaluated at,Schedule recurring\r\n";
    /**
     * The hygiene findings as CSV, one row per finding that matches the class and severity filters. The {@code Rule} column is
     * the one rule label ({@link RuleLabel#of}: the number, then the name, else the comment, else the number alone; the same
     * label as every screen and report), built from the masked projection's name and comment for a masked caller, so no
     * unmasked text leaves for aiview. {@code Number} and every other original column keep their place; the last two columns,
     * {@code Time status} and {@code Expiring}, are the assessment's own {@code timeStatus} word and {@code expiring} flag
     * (empty when the rule has no assessment, never a guessed "active"). The two columns after them, {@code Schedule end} and
     * {@code Schedule state}, say per stored schedule of the rule (joined with "; ", in the rule's schedule order) the date of its end
     * and its state at the request's one instant {@code now} ({@link PolicyHygieneScheduleWords}); both are empty for a rule without a
     * schedule. They are evaluated again at {@code now} on the joined objects, never read from the cached assessment. The last four columns
     * are the rules CSV's ({@link PolicyRulesCsv#scheduleCells}, one word per stored schedule joined with " | "): {@code Schedule days left},
     * {@code Schedule time zone known} (YES, NO or UNKNOWN), {@code Schedule evaluated at} (the one instant {@code now}, the same on every row)
     * and {@code Schedule recurring}; four empty cells for a rule without a schedule, UNKNOWN when the schedules have no judgement.
     * Nothing here reads the clock.
     */
    public byte[] hygieneCsv(PolicySnapshot snapshot, String cls, String severity, int days, boolean masked) {
        return hygieneCsv(snapshot, cls, severity, days, masked, requestInstant());
    }
    byte[] hygieneCsv(PolicySnapshot snapshot, String cls, String severity, int days, boolean masked, java.time.Instant now) {
        var analysis = analysis(snapshot, days, now);
        StringBuilder csv = new StringBuilder(HYGIENE_CSV_HEADER);
        String oldestFirstHit = PolicyZeroHits.oldestFirstHit(snapshot);
        for (var section : snapshot.sections()) for (var rule : section.rules()) {
            var assessment = analysis.rules().get(rule.id());
            var identityFields = new LinkedHashMap<String, Object>();
            identityFields.put("name", rule.name() == null ? "" : rule.name()); identityFields.put("comment", rule.comment() == null ? "" : rule.comment());
            identityFields.put("number", rule.number());
            var identity = searchable(identityFields, masked);
            // Whether a name or comment exists is read from the stored text; the words printed are the projection's (a masked caller never sees the stored text).
            String label = RuleLabel.of(String.valueOf(rule.number()), shown(rule.name(), identity.get("name")), shown(rule.comment(), identity.get("comment")));
            var safe = searchable(map(assessment), masked);
            List<?> safeFindings = safe.get("findings") instanceof List<?> list ? list : List.of();
            String[] scheduleCells = null;   // read once per rule, only when a finding of the rule is written
            for (int i = 0; i < assessment.findings().size(); i++) {
                var finding = assessment.findings().get(i);
                if ((!cls.isEmpty() && !cls.equals(finding.findingClass())) || (!severity.isEmpty() && !severity.equals(finding.severity()))) continue;
                Map<?, ?> projected = i < safeFindings.size() && safeFindings.get(i) instanceof Map<?, ?> m ? m : Map.of();
                if (scheduleCells == null) {
                    var time = ruleSchedules(rule, snapshot, analysis, now);
                    var states = scheduleStates(time, now, analysis);
                    var judgement = PolicyRulesCsv.scheduleCells(states, time.schedules().size());
                    scheduleCells = new String[] {PolicyHygieneScheduleWords.endCell(time.schedules()), PolicyHygieneScheduleWords.stateCell(states),
                        judgement[0], judgement[1], judgement[2], judgement[3]};
                }
                var fields = Arrays.asList(label, rule.number(), projected.get("findingClass"), projected.get("severity"),
                    PolicyHygiene.ZERO_HITS_NO_LAST_HIT.equals(finding.evidence()) ? PolicyZeroHits.sentence(oldestFirstHit) : projected.get("evidence"),
                    safe.get("coveringRuleId"), safe.get("counterWindow"), safe.get("hitSource"), safe.get("hitsCollectedAt"),
                    safe.get("timeStatus"), safe.get("expiring"), scheduleCells[0], scheduleCells[1], scheduleCells[2], scheduleCells[3], scheduleCells[4], scheduleCells[5]);
                csv.append(fields.stream().map(PolicyQueryService::csvCell).collect(java.util.stream.Collectors.joining(","))).append("\r\n");
            }
        }
        return csv.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
    /** Header of {@link #insightsCsv}: fixed order, one row per insight, the rule cells joined with "; " in the insight's own rule order. */
    static final String INSIGHTS_CSV_HEADER = "Insight id,Type,Evidence grade,Can be raised to,Needs,Scope,Rule numbers,Rule names,Rule ids,Rule roles,Object ids,Caveats,Evidence,Schedule state,Schedule end,Object scope,Evidence collected"
        + ",Seen in logs state,Seen in logs last day (UTC),Covered log days,Hits,Last hit,Install-on,Comment preview\r\n";
    /**
     * Policy Insights: the insight list of {@link #insights} as CSV (design section 8 item 2), every insight that matches the
     * filters in the list's order, unpaged. The columns are the closed-vocabulary and name fields the list already returns for
     * one insight; a masked caller gets the AIView projection of the same rows (the one the JSON list receives), so no column
     * carries more than the list. The last two columns, "Schedule state" and "Schedule end", say in words what an I9 insight's
     * counter stores (empty for every other type; {@link PolicyInsights#scheduleStateWord}). The two after them, "Object scope" and
     * "Evidence collected", say for a Palo Alto I11 or I12 row which scope the object is defined in ("Shared", the device group name
     * the list carries, or "UNKNOWN") and when that scope was collected (ISO instant; empty when absent); both are empty for every
     * other row. An I11 row's Caveats cell ends with the where-used evidence gaps its counter names (contract PANINV-14).
     * A Check Point I10 row's Caveats cell ends with the two sentences of {@link PolicyCpUnusedCaveat}.
     * An unsupported package answers the header row only, never invented rows. The last three columns, "Seen in logs state",
     * "Seen in logs last day (UTC)" and "Covered log days", carry the usage ledger's log evidence of an I10 row's rule (closed
     * state word, UTC day, covered-day count; {@link #insightsCsv(PolicySnapshot, String, String, int, boolean, java.util.function.Function)});
     * this overload has no ledger, so they are empty. The "Rule names" cell is the name part of the one rule label
     * ({@link RuleLabel#text}: the name, else the rule's comment read from the snapshot by rule id); a masked caller's cell is the
     * masked name only, the comment stays withheld. The last four columns carry the counter facts of the queue screens: "Hits"
     * and "Last hit" (an I6 or I9 row, as the manager reported them; "no counter returned" when it sent none), "Install-on" (an
     * I9 row: the target names, or the word UNKNOWN) and "Comment preview" (an I8 row); empty for every other type.
     */
    public byte[] insightsCsv(PolicySnapshot snapshot, String type, String grade, int days, boolean masked) {
        return insightsCsv(snapshot, type, grade, days, masked, null);
    }
    /**
     * The same file with the usage ledger's log evidence on every I10 row, built the way {@link #rulesCsv} builds its ledger columns:
     * {@code ledger} maps the rule ids of the I10 rows to their ledger entries (one call for the whole file; it lives in the caller
     * because the ledger view depends on this service). Closed words only: the state word, the last day seen (a UTC calendar day)
     * and the covered days. Every other insight type leaves the three cells empty. A null function, a call that throws, a rule the
     * answer does not hold and an entry the ledger could not read all leave them empty, never 0 and never "not seen", and the file
     * still downloads with one header and the same rows. The cells are closed words, days and counts the rule-usage ledger route
     * serves to the same caller, so a masked caller gets no more than the masked list and that route carry.
     */
    public byte[] insightsCsv(PolicySnapshot snapshot, String type, String grade, int days, boolean masked,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger) {
        StringBuilder csv = new StringBuilder(INSIGHTS_CSV_HEADER);
        if (PolicyInsights.VENDORS.contains(snapshot.metadata().vendor())) {
            var rows = insightReport(snapshot, days).insights().stream().filter(i -> type.isEmpty() || i.type().equals(type))
                .filter(i -> grade.isEmpty() || i.grade().equals(grade)).map(this::insightRow).toList();
            // The ledger is asked once, for the rules of the I10 rows, from the unmasked rows (the ids are the snapshot's own).
            Map<String, RouRuleLedgerView.RuleLedger> entries = ledgerEntriesOfI10Rows(rows, ledger);
            String oldestFirstHit = PolicyZeroHits.oldestFirstHit(snapshot);
            List<String> ledgerIds = rows.stream().map(r -> ledgerRuleId(r.get("rules"))).toList(); // by row position: masking keeps the order
            int position = 0;
            // The same projection the JSON list gets: the rows masked in the context of the list body.
            List<?> safeRows = rows;
            if (masked) {
                Map<String, Object> wrapper = new LinkedHashMap<>(); wrapper.put("insights", rows);
                safeRows = (List<?>) ((Map<?, ?>) PolicyPrivacy.mask(wrapper, "", names, ips)).get("insights");
            }
            Map<String, String> comments = new HashMap<>();
            if (!masked) for (Section section : snapshot.sections()) for (Rule rule : section.rules()) comments.putIfAbsent(rule.id(), rule.comment());
            for (Object item : safeRows) {
                String ledgerId = position < ledgerIds.size() ? ledgerIds.get(position) : null;
                position++;
                Map<?, ?> row = (Map<?, ?>) item;
                List<?> rules = row.get("rules") instanceof List<?> l ? l : List.of();
                Map<?, ?> raise = row.get("raiseTo") instanceof Map<?, ?> m ? m : Map.of();
                Map<?, ?> counter = row.get("counter") instanceof Map<?, ?> m ? m : Map.of();
                var fields = Arrays.asList(row.get("insightId"), row.get("insightType"), row.get("evidenceGrade"), raise.get("evidenceGrade"), raise.get("insightNeeds"),
                    row.get("insightScope"), joinField(rules, "number"), ruleNames(rules, comments), joinField(rules, "ruleId"), joinField(rules, "insightRole"),
                    joinList(row.get("objectIds")), caveatsCell(snapshot.metadata().vendor(), String.valueOf(row.get("insightType")), row.get("insightCaveats"), counter), joinList(row.get("evidence")),
                    PolicyInsights.scheduleStateWord(String.valueOf(row.get("insightType")), counter), PolicyInsights.scheduleEndWord(String.valueOf(row.get("insightType")), counter),
                    objectScopeWord(String.valueOf(row.get("insightType")), counter), evidenceCollectedWord(String.valueOf(row.get("insightType")), counter),
                    insightLedgerCell(String.valueOf(row.get("insightType")), ledgerId, entries, 0), insightLedgerCell(String.valueOf(row.get("insightType")), ledgerId, entries, 1),
                    insightLedgerCell(String.valueOf(row.get("insightType")), ledgerId, entries, 2),
                    insightFactCell(String.valueOf(row.get("insightType")), counter, 0), lastHitCell(String.valueOf(row.get("insightType")), counter, oldestFirstHit),
                    insightFactCell(String.valueOf(row.get("insightType")), counter, 2), insightFactCell(String.valueOf(row.get("insightType")), counter, 3));
                csv.append(fields.stream().map(PolicyQueryService::csvCell).collect(java.util.stream.Collectors.joining(","))).append("\r\n");
            }
        }
        return csv.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
    /** The ledger entries of the rules of the I10 rows, by rule id; empty when there is no ledger, no I10 row, or the call failed (every cell then reads empty). */
    private static Map<String, RouRuleLedgerView.RuleLedger> ledgerEntriesOfI10Rows(List<Map<String, Object>> rows,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger) {
        Map<String, RouRuleLedgerView.RuleLedger> entries = new HashMap<>();
        if (ledger == null) return entries;
        List<String> ids = rows.stream().filter(row -> "I10".equals(row.get("insightType"))).map(row -> ledgerRuleId(row.get("rules")))
            .filter(id -> id != null).distinct().toList();
        if (ids.isEmpty()) return entries;
        try {
            var answer = ledger.apply(ids);
            if (answer != null) for (var entry : answer) if (entry != null && entry.ruleId() != null) entries.putIfAbsent(entry.ruleId(), entry);
        } catch (RuntimeException unreadable) {
            entries.clear(); // the file still downloads; the three cells stay empty
        }
        return entries;
    }
    private static String ledgerRuleId(Object rules) {
        return rules instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> first && first.get("ruleId") instanceof String id && !id.isBlank() ? id : null;
    }
    /**
     * One of the three ledger cells of an insight row: 0 the state word, 1 the last day seen (UTC), 2 the covered days. Empty for any
     * type but I10, for a rule the ledger did not answer for, and for an entry that says it could not be read; the figures are empty
     * where {@link PolicyRulesCsv#ledgerCells} leaves them empty (no uploaded day, unknown), so an absence never reads as 0.
     */
    private static String insightLedgerCell(String insightType, String ruleId, Map<String, RouRuleLedgerView.RuleLedger> entries, int which) {
        if (!"I10".equals(insightType)) return "";
        var entry = ruleId == null ? null : entries.get(ruleId);
        if (entry == null) return "";
        if (entry.state() == RouRuleLedgerView.State.UNKNOWN && (entry.reason() == RouRuleLedgerView.Reason.LEDGER_UNREADABLE
                || entry.reason() == RouRuleLedgerView.Reason.SNAPSHOT_UNREADABLE)) return "";
        String[] cells = PolicyRulesCsv.ledgerCells(entry);
        return cells[which == 0 ? 0 : which == 1 ? 1 : 5];
    }
    /** The word of an I6 or I9 "Hits" cell whose counter the manager did not return (a collection fact, never 0). */
    static final String NO_COUNTER_RETURNED = "no counter returned";
    /**
     * The Rule names cell: per rule the name part of the one rule label ({@link RuleLabel#text}), the comment read by rule id from
     * {@code comments} (empty for a masked caller, whose rows carry the masked name only), joined with "; " in the insight's rule order.
     */
    private static String ruleNames(List<?> rules, Map<String, String> comments) {
        return rules.stream().map(r -> {
            if (!(r instanceof Map<?, ?> row)) return "";
            String name = row.get("name") == null ? null : String.valueOf(row.get("name"));
            String comment = row.get("ruleId") instanceof String id ? comments.get(id) : null;
            return RuleLabel.text(name, comment);
        }).collect(java.util.stream.Collectors.joining("; "));
    }
    /**
     * One of the four counter-fact cells of an insight row: 0 hits, 1 last hit (I6 and I9 rows), 2 install-on (I9), 3 comment preview
     * (I8); empty for every other type. Hits are the manager's own number, "no counter returned" when it sent none.
     */
    private static String insightFactCell(String insightType, Map<?, ?> counter, int which) {
        boolean hitRow = "I6".equals(insightType) || "I9".equals(insightType);
        return switch (which) {
            case 0 -> !hitRow ? "" : counter.get("hits") instanceof Number n ? String.valueOf(n.longValue()) : NO_COUNTER_RETURNED;
            case 1 -> hitRow && counter.get("lastHit") instanceof String at ? at : "";
            case 2 -> "I9".equals(insightType) ? installOnCell(counter.get("installOn")) : "";
            default -> "I8".equals(insightType) && counter.get("commentPreview") instanceof String text ? text : "";
        };
    }
    /** The "Last hit" cell: a zero-hit I6 or I9 row carries the sentence of {@link PolicyZeroHits}, never an empty cell. */
    private static String lastHitCell(String insightType, Map<?, ?> counter, String oldestFirstHit) {
        String cell = insightFactCell(insightType, counter, 1);
        boolean hitRow = "I6".equals(insightType) || "I9".equals(insightType);
        return hitRow && PolicyZeroHits.applies(counter.get("hits"), counter.get("lastHit")) ? PolicyZeroHits.sentence(oldestFirstHit) : cell;
    }
    private static String installOnCell(Object installOn) {
        if (!(installOn instanceof List<?> list) || list.isEmpty()) return PolicyInsights.INSTALL_ON_UNKNOWN;
        return list.stream().map(e -> e instanceof Map<?, ?> m && m.get("name") != null ? String.valueOf(m.get("name"))
                : e instanceof String word && !word.isBlank() ? word : PolicyInsights.INSTALL_ON_UNKNOWN)
            .collect(java.util.stream.Collectors.joining("; "));
    }
    private static String joinField(List<?> maps, String key) {
        return maps.stream().map(m -> m instanceof Map<?, ?> row && row.get(key) != null ? String.valueOf(row.get(key)) : "").collect(java.util.stream.Collectors.joining("; "));
    }
    private static String joinList(Object value) {
        return value instanceof List<?> list ? list.stream().map(String::valueOf).collect(java.util.stream.Collectors.joining("; ")) : "";
    }
    private static boolean panObjectInsight(String insightType) { return "I11".equals(insightType) || "I12".equals(insightType); }
    /** The Caveats cell: the insight's caveats, and for an I11 row the where-used evidence gaps its counter names (the sentence the screen shows when none is named, never silence). */
    private static String caveatsCell(String vendor, String insightType, Object caveats, Map<?, ?> counter) {
        String cell = joinList(caveats);
        if ("I10".equals(insightType) && PolicyCpUnusedCaveat.applies(vendor)) {
            String sentences = String.join(" ", PolicyCpUnusedCaveat.SENTENCES);
            return cell.isEmpty() ? sentences : cell + "; " + sentences;
        }
        if (!"I11".equals(insightType)) return cell;
        String reasons = joinList(counter.get("usageReasons"));
        if (reasons.isEmpty()) reasons = "Where-used evidence is incomplete.";
        return cell.isEmpty() ? reasons : cell + "; " + reasons;
    }
    /** The scope of a Palo Alto object row: "Shared", the device group name as the list carries it (masked for AIView), or "UNKNOWN"; "" for a row without an object scope. */
    static String objectScopeWord(String insightType, Map<?, ?> counter) {
        if (!panObjectInsight(insightType) || !(counter.get("scopeKind") instanceof String kind)) return "";
        if ("SHARED".equals(kind)) return "Shared";
        return "DEVICE_GROUP".equals(kind) && counter.get("scopeName") instanceof String name && !name.isBlank() ? name : "UNKNOWN";
    }
    /** When the scope's evidence was collected, as the stored ISO instant; "" when the row has none. */
    static String evidenceCollectedWord(String insightType, Map<?, ?> counter) {
        return panObjectInsight(insightType) && counter.get("collectedAt") instanceof String at ? at : "";
    }
    /** Rows the rules export holds at most; a test hook ({@link #rulesCsvCap}) lowers it. */
    private volatile int rulesCsvCap = PolicyRulesCsv.MAX_ROWS;
    /** Test hook: the largest number of rule rows {@link #rulesCsv} writes (the cap line and flag follow it). */
    public PolicyQueryService rulesCsvCap(int cap) { this.rulesCsvCap = cap; return this; }
    /** The rules export: the file bytes and whether more rules matched than the file holds ({@code X-Rows-Capped}). */
    public record RulesCsv(byte[] body, boolean capped, boolean cellsCut) {}
    /**
     * The rules the list route would return for the same query, usage filter, hit days and sort, as one CSV file (one row per
     * rule, no paging, at most {@link PolicyRulesCsv#MAX_ROWS}). The matching is the one {@link #page} runs (the query is compiled
     * against the masked snapshot for a masked caller), the cells come from the list's own projection, and a masked caller's
     * whole body goes through {@link PolicyPrivacy#mask} before a cell is written. An invalid query or sort is an
     * {@link IllegalArgumentException}, as for the list.
     */
    public RulesCsv rulesCsv(PolicySnapshot snapshot, String query, boolean masked, String hitFilter, int days, String sort, String order) {
        return rulesCsv(snapshot, query, masked, hitFilter, days, sort, order, null);
    }
    /**
     * The same file with the usage ledger's "Seen in logs" evidence appended to every row (eleven columns after the counters).
     * {@code ledger} maps the rule ids of the written rows to their ledger entries (one call for the whole file); it lives in the
     * caller because the ledger view depends on this service. A call that throws or answers nothing for a rule gives UNKNOWN /
     * LEDGER_UNREADABLE for it, never a failed download. A null {@code ledger} writes the 22 counter columns only.
     */
    public RulesCsv rulesCsv(PolicySnapshot snapshot, String query, boolean masked, String hitFilter, int days, String sort, String order,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger) {
        return rulesCsv(snapshot, query, masked, hitFilter, days, sort, order, ledger, "");
    }
    /**
     * The same file narrowed by the usage ledger state ({@code logState}, one of {@link RouRuleLedgerView.State}; empty = no
     * narrowing), applied after the query and usage filters and before sorting, so the rows and the cap count the narrowed list.
     * The one {@code ledger} call that narrows also fills the "Seen in logs" columns (never a second read). An unreadable or absent
     * ledger narrows nothing (every rule is written, its columns UNKNOWN / LEDGER_UNREADABLE). An unknown state is an
     * {@link IllegalArgumentException}.
     */
    public RulesCsv rulesCsv(PolicySnapshot snapshot, String query, boolean masked, String hitFilter, int days, String sort, String order,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger, String logState) {
        return rulesCsv(snapshot, query, masked, hitFilter, days, sort, order, ledger, logState, false);
    }
    /**
     * The same file; {@code contents} appends what the Sources, Destinations and Services objects contain ({@link PolicyRuleContents}),
     * read from the stored objects and, for a masked caller, from the masked copy of them.
     */
    public RulesCsv rulesCsv(PolicySnapshot snapshot, String query, boolean masked, String hitFilter, int days, String sort, String order,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger, String logState, boolean contents) {
        return rulesCsv(snapshot, query, masked, hitFilter, days, sort, order, ledger, logState, contents, null);
    }
    /** What the unsorted file needs of an analysis: the joined objects the schedules are read from and the expiring horizon. */
    record Reading(Map<String, PolicyObject> objects, java.time.Duration horizon) {
        int horizonDays() { return (int) horizon.toDays(); }
    }
    /**
     * The unmasked cells of the rules file, for the Excel export ({@link PolicyRulesXlsx}): the same rules, order, cap and cell
     * values as {@link #rulesCsv}. There is no masked form; the route refuses a masked caller.
     */
    PolicyRulesCsv.Table rulesTable(PolicySnapshot snapshot, String query, String hitFilter, int days, String sort, String order,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger, String logState, boolean contents) {
        return rulesRows(snapshot, query, false, hitFilter, days, sort, order, ledger, logState, contents, null);
    }
    private RulesCsv rulesCsv(PolicySnapshot snapshot, String query, boolean masked, String hitFilter, int days, String sort, String order,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger, String logState, boolean contents, Reading given) {
        var table = rulesRows(snapshot, query, masked, hitFilter, days, sort, order, ledger, logState, contents, given);
        return new RulesCsv(PolicyRulesCsv.csv(table), table.capped(), table.cellsCut());
    }
    /**
     * The hygiene analysis (shadowing and the rest) runs only for a sorted file; an unsorted one reads the joined objects
     * and the horizon directly, the same values the analysis would carry. {@code given} supplies them for the download of
     * all policies, which reads each domain's inventory once.
     */
    private PolicyRulesCsv.Table rulesRows(PolicySnapshot snapshot, String query, boolean masked, String hitFilter, int days, String sort, String order,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger, String logState, boolean contents, Reading given) {
        if (!validRuleSort(sort, order)) throw new IllegalArgumentException("Invalid rule sort");
        if (!validLogState(logState)) throw new IllegalArgumentException("Invalid log state");
        int cap = rulesCsvCap;
        var now = requestInstant();
        String sortKey = sort == null ? "" : sort.strip();
        var hygiene = sortKey.isEmpty() ? null : analysis(snapshot, days, now);
        var reading = hygiene != null ? new Reading(joinedObjects(snapshot, hygiene), hygiene.expiringHorizon()) : given != null ? given
            : new Reading(breadthObjects(snapshot, evidenceIndex(snapshot), scheduleZone(snapshot)), horizon());
        PolicySnapshot searchable = snapshot;
        if (masked) searchable = mapper.convertValue(PolicyPrivacy.mask(map(snapshot), "", names, ips), PolicySnapshot.class);
        // The names searched are the (masked) snapshot's; the schedule terms read the joined objects the Time column reads, at the one request instant.
        var predicate = PolicyRuleQuery.compile(query, searchable.objects(), reading.objects(), now, snapshot.metadata().vendor(), reading.horizon());
        Set<String> matches = searchable.sections().stream().flatMap(s -> s.rules().stream()).filter(predicate)
                .map(Rule::id).collect(java.util.stream.Collectors.toSet());
        List<Rule> matching = snapshot.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> matches.contains(r.id()))
            .filter(r -> hitMatches(r, hitFilter, days)).toList();
        var narrowed = narrowByLog(matching, logState, ledger);
        matching = narrowed.rules();
        Map<String, Section> ruleSections = new HashMap<>();
        for (Section s : snapshot.sections()) for (Rule r : s.rules()) ruleSections.put(r.id(), s);
        if (!sortKey.isEmpty()) {
            Map<String, Rule> searchableRules = new HashMap<>();
            for (Section s : searchable.sections()) for (Rule r : s.rules()) searchableRules.put(r.id(), r);
            matching = matching.stream().sorted(ruleComparator(searchableRules, searchable.objects(), hygiene, sortKey, order,
                    now, reading.objects(), snapshot.metadata().vendor())).toList();
        }
        List<Rule> written = matching.size() > cap ? matching.subList(0, cap) : matching;
        // Consecutive rules of one section share a section entry, as the sorted list does.
        List<Map<String, Object>> sections = new ArrayList<>();
        Section current = null; List<Map<String, Object>> currentRules = null;
        for (Rule rule : written) {
            Section section = ruleSections.get(rule.id());
            if (current == null || current != section) {
                currentRules = new ArrayList<>();
                Map<String, Object> view = new LinkedHashMap<>();
                view.put("id", section.id()); view.put("name", section.name()); view.put("source", section.source());
                view.put("parentRuleId", section.parentRuleId()); view.put("rules", currentRules);
                putLayerEnd(view, snapshot, section);
                view.put("rulebase", PolicySnapshot.rulebaseKind(snapshot.metadata(), section).name());
                sections.add(view); current = section;
            }
            var view = map(rule);
            var time = PolicyRuleMetrics.time(rule, reading.objects(), now, snapshot.metadata().vendor(), reading.horizon());
            view.put("timeStatus", time.status()); view.put("expiring", time.expiring());
            view.put("expiringHorizonDays", reading.horizonDays());
            if ("unknown".equals(time.status()) && time.zoneUnknown()) view.put("timeStatusReason", TIME_STATUS_REASON_ZONE);
            view.put("schedules", time.schedules().stream().map(this::map).toList());
            view.put("scheduleStates", time.schedules().stream().map(schedule -> PolicyScheduleState.of(schedule, now, reading.horizon())).toList());
            var selectors = firewalls == null ? List.<Map<String, Object>>of() : firewalls.ruleSelectors(rule.extras());
            if (!selectors.isEmpty()) view.put("targetDevices", selectors);
            currentRules.add(view);
        }
        Set<String> objectIds = new LinkedHashSet<>();
        collectRuleObjectIds(written, objectIds);
        List<Map<String, Object>> objects = objectIds.stream().filter(snapshot.objects()::containsKey).map(id -> { var object = snapshot.objects().get(id);
            return map(new PolicyObject(object.id(), object.name(), object.type(), List.of(), List.of(), object.status(), object.schedule())); }).toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("metadata", snapshotMetadata(snapshot));
        body.put("sections", sections); body.put("objects", objects);
        @SuppressWarnings("unchecked")
        Map<String, Object> projected = masked ? (Map<String, Object>) PolicyPrivacy.mask(body, "", names, ips) : body;
        Map<String, RouRuleLedgerView.RuleLedger> entries = null;
        if (ledger != null && narrowed.entries() != null) {
            entries = narrowed.entries(); // the call that narrowed the list already holds every written rule
        } else if (ledger != null) {
            entries = new HashMap<>();
            try {
                var answer = ledger.apply(written.stream().map(Rule::id).distinct().toList());
                if (answer != null) for (var entry : answer) if (entry != null && entry.ruleId() != null) entries.putIfAbsent(entry.ruleId(), entry);
            } catch (RuntimeException unreadable) {
                entries.clear(); // the file still downloads; every row reads UNKNOWN / LEDGER_UNREADABLE
            }
        }
        var resolver = contents ? new PolicyRuleContents(snapshot.objects(), searchable.objects(), masked) : null;
        return PolicyRulesCsv.table(projected, matching.size(), cap, entries, resolver);
    }
    static String csvCell(Object value) {
        String text = value == null ? "" : String.valueOf(value);
        if (text.matches("(?s)^[\\s\\p{Cc}]*[=+@-].*") || text.startsWith("\t") || text.startsWith("\r") || text.startsWith("\n")) text = "'" + text;
        return "\"" + text.replace("\"", "\"\"") + "\"";
    }
    private final PolicyProposalView proposals = new PolicyProposalView(hygieneSlots);
    /** Policy Insights phase P2 step c-2c: the read-only reorder proposal of one Check Point or Palo Alto package (cached per snapshot). */
    public PolicyResponse proposal(PolicySnapshot snapshot, int days) { return proposals.response(snapshot, days); }
    /** The same proposal with the operator's choice (decision record Q9) to include the Check Point moves that leave a section. */
    public PolicyResponse proposal(PolicySnapshot snapshot, int days, boolean acrossSections) { return proposals.response(snapshot, days, acrossSections); }
    /**
     * Policy Insights cleanup step 5 (Flow 10, Q32): the pre-change what-if check of one planned rule over the stored snapshot. Stateless:
     * stores nothing, caches nothing under the stored snapshot's id, contacts no device. {@code zone} may be null (the Zone Matrix
     * check then answers NOT_EVALUABLE). A malformed request is a {@link PolicyWhatIf.Invalid}.
     */
    PolicyResponse whatIf(PolicySnapshot snapshot, Map<String, Object> body, PolicyWhatIf.ZoneCheck zone, boolean masked) {
        var result = PolicyWhatIf.assess(snapshot, PolicyWhatIf.parse(body), this::whatIfAnalysis, zone, masked);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("whatIf", result);
        return new PolicyResponse(out);
    }
    /** The same check as the POL-01 what-if CSV proof; a masked caller's file carries the masked body, exactly like the JSON answer. */
    byte[] whatIfCsv(PolicySnapshot snapshot, Map<String, Object> body, PolicyWhatIf.ZoneCheck zone, boolean masked) {
        var result = PolicyWhatIf.assess(snapshot, PolicyWhatIf.parse(body), this::whatIfAnalysis, zone, masked);
        @SuppressWarnings("unchecked")
        Map<String, Object> safe = masked ? (Map<String, Object>) PolicyWhatIf.mask(result, "whatIf", names) : result;
        return PolicyWhatIf.csv(safe, requestInstant());
    }
    /**
     * The engines' answer for the what-if check. The stored snapshot reuses the Insights screen's cached analysis; the hypothetical
     * one (the stored snapshot plus the candidate, which carries the same package id) is computed outside every cache, one analysis
     * slot per pass like {@link #countReport}, without the object index or the usage ledger (I11 to I14 are not part of this check).
     */
    PolicyWhatIf.Analysis whatIfAnalysis(PolicySnapshot snapshot, boolean hypothetical) {
        int days = unusedDays();
        if (!hypothetical) return new PolicyWhatIf.Analysis(insightReport(snapshot, days), analysis(snapshot, days));
        var now = requestInstant();
        var horizon = horizon();
        PolicyHygiene.Result hygiene = slot(() -> compute(snapshot, days, now, horizon));
        PolicyUnionCover.Result union = slot(() -> PolicyUnionCover.analyze(snapshot, hygiene));
        PolicyPartialShadow.Result partial = slot(() -> PolicyPartialShadow.analyze(snapshot, hygiene, union));
        PolicyMerge.Result merge = slot(() -> PolicyMerge.analyze(snapshot));
        PolicyReorder.Result reorder = slot(() -> PolicyReorder.analyze(snapshot, partial));
        return new PolicyWhatIf.Analysis(PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), days, union, partial, merge, reorder), hygiene);
    }
    /**
     * Policy Insights cleanup step 6 (Flow 12, Q33): read-only rule-ordering recommendations combining collected hit counts,
     * cited official vendor guidance and I7 crossed-rule equivalence checks. Reuses the cached analysis; stores nothing.
     */
    PolicyResponse ruleOrdering(PolicySnapshot snapshot, boolean masked) {
        var result = computeRuleOrdering(snapshot);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ruleOrdering", result);
        return new PolicyResponse(out);
    }
    /** The same recommendations as the POL-01 Report.0 CSV export; a masked caller gets the masked projection. */
    byte[] ruleOrderingCsv(PolicySnapshot snapshot, boolean masked) {
        var result = computeRuleOrdering(snapshot);
        @SuppressWarnings("unchecked")
        Map<String, Object> safe = masked ? (Map<String, Object>) PolicyRuleOrdering.mask(result, names) : result;
        return PolicyRuleOrdering.csv(safe, requestInstant());
    }
    private Map<String, Object> computeRuleOrdering(PolicySnapshot snapshot) {
        int days = unusedDays();
        var now = requestInstant();
        var horizon = horizon();
        PolicyHygiene.Result hygiene = slot(() -> compute(snapshot, days, now, horizon));
        PolicyUnionCover.Result union = slot(() -> PolicyUnionCover.analyze(snapshot, hygiene));
        PolicyPartialShadow.Result partial = slot(() -> PolicyPartialShadow.analyze(snapshot, hygiene, union));
        PolicyReorder.Result reorder = slot(() -> PolicyReorder.analyze(snapshot, partial));
        return PolicyRuleOrdering.assess(snapshot, reorder);
    }
    /** Policy Insights Part R lane R-3: stateless interactive subset reorder and merge preview (stores nothing, caches nothing, contacts no device). */
    public PolicyResponse proposalPreview(PolicySnapshot snapshot, List<String> moveRuleIds, List<String> mergeSurvivingRuleIds,
            boolean acrossSections, int days) {
        return proposals.preview(snapshot, moveRuleIds, mergeSurvivingRuleIds, acrossSections, days);
    }

    public PolicyResponse page(PolicySnapshot snapshot, int page, String query, boolean masked) {
        return page(snapshot, page, query, masked, "", unusedDays(), "", "");
    }
    public PolicyResponse page(PolicySnapshot snapshot, int page, String query, boolean masked, String hitFilter, int days) {
        return page(snapshot, page, query, masked, hitFilter, days, "", "");
    }
    public PolicyResponse page(PolicySnapshot snapshot, int page, String query, boolean masked, String hitFilter, int days, String sort, String order) {
        return page(snapshot, page, query, masked, hitFilter, days, sort, order, "", null);
    }
    /**
     * The same page narrowed by the usage ledger state ({@code logState}; empty = no narrowing), applied after the query and usage
     * filters and before sorting and paging, so {@code total} and the page count the narrowed list. {@code ledger} is called once
     * for the rules that survived the other filters; it lives in the caller because the ledger view depends on this service. The
     * answer carries {@code logFilter: {state, matched, evaluated, unreadable}}; when the ledger cannot be read (or is absent) no
     * rule is told apart: every rule stays in the list, {@code matched} is 0 and {@code unreadable} is true. An unknown state is an
     * {@link IllegalArgumentException}.
     */
    public PolicyResponse page(PolicySnapshot snapshot, int page, String query, boolean masked, String hitFilter, int days, String sort, String order,
            String logState, java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger) {
        if (!validRuleSort(sort, order)) throw new IllegalArgumentException("Invalid rule sort");
        if (!validLogState(logState)) throw new IllegalArgumentException("Invalid log state");
        var now = requestInstant();
        var hygiene = analysis(snapshot, days, now);
        // Only a query or a sort reads names. A masked caller's are matched and ordered on a masked view of just what they read.
        PolicySnapshot searchable = snapshot;
        if (masked && (!query.isEmpty() || sort != null && !sort.isBlank()))
            searchable = maskedSearchView(snapshot, query, sort == null ? "" : sort.strip());
        // The names searched are the (masked) snapshot's; the schedule terms read the joined objects the Time column reads, at the one request instant.
        var predicate = PolicyRuleQuery.compile(query, searchable.objects(), joinedObjects(snapshot, hygiene), now, snapshot.metadata().vendor(), hygiene.expiringHorizon());
        Set<String> matches = searchable.sections().stream().flatMap(s -> s.rules().stream()).filter(predicate)
                .map(Rule::id).collect(java.util.stream.Collectors.toSet());
        List<Rule> matching = snapshot.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> matches.contains(r.id()))
            .filter(r -> hitMatches(r, hitFilter, days)).toList();
        var narrowed = narrowByLog(matching, logState, ledger);
        matching = narrowed.rules();
        String sortKey = sort == null ? "" : sort.strip();
        List<Map<String, Object>> sections = new ArrayList<>();
        Set<String> objectIds = new LinkedHashSet<>();
        if (sortKey.isEmpty()) {
            Set<String> ids = new HashSet<>();
            matching.stream().skip((long) page * 200).limit(200).forEach(r -> ids.add(r.id()));
            for (Section section : snapshot.sections()) {
                List<Rule> rules = section.rules().stream().filter(r -> ids.contains(r.id())).toList();
                collectRuleObjectIds(rules, objectIds);
                Map<String, Object> view = map(new Section(section.id(), section.name(), section.source(), section.parentRuleId(), rules));
                view.put("rules", rules.stream().map(r -> ruleView(r, snapshot, hygiene, now)).toList());
                view.put("total", section.rules().size());
                putLayerEnd(view, snapshot, section);
                sections.add(view);
            }
        } else {
            Map<String, Rule> searchableRules = new HashMap<>();
            for (Section s : searchable.sections()) for (Rule r : s.rules()) searchableRules.put(r.id(), r);
            Map<String, Section> ruleSections = new HashMap<>();
            for (Section s : snapshot.sections()) for (Rule r : s.rules()) ruleSections.put(r.id(), s);
            List<Rule> sortedPage = matching.stream()
                .sorted(ruleComparator(searchableRules, searchable.objects(), hygiene, sortKey, order,
                        now, joinedObjects(snapshot, hygiene), snapshot.metadata().vendor()))
                .skip((long) page * 200).limit(200).toList();
            collectRuleObjectIds(sortedPage, objectIds);
            if (sortedPage.isEmpty()) {
                for (Section section : snapshot.sections()) {
                    Map<String, Object> view = map(new Section(section.id(), section.name(), section.source(), section.parentRuleId(), List.of()));
                    view.put("rules", List.of());
                    view.put("total", section.rules().size());
                    putLayerEnd(view, snapshot, section);
                    sections.add(view);
                }
            } else {
                Set<String> seenSectionIds = new HashSet<>();
                Section currentSection = null;
                List<Rule> currentRules = new ArrayList<>();
                for (Rule rule : sortedPage) {
                    Section section = ruleSections.get(rule.id());
                    if (currentSection != null && !currentSection.id().equals(section.id())) {
                        sections.add(sortedSectionView(currentSection, currentRules, snapshot, hygiene, now, seenSectionIds, sections.size()));
                        currentRules = new ArrayList<>();
                    }
                    currentSection = section;
                    currentRules.add(rule);
                }
                if (currentSection != null) {
                    sections.add(sortedSectionView(currentSection, currentRules, snapshot, hygiene, now, seenSectionIds, sections.size()));
                }
            }
        }
        List<Map<String, Object>> objects = objectIds.stream().filter(snapshot.objects()::containsKey)
                .map(id -> { var object = snapshot.objects().get(id);
                    return map(new PolicyObject(object.id(), object.name(), object.type(), List.of(), List.of(), object.status(), object.schedule())); }).toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("metadata", snapshotMetadata(snapshot));
        body.put("policyKind", snapshot.sections().stream().anyMatch(s -> s.name().equals("Local rules")) ? "LOCAL_FIREWALL" : "MANAGEMENT");
        body.put("failures", snapshot.failures().stream().map(this::map).toList());
        body.put("sections", sections); body.put("objects", objects);
        body.put("expiringHorizonDays", hygiene.expiringHorizonDays());
        body.put("page", page); body.put("pageSize", 200); body.put("total", matching.size());
        // The whole policy by rulebase, whatever the query matched: "total" counts the matching rules of every rulebase together.
        var ruleCounts = new LinkedHashMap<String, Object>();
        putRuleCounts(ruleCounts, snapshot.ruleCounts());
        body.put("ruleCounts", ruleCounts);
        if (narrowed.info() != null) body.put("logFilter", narrowed.info());
        return new PolicyResponse(body);
    }
    /** The states the usage ledger gives a rule (closed; {@link RouRuleLedgerView.State}). */
    static final Set<String> LOG_STATES = java.util.Arrays.stream(RouRuleLedgerView.State.values()).map(Enum::name)
        .collect(java.util.stream.Collectors.toUnmodifiableSet());
    /** True for the empty "no narrowing" value and for each closed ledger state; anything else is invalid input. */
    public static boolean validLogState(String logState) { return logState == null || logState.isEmpty() || LOG_STATES.contains(logState); }
    /** The rules left after the ledger narrowing, the {@code logFilter} block of the answer and the ledger entries read (null when none were). */
    private record LogNarrowed(List<Rule> rules, Map<String, Object> info, Map<String, RouRuleLedgerView.RuleLedger> entries) {}
    /**
     * Narrows {@code rules} to those the usage ledger gives {@code logState}. One ledger call for the whole list; a rule the
     * ledger has no entry for counts as UNKNOWN. An exception, an empty answer for a non-empty list, a missing function or an
     * entry whose reason says the ledger or the snapshot could not be read means no rule can be told apart: nothing is
     * dropped, {@code matched} is 0 and {@code unreadable} is true (never an empty list that looks like "nothing to see").
     */
    private static LogNarrowed narrowByLog(List<Rule> rules, String logState,
            java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger) {
        if (logState == null || logState.isEmpty()) return new LogNarrowed(rules, null, null);
        Map<String, RouRuleLedgerView.RuleLedger> entries = new HashMap<>();
        boolean unreadable = false;
        if (!rules.isEmpty()) {
            if (ledger == null) unreadable = true;
            else {
                try {
                    var answer = ledger.apply(rules.stream().map(Rule::id).distinct().toList());
                    if (answer == null || answer.isEmpty()) unreadable = true;
                    else for (var entry : answer) {
                        if (entry == null || entry.ruleId() == null) continue;
                        if (entry.reason() == RouRuleLedgerView.Reason.LEDGER_UNREADABLE || entry.reason() == RouRuleLedgerView.Reason.SNAPSHOT_UNREADABLE) unreadable = true;
                        entries.putIfAbsent(entry.ruleId(), entry);
                    }
                } catch (RuntimeException failed) {
                    unreadable = true;
                }
            }
        }
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("state", logState); info.put("evaluated", rules.size());
        if (unreadable) {
            info.put("matched", 0); info.put("unreadable", true);
            return new LogNarrowed(rules, info, ledger == null ? null : new HashMap<>());
        }
        List<Rule> kept = rules.stream().filter(r -> {
            var entry = entries.get(r.id());
            return (entry == null ? RouRuleLedgerView.State.UNKNOWN : entry.state()).name().equals(logState);
        }).toList();
        info.put("matched", kept.size()); info.put("unreadable", false);
        return new LogNarrowed(kept, info, rules.isEmpty() ? null : entries);
    }
    private static void collectRuleObjectIds(List<Rule> rules, Set<String> objectIds) {
        for (Rule rule : rules) for (Cell cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application()))
            objectIds.addAll(cell.refs());
        for (Rule rule : rules) for (String key : REF_EXTRAS)
            objectIds.addAll(rule.extras().getOrDefault(key, List.of()));
    }
    private Map<String, Object> sortedSectionView(Section section, List<Rule> rules, PolicySnapshot snapshot,
            PolicyHygiene.Result hygiene, java.time.Instant now, Set<String> seenSectionIds, int index) {
        String sectionId = seenSectionIds.add(section.id()) ? section.id() : section.id() + ":" + index;
        Map<String, Object> view = map(new Section(sectionId, section.name(), section.source(), section.parentRuleId(), rules));
        view.put("rules", rules.stream().map(r -> ruleView(r, snapshot, hygiene, now)).toList());
        view.put("total", section.rules().size());
        putLayerEnd(view, snapshot, section);
        return view;
    }

    /** What the section's Check Point access layer does with traffic no rule matches; absent for every other rulebase. */
    private static void putLayerEnd(Map<String, Object> view, PolicySnapshot snapshot, Section section) {
        if (!"CP".equals(snapshot.metadata().vendor()) || !"CP access layer".equals(section.source())) return;
        String end = snapshot.layerEndAction(List.of(section));
        view.put("layerEnd", end == null ? "NOT_READ" : end.toUpperCase(Locale.ROOT));
    }
    /**
     * {@code now} is the request's single instant (the one the query predicate was compiled at); {@code timeObjects} are the
     * unmasked objects the schedules resolve through (masking renames, it never changes a schedule).
     */
    static Comparator<Rule> ruleComparator(Map<String, Rule> searchableRules, Map<String, PolicyObject> objects,
            PolicyHygiene.Result hygiene, String sort, String order, java.time.Instant now,
            Map<String, PolicyObject> timeObjects, String vendor) {
        Comparator<Rule> tiebreak = Comparator.comparing(Rule::id);
        // One evaluation per rule, not per comparison.
        Map<String, Optional<java.time.Instant>> closes = new HashMap<>();
        return switch (sort) {
            case "number" -> sortComparator(r -> r.number() <= 0 ? null : r.number(), Integer::compareTo, order, tiebreak);
            case "name", "rule" -> sortComparator(r -> blankToNull(searchableRules.getOrDefault(r.id(), r).name()), STRING_ORDER, order, tiebreak);
            case "source" -> sortComparator(r -> cellSortKey(searchableRules.getOrDefault(r.id(), r).source(), objects), STRING_ORDER, order, tiebreak);
            case "destination" -> sortComparator(r -> cellSortKey(searchableRules.getOrDefault(r.id(), r).destination(), objects), STRING_ORDER, order, tiebreak);
            case "service" -> sortComparator(r -> cellSortKey(searchableRules.getOrDefault(r.id(), r).service(), objects), STRING_ORDER, order, tiebreak);
            case "application" -> sortComparator(r -> cellSortKey(searchableRules.getOrDefault(r.id(), r).application(), objects), STRING_ORDER, order, tiebreak);
            case "action" -> sortComparator(r -> blankToNull(r.action()), STRING_ORDER, order, tiebreak);
            case "usage", "hits" -> sortComparator(r -> r.hitCounts() == null ? null : r.hitCounts().hits(), Long::compareTo, order, tiebreak);
            case "last_hit", "lastHit" -> sortComparator(r -> r.hitCounts() == null ? null : blankToNull(r.hitCounts().lastHit()), STRING_ORDER, order, tiebreak);
            case "permissiveness" -> sortComparator(r -> {
                var a = hygiene.rules().get(r.id());
                if (a == null || a.permissiveness() == null) return null;
                String level = String.valueOf(a.permissiveness().getOrDefault("level", "Unknown"));
                if ("Unknown".equalsIgnoreCase(level)) return null;
                Number score = (Number) a.permissiveness().get("score");
                return score == null ? null : score.intValue();
            }, Integer::compareTo, order, tiebreak);
            case "hygiene", "flags" -> sortComparator(r -> ruleFlagsSortKey(r, hygiene.rules().get(r.id())), STRING_ORDER, order, tiebreak);
            case "time" -> sortComparator(r -> closes.computeIfAbsent(r.id(),
                    id -> Optional.ofNullable(PolicyRuleMetrics.windowCloses(PolicyRuleMetrics.time(r, timeObjects, now, vendor)))).orElse(null),
                    java.time.Instant::compareTo, order, tiebreak);
            default -> throw new IllegalArgumentException("Unknown rule sort: " + sort);
        };
    }
    private static String cellSortKey(Cell cell, Map<String, PolicyObject> objects) {
        if (cell == null || cell.refs().isEmpty()) return null;
        String joined = cell.refs().stream().map(ref -> {
            PolicyObject o = objects.get(ref);
            return o != null && o.name() != null && !o.name().isBlank() ? o.name() : ref;
        }).collect(java.util.stream.Collectors.joining(", "));
        if (joined.isBlank()) return null;
        return cell.negated() ? "! " + joined : joined;
    }
    private static String ruleFlagsSortKey(Rule r, PolicyHygiene.Assessment assessment) {
        List<String> flags = new ArrayList<>();
        if (Boolean.FALSE.equals(r.enabled())) flags.add("disabled");
        if (r.uuid() == null || r.uuid().isEmpty()) flags.add("no-uuid");
        if (assessment != null) {
            if ("expired".equals(assessment.timeStatus())) flags.add("expired");
            if (assessment.expiring()) flags.add("expiring");
            for (var f : assessment.findings()) {
                if (!"disabled".equals(f.findingClass()) && !"expired".equals(f.findingClass())) {
                    flags.add(f.findingClass());
                }
            }
        }
        return flags.isEmpty() ? null : String.join(",", flags);
    }
    /**
     * The usage presets of the rules page. "Unused N days" is judged at the counters' collection time, exactly as
     * {@link PolicyHygiene} judges the {@code unused} finding: a rule hit the day before a month-old collection was in
     * use when the evidence was taken, and the wall clock since then is snapshot age, not silence. Counters without a
     * readable collection time cannot anchor the window and never match (fail-closed).
     */
    static boolean hitMatches(Rule rule, String filter, int days) {
        if (filter.isEmpty()) return true;
        var hits = rule.hitCounts();
        if (hits == null) return false;
        if (Long.valueOf(0).equals(hits.hits()) && hits.firstHit() == null && hits.lastHit() == null) return true;
        if (filter.equals("never") || hits.lastHit() == null) return false;
        try {
            var collected = java.time.Instant.parse(hits.collectedAt());
            return !java.time.Instant.parse(hits.lastHit()).isAfter(collected.minus(java.time.Duration.ofDays(days)));
        } catch (RuntimeException invalid) { return false; }
    }
    public PolicyResponse history(String policy, String rule, int page) {
        return new PolicyResponse(Map.of("revisions", repository.history(policy, rule, page).stream()
                .map(json -> withTargetDevices(read(json, Map.class))).toList(), "page", page));
    }
    @SuppressWarnings("unchecked")
    private Map<String, Object> withTargetDevices(Map<String, Object> revision) {
        if (firewalls == null) return revision;
        var selectors = firewalls.changeSelectors(revision.get("changes"));
        if (selectors.isEmpty()) return revision;
        var out = new LinkedHashMap<>(revision);
        out.put("targetDevices", selectors);
        return out;
    }
    public PolicyResponse object(PolicySnapshot snapshot, String id) {
        return object(snapshot, id, inventoryIndex(snapshot));
    }
    PolicyResponse object(PolicySnapshot snapshot, String id, PolicyDomainIndex index) {
        return new PolicyResponse(Map.of("object", expand(snapshot, index, id, new HashSet<>(), new int[]{500}, 0, scheduleZone(snapshot))));
    }
    /**
     * The objects the permissiveness verdict reads. For Check Point, objects the rulebase dictionary left UNRESOLVED (group
     * members the dictionary did not carry) are joined from the same domain's stored object inventory, exactly as the
     * object viewer resolves them, and their members are followed within that inventory. Inventory rows are classified
     * with the same native-type table as the package mapper; a reference absent from both stays UNRESOLVED. Shadowing
     * does not read this map. Without an index (PAN, no repository, inventory unavailable) the snapshot objects are used.
     * A RESOLVED dictionary object of an address, service or group class that carries neither values nor members (for
     * example an address range stored before the mapper read ipv4-address-first/-last, or an empty-looking group) takes
     * the values/members of the same object (same uid) from the inventory when that row has the same viewer class and
     * is not itself empty; otherwise it is left unchanged. A Check Point service row without collected fields keeps its
     * protocol class ("protocol: other"), as the package mapper records it.
     */
    static Map<String, PolicyObject> breadthObjects(PolicySnapshot snapshot, PolicyDomainIndex index) {
        return breadthObjects(snapshot, index, null);
    }
    /** As above; a schedule joined from the inventory is read in {@code zone} (the policy's stored gateway timezone), UNKNOWN when null. */
    static Map<String, PolicyObject> breadthObjects(PolicySnapshot snapshot, PolicyDomainIndex index, java.time.ZoneId zone) {
        return breadthObjects(snapshot, index == null ? null : index::inventoryObject, zone);
    }
    private static Map<String, PolicyObject> breadthObjects(PolicySnapshot snapshot,
            java.util.function.Function<String, Map<String, Object>> inventory, java.time.ZoneId zone) {
        if (inventory == null) return snapshot.objects();
        Map<String, PolicyObject> out = new HashMap<>(snapshot.objects());
        var pending = new ArrayDeque<String>();
        snapshot.objects().forEach((id, object) -> { if ("UNRESOLVED".equals(object.status()) || valueless(object) || scheduleless(object)) pending.add(id); });
        boolean changed = false;
        int visits = 0;
        while (!pending.isEmpty() && visits++ < 200_000) {
            String id = pending.removeFirst();
            PolicyObject current = out.get(id);
            boolean fill = current != null && (valueless(current) || scheduleless(current));
            if (current != null && !"UNRESOLVED".equals(current.status()) && !fill) continue;
            var row = current == null || fill ? null : inventory.apply(current.name());
            if (row == null) row = inventory.apply(id);
            if (row == null) continue;
            String nativeType = String.valueOf(row.get("type"));
            @SuppressWarnings("unchecked") List<String> uids = (List<String>) row.getOrDefault("members", List.of());
            @SuppressWarnings("unchecked") List<String> rowValues = (List<String>) row.getOrDefault("values", List.of());
            List<String> values = rowValues;
            if (values.isEmpty() && nativeType.startsWith("service-") && !nativeType.equals("service-group"))
                values = List.of("protocol: " + nativeType.substring("service-".length()));
            var rowSchedule = row.get("schedule") instanceof com.securityexpert.nexus.ui2.policy.PolicySchedule stored
                && !stored.kind().equals("unknown") ? stored.withConfiguredZone(zone) : null;
            if (fill && (!com.securityexpert.nexus.ui2.policy.CpObjectTypes.type(nativeType).equals(current.type())
                    || !"RESOLVED".equals(com.securityexpert.nexus.ui2.policy.CpObjectTypes.status(nativeType))
                    || (current.type().equals("time") ? rowSchedule == null : uids.isEmpty() && values.isEmpty()))) continue;
            List<String> members = new ArrayList<>();
            for (String uid : uids) {
                String memberId = ref(snapshot.metadata().id(), "object", uid);
                members.add(memberId);
                if (!out.containsKey(memberId)) {
                    out.put(memberId, new PolicyObject(memberId, uid, "unresolved", List.of(), List.of(), "UNRESOLVED"));
                    pending.add(memberId);
                }
            }
            String type = com.securityexpert.nexus.ui2.policy.CpObjectTypes.type(nativeType);
            String name = fill ? current.name() : type.equals("any") ? "ANY" : String.valueOf(row.getOrDefault("name", id));
            // A time object keeps its stored schedule (never an invented one): a stub or unreadable row stays schedule-less, so the rule's time status stays unknown.
            out.put(id, new PolicyObject(id, name, type, members, values,
                com.securityexpert.nexus.ui2.policy.CpObjectTypes.status(nativeType), type.equals("time") ? rowSchedule : null));
            changed = true;
        }
        return changed ? Collections.unmodifiableMap(out) : snapshot.objects();
    }
    private static final Set<String> FILLABLE = Set.of("address", "group", "service", "service-group", "time-group");
    /** A resolved Check Point time object without a readable stored schedule (a dictionary stub); the inventory row may carry it. */
    private static boolean scheduleless(PolicyObject object) {
        return "RESOLVED".equals(object.status()) && object.type().equals("time")
            && (object.schedule() == null || object.schedule().kind().equals("unknown"));
    }
    private static boolean valueless(PolicyObject object) {
        return "RESOLVED".equals(object.status()) && FILLABLE.contains(object.type()) && object.values().isEmpty() && object.members().isEmpty();
    }
    /**
     * The index the hygiene and Insights engines get. Palo Alto stays without one on purpose: its domain index holds the whole
     * visible chain without scope, so a Check Point style where-used pass would count across scopes. Its I11 and I12 come from
     * {@link PanObjectInsights}, read per scope from the stored inventory ({@link #panObjects}).
     */
    private PolicyDomainIndex evidenceIndex(PolicySnapshot snapshot) {
        return "PAN".equals(snapshot.metadata().vendor()) ? null : inventoryIndex(snapshot);
    }
    /** CP group members missing from the rulebase dictionary are resolved against the same domain's stored inventory. */
    /** The objects a rule's schedules are read from: as the rule viewer reads them (Check Point time stubs joined with the domain inventory). */
    public Map<String, PolicyObject> scheduleObjects(PolicySnapshot snapshot) { return breadthObjects(snapshot, inventoryIndex(snapshot), scheduleZone(snapshot)); }
    private volatile java.util.function.Function<PolicySnapshot, PolicyDomainIndex> inventoryIndexSource;
    /** Test seam: the domain index a snapshot's inventory join reads, in place of the stored one. */
    void setInventoryIndexSource(java.util.function.Function<PolicySnapshot, PolicyDomainIndex> source) { this.inventoryIndexSource = source; }
    private PolicyDomainIndex inventoryIndex(PolicySnapshot snapshot) {
        var source = inventoryIndexSource;
        if (source != null) return source.apply(snapshot);
        // Contract 3.8: a Palo Alto device group's domain index is built from the inventory of its chain scopes (through the
        // snapshot's hydrated object map) plus its snapshot, so object detail and expansion resolve every visible name.
        if (!Set.of("CP", "PAN").contains(snapshot.metadata().vendor()) || repository == null) return null;
        try { return domainIndex(snapshot.metadata().sourceId(), snapshot.metadata().containerId()); }
        catch (RuntimeException unavailable) {
            // The snapshot-only expansion stays available; members then remain UNRESOLVED as before.
            System.getLogger(PolicyQueryService.class.getName()).log(System.Logger.Level.WARNING,
                "POLICY_OBJECT_INVENTORY_UNAVAILABLE " + unavailable.getClass().getSimpleName());
            return null;
        }
    }
    private Map<String, Object> expand(PolicySnapshot snapshot, PolicyDomainIndex index, String id, Set<String> path, int[] budget, int depth, java.time.ZoneId zone) {
        PolicyObject object = snapshot.objects().get(id);
        if ((object == null || "UNRESOLVED".equals(object.status())) && index != null) {
            var row = index.inventoryObject(object == null ? id : object.name());
            if (row == null && object != null) row = index.inventoryObject(id);
            if (row != null) return expandInventory(index, row, path, budget, depth, zone);
        }
        if (object == null) return Map.of("id", id, "status", "UNRESOLVED");
        Map<String, Object> out = map(object);
        if (object.members().size() > 500) {
            out.put("members", object.members().subList(0, 500));
            out.put("totalMembers", object.members().size());
        }
        if (path.contains(id)) { out.put("status", "CYCLE"); return out; }
        if (depth >= 32 || budget[0]-- <= 0) { out.put("status", "LIMIT"); return out; }
        path.add(id);
        List<Map<String, Object>> children = new ArrayList<>();
        for (String member : object.members()) {
            if (budget[0] <= 0) { out.put("status", "LIMIT"); break; }
            children.add(expand(snapshot, index, member, path, budget, depth + 1, zone));
        }
        path.remove(id);
        out.put("children", children);
        return out;
    }
    /** Expansion of a domain-inventory row; members are vendor uids resolved within the same inventory. */
    private Map<String, Object> expandInventory(PolicyDomainIndex index, Map<String, Object> row, Set<String> path, int[] budget, int depth, java.time.ZoneId zone) {
        String id = (String) row.get("id");
        Map<String, Object> out = new LinkedHashMap<>();
        for (String field : List.of("id", "name", "type", "values", "status", "schedule")) if (row.get(field) != null) out.put(field, row.get(field));
        if (row.get("schedule") instanceof com.securityexpert.nexus.ui2.policy.PolicySchedule stored) out.put("schedule", stored.withConfiguredZone(zone));
        out.put("resolution", "DOMAIN_INVENTORY");
        @SuppressWarnings("unchecked") List<String> members = (List<String>) row.getOrDefault("members", List.of());
        out.put("members", members.size() > 500 ? members.subList(0, 500) : members);
        if (members.size() > 500) out.put("totalMembers", members.size());
        if (path.contains(id)) { out.put("status", "CYCLE"); return out; }
        if (depth >= 32 || budget[0]-- <= 0) { out.put("status", "LIMIT"); return out; }
        path.add(id);
        List<Map<String, Object>> children = new ArrayList<>();
        for (String member : members) {
            if (budget[0] <= 0) { out.put("status", "LIMIT"); break; }
            var child = index.inventoryObject(member);
            children.add(child == null ? Map.of("id", member, "status", "UNRESOLVED") : expandInventory(index, child, path, budget, depth + 1, zone));
        }
        path.remove(id);
        out.put("children", children);
        return out;
    }
}
