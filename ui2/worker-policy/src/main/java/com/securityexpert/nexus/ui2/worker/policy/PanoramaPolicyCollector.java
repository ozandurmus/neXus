package com.securityexpert.nexus.ui2.worker.policy;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.io.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.w3c.dom.Element;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.policy.PanPolicyGates;
import com.securityexpert.nexus.ui2.jobs.policy.PolicyCompletenessGates;
import com.securityexpert.nexus.ui2.jobs.policy.PolicyHitGates;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRun;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.worker.discovery.pan.PanoramaApiRoutes;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * Serial Panorama intent reads; complete independent DGs survive a failed sibling. Only the rule hit counts of a device
 * group's firewalls are read side by side, at most {@value #MAX_HIT_FIREWALLS} different firewalls at a time (PO
 * 2026-12-29); one firewall is never asked twice at once.
 */
public final class PanoramaPolicyCollector {
    private static final com.fasterxml.jackson.databind.ObjectMapper SNAPSHOTS = new com.fasterxml.jackson.databind.ObjectMapper();
    static final int MAX_GROUPS = 200;
    private static final Duration TIMEOUT = Duration.ofSeconds(60);
    static final String HIT_FIREWALLS_ENV = "UI2_POLICY_PAN_HIT_FIREWALLS_AT_ONCE";
    static final int MAX_HIT_FIREWALLS = 4;
    private int hitFirewallsAtOnce = hitFirewalls(OverwatchEnv.getOrDefault(HIT_FIREWALLS_ENV, "4"));
    static final long MAX_RESPONSE_BYTES = 128L * 1024 * 1024;
    private final Duration jobTimeout;
    private final java.util.function.LongSupplier clock;
    private final DeviceTransport transport;
    private final GateRegistryPort gates;
    private final PanCredentialResolver credentials;
    private final PolicyCollectionRepository repository;
    // Policy completeness readers (PO approval 2026-10-18): OFF unless a setting names the one trial target.
    private PolicyCompletenessSettings completeness = PolicyCompletenessSettings.OFF;
    private com.securityexpert.nexus.ui2.platform.JobWindowPolicy windows = com.securityexpert.nexus.ui2.platform.JobWindowPolicy.SYSTEM;
    private com.securityexpert.nexus.ui2.worker.diagnostic.PanoramaConfigLogReader configLog;
    private com.securityexpert.nexus.ui2.worker.diagnostic.PolicyChangeActorResolver actorResolver;
    // Palo Alto policy object inventory (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.3): null keeps today's full snapshots.
    private PanPolicyInventoryRepository inventory;
    /**
     * Stores every Shared and device-group object definition once per scope and publishes each device-group snapshot with
     * its rule closure only, when the publisher can carry the links ({@link LinkedPublish}). Without it, or with a plain
     * {@link Consumer}, the snapshot keeps its full object map and no link is written.
     */
    public PanoramaPolicyCollector withInventory(PanPolicyInventoryRepository repository) {
        this.inventory = repository; return this;
    }
    /** 1 to {@value #MAX_HIT_FIREWALLS}, clamped; a value that is no number gives the default. */
    static int hitFirewalls(String setting) {
        try { return Math.max(1, Math.min(MAX_HIT_FIREWALLS, Integer.parseInt(setting.strip()))); }
        catch (NumberFormatException unreadable) { return MAX_HIT_FIREWALLS; }
    }
    /** Overrides {@value #HIT_FIREWALLS_ENV}; 1 reads every firewall one after the other on the job's own thread. */
    PanoramaPolicyCollector withHitFirewallsAtOnce(int firewalls) {
        this.hitFirewallsAtOnce = hitFirewalls(Integer.toString(firewalls)); return this;
    }
    /** What one firewall API key belongs to; a different address or credential reference signs in on its own. */
    private record FirewallLogin(String deviceId, String address, String credentialReferenceId) {}
    /** Test seam: sees each firewall key array so a test can prove it was wiped. Nothing is kept here. */
    Consumer<char[]> firewallKeyIssued = issued -> {};
    /** A snapshot publisher that also takes the inventory links of the snapshot (empty when it holds a full object map). */
    @FunctionalInterface
    public interface LinkedPublish extends Consumer<PolicySnapshot> {
        void accept(PolicySnapshot snapshot, List<PanScopeLink> links);
        @Override default void accept(PolicySnapshot snapshot) { accept(snapshot, List.of()); }
    }

    /** Links the history rows of the config-log trial Panorama to the administrator of their change (PO 2026-11-12). */
    public PanoramaPolicyCollector withActorResolver(com.securityexpert.nexus.ui2.worker.diagnostic.PolicyChangeActorResolver resolver) {
        this.actorResolver = resolver; return this;
    }

    /** Switches the completeness readers on for their trial targets: P-1 (firewall NAT hit measurement) and P-2/P-3/P-4 (config log). */
    public PanoramaPolicyCollector withCompleteness(PolicyCompletenessSettings settings, com.securityexpert.nexus.ui2.platform.JobWindowPolicy windows,
            com.securityexpert.nexus.ui2.worker.diagnostic.PanoramaConfigLogReader configLog) {
        this.completeness = settings; this.windows = windows; this.configLog = configLog; return this;
    }

    public PanoramaPolicyCollector(DeviceTransport transport, GateRegistryPort gates,
            PanCredentialResolver credentials, PolicyCollectionRepository repository) {
        this(transport, gates, credentials, repository, Duration.ofSeconds(Long.parseLong(
                OverwatchEnv.getOrDefault("UI2_POLICY_RUN_DEADLINE_SECONDS", "7200"))));
    }

    public PanoramaPolicyCollector(DeviceTransport transport, GateRegistryPort gates, PanCredentialResolver credentials,
            PolicyCollectionRepository repository, Duration jobTimeout) {
        this(transport, gates, credentials, repository, jobTimeout, System::nanoTime);
    }

    PanoramaPolicyCollector(DeviceTransport transport, GateRegistryPort gates, PanCredentialResolver credentials,
            PolicyCollectionRepository repository, Duration jobTimeout, java.util.function.LongSupplier clock) {
        this.clock = clock;
        if (jobTimeout.isZero() || jobTimeout.isNegative()) throw new IllegalArgumentException("POLICY_DEADLINE_MUST_BE_POSITIVE");
        this.jobTimeout = jobTimeout;
        this.transport = transport; this.gates = gates; this.credentials = credentials; this.repository = repository;
    }

    public static XmlApiSpec request(int index, String group, char[] key) {
        if (index < 0 || index >= PanPolicyGates.COMMANDS.size()) throw failure();
        Map<String, String> form = new LinkedHashMap<>();
        if (index < 2) {
            form.put("action", "show");
            form.put("xpath", index == 0 ? "/config/shared" :
                    "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name=" + xpathLiteral(group) + "]");
        } else form.put("cmd", index == 2 ? "<show><devicegroups/></show>" : "<show><dg-hierarchy></dg-hierarchy></show>");
        return new XmlApiSpec("POST", index < 2 ? "config" : "op", "not_applicable", "no_target", form,
                Map.of(PanoramaApiRoutes.KEY_HEADER_NAME, new String(key)));
    }
    /** XPath literals are form values, not XML markup; the transport performs form encoding once. */
    static String xpathLiteral(String value) {
        if (value == null || value.isEmpty() || value.length() > 255 || value.chars().anyMatch(c -> c < 32)) throw failure();
        if (!value.contains("'")) return "'" + value + "'";
        if (!value.contains("\"")) return "\"" + value + "\"";
        return "concat('" + value.replace("'", "',\"'\",'") + "')";
    }

    /**
     * Opt-in collection bounds for event-triggered Panorama runs (PO 2026-11-26 Q6 safeguard 5):
     * {@code skipHits} skips all managed-firewall hit-count reads (security and NAT) so the run contacts Panorama only;
     * {@code ancestorOnly} downloads only {@code /config/shared} plus the target DG's ancestor chain when
     * {@code scope.domainRef()} targets a single device group. Default scheduled runs use {@link #DEFAULT}.
     */
    public record Options(boolean skipHits, boolean ancestorOnly) {
        public static final Options DEFAULT = new Options(false, false);
    }

    public List<PolicySnapshot> collect(DiscoveryRun run, PolicyCollectionRepository.Request scope, BooleanSupplier lease) {
        return collect(run, scope, lease, Options.DEFAULT);
    }

    public List<PolicySnapshot> collect(DiscoveryRun run, PolicyCollectionRepository.Request scope,
            BooleanSupplier lease, Options options) {
        List<PolicySnapshot> snapshots = new ArrayList<>();
        var failures = collect(run, scope, lease, snapshots::add, new PolicyObservations(), options);
        return snapshots.stream().map(s -> new PolicySnapshot(s.metadata(), s.sections(), s.objects(), failures)).toList();
    }

    /** Production path publishes immediately; only lineage XML is retained, never sibling snapshots. */
    public List<CollectionFailure> collect(DiscoveryRun run, PolicyCollectionRepository.Request scope,
            BooleanSupplier lease, Consumer<PolicySnapshot> publish) {
        return collect(run, scope, lease, publish, new PolicyObservations(), Options.DEFAULT);
    }

    /**
     * As above; each device group's lineage content version (or the failure code) is handed to {@code observations} so the
     * completeness coordinator can write the revision rows. Collection itself is unchanged.
     */
    public List<CollectionFailure> collect(DiscoveryRun run, PolicyCollectionRepository.Request scope,
            BooleanSupplier lease, Consumer<PolicySnapshot> publish, PolicyObservations observations) {
        return collect(run, scope, lease, publish, observations, Options.DEFAULT);
    }

    public List<CollectionFailure> collect(DiscoveryRun run, PolicyCollectionRepository.Request scope,
            BooleanSupplier lease, Consumer<PolicySnapshot> publish, PolicyObservations observations, Options options) {
        Objects.requireNonNull(options, "options");
        Instant jobStart = windows.now();
        PolicyCollectionTrace.step("PANORAMA_TARGET", scope.sourceId());
        if (!"palo_alto".equals(run.vendor()) || run.managementAddress() == null || run.managementAddress().isBlank())
            throw PolicyCollectionTrace.failure("PANORAMA_TARGET_NOT_FOUND");
        PanPolicyGates.requireAll(gates);
        com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
        if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
        PolicyCollectionTrace.step("credential resolution", scope.sourceId());
        com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial credential;
        try { credential = credentials.resolve(run.credentialReferenceId()); }
        catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable); throw PolicyCollectionTrace.failure("CREDENTIAL_UNRESOLVABLE"); }
        if (credential == null) throw PolicyCollectionTrace.failure("CREDENTIAL_UNUSABLE");
        if (credential.username() == null || credential.username().isBlank() || credential.password() == null) {
            if (credential.password() != null) Arrays.fill(credential.password(), '\0');
            throw PolicyCollectionTrace.failure("CREDENTIAL_UNUSABLE");
        }
        char[] key = null;
        // One sign-in per firewall for this run only; every array is wiped in the outer finally.
        Map<FirewallLogin, char[]> firewallKeys = new ConcurrentHashMap<>();
        var timer = Executors.newSingleThreadScheduledExecutor();
        PolicyCollectionTrace.timeout(TIMEOUT);
        long deadline = clock.getAsLong() + jobTimeout.toNanos();
        long[] bytes = {0};
        ApiTarget target = new ApiTarget(scope.sourceId(), run.managementAddress());
        try {
            Element auth = read(target, PanoramaApiRoutes.keyGeneration(credential.username(), credential.password()), timer, deadline, bytes);
            String token = PolicyXml.firstRelativeText(auth, "result/key").orElseThrow(() -> PolicyCollectionTrace.failure("AUTHENTICATION_FAILURE"));
            if (token.isBlank()) throw PolicyCollectionTrace.failure("AUTHENTICATION_FAILURE");
            key = token.toCharArray();
            Element groups = result(read(target, checked(2, "", key, lease), timer, deadline, bytes), "devicegroups");
            var entries = PolicyXml.selectRelative(groups, "entry");
            if (entries.size() > MAX_GROUPS) throw failure();
            Map<String, Element> members = new LinkedHashMap<>();
            for (Element entry : entries) {
                String name = entry.getAttribute("name");
                xpathLiteral(name);
                if (members.putIfAbsent(name, entry) != null) throw failure();
            }
            PolicyCollectionTrace.plan(entries.size() + 6);
            Element hierarchy = result(read(target, checked(3, "", key, lease), timer, deadline, bytes), "dg-hierarchy");
            Map<String, String> parents = new LinkedHashMap<>();
            hierarchy(hierarchy, "", parents, 0);
            if (!parents.keySet().equals(members.keySet())) throw failure();
            // Parent-first order allows inheritance without retaining unrelated DG responses.
            List<String> order = collectionOrder(scope, parents, options);
            var shared = result(read(target, checked(0, "", key, lease), timer, deadline, bytes), "shared");
            Map<String, List<String>> predefined = predefinedApplications(target, key, lease, timer, deadline, bytes);
            var document = shared.getOwnerDocument();
            Element config = document.createElement("config");
            config.appendChild(shared.cloneNode(true));
            Element devices = document.createElement("devices"); config.appendChild(devices);
            Element local = document.createElement("entry"); local.setAttribute("name", "localhost.localdomain"); devices.appendChild(local);
            Element deviceGroups = document.createElement("device-group"); local.appendChild(deviceGroups);
            List<CollectionFailure> failures = new ArrayList<>();
            PolicyCollectionTrace.packages((int) order.stream().filter(name -> scope.domainRef().isEmpty()
                || scope.domainRef().equals(ref(scope.sourceId(), "device-group", name))).count());
            String collectedAt = Instant.now().toString();
            // Contract 3.4 G-1: each scope is mapped right after its read, Shared once and every group once; no new request.
            boolean linked = inventory != null && publish instanceof LinkedPublish;
            Map<String, PanScopeLink> scopeLinks = new HashMap<>();
            String sharedRef = PanScopeInventory.sharedRef(scope.sourceId());
            if (linked) {
                PanScopeLink link = storeScope(scope.sourceId(), new PanPolicyInventoryRepository.Scope(sharedRef, "SHARED", null, 0, "Shared"),
                        collectedAt, shared, failures);
                if (link != null) scopeLinks.put("", link);
            }
            Map<String, Map<String, FirewallHits>> hitCache = new HashMap<>();
            Target[] natTrial = {null};
            int published = 0, rulesFetched = 0, takenOver = 0;
            for (int i = 0; i < order.size(); i++) {
                String name = order.get(i);
                String container = ref(scope.sourceId(), "device-group", name);
                long before = bytes[0];
                boolean unitFinished = false;
                boolean groupRead = false;
                String observedVersion = null;
                PolicyCollectionTrace.unit("pan-groups");
                PolicyCollectionTrace.layer(0, 0, rulesFetched);
                try {
                    Element group = read(target, checked(1, name, key, lease), timer, deadline, bytes, name);
                    groupRead = true;
                    deviceGroups.appendChild(document.importNode(group, true));
                    if (linked) {
                        List<String> lineage = lineage(parents, name);
                        if (lineage != null) {
                            String parent = parents.get(name);
                            String parentRef = parent == null || parent.isEmpty() ? sharedRef : ref(scope.sourceId(), "device-group", parent);
                            PanScopeLink link = storeScope(scope.sourceId(), new PanPolicyInventoryRepository.Scope(container, "DEVICE_GROUP",
                                    parentRef, lineage.size(), name), collectedAt, group, failures);
                            if (link != null) scopeLinks.put(name, link);
                        }
                    }
                    if (!scope.domainRef().isEmpty() && !scope.domainRef().equals(container)) continue;
                    com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
                    if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
                    if (clock.getAsLong() >= deadline) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
                    PolicyCollectionTrace.step("device group " + container + " mapping", scope.sourceId());
                    String version = contentVersion(document, members.toString(), parents.toString());
                    observedVersion = lineageVersion(config, parents, name);
                    // The resumed-unit check cannot move before this DG's download: its checkpoint key hashes the DG's
                    // own XML, and descendants need that XML for inheritance (deploy-freeze Phase 1 review, 2026-11-23).
                    var resumed = repository.resumedUnitLinked(scope, container, version);
                    // G-4: a checkpoint publishes its own links only while every linked generation still exists and the
                    // publisher can carry them; otherwise the unit is mapped again from this run.
                    PolicySnapshot previous = null;
                    if (resumed.isPresent() && (resumed.get().links().isEmpty()
                            || (linked && inventory.generationsPresent(resumed.get().links().stream().map(PanScopeLink::generation).toList())))) {
                        previous = checkpoint(resumed.get().snapshot());
                        if (!previous.metadata().sourceId().equals(scope.sourceId()) || !previous.metadata().containerId().equals(container))
                            throw PolicyCollectionTrace.failure("CHECKPOINT_IDENTITY_MISMATCH");
                        if (PolicyCollectionJobExecutor.heldByDropGuard(repository, previous)) previous = null;
                    }
                    if (previous != null) {
                        publishSnapshot(publish, previous, resumed.get().links()); published++; unitFinished = true; takenOver++;
                        observations.add(new PolicyObservations.Pan(container, observedVersion, previous.failures().isEmpty(), null,
                            (int) previous.sections().stream().mapToLong(section -> section.rules().size()).sum()));
                        continue;
                    }
                    var metadata = new Metadata(ref(container, "policy"), scope.sourceId(), "Panorama " + scope.sourceId(), "PAN", container,
                            name, name, collectedAt, "", targets(run, scope.sourceId(), members.get(name)));
                    var snapshot = PanoramaPolicyMapper.withPredefinedApplications(
                            new PanoramaPolicyMapper().mapUnverifiedPrecedence(metadata, config, name, parents), predefined);
                    long rules = snapshot.sections().stream().mapToLong(section -> section.rules().size()).sum();
                    // NAT and default-rule sections do not count against the security-rule bound that existed before
                    // they were parsed; they get a bound of their own, so adding them cannot fail a DG that fitted.
                    long securityRules = snapshot.sections().stream().filter(section -> !panNonSecurity(metadata, section))
                            .mapToLong(section -> section.rules().size()).sum();
                    long otherRules = rules - securityRules;
                    long objects = snapshot.objects().size();
                    rulesFetched += (int) rules;
                    PolicyCollectionTrace.layer(0, 0, rulesFetched);
                    if (securityRules > 50_000 || otherRules > 50_000 || objects > 200_000) {
                        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
                                "DG_SIZE bytes=" + (bytes[0] - before) + " rules=" + rules + " nonSecurityRules=" + otherRules + " objects=" + objects);
                        throw PolicyCollectionTrace.failure("SIZE_LIMIT");
                    }
                    if (!options.skipHits()) {
                        if (natTrial[0] == null && completeness.panNatHitsTrialFirewall().isPresent())
                            for (Target candidate : snapshot.metadata().targets())
                                if (natTrial[0] == null && completeness.panNatHitsTargets(candidate.deviceId())) natTrial[0] = candidate;
                        snapshot = collectHits(snapshot, timer, deadline, bytes, lease, hitCache, firewallKeys, scope.throttledAutomatic(), failures);
                    }
                    if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
                    if (clock.getAsLong() >= deadline) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
                    if (Thread.currentThread().isInterrupted()) throw PolicyCollectionTrace.failure("INTERRUPTED");
                    // R-S1: with every chain scope stored, the snapshot keeps only its rule closure and carries the links.
                    List<PanScopeLink> chainLinks = linked ? chainLinks(parents, name, scopeLinks) : List.of();
                    if (!chainLinks.isEmpty()) snapshot = PanoramaPolicyMapper.pruneToRuleClosure(snapshot);
                    publishSnapshot(publish, snapshot, chainLinks);
                    if (!scope.jobId().isEmpty() && snapshot.failures().isEmpty() && !repository.saveUnit(scope, container, version, checkpoint(snapshot), chainLinks))
                        throw PolicyCollectionTrace.failure("LEASE_LOST");
                    published++;
                    unitFinished = true;
                    observations.add(new PolicyObservations.Pan(container, observedVersion, snapshot.failures().isEmpty(), null, (int) rules));
                } catch (IllegalArgumentException | PolicyCollectionTrace.Failure invalid) {
                    if (invalid instanceof PolicyCollectionTrace.Failure traced && PolicyCollectionTrace.fatal(traced)) throw traced;
                    unitFinished = true;
                    String reason = PolicyCollectionTrace.reason(invalid);
                    // G-2: a scope whose read failed keeps its stored generation and age; only the attempt is recorded.
                    if (!groupRead && linked) markScopeFailed(scope.sourceId(), container, collectedAt, failureCode(reason));
                    if (reason.endsWith(": SIZE_LIMIT")) reason = "bytes=" + (bytes[0] - before) + " " + reason;
                    failures.add(new CollectionFailure(container, reason));
                    observations.add(new PolicyObservations.Pan(container, observedVersion, false, failureCode(reason), 0));
                    com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
                            "INCOMPLETE_DG " + container + " " + reason);
                } finally {
                    if (unitFinished && (scope.domainRef().isEmpty() || scope.domainRef().equals(container))) PolicyCollectionTrace.done(container);
                    Set<String> needed = new HashSet<>();
                    for (String future : order.subList(i + 1, order.size())) {
                        String parent = parents.get(future);
                        while (parent != null && !parent.isEmpty() && needed.add(parent)) parent = parents.get(parent);
                    }
                    for (Element retained : PolicyXml.selectRelative(deviceGroups, "entry"))
                        if (!needed.contains(retained.getAttribute("name"))) deviceGroups.removeChild(retained);
                }
            }
            // A restarted job says that it continued: device groups this job had already stored, not read for hits again.
            if (takenOver > 0) com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
                    "[PAN_POLICY_RESUMED] deviceGroupsTakenOver=" + takenOver);
            com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
            if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
            if (clock.getAsLong() >= deadline) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
            if (Thread.currentThread().isInterrupted()) throw PolicyCollectionTrace.failure("INTERRUPTED");
            if ((!scope.domainRef().isEmpty() || !members.isEmpty()) && published == 0) throw failure();
            completenessReaders(scope, target, key, lease, timer, deadline, bytes, jobStart, options.skipHits() ? null : natTrial[0]);
            return List.copyOf(failures);
        } finally {
            timer.shutdownNow();
            firewallKeys.values().forEach(kept -> Arrays.fill(kept, '\0'));
            firewallKeys.clear();
            if (key != null) Arrays.fill(key, '\0');
            Arrays.fill(credential.password(), '\0');
        }
    }

    /**
     * The one-time config-log backfill (PO 2026-12-16): the same session as a policy read (own API key, serial calls), but no
     * policy is collected. It re-reads the config log from the first unresolved history row (minus the join's edit lookback)
     * through {@link com.securityexpert.nexus.ui2.worker.diagnostic.PanoramaConfigLogReader#backfill}, then re-evaluates the
     * history rows whose link is {@code UNKNOWN / NO_ENTRY}. Nothing is read unless the setting names this Panorama and approves
     * the backfill.
     *
     * @return empty on success, otherwise a fixed failure code (never a name)
     */
    public String backfillConfigLog(DiscoveryRun run, PolicyCollectionRepository.Request scope, BooleanSupplier lease) {
        PolicyCollectionTrace.step("PANORAMA_TARGET", scope.sourceId());
        if (!"palo_alto".equals(run.vendor()) || run.managementAddress() == null || run.managementAddress().isBlank())
            throw PolicyCollectionTrace.failure("PANORAMA_TARGET_NOT_FOUND");
        if (configLog == null || actorResolver == null || !completeness.panConfigLogTargets(scope.sourceId())) return "CONFIG_LOG_BACKFILL_NOT_ENABLED";
        if (!completeness.panConfigLogBackfillApproved()) return "CONFIG_LOG_BACKFILL_NOT_APPROVED";
        var start = actorResolver.backfillStart(scope.sourceId());
        if (start.isEmpty()) {
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", "PAN_CONFIG_LOG_BACKFILL outcome=NOTHING_TO_RESOLVE");
            return "";
        }
        PanPolicyGates.requireAll(gates);
        com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
        if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
        PolicyCollectionTrace.step("credential resolution", scope.sourceId());
        com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial credential;
        try { credential = credentials.resolve(run.credentialReferenceId()); }
        catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable); throw PolicyCollectionTrace.failure("CREDENTIAL_UNRESOLVABLE"); }
        if (credential == null) throw PolicyCollectionTrace.failure("CREDENTIAL_UNUSABLE");
        if (credential.username() == null || credential.username().isBlank() || credential.password() == null) {
            if (credential.password() != null) Arrays.fill(credential.password(), '\0');
            throw PolicyCollectionTrace.failure("CREDENTIAL_UNUSABLE");
        }
        char[] key = null;
        var timer = Executors.newSingleThreadScheduledExecutor();
        PolicyCollectionTrace.timeout(TIMEOUT);
        long deadline = clock.getAsLong() + jobTimeout.toNanos();
        long[] bytes = {0};
        ApiTarget target = new ApiTarget(scope.sourceId(), run.managementAddress());
        try {
            Element auth = read(target, PanoramaApiRoutes.keyGeneration(credential.username(), credential.password()), timer, deadline, bytes);
            String token = PolicyXml.firstRelativeText(auth, "result/key").orElseThrow(() -> PolicyCollectionTrace.failure("AUTHENTICATION_FAILURE"));
            if (token.isBlank()) throw PolicyCollectionTrace.failure("AUTHENTICATION_FAILURE");
            key = token.toCharArray();
            var read = configLog.backfill(scope.sourceId(), scope.jobId(), windows.now(), target, key, lease, start.get().logFrom());
            if (!"COLLECTED".equals(read.outcome()) && !"NO_NEW_DATA".equals(read.outcome()))
                return "CONFIG_LOG_BACKFILL_" + (read.reason() == null ? read.outcome() : read.reason());
            var result = actorResolver.backfill(scope.sourceId(), scope.jobId(), java.time.Instant.now(), start.get().rowsFrom());
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", result.note());
            return "";
        } finally {
            timer.shutdownNow();
            if (key != null) Arrays.fill(key, '\0');
            Arrays.fill(credential.password(), '\0');
        }
    }

    /** The group names from the top group down to {@code name} (the chain without Shared), or null when it is too deep or cyclic. */
    private static List<String> lineage(Map<String, String> parents, String name) {
        List<String> chain = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String group = name; group != null && !group.isEmpty(); group = parents.get(group)) {
            if (!seen.add(group) || chain.size() >= 32 || !parents.containsKey(group)) return null;
            chain.add(0, group);
        }
        return chain;
    }

    /** The links of Shared, each ancestor top-down and the group itself; empty when any scope of the chain was not stored. */
    private static List<PanScopeLink> chainLinks(Map<String, String> parents, String name, Map<String, PanScopeLink> scopeLinks) {
        List<String> lineage = lineage(parents, name);
        PanScopeLink shared = scopeLinks.get("");
        if (lineage == null || shared == null) return List.of();
        List<PanScopeLink> chain = new ArrayList<>(List.of(shared));
        for (String group : lineage) {
            PanScopeLink link = scopeLinks.get(group);
            if (link == null) return List.of();
            chain.add(link);
        }
        return List.copyOf(chain);
    }

    private static void publishSnapshot(Consumer<PolicySnapshot> publish, PolicySnapshot snapshot, List<PanScopeLink> links) {
        if (publish instanceof LinkedPublish linked) linked.accept(snapshot, links);
        else publish.accept(snapshot);
    }

    /**
     * Maps one scope and stores it (G-1). A database failure never fails the collection: the group is then published with
     * its full object map and no link, and the run notes an advisory {@code POLICY_DB_INVENTORY_WRITE_FAILED} gap.
     */
    private PanScopeLink storeScope(String sourceId, PanPolicyInventoryRepository.Scope target, String collectedAt, Element element,
            List<CollectionFailure> failures) {
        try {
            var items = new PanoramaPolicyMapper().scopeItems(sourceId, target.ref(), element);
            return inventory.publish(sourceId, target, collectedAt, collectedAt, items);
        } catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable);
            if (completenessFatal(unavailable)) throw unavailable;
            failures.add(new CollectionFailure(target.ref(), "POLICY_DB_INVENTORY_WRITE_FAILED"));
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
                    "PAN_INVENTORY_NOT_STORED scope=" + target.ref() + " reason=" + failureCode(PolicyCollectionTrace.reason(unavailable)));
            return null;
        }
    }

    private void markScopeFailed(String sourceId, String scopeRef, String attemptedAt, String code) {
        try { inventory.markFailed(sourceId, scopeRef, attemptedAt, code); }
        catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable);
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
                    "PAN_INVENTORY_ATTEMPT_NOT_STORED scope=" + scopeRef);
        }
    }

    private static List<String> collectionOrder(PolicyCollectionRepository.Request scope, Map<String, String> parents, Options options) {
        if (!options.ancestorOnly() || scope.domainRef().isEmpty()) return new ArrayList<>(parents.keySet());
        String targetDg = parents.keySet().stream()
                .filter(name -> scope.domainRef().equals(ref(scope.sourceId(), "device-group", name)))
                .findFirst()
                .orElseThrow(() -> PolicyCollectionTrace.failure("DEVICE_GROUP_NOT_FOUND"));
        List<String> chain = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        for (String group = targetDg; group != null && !group.isEmpty(); group = parents.get(group)) {
            if (!parents.containsKey(group) || !visited.add(group) || chain.size() >= 32) throw failure();
            chain.add(0, group);
        }
        return chain;
    }
    /** The fixed code at the end of a traced failure reason ("step: CODE"), or a generic one. */
    static String failureCode(String reason) {
        String code = reason.contains(": ") ? reason.substring(reason.lastIndexOf(": ") + 2) : reason;
        return code.matches("[A-Za-z][A-Za-z0-9_]{0,79}") ? code.toUpperCase(Locale.ROOT) : "COLLECTION_FAILED";
    }

    /**
     * The approved, off-by-default completeness reads (PO approval 2026-10-18, partial-first): P-2/P-3/P-4 for the one
     * Panorama named by the setting, and one P-1 measurement call on the one firewall named by the setting. Neither can fail
     * the policy collection: only cancellation, a lost lease, the job deadline or an interrupt propagate.
     */
    private void completenessReaders(PolicyCollectionRepository.Request scope, ApiTarget target, char[] key, BooleanSupplier lease,
            ScheduledExecutorService timer, long deadline, long[] bytes, Instant jobStart, Target natTrial) {
        if (configLog != null && completeness.panConfigLogTargets(scope.sourceId())) {
            try {
                if (clock.getAsLong() < deadline) {
                    var read = configLog.read(scope.sourceId(), scope.jobId(), scope.throttledAutomatic(), jobStart, target, key, lease);
                    // Only a complete read of the log lets the join speak: after OFF, UNKNOWN or BACKLOG the newest changes may
                    // be missing from the evidence, so the history rows stay unlinked and are retried by the next run.
                    if (actorResolver != null && ("COLLECTED".equals(read.outcome()) || "NO_NEW_DATA".equals(read.outcome())))
                        resolveActors(scope);
                }
            } catch (RuntimeException unavailable) {
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable);
                if (completenessFatal(unavailable)) throw unavailable;
                com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", "PAN_CONFIG_LOG outcome=UNKNOWN reason=READER_FAILED");
            }
        }
        if (natTrial != null && clock.getAsLong() < deadline) measureNatHits(natTrial, scope, timer, deadline, bytes, lease, jobStart);
    }

    /** The join reads stored rows only (no device call) and can never fail the policy collection. */
    private void resolveActors(PolicyCollectionRepository.Request scope) {
        try {
            var result = actorResolver.resolve(scope.sourceId(), scope.jobId(), java.time.Instant.now());
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", result.note());
        } catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable);
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", "PAN_ACTOR_LINK outcome=UNKNOWN reason=RESOLVER_FAILED");
        }
    }

    private static boolean completenessFatal(RuntimeException error) {
        String reason = PolicyCollectionTrace.reason(error);
        // A lost gate is not fatal here (the readers are optional); the security hit read treats it as fatal, these do not.
        return Set.of("CANCELLED", "LEASE_LOST", "JOB_DEADLINE", "INTERRUPTED")
            .stream().anyMatch(code -> reason.endsWith(": " + code));
    }

    /**
     * P-1, one measurement: one firewall (the trial setting), its first VSYS context, one call. The answer is reduced to a
     * sanitized summary in the job transcript; nothing is stored on a snapshot (the NAT hit element is UNKNOWN until measured).
     */
    private void measureNatHits(Target firewall, PolicyCollectionRepository.Request scope, ScheduledExecutorService timer,
            long deadline, long[] bytes, BooleanSupplier lease, Instant jobStart) {
        String reason = null, note = null;
        char[] key = null;
        com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial credential = null;
        try {
            if (!windows.isOpen(jobStart)) reason = "OUTSIDE_JOB_WINDOW";
            else if (!PolicyCompletenessGates.enabled(gates, PolicyCompletenessGates.P1_NAT_HIT_COUNTS)) reason = "POLICY_GATE_UNAVAILABLE";
            else {
                natHitRequest(firewall.context(), new char[0]);
                var endpoint = repository.panFirewall(firewall.deviceId());
                if (endpoint.isEmpty()) reason = "FIREWALL_ENDPOINT_UNAVAILABLE";
                else if (!repository.beginDomain(firewall.deviceId(), ref("rule-hit-count-nat", firewall.context()), scope.throttledAutomatic()))
                    reason = "THROTTLED";
                else {
                    checkNatRead(lease);
                    credential = credentials.resolve(endpoint.get().credentialReferenceId());
                    if (credential == null || credential.username() == null || credential.username().isBlank() || credential.password() == null)
                        reason = "CREDENTIAL_UNUSABLE";
                    else {
                        var api = new ApiTarget(firewall.deviceId(), endpoint.get().address());
                        var auth = read(api, PanoramaApiRoutes.keyGeneration(credential.username(), credential.password()), timer, deadline, bytes);
                        key = PolicyXml.firstRelativeText(auth, "result/key").filter(k -> !k.isBlank()).orElseThrow(PanoramaPolicyCollector::failure).toCharArray();
                        checkNatRead(lease);
                        var response = read(api, natHitRequest(firewall.context(), key), timer, deadline, bytes);
                        note = PanNatHitMeasure.summarize(response).map(PanNatHitMeasure.Summary::note).orElse(null);
                        if (note == null) reason = "RESPONSE_NOT_EVALUABLE";
                    }
                }
            }
        } catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable);
            if (completenessFatal(unavailable)) throw unavailable;
            reason = failureCode(PolicyCollectionTrace.reason(unavailable));
        } finally {
            if (key != null) Arrays.fill(key, '\0');
            if (credential != null && credential.password() != null) Arrays.fill(credential.password(), '\0');
        }
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
            note != null ? note : "PAN_NAT_HIT_MEASURE outcome=UNKNOWN reason=" + reason);
    }

    private void checkNatRead(BooleanSupplier lease) {
        com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
        if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
        PolicyCompletenessGates.require(gates, PolicyCompletenessGates.P1_NAT_HIT_COUNTS);
    }

    /** P-1: the approved text with the stored VSYS context substituted (XML-escaped), the key in the header. */
    static XmlApiSpec natHitRequest(String context, char[] key) {
        if (context == null || context.isBlank() || context.length() > 255 || context.chars().anyMatch(c -> c < 32)) throw failure();
        String escaped = context.replace("&", "&amp;").replace("'", "&apos;").replace("\"", "&quot;")
                .replace("<", "&lt;").replace(">", "&gt;");
        return new XmlApiSpec("POST", "op", "not_applicable", "no_target",
                Map.of("cmd", PolicyCompletenessGates.P1_NAT_HIT_COUNTS.text().substring("type=op&cmd=".length()).replace("<VSYS>", escaped)),
                Map.of(PanoramaApiRoutes.KEY_HEADER_NAME, new String(key)));
    }

    static XmlApiSpec hitRequest(String context, char[] key) {
        if (context == null || context.isBlank() || context.length() > 255 || context.chars().anyMatch(c -> c < 32)) throw failure();
        String escaped = context.replace("&", "&amp;").replace("'", "&apos;").replace("\"", "&quot;")
                .replace("<", "&lt;").replace(">", "&gt;");
        return new XmlApiSpec("POST", "op", "not_applicable", "no_target",
                Map.of("cmd", PolicyHitGates.PAN_COMMAND.substring("type=op&cmd=".length()).replace("<VSYS>", escaped)),
                Map.of(PanoramaApiRoutes.KEY_HEADER_NAME, new String(key)));
    }
    /** The answers by which a firewall refuses a key (PAN code 403, or HTTP 401/403). */
    private static final Set<String> REFUSED_KEY = Set.of("HTTP_401", "HTTP_403", "API_ERROR_403");

    /** One firewall and virtual system of a device group: what to read and, after the read, what it gave. */
    private static final class HitRead {
        final Target member;
        final String memberRef;
        Map<String, FirewallHits> cached, parsed;
        boolean throttled;
        // Filled by a reader thread only; the job thread takes them over in member order.
        final long[] bytes = {0};
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscript notes;
        PolicyCollectionTrace.Position position;
        Throwable fatal;
        HitRead(Target member, String memberRef) { this.member = member; this.memberRef = memberRef; }
    }

    private PolicySnapshot collectHits(PolicySnapshot snapshot, ScheduledExecutorService timer, long deadline,
            long[] bytes, BooleanSupplier lease, Map<String, Map<String, FirewallHits>> cache, Map<FirewallLogin, char[]> keys,
            boolean automatic, List<CollectionFailure> failures) {
        if (!PolicyHitGates.enabled(gates, false)) return snapshot;
        List<HitRead> reads = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Target member : snapshot.metadata().targets()) {
            String memberRef = ref(member.deviceId(), member.context());
            if (!seen.add(memberRef)) continue;
            HitRead read = new HitRead(member, memberRef);
            read.cached = cache.get(memberRef);
            if (read.cached == null) cache.put(memberRef, Map.of()); // Failed members are not retried for sibling DGs.
            reads.add(read);
        }
        readHits(reads.stream().filter(read -> read.cached == null).toList(), timer, deadline, bytes, lease, keys, automatic);
        List<Map<String, FirewallHits>> members = new ArrayList<>();
        for (HitRead read : reads) {
            if (read.cached != null) { members.add(read.cached); continue; }
            if (read.throttled) failures.add(new CollectionFailure(read.memberRef, "THROTTLED"));
            if (read.parsed != null) { cache.put(read.memberRef, read.parsed); members.add(read.parsed); }
        }
        return PolicyHitCounts.aggregate(snapshot, members);
    }

    /**
     * Reads the members, grouped by firewall: the virtual systems of one firewall stay one after the other in their order,
     * and at most {@link #hitFirewallsAtOnce} firewalls are asked at the same time. With one firewall, or the setting 1,
     * everything runs on the job's own thread. Otherwise each read records its transcript apart and it is appended here in
     * member order, so nothing that is kept depends on which firewall answered first. No thread outlives this call.
     */
    private void readHits(List<HitRead> reads, ScheduledExecutorService timer, long deadline, long[] bytes,
            BooleanSupplier lease, Map<FirewallLogin, char[]> keys, boolean automatic) {
        Map<String, List<HitRead>> firewalls = new LinkedHashMap<>();
        reads.forEach(read -> firewalls.computeIfAbsent(read.member.deviceId(), unused -> new ArrayList<>()).add(read));
        int atOnce = Math.min(hitFirewallsAtOnce, firewalls.size());
        if (atOnce <= 1) {
            for (HitRead read : reads) readHit(read, timer, deadline, bytes, lease, keys, automatic);
            return;
        }
        var transcript = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.current();
        var here = PolicyCollectionTrace.position();
        var stop = new java.util.concurrent.atomic.AtomicBoolean();
        List<Future<Object>> lanes = new ArrayList<>();
        // close() waits for every reader; an interrupt of the job thread also interrupts them and is kept.
        try (var pool = Executors.newFixedThreadPool(atOnce)) {
            for (List<HitRead> firewall : firewalls.values())
                lanes.add(pool.submit(PolicyCollectionTrace.worker(() -> {
                    for (HitRead read : firewall) {
                        if (stop.get()) break;
                        if (transcript != null) read.notes = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
                        PolicyCollectionTrace.resume(here);
                        try { recordingInto(read.notes, () -> readHit(read, timer, deadline, read.bytes, lease, keys, automatic)); }
                        catch (RuntimeException | Error fatal) { read.fatal = fatal; stop.set(true); }
                        read.position = PolicyCollectionTrace.takeStep();
                    }
                    return null;
                })));
        }
        for (HitRead read : reads) {
            bytes[0] += read.bytes[0];
            if (read.notes != null) transcript.append(read.notes);
            PolicyCollectionTrace.resume(read.position);
        }
        for (HitRead read : reads) {
            if (read.fatal instanceof RuntimeException fatal) throw fatal;
            if (read.fatal instanceof Error fatal) throw fatal;
        }
        if (Thread.currentThread().isInterrupted()) throw PolicyCollectionTrace.failure("INTERRUPTED");
        // A lane that ended outside its own reads must not pass as "no counts".
        for (var lane : lanes) if (lane.state() != Future.State.SUCCESS) throw PolicyCollectionTrace.failure("HIT_READER_FAILED");
    }

    /** Runs the operation with this thread's transcript lines going to {@code notes}; unchanged when there is none. */
    private static void recordingInto(com.securityexpert.nexus.ui2.worker.transcript.JobTranscript notes, Runnable operation) {
        if (notes == null) { operation.run(); return; }
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(() -> {
            try (var scope = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(notes)) {
                operation.run();
            }
            return null;
        });
    }

    /** One member's hit counts. Only what ends the whole run is thrown; anything else leaves the member without counts. */
    private void readHit(HitRead read, ScheduledExecutorService timer, long deadline, long[] bytes, BooleanSupplier lease,
            Map<FirewallLogin, char[]> keys, boolean automatic) {
        Target member = read.member;
        FirewallLogin login = null;
        com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial credential = null;
        try {
            // No implicit default VSYS, address/name joins, or manager credential fallback.
            hitRequest(member.context(), new char[0]);
            var endpoint = repository.panFirewall(member.deviceId());
            if (endpoint.isEmpty()) return;
            checkHitRead(lease);
            if (!repository.beginDomain(member.deviceId(), ref("rule-hit-count", member.context()), automatic)) {
                read.throttled = true;
                return;
            }
            login = new FirewallLogin(member.deviceId(), endpoint.get().address(), endpoint.get().credentialReferenceId());
            var target = new ApiTarget(member.deviceId(), endpoint.get().address());
            char[] key = keys.get(login);
            if (key == null) {
                credential = credentials.resolve(endpoint.get().credentialReferenceId());
                if (credential == null || credential.username() == null || credential.username().isBlank() || credential.password() == null)
                    return;
                checkHitRead(lease);
                var auth = read(target, PanoramaApiRoutes.keyGeneration(credential.username(), credential.password()), timer, deadline, bytes);
                // The password is not needed past its sign-in.
                Arrays.fill(credential.password(), '\0');
                key = PolicyXml.firstRelativeText(auth, "result/key").filter(k -> !k.isBlank()).orElseThrow(PanoramaPolicyCollector::failure).toCharArray();
                keys.put(login, key);
                firewallKeyIssued.accept(key);
            }
            checkHitRead(lease);
            var response = read(target, hitRequest(member.context(), key), timer, deadline, bytes);
            read.parsed = PolicyHitCounts.pan(response, member, Instant.now().toString());
        } catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable);
            String reason = PolicyCollectionTrace.reason(unavailable);
            if (Set.of("CANCELLED", "LEASE_LOST", "JOB_DEADLINE", "POLICY_GATE_UNAVAILABLE", "INTERRUPTED")
                    .stream().anyMatch(code -> reason.endsWith(": " + code))) throw unavailable;
            // A refused key is dropped, not repeated; the next virtual system of this firewall signs in anew.
            if (login != null && REFUSED_KEY.stream().anyMatch(code -> reason.endsWith(": " + code))) {
                char[] refused = keys.remove(login);
                if (refused != null) Arrays.fill(refused, '\0');
            }
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", "POLICY_HITS_UNAVAILABLE");
        } finally {
            if (credential != null && credential.password() != null) Arrays.fill(credential.password(), '\0');
        }
    }
    private static PolicySnapshot checkpoint(String value) {
        try { return SNAPSHOTS.readValue(value, PolicySnapshot.class); }
        catch (IOException invalid) { throw PolicyCollectionTrace.failure("CHECKPOINT_NOT_EVALUABLE"); }
    }
    private static String checkpoint(PolicySnapshot snapshot) {
        try { return SNAPSHOTS.writeValueAsString(snapshot); }
        catch (IOException invalid) { throw PolicyCollectionTrace.failure("CHECKPOINT_NOT_EVALUABLE"); }
    }
    /**
     * The revision marker of one device group (V163 {@code policy_revision}, PAN_CONTENT_VERSION): the SHA-256 of exactly
     * what this group's rules and objects are made of, the {@code shared} XML and each device group from the root down to
     * this one, in that order, each with its name. Unlike {@link #contentVersion} (a within-job resume token) it holds no
     * other group's content and no group membership list, so a change elsewhere does not move it. Hit counts are not part
     * of it: they are attached after the mapping and are never XML here. A different token means the lineage XML changed,
     * not that a rule changed (rule counts come from the history trigger); UNKNOWN whether the device-group answer is
     * stable for an unchanged configuration (the first measurement is the second consecutive run).
     */
    static String lineageVersion(Element config, Map<String, String> parents, String name) {
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            var transformer = javax.xml.transform.TransformerFactory.newInstance().newTransformer();
            transformer.setOutputProperty(javax.xml.transform.OutputKeys.OMIT_XML_DECLARATION, "yes");
            var shared = PolicyXml.selectRelative(config, "shared");
            var groups = PolicyXml.selectRelative(config, "devices/entry/device-group");
            if (shared.size() != 1 || groups.size() != 1) throw PolicyCollectionTrace.failure("CHECKPOINT_VERSION_NOT_EVALUABLE");
            List<String> chain = new ArrayList<>();
            for (String group = name; group != null && !group.isEmpty(); group = parents.get(group)) {
                if (chain.size() > 32) throw PolicyCollectionTrace.failure("CHECKPOINT_VERSION_NOT_EVALUABLE");
                chain.add(0, group);
            }
            try (var output = new java.security.DigestOutputStream(java.io.OutputStream.nullOutputStream(), digest)) {
                transformer.transform(new javax.xml.transform.dom.DOMSource(shared.get(0)), new javax.xml.transform.stream.StreamResult(output));
                for (String group : chain) {
                    output.write(("\n" + group.length() + ":" + group + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    Element entry = PolicyXml.selectRelative(groups.get(0), "entry").stream()
                        .filter(e -> group.equals(e.getAttribute("name"))).findFirst()
                        .orElseThrow(() -> PolicyCollectionTrace.failure("CHECKPOINT_VERSION_NOT_EVALUABLE"));
                    transformer.transform(new javax.xml.transform.dom.DOMSource(entry), new javax.xml.transform.stream.StreamResult(output));
                }
            }
            return java.util.HexFormat.of().formatHex(digest.digest());
        } catch (java.security.GeneralSecurityException | javax.xml.transform.TransformerException | IOException invalid) {
            throw PolicyCollectionTrace.failure("CHECKPOINT_VERSION_NOT_EVALUABLE");
        }
    }

    static String contentVersion(org.w3c.dom.Document document, String members, String parents) {
        try {
            // Only an opaque content token persists; formatting changes force recollection.
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            try (var output = new java.security.DigestOutputStream(java.io.OutputStream.nullOutputStream(), digest)) {
                var transformer = javax.xml.transform.TransformerFactory.newInstance().newTransformer();
                transformer.transform(new javax.xml.transform.dom.DOMSource(document), new javax.xml.transform.stream.StreamResult(output));
                output.write(("\n" + members + "\n" + parents).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            return java.util.HexFormat.of().formatHex(digest.digest());
        } catch (java.security.GeneralSecurityException | javax.xml.transform.TransformerException | IOException invalid) {
            throw PolicyCollectionTrace.failure("CHECKPOINT_VERSION_NOT_EVALUABLE");
        }
    }

    /**
     * The predefined App-ID catalogue, reduced to standard ports (PanPredefinedApplications; PO approval 2026-11-14,
     * option A): one call on this Panorama session, timeout 120 s, no retry, 64 MB cap, only when its gate row is
     * signed off. Optional enrichment: any failure leaves the catalogue empty, so applications keep unknown default
     * ports exactly as before, and the collection itself is unaffected. The masked note carries counts and a fixed
     * outcome code only, never an application name or value.
     */
    private Map<String, List<String>> predefinedApplications(ApiTarget target, char[] key, BooleanSupplier lease,
            ScheduledExecutorService timer, long deadline, long[] bytes) {
        if (!PanPolicyGates.predefinedApplicationsAvailable(gates)) return Map.of();
        com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
        if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
        long remaining = deadline - clock.getAsLong();
        if (remaining <= 0) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
        Duration timeout = Duration.ofNanos(Math.min(remaining, PREDEFINED_TIMEOUT.toNanos()));
        var spec = new XmlApiSpec("POST", "config", "not_applicable", "no_target",
                Map.of("action", "get", "xpath", PanPredefinedApplications.XPATH), Map.of(PanoramaApiRoutes.KEY_HEADER_NAME, new String(key)));
        PolicyCollectionTrace.step("predefined applications " + PanPolicyGates.PREDEFINED_APPLICATIONS, target.endpointId());
        long started = System.nanoTime(), before = bytes[0];
        long readDeadline = System.nanoTime() + timeout.toNanos();
        String[] code = {"OK"};
        PolicyCollectionTrace.sent();
        var outcome = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(() -> transport.xmlApiCallStreaming(target, spec, timeout, input -> {
            var expiry = timer.schedule(() -> { try { input.close(); } catch (IOException ignored) {} },
                    Math.max(0, readDeadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            var counted = new FilterInputStream(PanPredefinedApplications.capped(input, PanPredefinedApplications.MAX_BYTES)) {
                @Override public int read() throws IOException { int n = in.read(); if (n >= 0) bytes[0]++; return n; }
                @Override public int read(byte[] b, int off, int len) throws IOException { int n = in.read(b, off, len); if (n > 0) bytes[0] += n; return n; }
            };
            try { return PanPredefinedApplications.parse(counted); }
            catch (PanPredefinedApplications.Unreadable unreadable) { code[0] = bytes[0] - before > PanPredefinedApplications.MAX_BYTES ? "SIZE_LIMIT" : unreadable.getMessage(); return null; }
            finally { expiry.cancel(false); }
        }));
        PolicyCollectionTrace.result(started, bytes[0] - before, outcome.getClass().getSimpleName());
        Map<String, List<String>> catalogue = Map.of();
        if (System.nanoTime() >= readDeadline) code[0] = "TIMEOUT";
        else if (outcome instanceof XmlApiStreamOutcome.Completed<Map<String, List<String>>> completed && completed.httpStatus() == 200
                && completed.handled() != null) catalogue = completed.handled();
        else if (code[0].equals("OK")) code[0] = outcome instanceof XmlApiStreamOutcome.Completed<?> completed ? "HTTP_" + completed.httpStatus()
                : outcome instanceof XmlApiStreamOutcome.Failed<?> failed ? transportFailure(failed.reason()) : "UNKNOWN";
        if (!code[0].equals("OK")) catalogue = Map.of();
        String note = "PAN_PREDEFINED_APPLICATIONS outcome=" + code[0] + " applications=" + catalogue.size()
            + " withPorts=" + catalogue.values().stream().filter(v -> v.stream().anyMatch(x -> x.startsWith("default/port: "))).count()
            + " bytes=" + (bytes[0] - before);
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", note);
        System.getLogger(getClass().getName()).log(System.Logger.Level.INFO, note);
        return catalogue;
    }
    static final Duration PREDEFINED_TIMEOUT = Duration.ofSeconds(120);

    private void checkHitRead(BooleanSupplier lease) {
        com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
        if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
        PolicyHitGates.require(gates, false);
    }
    private XmlApiSpec checked(int index, String group, char[] key, BooleanSupplier lease) {
        com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
        if (!lease.getAsBoolean()) throw PolicyCollectionTrace.failure("LEASE_LOST");
        PanPolicyGates.require(gates, index);
        return request(index, group, key);
    }
    private Element read(ApiTarget target, XmlApiSpec spec, ScheduledExecutorService timer, long deadline, long[] bytes) {
        return read(target, spec, timer, deadline, bytes, null);
    }
    private Element read(ApiTarget target, XmlApiSpec spec, ScheduledExecutorService timer, long deadline, long[] bytes, String group) {
        boolean hits = spec.formParams().getOrDefault("cmd", "").startsWith("<show><rule-hit-count>");
        boolean nat = hits && spec.formParams().get("cmd").contains("<entry name='nat'>");
        String step = nat ? "nat rule hit counts" : hits ? "rule hit counts" : "keygen".equals(spec.type()) ? "authentication" : spec.formParams().containsKey("xpath")
            ? ("/config/shared".equals(spec.formParams().get("xpath")) ? "shared" : "device group " + ref(spec.formParams().get("xpath")))
            : "<show><devicegroups/></show>".equals(spec.formParams().get("cmd")) ? "show devicegroups" : "show dg-hierarchy";
        String template = nat ? PolicyCompletenessGates.P1_NAT_HIT_COUNTS.text() : hits ? PolicyHitGates.PAN_COMMAND : "keygen".equals(spec.type()) ? "type=keygen" : spec.formParams().containsKey("xpath")
            ? PanPolicyGates.COMMANDS.get("/config/shared".equals(spec.formParams().get("xpath")) ? 0 : 1)
            : PanPolicyGates.COMMANDS.get("<show><devicegroups/></show>".equals(spec.formParams().get("cmd")) ? 2 : 3);
        PolicyCollectionTrace.step(step + " " + template, target.endpointId());
        if (Thread.currentThread().isInterrupted()) throw PolicyCollectionTrace.failure("INTERRUPTED");
        if (clock.getAsLong() >= deadline) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
        long started = System.nanoTime(), before = bytes[0];
        String[] parseFailure = {""};
        var prefix = new ByteArrayOutputStream(2048);
        long remaining = deadline - clock.getAsLong();
        if (remaining <= 0) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
        Duration requestTimeout = Duration.ofNanos(Math.min(remaining, TIMEOUT.toNanos()));
        long readDeadline = System.nanoTime() + requestTimeout.toNanos();
        PolicyCollectionTrace.sent();
        var outcome = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(() -> transport.xmlApiCallStreaming(target, spec, requestTimeout, input -> {
            var expiry = timer.schedule(() -> { try { input.close(); } catch (IOException ignored) {} },
                    Math.max(0, readDeadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            try {
                var counted = new FilterInputStream(input) {
                    private long received;
                    private void count(int n) throws IOException {
                        if (n > 0) { received += n; bytes[0] += n; }
                        if (received > MAX_RESPONSE_BYTES) {
                            parseFailure[0] = "SIZE_LIMIT";
                            throw new IOException("POLICY_SIZE_LIMIT");
                        }
                        if (Thread.currentThread().isInterrupted()) { parseFailure[0] = "INTERRUPTED"; throw new IOException("POLICY_INTERRUPTED"); }
                        if (clock.getAsLong() >= deadline) { parseFailure[0] = "JOB_DEADLINE"; throw new IOException("POLICY_JOB_TIMEOUT"); }
                    }
                    @Override public int read() throws IOException { int n = in.read(); if (n >= 0 && prefix.size() < 2048) prefix.write(n); count(n < 0 ? 0 : 1); return n; }
                    @Override public int read(byte[] b, int off, int len) throws IOException { int n = in.read(b, off, len); if (n > 0) prefix.write(b, off, Math.min(n, 2048 - prefix.size())); count(n); return n; }
                };
                try { return PolicyXml.parse(counted, false, MAX_RESPONSE_BYTES, 5_000_000).getDocumentElement(); }
                catch (IllegalArgumentException invalid) { return null; }
            } finally { expiry.cancel(false); }
        }));
        PolicyCollectionTrace.result(started, bytes[0] - before, outcome.getClass().getSimpleName());
        try {
            if (clock.getAsLong() >= deadline) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
            if (outcome instanceof XmlApiStreamOutcome.Completed<Element> response && response.httpStatus() != 200)
                throw PolicyCollectionTrace.failure("HTTP_" + response.httpStatus());
            if (!parseFailure[0].isEmpty()) throw PolicyCollectionTrace.failure(parseFailure[0]);
            if (!(outcome instanceof XmlApiStreamOutcome.Completed<Element> completed) || completed.httpStatus() != 200
                    || completed.handled() == null || !completed.handled().getTagName().equals("response") || !"success".equals(completed.handled().getAttribute("status")) || System.nanoTime() >= readDeadline)
                throw PolicyCollectionTrace.failure(System.nanoTime() >= readDeadline ? "TIMEOUT" : outcome instanceof XmlApiStreamOutcome.Failed<?> failed ? transportFailure(failed.reason())
                    : completedReason(outcome));
            if (group != null) return deviceGroup(completed.handled(), group);
            return completed.handled();
        } catch (PolicyCollectionTrace.Failure invalid) {
            if (hits) throw invalid;
            String diagnostic = responseShape(prefix.toString(java.nio.charset.StandardCharsets.UTF_8), bytes[0] - before,
                    outcome instanceof XmlApiStreamOutcome.Completed<Element> response ? response.httpStatus() : null);
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", diagnostic);
            System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING, diagnostic);
            throw invalid;
        }
    }
    static String responseShape(String prefix, long bytes, Integer httpStatus) {
        StringBuilder shape = new StringBuilder();
        prefix.codePoints().limit(2048).forEach(c -> shape.appendCodePoint(Character.isLetter(c) ? 'a' : Character.isDigit(c) ? '9'
                : Character.isISOControl(c) || Character.getType(c) == Character.FORMAT ? '?' : c));
        // Only known status enums and numeric API codes may survive masking, including on malformed XML.
        var root = java.util.regex.Pattern.compile("^\\s*(?:<\\?xml[^>]*>\\s*)?<response\\s+([^>]*)>").matcher(prefix);
        String status = "UNKNOWN", code = "UNKNOWN";
        if (root.find()) {
            var attributes = java.util.regex.Pattern.compile("(?:^|\\s)(status|code)\\s*=\\s*(['\"])(.*?)\\2").matcher(root.group(1));
            while (attributes.find()) {
                String value = attributes.group(3);
                if (attributes.group(1).equals("status") && Set.of("success", "error").contains(value)) status = value;
                if (attributes.group(1).equals("code") && value.matches("[0-9]{1,6}")) code = value;
            }
        }
        return "PAN_POLICY_SHAPE bytes=" + bytes + " httpStatus=" + (httpStatus == null ? "UNKNOWN" : httpStatus)
                + " status=" + status + " code=" + code + " shape=" + shape;
    }

    private static Element deviceGroup(Element response, String name) {
        var results = PolicyXml.selectRelative(response, "result");
        if (results.size() != 1) throw failure();
        Element result = results.get(0);
        var entries = PolicyXml.selectRelative(result, "entry");
        if (entries.size() == 1 && name.equals(entries.get(0).getAttribute("name"))) return entries.get(0);
        boolean hasElements = false;
        for (var child = result.getFirstChild(); child != null; child = child.getNextSibling())
            if (child instanceof Element) hasElements = true;
        if (!hasElements && result.getTextContent().isBlank()
                && (!result.hasAttribute("total-count") || "0".equals(result.getAttribute("total-count")))
                && (!result.hasAttribute("count") || "0".equals(result.getAttribute("count")))) {
            Element empty = result.getOwnerDocument().createElement("entry");
            empty.setAttribute("name", name);
            return empty;
        }
        throw failure();
    }
    private static String transportFailure(String reason) {
        if (reason == null) return "TRANSPORT_FAILED";
        if (reason.contains("transport adapter")) return "TRANSPORT_NOT_REGISTERED";
        if (reason.contains("TLS") || reason.contains("trust")) return "TLS_TARGET_UNRESOLVABLE";
        if (reason.toLowerCase(Locale.ROOT).contains("timeout") || reason.toLowerCase(Locale.ROOT).contains("timed out")) return "TIMEOUT";
        if (reason.contains("interrupted")) return "INTERRUPTED";
        return "TRANSPORT_FAILED";
    }
    private static String completedReason(XmlApiStreamOutcome<Element> outcome) {
        if (outcome instanceof XmlApiStreamOutcome.Completed<Element> response) {
            if (response.handled() == null) return "XML_PARSE_OR_SIZE_FAILED";
            String code = response.handled().getAttribute("code");
            if (code.matches("[0-9]{1,6}")) return "API_ERROR_" + code;
        }
        return "API_RESPONSE_ERROR";
    }
    private static Element result(Element response, String name) {
        var entries = PolicyXml.selectRelative(response, "result/" + name);
        if (entries.size() != 1) throw failure();
        return entries.get(0);
    }
    private static void hierarchy(Element node, String parent, Map<String, String> parents, int depth) {
        if (depth >= 32) throw failure();
        for (Element child : PolicyXml.selectRelative(node, "dg")) {
            String name = child.getAttribute("name");
            xpathLiteral(name);
            if (parents.size() >= MAX_GROUPS || parents.putIfAbsent(name, parent) != null) throw failure();
            hierarchy(child, name, parents, depth + 1);
        }
    }
    private List<Target> targets(DiscoveryRun run, String sourceId, Element group) {
        List<Target> targets = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Element member : PolicyXml.selectRelative(group, "devices/entry")) {
            String serial = member.getAttribute("name");
            if (serial.isEmpty() || !seen.add(serial)) throw failure();
            var contexts = PolicyXml.selectRelative(member, "vsys/entry");
            if (contexts.isEmpty()) targets.addAll(repository.panTargets(run.runId(), sourceId, serial, "", sync(member)));
            else for (Element context : contexts) {
                String name = context.getAttribute("name");
                if (name.isEmpty()) throw failure();
                String status = PolicyXml.firstRelativeText(context, "shared-policy-status").isPresent() ? sync(context) : sync(member);
                targets.addAll(repository.panTargets(run.runId(), sourceId, serial, name, status));
            }
        }
        return targets;
    }
    private static String sync(Element entry) {
        return switch (PolicyXml.firstRelativeText(entry, "shared-policy-status").orElse("")) {
            case "In Sync" -> "IN_SYNC";
            case "Out of Sync" -> "OUT_OF_SYNC";
            default -> "UNKNOWN";
        };
    }
    private static IllegalStateException failure() { return PolicyCollectionTrace.failure("INVALID_OR_INCOMPLETE_RESPONSE"); }
}
