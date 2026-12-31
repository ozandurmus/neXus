package com.securityexpert.nexus.ui2.worker.policy;

import static com.securityexpert.nexus.ui2.worker.policy.CheckPointPolicyCollector.layerEndsNotRead;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRun;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.JobCancellationScope;
import com.securityexpert.nexus.ui2.worker.discovery.cp.MgmtCliCommands;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.worker.policy.CheckPointPolicyCollector.*;

/** One coordinator owns assembly/publication; a trusted SSH session carries one read at a time. */
final class CpPolicyParallelCollection {
    private final CheckPointPolicyCollector collector;
    private final CpDomainReuse reuse;
    private final NatUidReads reads;
    private final CpHitDateShape hitDates;
    private final List<PolicySnapshot> reused = new ArrayList<>();
    private final PolicyCollectionRepository repository;
    private final DiscoveryRun run;
    private final PolicyCollectionRepository.Request request;
    private final long deadline;
    private final LongSupplier clock;
    private final BooleanSupplier lease, cancelled = JobCancellationScope.requested();
    private final Consumer<PolicySnapshot> publish;
    private final Consumer<CollectionFailure> domainFailure;
    /** Open sessions no read is using. Any thread takes one, so a new one is opened only when all are busy. */
    private final Queue<TransportSession> idle = new ConcurrentLinkedQueue<>();
    private final Set<TransportSession> sessions = ConcurrentHashMap.newKeySet();
    private final java.util.concurrent.atomic.AtomicInteger connecting = new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicBoolean closeFailed = new java.util.concurrent.atomic.AtomicBoolean();
    private final ThreadPoolExecutor pool;
    private final CompletionService<Result> completions;
    private final Deque<Work> pending = new ArrayDeque<>();
    private final Map<String, String> objectDomains = new LinkedHashMap<>();
    private final List<Policy> policies = new ArrayList<>();
    private final Map<String, Integer> domainOrder = new HashMap<>();
    private final Safety safety;
    private int highestInFlight, pagesRead;
    private final long checkpointInterval = configuredCheckpointInterval().toNanos();
    /** Dictionary misses resolved from the stored object inventory; read lazily, once per domain for this run. */
    private final CpInventoryObjects inventory;
    /** Object reads that go ahead of a domain's policies, and the policies waiting for them. */
    private final CpInventoryFirst first;
    private final Map<PackagePages, Early> early = new HashMap<>();
    private final Map<String, Batch> batches = new HashMap<>();
    private final Set<String> globals = new HashSet<>();

    CpPolicyParallelCollection(CheckPointPolicyCollector collector, PolicyCollectionRepository repository,
            int maximum, LongSupplier clock, DiscoveryRun run, PolicyCollectionRepository.Request request,
            long deadline, BooleanSupplier lease, Consumer<PolicySnapshot> publish, Consumer<CollectionFailure> domainFailure,
            CpDomainReuse reuse, NatUidReads reads, CpHitDateShape hitDates) {
        this.reuse = reuse; this.reads = reads; this.hitDates = hitDates; this.collector = collector; this.repository = repository; this.clock = clock; this.run = run;
        this.request = request; this.deadline = deadline; this.lease = lease; this.publish = publish; this.domainFailure = domainFailure;
        safety = new Safety(maximum);
        first = new CpInventoryFirst(collector.jobTimeout);
        inventory = CpInventoryObjects.enabled() ? new CpInventoryObjects(repository, request.sourceId()) : null;
        // Never more reads at once than the limit, so sessions above four are only opened once it first goes above four.
        int threads = Math.min(maximum, Safety.BASE);
        pool = new ThreadPoolExecutor(threads, threads, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(),
            worker -> new Thread(worker, "cp-policy-page"));
        completions = new ExecutorCompletionService<>(pool);
    }

    List<PolicySnapshot> collect() {
        int active = 0;
        boolean stopped = false, objectsPhase = false;
        PackagePages handled = null;
        PolicyCollectionTrace.concurrency(1, safety.limit, "RAMP");
        pending.add(new Work(MgmtCliCommands.domainList(), -1, null, 0, 0, 0, this::domains));
        try {
            while (true) {
                if (handled != null && !stopped) settle(handled);
                handled = null;
                if (pending.isEmpty() && active == 0) {
                    if (stopped || objectsPhase) break;
                    objectsPhase = true;
                    // A one-policy read takes the objects its rulebases carry, not the domain-wide inventory.
                    if (request.onePolicy()) objectDomains.clear();
                    collector.checkActive(deadline, lease);
                    first.finish();
                    for (String type : CpPolicyGates.OBJECT_TYPES)
                        objectDomains.forEach((container, domain) -> {
                            try { enqueueObjects(domain, container, type); }
                            catch (com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure unavailable) {
                                domainFailure.accept(new CollectionFailure(container, "POLICY_DB_INVENTORY_WRITE_FAILED"));
                            }
                        });
                    if (pending.isEmpty()) break;
                }
                collector.checkPublication(deadline, lease);
                stopped |= cancelled.getAsBoolean();
                if (stopped) pending.clear();
                if (safety.limit > pool.getCorePoolSize()) {
                    pool.setMaximumPoolSize(safety.maximum);
                    pool.setCorePoolSize(safety.maximum);
                }
                while (!stopped && active < safety.limit && !pending.isEmpty()) {
                    Work work = pending.removeFirst();
                    if (work.layer != null && (work.layer.failure != null || stale(work))) continue;
                    if (cancelled.getAsBoolean()) { stopped = true; pending.clear(); break; }
                    Early ahead = work.inventory == null ? null : early.get(work.inventory);
                    if (ahead != null && work.inventory.started == null && !first.open()) {
                        // No time left ahead of the policies: this type is read after them.
                        first.release(ahead.container, ahead.type);
                        settle(work.inventory);
                        continue;
                    }
                    collector.checkActive(deadline, lease);
                    int allowed = safety.limit;
                    completions.submit(PolicyCollectionTrace.worker(() -> execute(work, allowed)));
                    highestInFlight = Math.max(highestInFlight, ++active);
                }
                if (active == 0) {
                    if (!stopped && !objectsPhase && pending.isEmpty()) continue;
                    break;
                }
                Result result = completions.take().get(); active--;
                Work work = result.work;
                if (result.error instanceof EndpointRuntime.AdmissionWait) {
                    // Only a refused session above four comes back as a result; every other refusal has ended the read.
                    safety.notAdmitted();
                    pending.addFirst(work);
                    continue;
                }
                if (work.inventory != null) {
                    work.inventory.elapsed = clock.getAsLong() - work.inventory.started;
                    handled = work.inventory;
                    if (early.containsKey(work.inventory)) first.spent(result.elapsed);
                }
                if (work.layer != null && stale(work)) {
                    if (result.error != null && PolicyCollectionTrace.fatal(result.error)) throw result.error;
                    continue;
                }
                if (result.error != null) {
                    if (work.gate == CpPolicyGates.ACCESS_LAYERS ? CheckPointPolicyCollector.stopsRun(result.error)
                            : PolicyCollectionTrace.fatal(result.error)) {
                        if (PolicyCollectionTrace.reason(result.error).endsWith(": CANCELLED")) {
                            stopped = true; pending.clear(); continue;
                        }
                        throw result.error;
                    }
                    if (work.layer != null || (work.gate >= CpPolicyGates.OBJECT_BASE && work.gate < CpPolicyGates.LAST_PUBLISHED_SESSION)) {
                        if (retryable(result.error)) safety.pressure();
                        else safety.streak = 0;
                    }
                    stopped |= cancelled.getAsBoolean();
                    if (!stopped && work.layer != null && totalChanged(result.error)) {
                        restartOrFail(work.layer, result.error, work.offset);
                    } else if (!stopped && work.layer != null && retryPage(work, result.error)) {
                        pending.addFirst(work.retry());
                    } else if (!stopped && work.layer != null && work.gate == 3) {
                        if (nameNotUnique(result.error) != null) work.layer.policy.names.diagnose("access-hits", result.error);
                        fallbackHits(work.layer);
                    } else if (work.layer != null) {
                        fail(work.layer, result.error, work.offset);
                    } else if (work.failed != null) failed(work, result.error);
                    else throw result.error;
                } else {
                    if (work.layer == null || work.layer.failure == null) {
                        try {
                            work.accept.accept(result.page);
                            if ((work.layer != null && work.layer.failure == null) || (work.gate >= CpPolicyGates.OBJECT_BASE && work.gate < CpPolicyGates.LAST_PUBLISHED_SESSION)) {
                                if (work.layer != null) pagesRead++;
                                safety.success(result.elapsed, measured(work.gate, result.page) ? result.readNanos : -1, result.allowed);
                            }
                        }
                        catch (RuntimeException invalid) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(invalid);
                            if (PolicyCollectionTrace.fatal(invalid)) throw invalid;
                            if (work.layer == null) {
                                if (invalid instanceof com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure) {
                                    domainFailure.accept(new CollectionFailure(ref("cp-inventory-write", work.command), "POLICY_DB_INVENTORY_WRITE_FAILED"));
                                    continue;
                                }
                                if (work.failed == null) throw invalid;
                                failed(work, invalid);
                            } else {
                                safety.streak = 0;
                                boolean rulebaseGate = (work.gate >= 1 && work.gate <= 3) || work.gate == CpPolicyGates.NAT_BY_UID;
                                if (rulebaseGate) {
                                    String check = rejectingCheck(invalid);
                                    boolean invalidOrIncomplete = invalid.getMessage() != null
                                        && invalid.getMessage().endsWith(": INVALID_OR_INCOMPLETE_RESPONSE");
                                    int bytes = Set.of("PAGE_CAP", "LAYER_CAP", "INLINE_LAYER_UID").contains(check) ? -1 : result.bytes;
                                    rejectedRulebase(bytes, 0, false, bytes < 0 ? null : result.page, check, work.layer.domainType,
                                        invalidOrIncomplete);
                                    if (invalidOrIncomplete)
                                        invalid = annotateRulebaseReject(
                                            stepLabel(work.command, work.gate, work.layer.domainType),
                                            stepTarget(work.command), check, 0, false, bytes);
                                }
                                if (totalChanged(invalid)) restartOrFail(work.layer, invalid, work.offset);
                                else if (retryPage(work, invalid))
                                    pending.addFirst(work.retry());
                                else if (work.gate == 3) fallbackHits(work.layer);
                                else fail(work.layer, invalid, work.offset);
                            }
                        }
                    }
                }
            }
            if (stopped || cancelled.getAsBoolean()) throw PolicyCollectionTrace.failure("CANCELLED");
            collector.checkActive(deadline, lease);
            reuse.finish();
            List<PolicySnapshot> result = new ArrayList<>(reused);
            policies.forEach(p -> { if (p.latest != null) result.add(p.latest); });
            return result.stream().sorted(Comparator.comparingInt(p -> domainOrder.get(p.metadata().containerId()))).toList();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw PolicyCollectionTrace.failure("INTERRUPTED");
        } catch (ExecutionException failed) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failed);
            throw PolicyCollectionTrace.failure("WORKER_FAILED");
        } finally {
            PolicyCollectionTrace.sessionCounts(safety.summary(highestInFlight, pagesRead));
            // Interrupt exceptional exits; normal/cancelled exits have drained every submitted read.
            pool.shutdownNow();
            boolean interrupted = Thread.interrupted();
            try {
                if (!pool.awaitTermination(collector.cleanupTimeoutSeconds(), TimeUnit.SECONDS)) throw PolicyCollectionTrace.failure("SESSION_CLEANUP_TIMEOUT");
            } catch (InterruptedException interruptedCleanup) {
                interrupted = true;
                throw PolicyCollectionTrace.failure("INTERRUPTED");
            } finally {
                for (TransportSession owned : sessions) release(owned);
                if (interrupted) Thread.currentThread().interrupt();
                if (closeFailed.get()) throw PolicyCollectionTrace.failure("SESSION_CLEANUP_FAILED");
            }
        }
    }

    /** One object type read ahead: its page listing says when it is over (no page of it waits or is in flight). */
    private void settle(PackagePages listing) {
        if (pending.stream().anyMatch(work -> work.inventory == listing)) return;
        Early done = early.remove(listing);
        if (done == null || --done.batch.remaining > 0) return;
        List<Runnable> waiting = List.copyOf(done.batch.waiting);
        done.batch.waiting.clear();
        waiting.forEach(Runnable::run);
    }

    /** The domain's stale object lists, queued before its policies; what needs no request waits for the pass after them. */
    private void readObjectsFirst(String domain, String container) {
        if (request.onePolicy() || !CheckPointPolicyCollector.collectObjectsEnabled() || batches.containsKey(container)) return;
        Batch batch = new Batch();
        batches.put(container, batch);
        for (String type : CpPolicyGates.OBJECT_TYPES) {
            if (type.equals("gateways-and-servers") && CheckPointPolicyCollector.isGlobalDomain(domain)) continue;
            if (!first.open() || !first.claim(container, type)) continue;
            try {
                if (collector.reuseObjects(request.sourceId(), container, type)) continue;
            } catch (com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure unavailable) {
                domainFailure.accept(new CollectionFailure(container, "POLICY_DB_INVENTORY_WRITE_FAILED"));
                continue;
            }
            PackagePages listing = new PackagePages(50, "objects").begin(clock.getAsLong());
            batch.remaining++;
            early.put(listing, new Early(batch, container, type));
            enqueueObjectPage(domain, container, type, listing, 0);
        }
    }

    /** True while the domain's own objects, or the Global domain's, are still being read. */
    private boolean objectsPending(String container) { return pendingBatch(container) != null; }

    private Batch pendingBatch(String container) {
        for (String global : globals) {
            Batch batch = batches.get(global);
            if (batch != null && batch.remaining > 0) return batch;
        }
        Batch own = batches.get(container);
        return own != null && own.remaining > 0 ? own : null;
    }

    private void afterObjects(String container, Runnable then) {
        Batch batch = pendingBatch(container);
        if (batch == null) then.run();
        else batch.waiting.add(() -> afterObjects(container, then));
    }

    private void failed(Work work, RuntimeException error) {
        try { work.failed.accept(error); }
        catch (com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure unavailable) {
            domainFailure.accept(new CollectionFailure(ref("cp-inventory-write", work.command), "POLICY_DB_INVENTORY_WRITE_FAILED"));
        }
    }

    private Result execute(Work work, int allowed) {
        long started = clock.getAsLong();
        if (work.inventory != null && work.inventory.started == null) work.inventory.started = started;
        TransportSession owned = null;
        try {
            if (closeFailed.get()) throw PolicyCollectionTrace.failure("SESSION_CLEANUP_FAILED");
            collector.checkActive(deadline, lease);
            owned = idle.poll();
            if (owned == null) {
                PolicyCollectionTrace.step("connect", request.sourceId());
                long remaining = deadline - clock.getAsLong();
                if (remaining <= 0) throw PolicyCollectionTrace.failure("JOB_DEADLINE");
                PolicyCollectionTrace.sent();
                long connectStarted = System.nanoTime();
                int asked = sessions.size() + connecting.incrementAndGet();
                try {
                    ConnectResult connected = JobTranscriptScope.withoutRecording(() -> collector.transport.connect(
                        new ConnectionTarget(run.managementAddress(), com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.host(run.managementAddress()), com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.port(run.managementAddress(), 22)),
                        new ConnectSpec(run.credentialReferenceId(), PersistedManagementEndpointTrustResolver.scopeRef(com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.host(run.managementAddress()), com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.port(run.managementAddress(), 22)), Optional.empty()),
                        Duration.ofNanos(Math.min(Duration.ofSeconds(30).toNanos(), remaining))));
                    PolicyCollectionTrace.connected(connectStarted, connected.getClass().getSimpleName());
                    if (!(connected instanceof ConnectResult.Authenticated authenticated))
                        throw PolicyCollectionTrace.failure(connected.getClass().getSimpleName());
                    owned = authenticated.session(); sessions.add(owned);
                } catch (EndpointRuntime.AdmissionWait refused) {
                    // Above four: asked for as a fifth or later session, or four were open by the time it was refused.
                    boolean aboveFour = asked > Safety.BASE || sessions.size() >= Safety.BASE;
                    if (!aboveFour || EndpointRuntime.stoppedByRelease()) throw refused;
                    EndpointRuntime.checkPublication();
                    EndpointRuntime.withdraw(refused);
                    return new Result(work, null, refused, clock.getAsLong() - started, -1, -1, allowed);
                } finally { connecting.decrementAndGet(); }
            }
            // The page time starts here: opening a session is not part of it.
            long sentAt = clock.getAsLong();
            JsonNode page = collector.read(owned, work.command, work.gate, deadline, lease,
                work.layer == null ? -1 : work.layer.total, work.layer == null ? "ABSENT" : work.layer.domainType);
            long received = clock.getAsLong();
            idle.add(owned);
            return new Result(work, page, null, received - started, PolicyCollectionTrace.lastCompletedBytes(), received - sentAt, allowed);
        } catch (RuntimeException error) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(error);
            try {
                // The next read may follow on a fresh session; an unhealthy shell must not carry the retried page or any sibling read.
                release(owned);
            } catch (RuntimeException closing) {
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(closing);
                error = closing;
            }
            if (closeFailed.get()) error = PolicyCollectionTrace.failure("SESSION_CLEANUP_FAILED");
            return new Result(work, null, error, clock.getAsLong() - started, -1, -1, allowed);
        }
    }

    private void release(TransportSession owned) {
        if (owned == null || !sessions.remove(owned)) return;
        JobTranscriptScope.withoutRecording(() -> {
            try { collector.transport.disconnect(owned); }
            catch (RuntimeException failed) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failed);
                closeFailed.set(true);
                System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING, "POLICY_SESSION_CLOSE_FAILED");
            }
            return null;
        });
    }

    private void domains(JsonNode root) {
        completeList(root, "objects");
        CpDomainServerPlacement.record(repository, request.sourceId(), root);
        if (inventory != null) inventory.domains(root);
        PolicyCollectionTrace.domains((int) java.util.stream.StreamSupport.stream(root.path("objects").spliterator(), false)
            .filter(d -> request.domainRef().isEmpty() || ref(request.sourceId(), required(d, "uid")).equals(request.domainRef())).count());
        boolean found = request.domainRef().isEmpty();
        for (JsonNode domain : root.path("objects")) {
            String uid = required(domain, "uid"), name = required(domain, "name");
            String container = ref(request.sourceId(), uid);
            if (!request.domainRef().isEmpty() && !container.equals(request.domainRef())) continue;
            found = true;
            domainOrder.putIfAbsent(container, domainOrder.size());
            if (repository.beginDomain(request, container)) {
                reuse.begin(container, name);
                // The Global domain's objects go first: every customer domain's mapping may read them.
                if (CheckPointPolicyCollector.isGlobalDomain(name)) {
                    globals.add(container);
                    readObjectsFirst(name, container);
                }
                // The layer settings come first: a domain whose snapshots are reused takes them too.
                Runnable next = () -> {
                    if (request.mode() == PolicyCollectionRepository.Mode.FULL && request.jobId().isEmpty()) domainSignal(uid, name, container, null);
                    else pending.add(new Work(MgmtCliCommands.showLastPublishedSession(name), CpPolicyGates.LAST_PUBLISHED_SESSION,
                        null, 0, 0, 0, page -> domainSignal(uid, name, container, page),
                        error -> domainSignal(uid, name, container, null)));
                };
                if (CpPolicyGates.accessLayersAvailable(collector.gates())) {
                    enqueueLayerEnds(name, container, new PackagePages(50, "access-layers"), 0, next);
                } else {
                    layerEndsNotRead(reuse, container, PolicyCollectionTrace.failure("POLICY_GATE_UNAVAILABLE"));
                    next.run();
                }
            } else {
                domainFailure.accept(new CollectionFailure(container, "THROTTLED"));
                PolicyCollectionTrace.packages(0);
            }
        }
        if (!found) throw failure();
    }

    private void enqueueLayerEnds(String domain, String container, PackagePages listing, int offset, Runnable then) {
        pending.add(new Work(MgmtCliCommands.showAccessLayers(domain, offset), CpPolicyGates.ACCESS_LAYERS, null, offset, 0, 0,
            page -> {
                try {
                    if (!listing.add(page, offset)) { enqueueLayerEnds(domain, container, listing, listing.to, then); return; }
                    reuse.layerEnds(container, CheckPointPolicyCollector.layerEndActions(listing.items));
                } catch (PolicyCollectionTrace.Failure unread) { layerEndsNotRead(reuse, container, unread); }
                then.run();
            }, error -> { layerEndsNotRead(reuse, container, error); then.run(); }));
    }

    private void domainSignal(String uid, String name, String container, JsonNode signal) {
        List<PolicySnapshot> snapshots = reuse.decide(container, signal);
        if (snapshots == null) enqueuePackages(uid, name, container, new PackagePages(collector.packagePageSize), 0, collector.packagePageSize);
        else {
            objectDomains.put(container, name);
            snapshots.forEach(publish);
            reused.addAll(snapshots);
        }
    }

    private void enqueuePackages(String uid, String domain, String container, PackagePages listing, int offset, int limit) {
        pending.add(new Work(MgmtCliCommands.showPackages(domain, offset, limit), limit == 50 ? CpPolicyGates.PACKAGES_50 : 0, null, offset, 0, 0,
            page -> {
                if (listing.add(page, offset)) packages(uid, domain, container, listing.items,
                    error -> packagesFailed(uid, domain, container, offset, limit, error));
                else enqueuePackages(uid, domain, container, listing, listing.to, limit);
            }, error -> packagesFailed(uid, domain, container, offset, limit, error)));
    }

    private void packagesFailed(String uid, String domain, String container, int offset, int limit, RuntimeException error) {
        collector.checkPublication(deadline, lease);
        if (limit == 50) enqueuePackages(uid, domain, container, new PackagePages(20), 0, 20);
        else domainFailure.accept(new CollectionFailure(container, PolicyCollectionTrace.reason(error), "Packages", offset));
    }

    private void packages(String domainUid, String domain, String container, List<JsonNode> items,
            Consumer<RuntimeException> failed) {
        objectDomains.put(container, domain);
        List<JsonNode> chosen = chosenPackages(request, domainUid, items, domainFailure);
        reuse.planned(container, chosen.size());
        PolicyCollectionTrace.packages(chosen.size());
        if (!chosen.isEmpty()) readObjectsFirst(domain, container);
        Runnable policiesOfDomain = () -> policies(domainUid, domain, container, items, chosen);
        if (!objectsPending(container)) policiesOfDomain.run();
        else afterObjects(container, () -> {
            try { policiesOfDomain.run(); }
            catch (RuntimeException invalid) {
                EndpointRuntime.rethrow(invalid);
                if (PolicyCollectionTrace.fatal(invalid)) throw invalid;
                failed.accept(invalid);
            }
        });
    }

    private void policies(String domainUid, String domain, String container, List<JsonNode> items, List<JsonNode> chosen) {
        Set<String> seen = new HashSet<>();
        for (JsonNode node : chosen) {
            String uid = required(node, "uid"), name = required(node, "name");
            if (!seen.add(uid)) throw failure();
            var completed = reuse.resumedPackage(container, ref(request.sourceId(), domainUid, uid));
            if (completed != null) { publish.accept(completed); reused.add(completed); PolicyCollectionTrace.done(completed.metadata().id()); continue; }
            String policyId = ref(request.sourceId(), domainUid, uid);
            List<com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.TargetBinding> bindings = new ArrayList<>();
            List<Target> targets = collector.installationTargets(run, request, domainUid, domain, node, policyId, bindings);
            var metadata = new Metadata(policyId, request.sourceId(), "MDS " + request.sourceId(),
                "CP", container, domain, name, Instant.now().toString(), "", targets.stream().distinct().toList());
            Policy policy = new Policy(metadata, domain, NameContext.of(domain, node, items));
            policy.bindings = List.copyOf(bindings);
            policies.add(policy);
            Map<String, JsonNode> roots = new LinkedHashMap<>();
            for (JsonNode layer : node.path("access-layers")) {
                JsonNode scoped = CheckPointPolicyCollector.scopedLayer(layer);
                roots.put(layerKey(scoped), scoped);
            }
            roots.values().forEach(layer -> addLayer(policy, layer, false));
            policy.nat = new Layer(policy, uid, "NAT", ref("cp-nat", container, uid), 2,
                offset -> MgmtCliCommands.showNatRulebase(domain, name, offset));
            enqueue(policy.nat, 0, 0);
        }
    }

    /**
     * {@code next}: an inline layer found while its package is being read is read before the packages still waiting, so
     * each package completes (and is checkpointed, which a restarted job takes over) as early as possible.
     */
    private void addLayer(Policy policy, JsonNode reference, boolean next) {
        String uid = layerUid(reference), name = required(reference, "name"), key = layerKey(reference);
        if (policy.layers.containsKey(key)) return;
        if (policy.layers.size() >= MAX_PAGES) throw pageRejected("LAYER_CAP");
        boolean hits = collector.collectHits(request);
        Layer layer = new Layer(policy, uid, name, ref("cp-layer", policy.domain, uid == null ? key : uid), hits ? 3 : 1,
            offset -> MgmtCliCommands.showAccessRulebase(policy.domain, uid, name, offset) + (hits ? " show-hits true" : ""));
        layer.domainType = layerDomainType(reference);
        policy.layers.put(key, layer);
        if (next) enqueueFront(layer, 0, 0); else enqueue(layer, 0, 0);
    }

    private Work workFor(Layer layer, int offset, int end) {
        if (++layer.issued > MAX_PAGES) throw pageRejected("PAGE_CAP");
        return new Work(layer.command.apply(offset), layer.gate, layer, offset, end, 0,
            page -> page(layer, offset, end, page));
    }

    private void enqueue(Layer layer, int offset, int end) {
        pending.add(workFor(layer, offset, end));
    }

    private void enqueueFront(Layer layer, int offset, int end) {
        pending.addFirst(workFor(layer, offset, end));
    }

    private void page(Layer layer, int offset, int end, JsonNode page) {
        int total = pageTotal(page, offset, layer.total, layer.gate, layer.uid);
        int to = total == 0 ? 0 : page.path("to").intValue();
        if (end > 0 && to > end) throw pageRejected("PAGE_END");
        Set<String> ids = ruleUids(page.path("rulebase"));
        for (String id : ids) {
            Integer previous = layer.rulePages.get(id);
            if (previous != null && previous != offset) throw pageRejected("DUPLICATE_RULE_UID");
        }
        ids.forEach(id -> layer.rulePages.put(id, offset));
        if (layer.pages.put(offset, page) == null) layer.rulesFetched += ruleCount(page.path("rulebase"));
        progress(layer.policy);
        if (layer.total < 0) {
            layer.total = total;
            int width = (layer.gate == 1 || layer.gate == 3) ? 100 : 500;
            List<Work> remaining = new ArrayList<>();
            for (int next = to; next < total; next += width)
                remaining.add(workFor(layer, next, Math.min(total, next + width)));
            for (int i = remaining.size() - 1; i >= 0; i--) pending.addFirst(remaining.get(i));
        } else if (to < end) enqueueFront(layer, to, end);
        int next = 0;
        for (var entry : layer.pages.entrySet()) {
            if (entry.getKey() != next) return;
            next = total == 0 ? 0 : entry.getValue().path("to").intValue();
        }
        if (next != total) return;
        Policy policy = layer.policy;
        if (layer.gate == 1 || layer.gate == 3) {
            Map<String, JsonNode> dictionary = new HashMap<>();
            // Use ordered pages so dictionary collision semantics equal the serial collector.
            for (Layer sibling : policy.layers.values()) if (sibling == layer || (sibling.done && sibling.failure == null))
                for (JsonNode p : sibling.pages.values()) for (JsonNode object : p.path("objects-dictionary")) dictionary.put(required(object, "uid"), object);
            Map<String, JsonNode> children = new LinkedHashMap<>();
            for (JsonNode p : layer.pages.values()) inline(p.path("rulebase"), children, 0);
            for (String child : children.keySet()) if (!policy.layers.containsKey("uid:" + child)) {
                addLayer(policy, inlineReference(children.get(child), dictionary), true);
            }
        }
        layer.done = true;
        if (layer.gate == CpPolicyGates.NAT_BY_UID) reads.record(NatUidReads.READ);
        if (layer.gate == 3) hitDates.layer(policy.metadata.containerId(), layer.pages.values());
        checkpoint(policy, layer);
    }

    private void fallbackHits(Layer layer) {
        layer.gate = 1;
        layer.command = offset -> MgmtCliCommands.showAccessRulebase(layer.policy.domain, layer.uid, layer.name, offset);
        layer.restarts = 0;
        layer.generation++;
        layer.pages.clear(); layer.rulePages.clear(); layer.total = -1; layer.issued = 0; layer.rulesFetched = 0; layer.done = false;
        enqueueFront(layer, 0, 0);
    }

    /** Pages issued for a discarded pass (other gate or older generation) must never be assembled. */
    private static boolean stale(Work work) {
        return work.gate != work.layer.gate || work.generation != work.layer.generation;
    }

    /** The layer's total changed while paging: re-read it from offset 0 within the per-layer budget, else fall back from show-hits or fail closed. */
    private void restartOrFail(Layer layer, RuntimeException error, int offset) {
        if (layer.failure != null) return;
        if (layer.restarts >= MAX_LAYER_RESTARTS) {
            if (layer.gate == 3) fallbackHits(layer);
            else fail(layer, error, offset);
            return;
        }
        layer.restarts++;
        layer.generation++;
        layer.pages.clear(); layer.rulePages.clear(); layer.total = -1; layer.issued = 0; layer.rulesFetched = 0; layer.done = false;
        collector.restartLayer(layer.restarts, layer == layer.policy.nat ? "nat" : "access", deadline, lease);
        enqueueFront(layer, 0, 0);
    }

    private void enqueueObjects(String domain, String container, String type) {
        if (first.claimed(container, type)) return;
        if (collector.reuseObjects(request.sourceId(), container, type)) return;
        if (!CheckPointPolicyCollector.collectObjectsEnabled() || type.equals("gateways-and-servers") && CheckPointPolicyCollector.isGlobalDomain(domain)) {
            collector.storeObjects(request.sourceId(), container, type, List.of(), 0, 0,
                "UNSUPPORTED", "COLLECTION_SKIPPED", deadline, lease);
        } else enqueueObjectPage(domain, container, type, new PackagePages(50, "objects").begin(clock.getAsLong()), 0);
    }

    private void enqueueObjectPage(String domain, String container, String type, PackagePages listing, int offset) {
        int gate = CpPolicyGates.OBJECT_BASE + CpPolicyGates.OBJECT_TYPES.indexOf(type);
        pending.add(new Work(MgmtCliCommands.showPolicyObjects(domain, type, offset), gate, null, offset, 0, 0,
            page -> {
                boolean done;
                try { done = listing.add(page, offset); }
                catch (ListingRejected rejected) {
                    // A listing that moved while it was paged is re-read from offset 0, bounded; otherwise the gap stays explicit.
                    if (!collector.restartListing(type, listing, rejected, deadline, lease)) throw rejected;
                    enqueueObjectPage(domain, container, type, listing, 0);
                    return;
                }
                if (done) collector.storeObjects(request.sourceId(), container, type,
                    listing.items, listing.pagesRead(), listing.elapsed, "RESOLVED", "", deadline, lease);
                else enqueueObjectPage(domain, container, type, listing, listing.to);
            }, error -> {
                if (!early.containsKey(listing)) {
                    collector.storeIncompleteObjects(request.sourceId(), container, type, listing, listing.elapsed, error, deadline, lease);
                    return;
                }
                long elapsed = listing.elapsed;
                first.record(() -> {
                    try { collector.storeIncompleteObjects(request.sourceId(), container, type, listing, elapsed, error, deadline, lease); }
                    catch (com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure unavailable) {
                        domainFailure.accept(new CollectionFailure(container, "POLICY_DB_INVENTORY_WRITE_FAILED"));
                    }
                });
            }, listing));
    }

    private void fail(Layer layer, RuntimeException error, int offset) {
        if (layer.failure != null) return;
        if (layer == layer.policy.nat && layer.gate == 2 && nameNotUnique(error) != null) {
            layer.policy.names.diagnose("nat", error);
            if (MgmtCliCommands.validPackageUid(layer.uid)) { switchToUid(layer); return; }
            layer.failure = new CollectionFailure(layer.ref, VENDOR_NAME_NOT_UNIQUE, "NAT", 0);
        } else if (layer == layer.policy.nat && layer.gate == CpPolicyGates.NAT_BY_UID && offset == 0 && layer.pages.isEmpty()) {
            // First page of the read by UID failed: the part stays UNKNOWN with the closed outcome enum; nothing else is tried.
            layer.failure = natUidUnknown(layer.ref, error, reads);
        } else if (layer == layer.policy.nat && nameNotUnique(error) != null) {
            layer.failure = new CollectionFailure(layer.ref, VENDOR_NAME_NOT_UNIQUE, "NAT", 0);
        } else layer.failure = new CollectionFailure(layer.ref, PolicyCollectionTrace.reason(error), layer.name, offset);
        layer.pages.clear();
        checkpoint(layer.policy, layer);
    }

    /** The by-name NAT read answered VENDOR_NAME_NOT_UNIQUE: the same paged read by package UID replaces it (PO 2026-11-05 evening). */
    private void switchToUid(Layer layer) {
        layer.gate = CpPolicyGates.NAT_BY_UID;
        String domain = layer.policy.domain, uid = layer.uid;
        layer.command = offset -> MgmtCliCommands.showNatRulebaseByUid(domain, uid, offset);
        layer.generation++;
        layer.pages.clear(); layer.rulePages.clear(); layer.total = -1; layer.issued = 0; layer.rulesFetched = 0; layer.done = false;
        enqueue(layer, 0, 0);
    }

    static Duration configuredCheckpointInterval() {
        Duration interval = Duration.ofSeconds(Long.parseLong(System.getProperty("ui2.policy.cp.checkpoint-interval",
            OverwatchEnv.getOrDefault("UI2_POLICY_CP_CHECKPOINT_INTERVAL", "60"))));
        if (interval.isZero() || interval.isNegative()) throw new IllegalArgumentException("POLICY_CHECKPOINT_INTERVAL_MUST_BE_POSITIVE");
        return interval;
    }

    private void checkpoint(Policy policy, Layer changed) {
        progress(policy);
        boolean complete = policy.layers.values().stream().allMatch(l -> l.done || l.failure != null)
            && (policy.nat.done || policy.nat.failure != null);
        long now = clock.getAsLong();
        List<JsonNode> access = new ArrayList<>();
        List<CollectionFailure> failures = new ArrayList<>(policy.extra);
        for (Layer layer : policy.layers.values()) {
            if (layer.done && layer.failure == null) access.addAll(layer.pages.values());
            else failures.add(layer.failure != null ? layer.failure : new CollectionFailure(layer.ref, "COLLECTION_PENDING", layer.name, 0));
        }
        Layer nat = policy.nat;
        List<JsonNode> natPages = nat.done && nat.failure == null ? List.copyOf(nat.pages.values()) : List.of();
        if (!nat.done || nat.failure != null) failures.add(nat.failure != null ? nat.failure : new CollectionFailure(nat.ref, "COLLECTION_PENDING", "NAT", 0));
        PolicySnapshot snapshot;
        try { snapshot = reuse.retainPreviousHitCounts(snapshot(policy.metadata, access, natPages, failures,
            CheckPointPolicyCollector.lookup(inventory, policy.metadata.containerId()))); }
        catch (IllegalArgumentException invalid) {
            if (changed.failure != null) throw invalid;
            changed.done = false;
            fail(changed, invalid, 0); return;
        }
        // Mapping failures belong to the changed layer, even between persisted checkpoints.
        if (!complete && policy.lastCheckpoint != null && now - policy.lastCheckpoint < checkpointInterval) return;
        collector.checkPublication(deadline, lease);
        publish.accept(snapshot); policy.latest = snapshot;
        policy.lastCheckpoint = clock.getAsLong();
        if (complete) {
            collector.saveTargetBindings(policy.metadata.id(), policy.bindings);
            PolicyCollectionTrace.done(policy.metadata.id());
        }
    }

    private void progress(Policy policy) {
        int rules = policy.layers.values().stream().mapToInt(l -> l.rulesFetched).sum();
        int started = (int) policy.layers.values().stream().filter(l -> !l.pages.isEmpty() || l.failure != null).count();
        rules += policy.nat.rulesFetched;
        PolicyCollectionTrace.layer(policy.metadata.id(), started, policy.layers.size(), rules);
    }

    private static boolean retryPage(Work work, RuntimeException error) {
        return work.attempt == 0 && (retryable(error) || (work.gate == 1 || work.gate == 3)
            && PolicyCollectionTrace.reason(error).endsWith(": INVALID_OR_INCOMPLETE_RESPONSE"));
    }

    static boolean retryable(RuntimeException error) {
        String reason = PolicyCollectionTrace.reason(error);
        return Set.of("TIMEOUT", "TimedOut", "ChannelFailed", "API_SESSION_PRESSURE")
            .stream().anyMatch(code -> reason.endsWith(": " + code));
    }

    /** Only access-rule pages read with hit counts and at the full page size are compared with each other. */
    static boolean measured(int gate, JsonNode page) {
        return gate == 3 && CheckPointPolicyCollector.ruleCount(page.path("rulebase")) == 100;
    }

    /**
     * How many reads may be in flight. Up to a maximum of four: start at two, the maximum after three fast successes,
     * half on pressure. Above four (decision record 2026-10-02, amendment 2026-12-28): 2, 4, then the maximum once the
     * pages read at four give a baseline; back to four for the rest of the run when pages get slower; never above four
     * again after pressure.
     */
    static final class Safety {
        static final int BASE = 4, BASELINE_PAGES = 12, RECENT_PAGES = 8;
        final int maximum;
        int limit, streak;
        private boolean heldAtBase;
        private long baseline = -1;
        private final List<Long> atBase = new ArrayList<>(), aboveBase = new ArrayList<>();
        Safety(int maximum) { this.maximum = maximum; limit = Math.min(2, maximum); }
        /** A successful read that is not compared: short, NAT, object or without hit counts. */
        void success(long elapsed) { success(elapsed, -1, limit); }
        /** {@code pageNanos} is -1 for a read that is not compared; {@code allowed} is the limit it was sent under. */
        void success(long elapsed, long pageNanos, int allowed) {
            if (pageNanos >= 0) measure(pageNanos, allowed);
            if (elapsed >= Duration.ofSeconds(60).toNanos()) { streak = 0; return; }
            if (++streak < 3) return;
            int next = Math.min(limit < BASE ? BASE : maximum, heldAtBase ? Math.min(BASE, maximum) : maximum);
            if (next > BASE && limit <= BASE) {
                if (atBase.size() < BASELINE_PAGES) return;
                baseline = median(atBase);
            }
            streak = 0;
            change(next, "RAMP");
        }
        void pressure() { streak = 0; heldAtBase = true; change(Math.max(1, limit / 2), "PRESSURE"); }
        /** A session above four was not admitted: at most four for the rest of the run. */
        void notAdmitted() { streak = 0; heldAtBase = true; change(Math.min(limit, BASE), "SESSION_NOT_ADMITTED"); }
        private void measure(long pageNanos, int allowed) {
            if (allowed == BASE) atBase.add(pageNanos);
            if (allowed <= BASE) return;
            aboveBase.add(pageNanos);
            if (limit <= BASE || aboveBase.size() < RECENT_PAGES) return;
            long recent = median(aboveBase.subList(aboveBase.size() - RECENT_PAGES, aboveBase.size()));
            if (recent <= baseline * 1.5) return;
            heldAtBase = true; streak = 0;
            change(BASE, "SLOWER_THAN_AT_FOUR medianAtFourMs=" + millis(baseline) + " medianAboveFourMs=" + millis(recent));
        }
        String summary(int highest, int pages) {
            return "policy concurrencySummary highest=" + highest + " pages=" + pages
                + " fullHitPagesAtFour=" + atBase.size() + " medianAtFourMs=" + (atBase.isEmpty() ? "UNKNOWN" : millis(median(atBase)))
                + " fullHitPagesAboveFour=" + aboveBase.size()
                + " medianAboveFourMs=" + (aboveBase.isEmpty() ? "UNKNOWN" : millis(median(aboveBase)));
        }
        private static String millis(long nanos) { return Long.toString(Duration.ofNanos(nanos).toMillis()); }
        private static long median(List<Long> values) {
            List<Long> sorted = values.stream().sorted().toList();
            int middle = sorted.size() / 2;
            return sorted.size() % 2 == 1 ? sorted.get(middle) : (sorted.get(middle - 1) + sorted.get(middle)) / 2;
        }
        private void change(int next, String reason) {
            if (next != limit) { PolicyCollectionTrace.concurrency(limit, next, reason); limit = next; }
        }
    }

    private record Work(String command, int gate, Layer layer, int offset, int end, int attempt,
            Consumer<JsonNode> accept, Consumer<RuntimeException> failed, PackagePages inventory, int generation) {
        Work(String command, int gate, Layer layer, int offset, int end, int attempt,
                Consumer<JsonNode> accept, Consumer<RuntimeException> failed, PackagePages inventory) {
            this(command, gate, layer, offset, end, attempt, accept, failed, inventory, layer == null ? 0 : layer.generation);
        }
        Work(String command, int gate, Layer layer, int offset, int end, int attempt,
                Consumer<JsonNode> accept, Consumer<RuntimeException> failed) {
            this(command, gate, layer, offset, end, attempt, accept, failed, null);
        }
        Work(String command, int gate, Layer layer, int offset, int end, int attempt, Consumer<JsonNode> accept) {
            this(command, gate, layer, offset, end, attempt, accept, null);
        }
        Work retry() { return new Work(command, gate, layer, offset, end, 1, accept, failed, inventory, generation); }
    }
    private record Result(Work work, JsonNode page, RuntimeException error, long elapsed, int bytes, long readNanos, int allowed) {}
    private static final class Batch {
        int remaining;
        final List<Runnable> waiting = new ArrayList<>();
    }
    private record Early(Batch batch, String container, String type) {}
    private static final class Policy {
        final Metadata metadata;
        final String domain;
        final NameContext names;
        final Map<String, Layer> layers = new LinkedHashMap<>();
        final List<CollectionFailure> extra = new ArrayList<>();
        Layer nat;
        PolicySnapshot latest;
        Long lastCheckpoint;
        List<com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.TargetBinding> bindings = List.of();
        Policy(Metadata metadata, String domain, NameContext names) { this.metadata = metadata; this.domain = domain; this.names = names; }
    }
    private static final class Layer {
        final Policy policy;
        final String uid, name, ref;
        String domainType = "ABSENT";
        int gate;
        IntFunction<String> command;
        final TreeMap<Integer, JsonNode> pages = new TreeMap<>();
        final Map<String, Integer> rulePages = new HashMap<>();
        int total = -1, issued, rulesFetched, restarts, generation;
        boolean done;
        CollectionFailure failure;
        Layer(Policy policy, String uid, String name, String ref, int gate, IntFunction<String> command) {
            this.policy = policy; this.uid = uid; this.name = name; this.ref = ref; this.gate = gate; this.command = command;
        }
    }
}
