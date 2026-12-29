package com.securityexpert.nexus.ui2.persistence.policy;

import java.util.List;
import java.util.Optional;
import java.util.Objects;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicyDistinctRules;

/** One latest parsed snapshot per management policy; no raw vendor response or HTTP write surface. */
public final class PolicySnapshotRepository {
    /**
     * {@code links}: the inventory generations a Palo Alto device-group snapshot was mapped with (contract 3.3); empty for
     * every other snapshot and for a snapshot that still holds its full object map.
     */
    public record Stored(String id, String collectedAt, String metadataJson, String snapshotJson,
            List<com.securityexpert.nexus.ui2.policy.PanScopeLink> links) {
        public Stored(String id, String collectedAt, String metadataJson, String snapshotJson) {
            this(id, collectedAt, metadataJson, snapshotJson, List.of());
        }
        public Stored { links = links == null ? List.of() : List.copyOf(links); }
    }
    /**
     * {@code ruleCount} is every rule of every section (one number for code, never for display); {@code counts} are the same rules
     * by rulebase (access, inline-layer part, NAT, other, inherited), or null when they were not counted.
     */
    public record CatalogEntry(String metadataJson, int ruleCount, com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts counts) {
        public CatalogEntry(String metadataJson, int ruleCount) { this(metadataJson, ruleCount, null); }
    }
    private final TransactionBoundary transactions;
    private final PolicyDistinctRuleCache distinctRules;
    /** Whether {@link #save} tells the database trigger of V406 to sample the published counters; off unless a caller switches it on. */
    private volatile boolean counterSamples;
    private java.util.concurrent.ExecutorService countingThread;
    public PolicySnapshotRepository(TransactionBoundary transactions) { this(transactions, null, java.time.Clock.systemUTC()); }
    /** {@code executor} runs the distinct-rule counting passes (null: one lazily started daemon thread); {@code clock} stamps them. */
    public PolicySnapshotRepository(TransactionBoundary transactions, java.util.concurrent.Executor executor, java.time.Clock clock) {
        this.transactions = transactions;
        this.distinctRules = new PolicyDistinctRuleCache(this::countDistinctRules, executor != null ? executor : this::onCountingThread, clock);
    }
    private synchronized void onCountingThread(Runnable pass) {
        if (countingThread == null) countingThread = java.util.concurrent.Executors.newSingleThreadExecutor(task -> {
            var thread = new Thread(task, "policy-distinct-rules");
            thread.setDaemon(true);
            return thread;
        });
        countingThread.execute(pass);
    }

    /**
     * Switches counter sampling (Policy Insights S7) on for the snapshots this repository publishes: {@link #save} then sets the
     * transaction-local {@code app.policy_counter_samples} word that the V406 trigger requires. Off by default; the caller passes
     * {@code ui2.policy-insights.counter-samples.enabled} and nothing else switches it on.
     */
    public PolicySnapshotRepository withCounterSamples(boolean on) { this.counterSamples = on; return this; }

    public List<String> catalog() {
        return transactions.inTransaction(db -> db.fetch("select metadata::text as metadata from policy_snapshot order by policy_id")
                .map(row -> row.get("metadata", String.class)));
    }
    /** The source (manager or firewall) ids Overwatch holds at least one collected policy from. */
    public java.util.Set<String> sourceIds() {
        return transactions.inTransaction(db -> db.fetch("select distinct metadata->>'sourceId' as source_id "
                        + "from policy_snapshot where metadata->>'sourceId' is not null").stream()
                .map(row -> row.get("source_id", String.class))
                .collect(java.util.stream.Collectors.toUnmodifiableSet()));
    }
    /** A rule count and the row version it was counted on. */
    private record CountedRules(String version, com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts counts) {
        int ruleCount() { return counts.total(); }
    }
    /**
     * Rule counts by policy id. Counting decompresses the whole snapshot document (99 rows, 261 MB of compressed jsonb on
     * the live DB, about 1 s per catalog read until 2026-11-14), so a count is kept until the row's version changes:
     * {@link #save} replaces a row only with a strictly newer collected_at, so a changed snapshot always has a new version.
     */
    private final java.util.Map<String, CountedRules> ruleCounts = new java.util.concurrent.ConcurrentHashMap<>();

    public List<CatalogEntry> catalogEntries() {
        return transactions.inTransaction(db -> {
            var rows = db.fetch("select policy_id, " + VERSION + " as version, metadata::text as metadata "
                    + "from policy_snapshot order by policy_id");
            var stale = rows.stream().filter(row -> {
                CountedRules counted = ruleCounts.get(row.get("policy_id", String.class));
                return counted == null || !counted.version().equals(row.get("version", String.class));
            }).map(row -> row.get("policy_id", String.class)).toArray(String[]::new);
            if (stale.length > 0) {
                // One row per section: only the section's two fixed words, whether it has a parent rule and its rule count leave the
                // database; the kind of each rulebase is decided in Java by the one classifier (PolicySnapshot.rulebaseKind).
                var versions = new java.util.HashMap<String, String>();
                var vendors = new java.util.HashMap<String, String>();
                var containers = new java.util.HashMap<String, String>();
                var totals = new java.util.HashMap<String, com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts>();
                db.fetch("select policy_id, " + VERSION + " as version, metadata->>'vendor' as vendor, metadata->>'containerName' as container, "
                        + "s->>'name' as name, s->>'source' as source, (jsonb_typeof(s->'parentRuleId') = 'string') as inline_parent, "
                        + "coalesce(jsonb_array_length(s->'rules'), 0)::int as rules "
                        + "from policy_snapshot left join lateral jsonb_array_elements(snapshot->'sections') s on true "
                        + "where policy_id = any({0})", (Object) stale).forEach(row -> {
                    String id = row.get("policy_id", String.class);
                    versions.put(id, row.get("version", String.class));
                    vendors.put(id, row.get("vendor", String.class));
                    containers.put(id, row.get("container", String.class));
                    if (row.get("name", String.class) == null && row.get("source", String.class) == null) {
                        totals.putIfAbsent(id, com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts.ZERO);
                        return;
                    }
                    totals.merge(id, com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts.ofSection(vendors.get(id), containers.get(id),
                            row.get("name", String.class), row.get("source", String.class), Boolean.TRUE.equals(row.get("inline_parent", Boolean.class)),
                            row.get("rules", Integer.class)), com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts::plus);
                });
                totals.forEach((id, counts) -> ruleCounts.put(id, new CountedRules(versions.get(id), counts)));
            }
            var present = new java.util.HashSet<String>();
            var entries = new java.util.ArrayList<CatalogEntry>();
            for (var row : rows) {
                String id = row.get("policy_id", String.class);
                present.add(id);
                CountedRules counted = ruleCounts.get(id);
                // a row replaced between the two reads: its count is for the newer version, read on the next call
                entries.add(new CatalogEntry(row.get("metadata", String.class), counted == null ? 0 : counted.ruleCount(), counted == null ? null : counted.counts()));
            }
            ruleCounts.keySet().retainAll(present);
            return List.copyOf(entries);
        });
    }
    /**
     * The set of snapshot versions the distinct-rule count depends on: the (policy id, version) pairs of the management-vendor
     * snapshots, hashed. It changes exactly when a counted snapshot is added, removed or replaced.
     */
    private static String distinctFingerprint(org.jooq.Result<org.jooq.Record> rows) {
        var digest = sha256();
        for (var row : rows) {
            // a row without a vendor (or a result that does not carry the column) is not a management-vendor snapshot
            String vendor = row.field("vendor") == null ? null : row.get("vendor", String.class);
            if (vendor == null || !PolicyDistinctRules.VENDORS.contains(vendor)) continue;
            digest.update(row.get("policy_id", String.class).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(row.get("version", String.class).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            digest.update((byte) 1);
        }
        return java.util.HexFormat.of().formatHex(digest.digest());
    }
    private static java.security.MessageDigest sha256() {
        try { return java.security.MessageDigest.getInstance("SHA-256"); }
        catch (java.security.NoSuchAlgorithmException missing) { throw new IllegalStateException(missing); }
    }
    /**
     * Rules per management server by rulebase kind, distinct by the rule's own stored id (see {@link PolicyDistinctRules}); never
     * waits for a counting pass: NOT_COUNTED_YET before the first, the last good summary (with its time) while a newer one is counted.
     * Reading the current snapshot versions (a few rows, no document) is what tells the counting whether the stored count is still current.
     */
    public PolicyDistinctRules.Answer distinctRules() {
        String fingerprint;
        try {
            fingerprint = transactions.inTransaction(db -> distinctFingerprint(db.fetch("select policy_id, " + VERSION + " as version, "
                    + "metadata->>'vendor' as vendor from policy_snapshot order by policy_id")));
        } catch (RuntimeException unreadable) {
            return distinctRules.unreadable();
        }
        if (fingerprint == null) return distinctRules.unreadable();
        distinctRules.want(fingerprint);
        return distinctRules.answer();
    }
    /**
     * One pass: the database groups the rules of every management-vendor snapshot by (source, vendor, section source, Palo Alto
     * section name, rule id) and returns one count per group, so no document and no rule content leaves it; the kind of each group
     * is decided in Java by the one classifier. The rule ids of the pass live in sets that are dropped with it.
     */
    private PolicyDistinctRules.Summary countDistinctRules(java.time.Instant countedAt) {
        var counter = new PolicyDistinctRules.Counter();
        transactions.inTransaction(db -> {
            db.fetch("select metadata->>'sourceId' as source_id, metadata->>'vendor' as vendor, "
                    + "case when metadata->>'vendor' = 'PAN' then s->>'name' end as name, s->>'source' as source, r->>'uuid' as rule_id, "
                    + "count(*)::int as rules from policy_snapshot "
                    + "cross join lateral jsonb_array_elements(coalesce(snapshot->'sections', '[]'::jsonb)) s "
                    + "cross join lateral jsonb_array_elements(coalesce(s->'rules', '[]'::jsonb)) r "
                    + "where metadata->>'vendor' in ('CP', 'PAN') and metadata->>'sourceId' is not null "
                    + "group by 1, 2, 3, 4, 5").forEach(row -> counter.add(row.get("source_id", String.class), row.get("vendor", String.class),
                        row.get("name", String.class), row.get("source", String.class), row.get("rule_id", String.class), row.get("rules", Integer.class)));
            return Boolean.TRUE;
        });
        return counter.finish(countedAt);
    }
    /**
     * One application object of a stored Palo Alto snapshot: an entry of the vendor content's default ports, or a policy's own
     * application, group or filter. {@code collectedAt}: the newest UTC instant of the source's snapshots that hold this same
     * object; {@code valuesJson}: its stored value texts.
     */
    public record PanApplicationObject(String sourceId, String collectedAt, String name, String type, String valuesJson) {}
    /** Only these objects leave the database, one row per distinct content and source; no snapshot document is read out. */
    public List<PanApplicationObject> panApplicationObjects() {
        return transactions.inTransaction(db -> db.fetch("select p.metadata->>'sourceId' as source_id, "
                + "to_char(max(p.collected_at) at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as collected, "
                + "o.value->>'name' as name, o.value->>'type' as type, (o.value->'values')::text as object_values "
                + "from policy_snapshot p cross join lateral jsonb_each(p.snapshot->'objects') o "
                + "where p.metadata->>'vendor' = 'PAN' "
                + "and o.value->>'type' in ('application-defaults', 'application', 'application-group', 'application-filter') "
                + "group by 1, 3, 4, 5")
            .map(row -> new PanApplicationObject(row.get("source_id", String.class), row.get("collected", String.class),
                row.get("name", String.class), row.get("type", String.class), row.get("object_values", String.class))));
    }
    /** One stored Palo Alto device-group snapshot of a source, without its document: the container and the row version. */
    public record SourceSnapshot(String policyId, String containerId, String collectedAt, String version) {}
    /** The stored Palo Alto snapshots of one source (one per device group), by id; the version changes whenever the content does. */
    public List<SourceSnapshot> panSnapshots(String sourceId) {
        return transactions.inTransaction(db -> db.fetch("select policy_id, metadata->>'containerId' as container, metadata->>'collectedAt' as collected, "
                + VERSION + " as version from policy_snapshot where metadata->>'sourceId' = {0} and metadata->>'vendor' = 'PAN' order by policy_id", sourceId)
            .map(row -> new SourceSnapshot(row.get("policy_id", String.class), row.get("container", String.class),
                row.get("collected", String.class), row.get("version", String.class))));
    }
    public Optional<String> find(String id) {
        return transactions.inTransaction(db -> db.fetch("select snapshot::text as snapshot from policy_snapshot where policy_id = {0}", id)
                .stream().findFirst().map(row -> row.get("snapshot", String.class)));
    }
    /**
     * A stored snapshot with the immutable version of the row it was read from. {@link #save} replaces a row only with a
     * strictly newer collected_at, so (collected_at, stored size) changes whenever the content does; the version is
     * built in UTC so it does not depend on the connection's time zone.
     */
    public record Versioned(String version, String snapshotJson) {}
    private static final String VERSION = "to_char(collected_at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US') "
        + "|| '|' || pg_column_size(snapshot)::text";
    /** The row's version without reading the snapshot document (the size comes from the TOAST pointer). */
    public Optional<String> version(String id) {
        return transactions.inTransaction(db -> db.fetch("select " + VERSION + " as version from policy_snapshot where policy_id = {0}", id)
                .stream().findFirst().map(row -> row.get("version", String.class)));
    }
    /** The snapshot and its version read in one statement, so the pair is consistent even while the row is replaced. */
    public Optional<Versioned> findVersioned(String id) {
        return transactions.inTransaction(db -> db.fetch("select " + VERSION + " as version, snapshot::text as snapshot "
                + "from policy_snapshot where policy_id = {0}", id)
                .stream().findFirst().map(row -> new Versioned(row.get("version", String.class), row.get("snapshot", String.class))));
    }
    /** Existence only; never reads or parses the snapshot document. */
    public boolean exists(String id) {
        return transactions.inTransaction(db -> !db.fetch("select 1 from policy_snapshot where policy_id = {0}", id).isEmpty());
    }
    public List<String> inventories(String source, String domain) {
        var result = new java.util.ArrayList<String>();
        streamInventories(source, domain, reader -> {
            try { var out = new java.io.StringWriter(); reader.transferTo(out); result.add(out.toString()); }
            catch (java.io.IOException invalid) { throw new IllegalStateException("POLICY_CHUNK_INVALID"); }
        });
        return result;
    }
    /** Each reader fetches one bounded chunk at a time, outside the manifest transaction. */
    public void streamInventories(String source, String domain, java.util.function.Consumer<java.io.Reader> consume) {
        streamInventoryChunks(source, domain, (metadata, reader) -> consume.accept(reader));
    }
    public void streamInventoryChunks(String source, String domain, java.util.function.BiConsumer<String, java.io.Reader> consume) {
        var rows = transactions.inTransaction(db -> db.fetch("select snapshot::text as snapshot, object_type, chunk_generation, chunk_count "
            + "from cp_policy_object_inventory where source_id = {0} and domain_ref = {1} order by object_type", source, domain));
        for (var row : rows) {
            try (var reader = row.field("chunk_generation") == null || row.get("chunk_generation", String.class) == null
                    ? new java.io.StringReader(row.get("snapshot", String.class))
                    : new PolicyChunkStore(transactions).reader(source, domain, row.get("object_type", String.class), "INVENTORY",
                        new PolicyChunkStore.Manifest(row.get("chunk_generation", String.class), row.get("chunk_count", Integer.class)))) {
                consume.accept(row.field("chunk_generation") == null || row.get("chunk_generation", String.class) == null
                    ? null : row.get("snapshot", String.class), reader);
            } catch (java.io.IOException invalid) { throw new IllegalStateException("POLICY_CHUNK_INVALID"); }
        }
    }
    public List<String> inventoryRevision(String source, String domain) {
        return transactions.inTransaction(db -> db.fetch("select snapshot::text as snapshot, object_type, chunk_generation, chunk_count "
            + "from cp_policy_object_inventory where source_id = {0} and domain_ref = {1} order by object_type", source, domain)
            .map(row -> row.get("snapshot", String.class) + (row.field("chunk_generation") == null ? "" :
                "|" + row.get("chunk_generation", String.class) + "|" + row.get("chunk_count", Integer.class))));
    }
    /** Cheap change marker per stored snapshot; content only changes with a strictly newer collected_at in {@link #save}. */
    public List<String> domainSnapshotRevisions(String source, String domain) {
        return transactions.inTransaction(db -> db.fetch("select policy_id || '|' || " + VERSION + " as revision "
                + "from policy_snapshot where metadata->>'sourceId' = {0} and metadata->>'containerId' = {1} order by policy_id", source, domain)
                .map(row -> row.get("revision", String.class)));
    }
    /** A {@link #domainSnapshotRevisions} entry taken apart: the policy id and the {@link #version} of its row. */
    public record RevisionRow(String policyId, String version) {
        /** Empty for a text that is not such an entry. The version itself holds one separator, so the id ends at the one before it. */
        public static Optional<RevisionRow> of(String revision) {
            int size = revision.lastIndexOf('|'), collected = size < 1 ? -1 : revision.lastIndexOf('|', size - 1);
            return collected < 1 ? Optional.empty() : Optional.of(new RevisionRow(revision.substring(0, collected), revision.substring(collected + 1)));
        }
    }
    public List<String> domainSnapshots(String source, String domain) {
        return transactions.inTransaction(db -> db.fetch("select snapshot::text as snapshot from policy_snapshot "
                + "where metadata->>'sourceId' = {0} and metadata->>'containerId' = {1} order by policy_id", source, domain)
                .map(row -> row.get("snapshot", String.class)));
    }
    /**
     * The documents of a domain's stored snapshots by policy id, without those in {@code held} (the caller has their parse):
     * one statement, however many policies the domain has.
     */
    public java.util.Map<String, String> domainSnapshotsExcept(String source, String domain, java.util.Collection<String> held) {
        return transactions.inTransaction(db -> {
            var result = new java.util.HashMap<String, String>();
            db.fetch("select policy_id, snapshot::text as snapshot from policy_snapshot "
                    + "where metadata->>'sourceId' = {0} and metadata->>'containerId' = {1} and policy_id <> all({2})",
                    source, domain, (Object) held.toArray(String[]::new))
                .forEach(row -> result.put(row.get("policy_id", String.class), row.get("snapshot", String.class)));
            return result;
        });
    }
    public record InventoryLink(String uid, String name, String deviceId) {}
    /** Navigation links only: exact stored UID/name matches within the management source/domain, never identity proof. */
    public List<InventoryLink> inventoryLinks(String source, String domain) {
        return transactions.inTransaction(db -> db.fetch("select distinct c.stable_identifier, c.display_name, d.device_id "
            + "from devices manager join endpoints e on e.device_id = manager.device_id "
            + "join discovery_run r on r.management_address = e.address_ref and r.vendor = manager.vendor_hint and r.state = 'FINISHED' "
            + "join discovery_candidate c on c.run_id = r.run_id "
            + "join devices d on d.discovery_match_key = 'check_point|' || c.owning_domain || '|' || c.stable_identifier "
            + "where manager.device_id = {0} and c.owning_domain in "
            + "(select metadata->>'containerName' from policy_snapshot where metadata->>'sourceId' = {0} and metadata->>'containerId' = {1}) "
            + "union select '', t->>'name', d.device_id from policy_snapshot p "
            + "cross join lateral jsonb_array_elements(p.metadata->'targets') t join devices d on d.device_id = t->>'deviceId' "
            + "where p.metadata->>'sourceId' = {0} and p.metadata->>'containerId' = {1}",
            source, domain).map(row -> new InventoryLink(Objects.requireNonNullElse(row.get("stable_identifier", String.class), ""),
                Objects.requireNonNullElse(row.get("display_name", String.class), ""), row.get("device_id", String.class))));
    }
    public List<String> history(String policyId, String ruleId, int page) {
        return transactions.inTransaction(db -> db.fetch("select jsonb_build_object('revision', revision_id, 'ruleId', rule_id, "
                + "'identityFallback', identity_fallback, 'changeType', change_type, 'collectedAt', collected_at, "
                + "'changedOn', changed_on, 'changedBy', changed_by, 'changes', changes)::text as revision "
                + "from policy_rule_history where policy_id = {0} and ({1} = '' or rule_key in "
                + "(select rule_key from policy_rule_history where policy_id = {0} and rule_id = {1})) "
                + "order by collected_at desc, revision_id desc limit 200 offset {2}", policyId, ruleId, (long) page * 200)
                .map(row -> row.get("revision", String.class)));
    }
    /** One recorded rule change (added or modified): the history rule key and the snapshot rule id; no field content. */
    public record RuleChange(String ruleKey, String ruleId) {}
    /**
     * The rules recorded as added or modified inside {@code [dayStart, dayEnd)} (amendment ROU section 6.4, RULE_CHANGED). An
     * entry's time is the rule's own last-modified time when it is readable, else the collection time (the same clock as the
     * change report); the first capture of a policy is not a change and is left out, as are removed entries and every field value.
     */
    public List<RuleChange> ruleChangesInDay(String policyId, java.time.Instant dayStart, java.time.Instant dayEnd) {
        return transactions.inTransaction(db -> db.fetch("select distinct rule_key, rule_id from policy_rule_history "
                + "where policy_id = {0} and change_type in ('added', 'modified') and not initial_capture "
                + "and coalesce(fn_policy_change_time(changed_on), collected_at) >= {1}::timestamptz "
                + "and coalesce(fn_policy_change_time(changed_on), collected_at) < {2}::timestamptz "
                + "order by rule_key, rule_id", policyId, dayStart.toString(), dayEnd.toString())
                .map(row -> new RuleChange(row.get("rule_key", String.class), row.get("rule_id", String.class))));
    }
    /**
     * SQL twin of {@code PolicySnapshot#ruleComplete} over a stored snapshot document: true when some failure is neither
     * advisory ({@code PolicySnapshot.ADVISORY_REASONS}) nor the explicit UNKNOWN NAT part ({@code PolicySnapshot#unknownPart}),
     * i.e. some rules of the policy are missing (an in-progress checkpoint, a lost layer). Reads only the failures array.
     */
    static String gap(String document) {
        return "exists (select 1 from jsonb_array_elements(coalesce(" + document + "->'failures', '[]'::jsonb)) f "
            + "where not (coalesce(f->>'reason', '') in ('POLICY_HITS_UNAVAILABLE', 'POLICY_DB_INVENTORY_WRITE_FAILED') "
            + "or (f->>'reason' = 'VENDOR_NAME_NOT_UNIQUE' and f->>'layerName' = 'NAT')))";
    }
    /**
     * Older runs cannot replace newer ones, and a snapshot with missing rules never replaces one that has every rule:
     * a running collection's checkpoint, or a run that lost a layer, leaves the last rule-complete snapshot current
     * (2026-11-13: CP checkpoints made a 9,407-rule policy read as 6,262 rules for the length of every collection).
     * A gapped snapshot still replaces a gapped or missing one, so a first or recovering collection stays visible.
     * Returns whether the row was written.
     */
    public boolean save(Stored stored, String actorFingerprint, String actionId) {
        return PolicyJsonWrite.guarded("PolicySnapshotRepository.save", "SNAPSHOT_UPSERT_HISTORY_TRIGGER",
            PolicyJsonWrite.bytes(stored.metadataJson(), stored.snapshotJson()),
            () -> new AuditedTransactionBoundary(transactions).inTransaction(actorFingerprint, actionId, db -> {
                if (counterSamples) db.execute("set local app.policy_counter_samples = 'on'");
                boolean wrote = db.execute("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values ({0}, {1}::timestamptz, {2}::jsonb, {3}::jsonb) "
                    + "on conflict (policy_id) do update set collected_at = excluded.collected_at, metadata = excluded.metadata, snapshot = excluded.snapshot "
                    + "where policy_snapshot.collected_at < excluded.collected_at "
                    + "and (not " + gap("excluded.snapshot") + " or " + gap("policy_snapshot.snapshot") + ")",
                    stored.id(), stored.collectedAt(), PolicyJsonWrite.json(db, stored.metadataJson()), PolicyJsonWrite.json(db, stored.snapshotJson())) > 0;
                // Contract R-S4: the links of a Palo Alto snapshot are replaced in the same transaction, and only when the
                // snapshot row itself was written. A snapshot written without links (a full object map) drops stale ones.
                if (wrote) {
                    db.execute("delete from pan_policy_snapshot_scope where policy_id = {0}", stored.id());
                    for (var link : stored.links())
                        db.execute("insert into pan_policy_snapshot_scope(policy_id, depth, scope_ref, chunk_generation, content_hash) "
                            + "values ({0},{1},{2},{3},{4})", stored.id(), (short) link.depth(), link.scopeRef(), link.generation(), link.contentHash());
                }
                return wrote;
            }));
    }
    /**
     * Whether the manager still delivers a stored Check Point or Palo Alto policy, derived from the collection's own rows.
     * {@code status}: {@code NOT_DELIVERED} (a completed read after the stored time covered its container and did not bring it;
     * {@code since} is the first such read), {@code DELIVERED} (no such read, and a completed read covered the container), or
     * {@code NOT_KNOWN}. Palo Alto: only a whole-source read that completed without any warning proves absence (it lists every
     * device group, each with a {@code policy_revision} row). Check Point: a domain read completely ({@code cp_policy_domain_run}
     * COLLECTED) proves its own packages; a warning-free whole-source read without any row of the domain proves the domain gone.
     * A failed, partial or domain-scoped read says nothing about other containers.
     */
    public record Delivery(String status, String since) {
        public static final String DELIVERED = "DELIVERED", NOT_DELIVERED = "NOT_DELIVERED", NOT_KNOWN = "NOT_KNOWN";
        public boolean notDelivered() { return NOT_DELIVERED.equals(status); }
    }
    /** By policy id, for every stored Check Point and Palo Alto policy. */
    public java.util.Map<String, Delivery> delivery() { return deliveryRows(""); }
    /** Empty for a policy that no manager delivers (not stored, or a firewall's own configuration). */
    public Optional<Delivery> delivery(String policyId) {
        return policyId.isEmpty() ? Optional.empty() : Optional.ofNullable(deliveryRows(policyId).get(policyId));
    }
    private java.util.Map<String, Delivery> deliveryRows(String policyId) {
        java.util.Map<String, Delivery> read = transactions.inTransaction(db -> {
            var out = new java.util.HashMap<String, Delivery>();
            // A clean read ends without a reason, so the job transition records the state's own name (COMPLETED) as one.
            db.fetch("""
                with reads as materialized (
                    select r.source_id, r.domain_ref, j.job_id, j.submitted_at, coalesce(j.terminal_reason, '') in ('', j.state) as clean
                    from policy_collection_request r join jobs j on j.job_id = r.job_id
                    where j.state = 'COMPLETED' and r.mode not in ('CONFIG_LOG_BACKFILL', 'OBJECTS')
                ), stored as (
                    select policy_id, collected_at, metadata->>'sourceId' as source_id, metadata->>'containerId' as container,
                        metadata->>'vendor' as vendor
                    from policy_snapshot where metadata->>'vendor' in ('CP', 'PAN') and ({0} = '' or policy_id = {0})
                )
                select s.policy_id,
                    (select to_char(min(j.submitted_at) at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') from reads j
                     where j.source_id = s.source_id and j.submitted_at > s.collected_at and (
                        (s.vendor = 'PAN' and j.domain_ref = '' and j.clean
                            and exists (select 1 from policy_revision v where v.job_id = j.job_id)
                            and not exists (select 1 from policy_revision v where v.job_id = j.job_id and v.container_ref = s.container))
                        or (s.vendor = 'CP' and (
                            exists (select 1 from cp_policy_domain_run d where d.job_id = j.job_id and d.domain_ref = s.container
                                and d.status = 'COLLECTED' and d.complete)
                            or (j.domain_ref = '' and j.clean
                                and exists (select 1 from cp_policy_domain_run d where d.job_id = j.job_id)
                                and not exists (select 1 from cp_policy_domain_run d where d.job_id = j.job_id and d.domain_ref = s.container)))))
                    ) as since,
                    exists (select 1 from reads j where j.source_id = s.source_id and (
                        (s.vendor = 'PAN' and j.clean and exists (select 1 from policy_revision v where v.job_id = j.job_id
                            and v.container_ref = s.container and v.complete))
                        or (s.vendor = 'CP' and exists (select 1 from cp_policy_domain_run d where d.job_id = j.job_id
                            and d.domain_ref = s.container and d.complete)))) as covered
                from stored s
                """, policyId).forEach(row -> {
                    // A row without the answer's columns proves nothing about delivery.
                    if (row.field("since") == null || row.field("covered") == null) return;
                    String since = row.get("since", String.class);
                    out.put(row.get("policy_id", String.class), since != null ? new Delivery(Delivery.NOT_DELIVERED, since)
                        : new Delivery(Boolean.TRUE.equals(row.get("covered", Boolean.class)) ? Delivery.DELIVERED : Delivery.NOT_KNOWN, null));
                });
            return out;
        });
        return read == null ? java.util.Map.of() : read;
    }
    /**
     * By policy id: the last time a completed collection confirmed a stored Check Point policy unchanged without reading it
     * again. A changed-only run that finds a domain's published session unchanged republishes the stored snapshot, whose
     * {@code collected_at} stays the time of the last full read; its domain row ({@code cp_policy_domain_run} REUSED, complete)
     * is the confirmation. A policy has one only when that row's job ended {@code COMPLETED} and no full read of the domain
     * ({@code COLLECTED}) began after the stored row's time: such a read would have replaced the row, so one that did not
     * (the package is gone, or its snapshot was held back) leaves nothing to confirm. A failed or cancelled job, a run that
     * did not reach the domain and every other vendor (they have no reuse: each collection reads in full) confirm nothing.
     */
    public java.util.Map<String, java.time.Instant> confirmedUnchanged() { return confirmedRows(""); }
    /** As above for one policy; empty when nothing confirms it. */
    public Optional<java.time.Instant> confirmedUnchanged(String policyId) {
        return policyId.isEmpty() ? Optional.empty() : Optional.ofNullable(confirmedRows(policyId).get(policyId));
    }
    private java.util.Map<String, java.time.Instant> confirmedRows(String policyId) {
        java.util.Map<String, java.time.Instant> read = transactions.inTransaction(db -> {
            var out = new java.util.HashMap<String, java.time.Instant>();
            db.fetch("""
                select s.policy_id, to_char(max(d.attempted_at) at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') as confirmed
                from policy_snapshot s
                join cp_policy_domain_run d on d.source_id = s.metadata->>'sourceId' and d.domain_ref = s.metadata->>'containerId'
                    and d.status = 'REUSED' and d.complete and d.attempted_at > s.collected_at
                join jobs j on j.job_id = d.job_id and j.state = 'COMPLETED'
                where s.metadata->>'vendor' = 'CP' and ({0} = '' or s.policy_id = {0})
                    and not exists (select 1 from cp_policy_domain_run f where f.source_id = d.source_id
                        and f.domain_ref = d.domain_ref and f.status = 'COLLECTED' and f.attempted_at > s.collected_at)
                group by s.policy_id
                """, policyId).forEach(row -> {
                    // A row without the answer's column confirms nothing.
                    if (row.field("confirmed") == null) return;
                    String at = row.get("confirmed", String.class);
                    if (at != null) out.put(row.get("policy_id", String.class), java.time.Instant.parse(at));
                });
            return out;
        });
        return read == null ? java.util.Map.of() : read;
    }
    /** Rule count of the stored snapshot and whether it has every rule; empty when none is stored. */
    public record RuleFacts(int rules, boolean ruleComplete) {}
    public Optional<RuleFacts> ruleFacts(String policyId) {
        return transactions.inTransaction(db -> db.fetch("select coalesce((select sum(jsonb_array_length(coalesce(s->'rules', '[]'::jsonb))) "
                + "from jsonb_array_elements(coalesce(snapshot->'sections', '[]'::jsonb)) s), 0)::int as rules, "
                + "not " + gap("snapshot") + " as complete from policy_snapshot where policy_id = {0}", policyId)
            .stream().findFirst().map(r -> new RuleFacts(r.get("rules", Integer.class), Boolean.TRUE.equals(r.get("complete", Boolean.class)))));
    }
}
