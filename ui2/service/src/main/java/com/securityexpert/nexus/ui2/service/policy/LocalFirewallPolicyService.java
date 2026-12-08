package com.securityexpert.nexus.ui2.service.policy;

import java.util.*;
import org.springframework.stereotype.Service;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration.ArtefactStoreAccess;
import com.securityexpert.nexus.ui2.policy.*;

/**
 * Policies derived on read from stored device configurations: Palo Alto local firewalls (offline fallback only when the
 * existing management tree contains no Panorama node), Cisco ASA firewalls and FortiGate firewalls (always: their own
 * configuration is their policy; ASA_FORTIGATE_POLICY_DESIGN_2026_11_14.md,
 * PO_DECISION_RECORD_2026_11_14_ASA_FORTIGATE_POLICY_MODEL.md item 1).
 */
@Service
public final class LocalFirewallPolicyService {
    private static final long DEFAULT_MAX_WEIGHT = 100_000;
    private static final long DEFAULT_TTL_NANOS = java.util.concurrent.TimeUnit.SECONDS.toNanos(60);
    private final TransactionBoundary tx;
    private final ArtefactStoreAccess store;
    /** Decrypting and XML-parsing a stored configuration dominated every catalog call, so the parse is reused (see {@link #snapshots}). */
    private final VersionedWeightedCache<List<PolicySnapshot>> parsed;
    private final java.util.concurrent.atomic.AtomicLong parses = new java.util.concurrent.atomic.AtomicLong();
    /**
     * Cisco ASA policies are large (about 108,000 access rules and 60,000 objects over the 12 measured units,
     * ASA_POLICY_MAPPER_VALIDATION_2026_11_14.md), so they get a cache of their own and never evict the Palo Alto entries.
     */
    private static final long DEFAULT_ASA_MAX_WEIGHT = 400_000;
    private final VersionedWeightedCache<List<PolicySnapshot>> asaParsed;
    /** FortiGate: one snapshot per VDOM, a cache of its own like ASA (4,426 policies over the measured units). */
    private static final long DEFAULT_FGT_MAX_WEIGHT = 200_000;
    private final VersionedWeightedCache<List<PolicySnapshot>> fgtParsed;
    @org.springframework.beans.factory.annotation.Autowired
    public LocalFirewallPolicyService(TransactionBoundary tx, ArtefactStoreAccess store) {
        this(tx, store, DEFAULT_MAX_WEIGHT, DEFAULT_TTL_NANOS, System::nanoTime);
    }
    LocalFirewallPolicyService(TransactionBoundary tx, ArtefactStoreAccess store, long maxWeight, long ttlNanos,
            java.util.function.LongSupplier nanoClock) {
        this.tx = tx; this.store = store; this.parsed = new VersionedWeightedCache<>(maxWeight, ttlNanos, nanoClock);
        this.asaParsed = new VersionedWeightedCache<>(Math.max(maxWeight, DEFAULT_ASA_MAX_WEIGHT), ttlNanos, nanoClock);
        this.fgtParsed = new VersionedWeightedCache<>(Math.max(maxWeight, DEFAULT_FGT_MAX_WEIGHT), ttlNanos, nanoClock);
    }
    /** Number of decrypt-and-parse runs, for tests and diagnostics. */
    long parseCount() { return parses.get(); }
    private final java.util.concurrent.atomic.AtomicLong asaParses = new java.util.concurrent.atomic.AtomicLong();
    /** Number of ASA decrypt-and-parse runs, for tests and diagnostics. */
    long asaParseCount() { return asaParses.get(); }
    private final java.util.concurrent.atomic.AtomicLong fgtParses = new java.util.concurrent.atomic.AtomicLong();
    /** Number of FortiGate decrypt-and-parse runs, for tests and diagnostics. */
    long fgtParseCount() { return fgtParses.get(); }

    /**
     * Counts-only coverage of one vendor's enrolled gateways in the policy list: how many are enrolled, how many are listed
     * (at least one snapshot), how many have no readable stored configuration run, and how many have an artefact that could
     * not be retrieved or parsed, or whose text is not that vendor's configuration.
     */
    public record GatewayCoverage(int enrolled, int listed, int noStoredConfiguration, int notReadable) {}
    /**
     * What the last list build of one vendor knew about its gateways: how many had a stored run, which of them could not be
     * read (opaque id and the stored run's collection time, at most {@link #COVERAGE_CAP}), and every id with a stored run so
     * that the enrolled gateways without one can be named later. Opaque ids only: never logged, never printed.
     */
    private record Pass(int rows, int listed, int unreadable, Set<String> accounted, List<NotReadable> notReadable) {}
    private record NotReadable(String deviceId, String collectedAt) {}
    /** At most this many gateways per vendor and reason are kept; the counts stay full. */
    static final int COVERAGE_CAP = 200;
    /** Closed reason words of a gateway that is not in the policy counts. */
    public static final String NO_STORED_CONFIGURATION = "NO_STORED_CONFIGURATION";
    public static final String STORED_CONFIGURATION_NOT_READABLE = "STORED_CONFIGURATION_NOT_READABLE";
    /** One enrolled gateway left out of the counts: opaque device id, closed reason word, collection time of the newest stored run (null when none). */
    public record GatewayOutcome(String deviceId, String reason, String lastRunAt) {}
    /** The counts of one vendor and the (capped) gateways behind them: the {@code notReadable} first, then those with no stored run, each by id. */
    public record GatewayCoverageDetail(GatewayCoverage counts, List<GatewayOutcome> gateways) {}
    private final java.util.concurrent.atomic.AtomicReference<Pass> lastAsa = new java.util.concurrent.atomic.AtomicReference<>();
    private final java.util.concurrent.atomic.AtomicReference<Pass> lastFgt = new java.util.concurrent.atomic.AtomicReference<>();
    private static final String ENROLLED_FILTER = " and d.role in ('gateway', 'firewall') and not d.disabled "
        + "and d.enrollment_state in ('ENROLLED', 'DEGRADED')";

    /**
     * Coverage per vendor key ({@code cisco_asa}, {@code fortinet}), from the last run of {@link #asaSnapshots()} /
     * {@link #fgtSnapshots()} plus one cheap enrolled-id query. A vendor whose list has not run yet is absent from the
     * map: an unread coverage is unknown, never zero. A failed enrolled query leaves every vendor absent.
     */
    public Map<String, GatewayCoverage> gatewayCoverage() {
        Map<String, GatewayCoverage> out = new LinkedHashMap<>();
        try {
            for (var entry : gatewayCoverageDetail().entrySet()) out.put(entry.getKey(), entry.getValue().counts());
        } catch (IllegalStateException unavailable) {
            return Map.of();
        }
        return out;
    }

    /**
     * {@link #gatewayCoverage()} with the gateways behind the counts: per vendor the enrolled gateways whose stored
     * configuration is not readable (with the collection time of that stored run) and the enrolled ones with no stored run
     * at all, the latter taken from the same enrolled query the count uses (enrolled ids not accounted for by the last list
     * build). Opaque ids only, at most {@link #COVERAGE_CAP} per reason and vendor; no configuration text, address or serial.
     * A vendor whose list has not run yet is absent (unknown, never zero). A failed enrolled query is an
     * {@link IllegalStateException} ({@code LOCAL_POLICY_COVERAGE_UNAVAILABLE}), never an empty answer.
     */
    public Map<String, GatewayCoverageDetail> gatewayCoverageDetail() {
        Map<String, GatewayCoverageDetail> out = new LinkedHashMap<>();
        try {
            addCoverage(out, "cisco_asa", lastAsa.get());
            addCoverage(out, "fortinet", lastFgt.get());
        } catch (RuntimeException unavailable) {
            LOG.log(System.Logger.Level.WARNING, "[POLICY] gateway coverage unavailable: {0}", unavailable.getClass().getSimpleName());
            throw new IllegalStateException("LOCAL_POLICY_COVERAGE_UNAVAILABLE");
        }
        return out;
    }

    private void addCoverage(Map<String, GatewayCoverageDetail> out, String vendor, Pass last) {
        if (last == null) return;
        List<String> enrolled = tx.inTransaction(db -> {
            var rows = db.fetch("select d.device_id from devices d where d.vendor_hint = '" + vendor + "'" + ENROLLED_FILTER
                + " order by d.device_id");
            if (rows == null) return null;
            List<String> ids = new ArrayList<>();
            for (var row : rows) ids.add(row.get(0, String.class));
            return ids;
        });
        if (enrolled == null) return;
        // Devices enrolled now minus the ones this vendor's list already accounts for: no readable stored run left them out.
        List<String> none = enrolled.stream().filter(id -> !last.accounted().contains(id)).toList();
        List<GatewayOutcome> gateways = new ArrayList<>();
        for (var unreadable : last.notReadable()) gateways.add(new GatewayOutcome(unreadable.deviceId(), STORED_CONFIGURATION_NOT_READABLE, unreadable.collectedAt()));
        for (String id : none.stream().limit(COVERAGE_CAP).toList()) gateways.add(new GatewayOutcome(id, NO_STORED_CONFIGURATION, null));
        out.put(vendor, new GatewayCoverageDetail(
            new GatewayCoverage(enrolled.size(), last.listed(), none.size(), last.unreadable()), List.copyOf(gateways)));
    }

    /**
     * The listing query is cheap and runs on every call; the decrypt and XML parse run only when a device's effective-running
     * artefact (reference and collection time) differs from the cached one, or the entry is older than the short TTL. A
     * newer artefact therefore replaces the entry on the next call, and a device that is no longer listed is dropped.
     * Parsed snapshots are immutable records and are shared between callers.
     */
    public List<PolicySnapshot> snapshots() {
        List<PolicySnapshot> result = new ArrayList<>(panSnapshots());
        result.addAll(asaSnapshots());
        result.addAll(fgtSnapshots());
        return result;
    }

    private static final System.Logger LOG = System.getLogger(LocalFirewallPolicyService.class.getName());

    /**
     * Cisco ASA: the latest stored {@code more system:running-config} (configuration read kind
     * {@code show_configuration}) of each enrolled ASA gateway, parsed and mapped in memory; the text is discarded. A
     * device whose artefact cannot be read or parsed is left out of the list (logged as a count, never with a name), so
     * one unreadable configuration never hides every other policy.
     */
    public List<PolicySnapshot> asaSnapshots() {
        var rows = tx.inTransaction(db -> db.fetch("select distinct on (d.device_id) d.device_id, r.collected_at, "
            + "r.artefact_ref, a.wrapped_data_key, c.compression from devices d "
            + "join device_configuration_run r on r.device_id = d.device_id and r.read_kind = 'show_configuration' "
            + "join configuration_artefact c on c.artefact_ref = r.artefact_ref "
            + "join backup_artefact a on a.recovery_volume_path = r.artefact_ref and a.device_id = d.device_id "
            + "where d.vendor_hint = 'cisco_asa' and d.role in ('gateway', 'firewall') and not d.disabled "
            + "and d.enrollment_state in ('ENROLLED', 'DEGRADED') "
            + "and not exists (select 1 from artefact_retention_ledger l where l.artefact_id = a.artefact_id and l.event = 'removed') "
            + "order by d.device_id, r.collected_at desc"));
        if (!rows.isEmpty() && store.storeOrNull() == null) throw new IllegalStateException("LOCAL_POLICY_CONFIGURATION_UNAVAILABLE");
        List<PolicySnapshot> result = new ArrayList<>();
        Set<String> listed = new HashSet<>();
        int unreadable = 0;
        List<NotReadable> failed = new ArrayList<>();
        for (var row : rows) {
            String deviceId = row.get("device_id", String.class);
            String collectedAt = row.get("collected_at", java.sql.Timestamp.class).toInstant().toString();
            String version = row.get("artefact_ref", String.class) + "|" + collectedAt;
            listed.add(deviceId);
            var cached = asaParsed.get(deviceId, version);
            if (cached != null) { result.addAll(cached); continue; }
            List<PolicySnapshot> fresh;
            try (var input = store.storeOrNull().retrieve(new ArtefactRef(row.get("artefact_ref", String.class)),
                    row.get("wrapped_data_key", byte[].class), "gzip".equals(row.get("compression", String.class)))) {
                asaParses.incrementAndGet();
                var config = com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser.parse(
                        new String(input.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
                // The collector stores only text with an "ASA Version" line; anything else is not an ASA configuration.
                if (config.version().isBlank()) throw new IllegalStateException("not an ASA configuration");
                fresh = List.of(com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper.map(deviceId, "Cisco ASA " + deviceId,
                        collectedAt, PolicySnapshot.ref("configuration-artefact", row.get("artefact_ref", String.class)), config));
            } catch (Exception unavailable) {
                unreadable++;
                if (failed.size() < COVERAGE_CAP) failed.add(new NotReadable(deviceId, collectedAt));
                continue;
            }
            long weight = 0;
            for (var snapshot : fresh) weight += snapshot.sections().stream().mapToLong(section -> section.rules().size()).sum() + snapshot.objects().size();
            asaParsed.put(deviceId, version, fresh, weight);
            result.addAll(fresh);
        }
        asaParsed.retainOnly(listed);
        // For gatewayCoverage(): one per device with a stored run; one whose artefact failed is not listed. Opaque ids, never logged.
        lastAsa.set(new Pass(listed.size(), listed.size() - unreadable, unreadable, Set.copyOf(listed), List.copyOf(failed)));
        if (unreadable > 0) LOG.log(System.Logger.Level.WARNING, "[POLICY] ASA configurations not readable: {0}", unreadable);
        return result;
    }

    /**
     * FortiGate: the latest stored configuration ({@code show}, configuration read kind {@code show_configuration}) of
     * each enrolled FortiGate gateway, parsed and mapped in memory into one snapshot per VDOM; the text is discarded. The
     * FortiOS version comes from the configuration header, else from the device's observed software version (the
     * defaults table is per minor version, A0-FG-5/6). A device whose artefact cannot be read, or whose text is not a
     * FortiGate configuration (no header and no policy), is left out (logged as a count, never with a name).
     */
    public List<PolicySnapshot> fgtSnapshots() {
        var rows = tx.inTransaction(db -> db.fetch("select distinct on (d.device_id) d.device_id, d.observed_software_version, "
            + "r.collected_at, r.artefact_ref, a.wrapped_data_key, c.compression from devices d "
            + "join device_configuration_run r on r.device_id = d.device_id and r.read_kind = 'show_configuration' "
            + "join configuration_artefact c on c.artefact_ref = r.artefact_ref "
            + "join backup_artefact a on a.recovery_volume_path = r.artefact_ref and a.device_id = d.device_id "
            + "where d.vendor_hint = 'fortinet' and d.role in ('gateway', 'firewall') and not d.disabled "
            + "and d.enrollment_state in ('ENROLLED', 'DEGRADED') "
            + "and not exists (select 1 from artefact_retention_ledger l where l.artefact_id = a.artefact_id and l.event = 'removed') "
            + "order by d.device_id, r.collected_at desc"));
        if (!rows.isEmpty() && store.storeOrNull() == null) throw new IllegalStateException("LOCAL_POLICY_CONFIGURATION_UNAVAILABLE");
        List<PolicySnapshot> result = new ArrayList<>();
        Set<String> listed = new HashSet<>();
        int unreadable = 0;
        List<NotReadable> failed = new ArrayList<>();
        for (var row : rows) {
            String deviceId = row.get("device_id", String.class);
            String collectedAt = row.get("collected_at", java.sql.Timestamp.class).toInstant().toString();
            String softwareVersion = row.get("observed_software_version", String.class);
            String version = row.get("artefact_ref", String.class) + "|" + collectedAt + "|" + softwareVersion;
            listed.add(deviceId);
            var cached = fgtParsed.get(deviceId, version);
            if (cached != null) { result.addAll(cached); continue; }
            List<PolicySnapshot> fresh;
            try (var input = store.storeOrNull().retrieve(new ArtefactRef(row.get("artefact_ref", String.class)),
                    row.get("wrapped_data_key", byte[].class), "gzip".equals(row.get("compression", String.class)))) {
                fgtParses.incrementAndGet();
                String text = new String(input.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                var config = com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser.parse(text, softwareVersion);
                // A FortiGate "show" starts with its "#config-version=" header; text without it and without any policy is
                // not a FortiGate configuration (the parser alone would read it as one empty root VDOM).
                boolean header = text.lines().limit(20).anyMatch(line -> line.strip().startsWith("#config-version="));
                if (config.vdoms().isEmpty() || !header && config.vdoms().values().stream().allMatch(v -> v.policies().isEmpty()))
                    throw new IllegalStateException("not a FortiGate configuration");
                fresh = com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper.map(deviceId, "FortiGate " + deviceId,
                        collectedAt, PolicySnapshot.ref("configuration-artefact", row.get("artefact_ref", String.class)), config);
            } catch (Exception unavailable) {
                unreadable++;
                if (failed.size() < COVERAGE_CAP) failed.add(new NotReadable(deviceId, collectedAt));
                continue;
            }
            long weight = 0;
            for (var snapshot : fresh) weight += snapshot.sections().stream().mapToLong(section -> section.rules().size()).sum() + snapshot.objects().size();
            fgtParsed.put(deviceId, version, fresh, weight);
            result.addAll(fresh);
        }
        fgtParsed.retainOnly(listed);
        // For gatewayCoverage(): one per device with a stored run; one whose artefact failed is not listed. Opaque ids, never logged.
        lastFgt.set(new Pass(listed.size(), listed.size() - unreadable, unreadable, Set.copyOf(listed), List.copyOf(failed)));
        if (unreadable > 0) LOG.log(System.Logger.Level.WARNING, "[POLICY] FortiGate configurations not readable: {0}", unreadable);
        return result;
    }

    private List<PolicySnapshot> panSnapshots() {
        var rows = tx.inTransaction(db -> db.fetch("select distinct on (d.device_id) d.device_id, r.collected_at, "
            + "r.artefact_ref, a.wrapped_data_key, c.compression from devices d "
            + "join device_configuration_run r on r.device_id = d.device_id and r.read_kind = 'effective_running' "
            + "join configuration_artefact c on c.artefact_ref = r.artefact_ref "
            + "join backup_artefact a on a.recovery_volume_path = r.artefact_ref and a.device_id = d.device_id "
            + "where d.vendor_hint = 'palo_alto' and d.role in ('gateway', 'firewall') and not d.disabled "
            + "and d.enrollment_state in ('ENROLLED', 'DEGRADED') "
            + "and not exists (select 1 from devices p where p.vendor_hint = 'palo_alto' and p.role = 'management_server') "
            + "and not exists (select 1 from artefact_retention_ledger l where l.artefact_id = a.artefact_id and l.event = 'removed') "
            + "order by d.device_id, r.collected_at desc"));
        if (!rows.isEmpty() && store.storeOrNull() == null) throw new IllegalStateException("LOCAL_POLICY_CONFIGURATION_UNAVAILABLE");
        List<PolicySnapshot> result = new ArrayList<>();
        Set<String> listed = new HashSet<>();
        for (var row : rows) {
            String deviceId = row.get("device_id", String.class);
            String version = row.get("artefact_ref", String.class) + "|" + row.get("collected_at", java.sql.Timestamp.class).toInstant();
            listed.add(deviceId);
            var cached = parsed.get(deviceId, version);
            if (cached != null) { result.addAll(cached); continue; }
            List<PolicySnapshot> fresh;
            try (var input = store.storeOrNull().retrieve(new ArtefactRef(row.get("artefact_ref", String.class)),
                    row.get("wrapped_data_key", byte[].class), "gzip".equals(row.get("compression", String.class)))) {
                parses.incrementAndGet();
                fresh = List.copyOf(new PanoramaPolicyMapper().local(deviceId,
                        row.get("collected_at", java.sql.Timestamp.class).toInstant().toString(), PolicySnapshot.ref("configuration-artefact", row.get("artefact_ref", String.class)),
                        PolicyXml.parse(input, true).getDocumentElement()));
            } catch (Exception unavailable) {
                throw new IllegalStateException("LOCAL_POLICY_CONFIGURATION_UNAVAILABLE");
            }
            long weight = 0;
            for (var snapshot : fresh) weight += snapshot.sections().stream().mapToLong(section -> section.rules().size()).sum() + snapshot.objects().size();
            parsed.put(deviceId, version, fresh, weight);
            result.addAll(fresh);
        }
        parsed.retainOnly(listed);
        return result;
    }
}
