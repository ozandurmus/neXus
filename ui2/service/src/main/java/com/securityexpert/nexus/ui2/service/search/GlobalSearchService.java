package com.securityexpert.nexus.ui2.service.search;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import org.jooq.Record;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.service.overview.ConfigurationProjection;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

/** Read-only search over displayed device facts, latest configuration projection and stored evidence. */
@Service
public final class GlobalSearchService {
    private record RunRef(String deviceId, String runId, String vendor) { }

    private final com.securityexpert.nexus.ui2.service.policy.PolicyQueryService policies;
    private final DeviceRepository devices;
    private final DevicePlatformFactsRepository facts;
    private final TransactionBoundary transactions;
    private final PrivacyMaskingResponseBodyAdvice masking;
    /*
     * Cache bounds. Entries of runs that are no longer current are dropped at the next load; what remains is at most
     * MAX_CACHED_RUNS runs and MAX_CACHED_ROWS rows together, eldest out first. A run with more than MAX_ROWS_PER_RUN
     * rows is reported as not searched.
     */
    static final int MAX_CACHED_RUNS = 512;
    static final int MAX_CACHED_ROWS = 1_500_000;
    static final int MAX_ROWS_PER_RUN = 500_000;
    /** A run whose text could not be projected is read again after this long (or at once under a new run id). */
    static final Duration RETRY_FAILED_AFTER = Duration.ofMinutes(10);
    private static final System.Logger LOG = System.getLogger(GlobalSearchService.class.getName());

    // Both maps are guarded by rowsByRun; loading is held by the one request that reads and projects texts.
    private final Map<String, List<ConfigurationProjection.Row>> rowsByRun = new LinkedHashMap<>();
    private final Map<String, Long> failedAt = new HashMap<>();
    private final ReentrantLock loading = new ReentrantLock();
    LongSupplier nanoTime = System::nanoTime;

    public GlobalSearchService(DeviceRepository devices, DevicePlatformFactsRepository facts,
            TransactionBoundary transactions, PrivacyMaskingResponseBodyAdvice masking,
            com.securityexpert.nexus.ui2.service.policy.PolicyQueryService policies) {
        this.policies = policies;
        this.devices = devices;
        this.facts = facts;
        this.transactions = transactions;
        this.masking = masking;
    }

    public Map<String, Object> search(String term, int limit, boolean masked) {
        return search(term, limit, masked, "", 0);
    }

    public Map<String, Object> search(String term, int limit, boolean masked, String group, int offset) {
        return search(term, limit, masked, group, offset,
                java.util.Set.copyOf(com.securityexpert.nexus.ui2.service.security.ModuleEntitlements.BUSINESS_MODULES));
    }

    /**
     * The search over the slices of {@code entitled} business modules only (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md
     * section 4.4: every role searches, each its own modules). Devices, configuration settings, interfaces and routes are
     * inventory; policy objects are policy; backup artefacts are recovery; job evidence is kept to the job families of
     * the entitled modules. A slice that is not searched is absent from the answer (never an empty "no match" list), and
     * {@code searched_modules} says which modules were searched.
     */
    public Map<String, Object> search(String term, int limit, boolean masked, String group, int offset,
            java.util.Set<String> entitled) {
        boolean inventory = entitled.contains(com.securityexpert.nexus.ui2.service.security.ModuleEntitlements.INVENTORY);
        boolean policy = entitled.contains(com.securityexpert.nexus.ui2.service.security.ModuleEntitlements.POLICY);
        boolean recovery = entitled.contains(com.securityexpert.nexus.ui2.service.security.ModuleEntitlements.RECOVERY);
        List<String> searched = com.securityexpert.nexus.ui2.service.security.ModuleEntitlements.BUSINESS_MODULES.stream()
                .filter(entitled::contains).toList();
        var jobScope = com.securityexpert.nexus.ui2.service.audit.JobFamilies.filter(entitled,
                entitled.containsAll(com.securityexpert.nexus.ui2.service.security.ModuleEntitlements.BUSINESS_MODULES));
        IpQuery ip = IpQuery.parse(term);
        List<DeviceSummaryRecord> deviceRows = devices.listAll();
        Map<String, DevicePlatformFacts> platformFacts = facts.findAll();
        // Register names before masking free-form setting values and terminal reasons.
        if (masked) {
            for (DeviceSummaryRecord device : deviceRows) {
                Map<String, Object> identity = identity(device, platformFacts.get(device.deviceId()));
                masking.maskObject(identity, null);
            }
        }
        List<Map<String, Object>> deviceHits = new ArrayList<>();
        Map<String, Map<String, Object>> identityById = new HashMap<>();
        for (DeviceSummaryRecord device : deviceRows) {
            Map<String, Object> identity = identity(device, platformFacts.get(device.deviceId()));
            identity = visibleIdentity(identity, masking, masked);
            identityById.put(device.deviceId(), identity);
            if (inventory && deviceHits.size() < limit && matches(term, identity, "device_id")) {
                Map<String, Object> hit = new LinkedHashMap<>();
                hit.put("device_id", device.deviceId());
                hit.put("name", identity.get("hostname"));
                hit.put("serial", identity.get("serial_number"));
                hit.put("model", identity.get("model"));
                hit.put("software_version", identity.get("software_version"));
                hit.put("cluster", identity.get("cluster_member_ref"));
                hit.put("management_address", identity.get("management_ip"));
                hit.put("vendor", identity.get("vendor"));
                hit.put("href", "?screen=inventory&device_id=" + url(device.deviceId()));
                deviceHits.add(hit);
            }
        }

        if (ip != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            Map<String, Long> counts = new LinkedHashMap<>();
            for (String key : List.of("interfaces", "routes", "policy_objects")) {
                if (!group.isEmpty() && !group.equals(key)) continue;
                if (key.equals("policy_objects") ? !policy : !inventory) continue;
                if (key.equals("policy_objects")) {
                    var page = policies.searchAddresses(ip.value(), limit, offset, masked);
                    out.put(key, page.get("items"));
                    counts.put(key, ((Number) page.get("total")).longValue());
                    if (Boolean.TRUE.equals(page.get("partial"))) {
                        out.put("policy_objects_partial", true);
                        out.put("policy_objects_unavailable_scopes", page.get("unavailableScopes"));
                    }
                } else {
                    var page = IpInventorySearch.search(transactions, ip, key.equals("routes"), limit, offset,
                        identityById, masking, masked);
                    out.put(key, page.items()); counts.put(key, page.total());
                }
            }
            out.put("counts", counts);
            out.put("devices", deviceHits); out.put("settings", List.of()); out.put("evidence", List.of());
            out.put("searched_modules", searched);
            return out;
        }

        List<RunRef> runs = !inventory ? List.of() : transactions.inTransaction(dsl -> dsl.fetch(
                "select p.device_id, coalesce(case when p.sanitized_text is not null then p.run_id end, a.run_id) as run_id, p.vendor "
                + "from (select distinct on (device_id) device_id, run_id, vendor, sanitized_text "
                + "from device_configuration_run where is_primary order by device_id, collected_at desc) p "
                + "left join lateral (select run_id from device_configuration_run "
                + "where device_id = p.device_id and read_kind = 'active' and sanitized_text is not null "
                + "order by collected_at desc limit 1) a on p.vendor = 'palo_alto'")
                .map(r -> new RunRef(r.get("device_id", String.class), r.get("run_id", String.class), r.get("vendor", String.class))));
        Map<String, List<ConfigurationProjection.Row>> rowsOf = loadRows(runs);
        int notSearched = 0;
        // One hit per (section, setting): the same setting on 38 members is one answer with a device count, not 38
        // rows from the first device (live check 2026-09-23). The sample is the first device in list order.
        Map<String, Map<String, Object>> settingGroups = new LinkedHashMap<>();
        Map<String, java.util.Set<String>> devicesBySetting = new HashMap<>();
        for (RunRef run : runs) {
            if (run.runId() == null) continue;
            Map<String, Object> identity = identityById.get(run.deviceId());
            if (identity == null) continue;
            List<ConfigurationProjection.Row> rows = rowsOf.get(run.runId());
            if (rows == null) {
                notSearched++;
                continue;
            }
            for (ConfigurationProjection.Row row : rows) {
                String section = display(row.section(), masked);
                String setting = display(row.setting(), masked);
                String value = display(row.value(), masked);
                if (!matches(term, Map.of("device", Objects.toString(identity.get("hostname"), ""),
                        "cluster", Objects.toString(identity.get("cluster_member_ref"), ""),
                        "section", section, "setting", setting, "value", value))) continue;
                String key = section + " \u203a " + setting;
                devicesBySetting.computeIfAbsent(key, k -> new java.util.LinkedHashSet<>()).add(run.deviceId());
                if (!settingGroups.containsKey(key)) {
                    if (settingGroups.size() == limit) continue;
                    Map<String, Object> hit = new LinkedHashMap<>();
                    hit.put("device", identity.get("hostname"));
                    hit.put("cluster", identity.get("cluster_member_ref"));
                    hit.put("section", section);
                    hit.put("setting", setting);
                    hit.put("value_excerpt", value.length() > 80 ? value.substring(0, 80) : value);
                    hit.put("href", "?screen=configuration&device_id=" + url(run.deviceId()));
                    settingGroups.put(key, hit);
                }
            }
        }
        List<Map<String, Object>> settings = new ArrayList<>();
        for (Map.Entry<String, Map<String, Object>> e : settingGroups.entrySet()) {
            e.getValue().put("device_count", devicesBySetting.get(e.getKey()).size());
            settings.add(e.getValue());
        }

        List<Map<String, Object>> evidence = transactions.inTransaction(dsl -> {
            List<Map<String, Object>> out = new ArrayList<>();
            String familyClause = jobScope.map(w -> " and " + w.sql()).orElse("");
            Object[] familyBindings = jobScope.map(w -> w.bindings().toArray()).orElse(new Object[0]);
            for (Record r : dsl.fetch("select j.job_id, j.terminal_reason from jobs j "
                    + "where j.submitted_at >= now() - interval '7 days'" + familyClause + " order by j.submitted_at desc",
                    familyBindings)) {
                String id = r.get("job_id", String.class);
                String reason = display(r.get("terminal_reason", String.class), masked);
                if (matches(term, Map.of("job_id", id, "terminal_reason", reason))) {
                    out.add(Map.of("kind", "job", "label", id, "detail", reason,
                            "href", "?screen=operations&tab=jobs&q=" + url(id)));
                    if (out.size() == limit) break;
                }
            }
            // A pruned artefact keeps its manifest row; search offers only artefacts still on the volume.
            if (!recovery) return out;
            for (Record r : dsl.fetch("select a.artefact_id from backup_artefact a where a.artefact_class = 'backup'"
                    + com.securityexpert.nexus.ui2.persistence.artefact.JooqRetentionQueries.andNotRemoved("a")
                    + " order by a.created_at desc")) {
                if (out.size() >= limit) break;
                String id = r.get("artefact_id", String.class);
                if (contains(id, term)) out.add(Map.of("kind", "backup", "label", id,
                        "detail", "Backup artefact", "href", "?screen=backups&q=" + url(id)));
            }
            return out;
        });
        Map<String, Object> answer = new java.util.LinkedHashMap<>(limited(deviceHits, settings, evidence, limit));
        answer.put("searched_modules", searched);
        // Devices whose configuration could not be searched: with any, "no setting found" is not the whole answer.
        if (inventory) answer.put("devices_not_searched", notSearched);
        return answer;
    }

    static Map<String, Object> limited(List<Map<String, Object>> deviceHits,
            List<Map<String, Object>> settings, List<Map<String, Object>> evidence, int limit) {
        // Share a total limit across groups so a broad device match cannot hide all settings and evidence.
        List<Map<String, Object>> d = new ArrayList<>(), s = new ArrayList<>(), e = new ArrayList<>();
        int i = 0;
        while (d.size() + s.size() + e.size() < limit
                && (i < deviceHits.size() || i < settings.size() || i < evidence.size())) {
            if (i < deviceHits.size() && d.size() + s.size() + e.size() < limit) d.add(deviceHits.get(i));
            if (i < settings.size() && d.size() + s.size() + e.size() < limit) s.add(settings.get(i));
            if (i < evidence.size() && d.size() + s.size() + e.size() < limit) e.add(evidence.get(i));
            i++;
        }
        return Map.of("devices", d, "settings", s, "evidence", e);
    }

    /**
     * The rows of every run that could be projected; a run missing from the answer was not. One load at a time for the
     * whole service: a request that waits finds the rows of the running load in the cache. One text is held at a time.
     */
    private Map<String, List<ConfigurationProjection.Row>> loadRows(List<RunRef> runs) {
        Map<String, String> pending = new LinkedHashMap<>();
        for (RunRef run : runs) {
            if (run.runId() != null) pending.put(run.runId(), run.vendor());
        }
        Set<String> current = Set.copyOf(pending.keySet());
        Map<String, List<ConfigurationProjection.Row>> out = new HashMap<>();
        takeKnown(pending, out);
        if (pending.isEmpty()) return out;
        loading.lock();
        try {
            synchronized (rowsByRun) {
                rowsByRun.keySet().retainAll(current);
                failedAt.keySet().retainAll(current);
            }
            takeKnown(pending, out);
            pending.forEach((runId, vendor) -> {
                List<ConfigurationProjection.Row> rows = project(runId, vendor);
                synchronized (rowsByRun) {
                    if (rows == null) {
                        failedAt.put(runId, nanoTime.getAsLong());
                    } else {
                        failedAt.remove(runId);
                        rowsByRun.put(runId, rows);
                        out.put(runId, rows);
                        evict();
                    }
                }
            });
        } finally {
            loading.unlock();
        }
        return out;
    }

    /** Moves cached runs to {@code out}; drops them and the recently failed ones from {@code pending}. */
    private void takeKnown(Map<String, String> pending, Map<String, List<ConfigurationProjection.Row>> out) {
        synchronized (rowsByRun) {
            long now = nanoTime.getAsLong();
            pending.keySet().removeIf(runId -> {
                List<ConfigurationProjection.Row> rows = rowsByRun.get(runId);
                if (rows != null) {
                    out.put(runId, rows);
                    return true;
                }
                Long failed = failedAt.get(runId);
                return failed != null && now - failed < RETRY_FAILED_AFTER.toNanos();
            });
        }
    }

    /** Null when this run's text cannot be projected. A database error is not that: it fails the request. */
    private List<ConfigurationProjection.Row> project(String runId, String vendor) {
        String cause;
        try {
            String text = transactions.inTransaction(dsl -> {
                Record r = dsl.fetchOne("select sanitized_text from device_configuration_run where run_id = {0}", runId);
                return r == null ? null : r.get("sanitized_text", String.class);
            });
            if (text == null) {
                cause = "no text";
            } else {
                List<ConfigurationProjection.Row> rows = "palo_alto".equals(vendor)
                        ? ConfigurationProjection.paloAltoIfReadable(text).orElse(null)
                        : ConfigurationProjection.checkPoint(text);
                if (rows != null && rows.size() <= MAX_ROWS_PER_RUN) return rows;
                cause = rows == null ? "unreadable" : "too many rows";
            }
        } catch (OutOfMemoryError | StackOverflowError e) {
            // Only this projection's objects fill the heap here, and they are released with the frame.
            cause = e.getClass().getSimpleName();
        }
        LOG.log(System.Logger.Level.WARNING, "[GLOBAL_SEARCH] configuration run {0} not searched: {1}", runId, cause);
        return null;
    }

    private void evict() {
        long total = rowsByRun.values().stream().mapToLong(List::size).sum();
        var eldest = rowsByRun.values().iterator();
        while (eldest.hasNext() && (rowsByRun.size() > MAX_CACHED_RUNS || total > MAX_CACHED_ROWS)) {
            total -= eldest.next().size();
            eldest.remove();
        }
    }

    private Map<String, Object> identity(DeviceSummaryRecord device, DevicePlatformFacts platform) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("device_id", device.deviceId());
        out.put("hostname", device.observedHostname().orElse(null));
        out.put("serial_number", platform == null ? null : platform.serialNumber().orElse(null));
        out.put("model", device.observedModel().orElse(null));
        out.put("software_version", device.observedSoftwareVersion().orElse(null));
        out.put("cluster_member_ref", device.clusterMemberRef().orElse(null));
        out.put("management_ip", device.managementIp().orElse(null));
        out.put("vendor", device.vendorHint());
        return out;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> visibleIdentity(Map<String, Object> raw,
            PrivacyMaskingResponseBodyAdvice masking, boolean isMasked) {
        return isMasked ? (Map<String, Object>) masking.maskObject(raw, null) : raw;
    }

    private String display(String raw, boolean masked) {
        if (raw == null) return "";
        return masked ? (String) masking.maskObject(raw, null) : raw;
    }

    static boolean contains(String value, String term) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(term.toLowerCase(Locale.ROOT));
    }

    private static String url(String opaqueId) {
        return URLEncoder.encode(opaqueId, StandardCharsets.UTF_8);
    }

    static boolean matches(String term, Map<String, Object> fields, String... excluded) {
        Set<String> skip = Set.of(excluded);
        return fields.entrySet().stream().anyMatch(e -> !skip.contains(e.getKey())
                && e.getValue() instanceof String s && contains(s, term));
    }
}
