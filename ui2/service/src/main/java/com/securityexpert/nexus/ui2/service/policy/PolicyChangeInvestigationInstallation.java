package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.*;
import java.util.function.Supplier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * The installation context of a Policy Change Investigation run (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md sections 7 and
 * 17 item 5, FROZEN): for each row, the P1 monitoring state of every target gateway and virtual context <b>now</b>, and whether each
 * target is an enrolled device. The state words are the closed vocabulary of the P1 contract
 * ({@code OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md} section 2.1) read from {@link PolicyInstallMonitoringService}
 * itself; nothing is derived a second time here. Read only: no device is contacted and no command exists.
 *
 * <p>One run reads the P1 evidence once for the policies of its listed rows and the device catalog once, never per row or per
 * device. The evaluation time is a parameter ({@code asOf}); the state is the state at that time, never the state at the change
 * ({@code atChange} is {@code UNKNOWN}: the contract fixes it). Evidence that cannot be read is {@code UNKNOWN}, never installed.</p>
 */
@Component
public class PolicyChangeInvestigationInstallation {
    /** The disclosure of every installation entry (contract section 7). */
    public static final String DISCLOSURE = "matched by package display name and install time, not package UID or rule revision";
    /** What an entry's state rests on (closed). */
    public static final String BASIS_P1 = "P1_MONITORING";
    public static final String BASIS_NO_ROW = "NO_P1_ROW";
    public static final String BASIS_NOT_ENROLLED = "NOT_ENROLLED";
    public static final String BASIS_READ_FAILED = "INSTALL_READ_FAILED";
    public static final Set<String> BASES = Set.of(BASIS_P1, BASIS_NO_ROW, BASIS_NOT_ENROLLED, BASIS_READ_FAILED);
    /** The state of a target with no usable evidence: the P1 contract's "evidence is missing, incomplete or unenrolled" word. */
    public static final String NO_EVIDENCE = PolicyInstallMonitoringService.STATE_UNKNOWN;
    /** The row word before anything was read (a run without this class wired, or a row with no target). */
    public static final String NOT_EVALUATED = "NOT_EVALUATED";
    public static final String AT_CHANGE = "UNKNOWN";

    private final Supplier<PolicyInstallMonitoringService> monitoring;
    private final Supplier<DeviceRepository> devices;
    /** The request's own clock: read once per run by {@link #applyNow}; an injected, replaceable dependency, not a hidden one. */
    private final Clock clock;

    @Autowired
    public PolicyChangeInvestigationInstallation(ObjectProvider<PolicyInstallMonitoringService> monitoring, ObjectProvider<DeviceRepository> devices) {
        this(monitoring::getIfAvailable, devices::getIfAvailable, Clock.systemUTC());
    }

    PolicyChangeInvestigationInstallation(Supplier<PolicyInstallMonitoringService> monitoring, Supplier<DeviceRepository> devices) {
        this(monitoring, devices, Clock.systemUTC());
    }

    PolicyChangeInvestigationInstallation(Supplier<PolicyInstallMonitoringService> monitoring, Supplier<DeviceRepository> devices, Clock clock) {
        this.monitoring = monitoring;
        this.devices = devices;
        this.clock = clock;
    }

    /** {@link #apply} at the time of the request. */
    public Instant applyNow(List<Map<String, Object>> rows, Map<String, Map<String, Object>> policyFacts) {
        return apply(rows, policyFacts, Instant.now(clock));
    }

    private record Key(String deviceId, String context) {}

    /** One target as the policy's stored metadata lists it. */
    private record Target(String deviceId, String label, String context) {}

    /**
     * Sets {@code installationStatus}, {@code installationAtChange}, {@code installation[]} and each {@code targets[].enrolled} of
     * the rows (the raw run rows, changed in place). {@code policyFacts} is the stored metadata of each policy of the run
     * (its {@code targets[]} carry the context); {@code asOf} is the evaluation time and is returned: the age of the read.
     */
    public Instant apply(List<Map<String, Object>> rows, Map<String, Map<String, Object>> policyFacts, Instant asOf) {
        Objects.requireNonNull(asOf, "asOf");
        Map<String, List<Target>> targetsOfPolicy = new LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            String policyId = String.valueOf(row.get("policyId"));
            targetsOfPolicy.computeIfAbsent(policyId, id -> targetsOf(policyFacts.get(id)));
        }
        Set<String> deviceIds = new LinkedHashSet<>();
        targetsOfPolicy.values().forEach(list -> list.stream().map(Target::deviceId).filter(Objects::nonNull).forEach(deviceIds::add));
        // No enrolled-looking target anywhere: nothing to read (a target without a device id is not enrolled, whatever the catalog says).
        Set<String> catalog = deviceIds.isEmpty() ? Set.of() : catalog();
        Map<String, Map<Key, String>> states = deviceIds.isEmpty() ? Map.of() : states(targetsOfPolicy.keySet());

        Map<String, List<Map<String, Object>>> entriesOfPolicy = new HashMap<>();
        Map<String, String> wordOfPolicy = new HashMap<>();
        for (var policy : targetsOfPolicy.entrySet()) {
            List<Map<String, Object>> entries = new ArrayList<>();
            for (Target target : policy.getValue()) entries.add(entry(target, catalog, states == null ? null : states.getOrDefault(policy.getKey(), Map.of())));
            entriesOfPolicy.put(policy.getKey(), entries);
            wordOfPolicy.put(policy.getKey(), entries.isEmpty() ? NO_EVIDENCE : weakest(entries.stream().map(e -> (String) e.get("state")).toList()));
        }
        for (Map<String, Object> row : rows) {
            String policyId = String.valueOf(row.get("policyId"));
            row.put("installationStatus", wordOfPolicy.get(policyId));
            row.put("installationAtChange", AT_CHANGE);
            row.put("installation", entriesOfPolicy.get(policyId));
            row.put("targets", enrolment(row.get("targets"), catalog));
        }
        return asOf;
    }

    /** The weakest word in the P1 contract's order ({@link PolicyInstallMonitoringService#CLOSED_STATES}); {@code UNKNOWN} is last. */
    static String weakest(Collection<String> words) {
        String weakest = null;
        int weakestAt = -1;
        for (String word : words) {
            int at = PolicyInstallMonitoringService.CLOSED_STATES.indexOf(word);
            if (at < 0) return NO_EVIDENCE; // a word outside the closed vocabulary is never passed on
            if (at > weakestAt) { weakestAt = at; weakest = word; }
        }
        return weakest == null ? NO_EVIDENCE : weakest;
    }

    private Map<String, Object> entry(Target target, Set<String> catalog, Map<Key, String> states) {
        Boolean enrolled = target.deviceId() == null ? Boolean.FALSE : catalog == null ? null : catalog.contains(target.deviceId());
        String state;
        String basis;
        if (Boolean.FALSE.equals(enrolled)) { state = NO_EVIDENCE; basis = BASIS_NOT_ENROLLED; }
        else if (states == null) { state = NO_EVIDENCE; basis = BASIS_READ_FAILED; }
        else {
            String found = states.get(new Key(target.deviceId(), target.context()));
            state = found == null ? NO_EVIDENCE : found;
            basis = found == null ? BASIS_NO_ROW : BASIS_P1;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("deviceId", target.deviceId());
        out.put("label", target.label());
        out.put("context", target.context());
        out.put("enrolled", enrolled == null ? "UNKNOWN" : enrolled);
        out.put("state", state);
        out.put("atChange", AT_CHANGE);
        out.put("basis", basis);
        out.put("disclosure", DISCLOSURE);
        return Collections.unmodifiableMap(out);
    }

    /** The row's own {@code targets[]} with the enrolment truth: {@code true}, {@code false} (not enrolled) or {@code "UNKNOWN"} (catalog unreadable). */
    private static List<Map<String, Object>> enrolment(Object targets, Set<String> catalog) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!(targets instanceof List<?> list)) return out;
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> target)) continue;
            Map<String, Object> copy = new LinkedHashMap<>();
            target.forEach((k, v) -> copy.put(String.valueOf(k), v));
            Object id = target.get("deviceId");
            copy.put("enrolled", id == null ? Boolean.FALSE : catalog == null ? "UNKNOWN" : (Object) catalog.contains(String.valueOf(id)));
            out.add(copy);
        }
        return out;
    }

    /** The ids of the device catalog (one read), or {@code null} when it could not be read: enrolment is then UNKNOWN, never false. */
    private Set<String> catalog() {
        try {
            DeviceRepository repository = devices.get();
            if (repository == null) return null;
            Set<String> ids = new HashSet<>();
            repository.listNameIdentities().forEach(d -> ids.add(d.deviceId()));
            return ids;
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    /**
     * The P1 state per policy and (device, context) now: one read of the P1 monitoring for the run's policies. A row of the same
     * target seen twice keeps the weakest word. {@code null} when the read failed (every target is then UNKNOWN).
     */
    private Map<String, Map<Key, String>> states(Set<String> policyIds) {
        try {
            PolicyInstallMonitoringService service = monitoring.get();
            if (service == null) return null;
            Map<String, Map<Key, String>> out = new HashMap<>();
            for (Map<String, Object> p1 : service.rowsForPackages(policyIds)) {
                Object packageId = p1.get("package_id"), device = p1.get("device_id"), state = p1.get("state");
                if (!(packageId instanceof String policy) || !(device instanceof String deviceId) || deviceId.isBlank() || !(state instanceof String word)) continue;
                Key key = new Key(deviceId, contextOf(p1.get("context")));
                out.computeIfAbsent(policy, id -> new HashMap<>()).merge(key, word, (a, b) -> weakest(List.of(a, b)));
            }
            return out;
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    private static List<Target> targetsOf(Map<String, Object> metadata) {
        List<Target> out = new ArrayList<>();
        if (metadata == null || !(metadata.get("targets") instanceof List<?> list)) return out;
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> t)) continue;
            Object id = t.get("deviceId");
            Object name = t.get("name");
            out.add(new Target(id == null || String.valueOf(id).isBlank() ? null : String.valueOf(id), name == null ? null : String.valueOf(name),
                contextOf(t.get("context"))));
        }
        return out;
    }

    private static String contextOf(Object context) { return context == null ? "" : String.valueOf(context); }
}
