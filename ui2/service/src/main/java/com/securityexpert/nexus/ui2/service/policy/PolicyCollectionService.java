package com.securityexpert.nexus.ui2.service.policy;

import java.util.*;
import java.time.OffsetDateTime;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import org.springframework.stereotype.Service;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.gates.JooqGateRegistryDao;
import com.securityexpert.nexus.ui2.jobs.capability.PersistenceGateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.jobs.policy.PanPolicyGates;

@Service
public class PolicyCollectionService {
    private final PolicyCollectionRepository repository;
    private final PersistenceGateRegistryPort gates;
    private final TransactionBoundary tx;
    private final JooqDeviceRepository devices;
    private static final java.util.regex.Pattern OBJECT_TYPE_COUNTS = java.util.regex.Pattern.compile("typesRead=(\\d{1,3}) typesUnread=(\\d{1,3})");
    public PolicyCollectionService(TransactionBoundary tx) {
        this.tx = tx;
        devices = new JooqDeviceRepository(tx);
        repository = new PolicyCollectionRepository(tx);
        gates = new PersistenceGateRegistryPort(new JooqGateRegistryDao(tx));
    }
    public List<Map<String, Object>> sources() {
        return repository.sources().stream().map(s -> {
            Map<String, Object> view = new LinkedHashMap<>(Map.of("sourceId", s.sourceId(),
                "sourceName", PolicySources.displayName(devices.findSummary(s.sourceId()).flatMap(device -> device.observedHostname())),
                "vendor", "palo_alto".equals(s.vendor()) ? "PAN" : "CP"));
            repository.latestStatus(s.sourceId()).ifPresent(status -> view.put("collection", presentation(status)));
            return view;
        }).toList();
    }
    public Optional<Map<String, Object>> status(String jobId) { return repository.status(jobId).map(this::presentation); }
    private Map<String, Object> presentation(Map<String, Object> status) {
        Map<String, Object> view = new LinkedHashMap<>(status);
        var domains = repository.domainProgress(String.valueOf(status.get("jobId")));
        view.put("domains", domains);
        view.put("domainsReused", domains.stream().filter(d -> "REUSED".equals(d.get("status"))).count());
        view.put("domainsCollected", domains.stream().filter(d -> "COLLECTED".equals(d.get("status"))).count());
        view.put("rulesReused", domains.stream().filter(d -> "REUSED".equals(d.get("status")))
            .mapToInt(d -> ((Number) d.get("rules")).intValue()).sum());
        String state = String.valueOf(status.get("state"));
        String reason = String.valueOf(status.get("reason"));
        boolean objectLists = PolicyCollectionRepository.Mode.OBJECTS.name().equals(status.get("mode"));
        if (objectLists) {
            var types = OBJECT_TYPE_COUNTS.matcher(reason);
            if (types.find()) {
                view.put("typesRead", Integer.parseInt(types.group(1)));
                view.put("typesUnread", Integer.parseInt(types.group(2)));
            }
        }
        List<?> unitCodes = status.get("unitFailureCodes") instanceof List<?> list ? list : List.of();
        // Fixed-list UNKNOWN parts (e.g. NAT the vendor cannot address uniquely) are explicit, not missing evidence.
        long unknownUnits = unitCodes.stream().filter(com.securityexpert.nexus.ui2.policy.PolicySnapshot.UNKNOWN_PART_REASONS::contains).count();
        boolean incompleteUnits = unitCodes.stream().anyMatch(c -> !com.securityexpert.nexus.ui2.policy.PolicySnapshot.UNKNOWN_PART_REASONS.contains(c));
        boolean gaps = incompleteUnits || (unitCodes.isEmpty() && reason.startsWith("PARTIAL_SNAPSHOT"));
        if (unknownUnits > 0) view.put("unknownParts", List.of(Map.of("part", "NAT",
            "reasonCode", com.securityexpert.nexus.ui2.policy.PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "units", unknownUnits)));
        view.put("outcome", state.equals("COMPLETED") && gaps ? "PARTIAL"
            : state.equals("COMPLETED") ? "COMPLETED"
            : Set.of("FAILED", "REJECTED", "OUTCOME_UNKNOWN").contains(state) ? "FAILED" : "UNKNOWN");
        // Completed jobs carry warnings through unit failure codes, never a contradictory terminal reason.
        if (state.equals("COMPLETED")) {
            view.put("reason", "");
            if (gaps && ((Number) view.getOrDefault("gapUnits", 0)).intValue() == 0) {
                view.remove("gapUnits"); // Legacy jobs recorded only the first warning, not the total number of units.
                view.put("unitFailureCodes", List.of(PolicyPrivacy.failureCode(reason)));
            }
        }
        tx.inTransaction(db -> db.fetch("select finished_at, transcript_artefact_ref is not null as has_transcript from jobs where job_id = {0}", status.get("jobId"))
            .stream().findFirst()).ifPresent(row -> {
                var at = row.get("finished_at", OffsetDateTime.class);
                if (at != null && !objectLists && !reason.contains("THROTTLED")
                        && !(status.get("unitFailureCodes") instanceof List<?> codes && codes.contains("THROTTLED")))
                    view.put("collectedAt", at.toInstant().toString());
                view.put("hasTranscript", Boolean.TRUE.equals(row.get("has_transcript", Boolean.class)));
            });
        return view;
    }
    public Optional<String> collect(String source, String domain, String actor) {
        return collect(source, domain, actor, PolicyCollectionRepository.Mode.CHANGED_ONLY);
    }
    public Optional<String> collect(String source, String domain, String actor, PolicyCollectionRepository.Mode mode) {
        if (source == null || source.isBlank() || domain == null || domain.length() > 100) return Optional.empty();
        var eligible = repository.sources().stream().filter(s -> s.sourceId().equals(source)).findFirst();
        if (eligible.isEmpty()) return Optional.empty();
        if ("palo_alto".equals(eligible.get().vendor())) PanPolicyGates.requireAll(gates);
        else CpPolicyGates.requireAll(gates);
        return repository.enqueue(source, domain, false, actor, mode);
    }
    /** An object-list request that cannot be one; {@code code} says why. No job was made. */
    public static final class ObjectListsRefused extends RuntimeException {
        private final String code;
        public ObjectListsRefused(String code) { super(code); this.code = code; }
        public String code() { return code; }
    }
    /**
     * The short read of one Check Point domain's object lists (PO 2026-12-28), started by a person. Same gates, admission
     * and "source busy" answer (empty) as the domain read.
     */
    public Optional<String> collectObjectLists(String source, String domain, String actor) {
        if (domain == null || domain.isBlank() || domain.length() > 100) throw new ObjectListsRefused("OBJECT_LISTS_DOMAIN_REQUIRED");
        var eligible = repository.sources().stream().filter(s -> s.sourceId().equals(source)).findFirst();
        if (eligible.isEmpty()) return Optional.empty();
        if (!"check_point".equals(eligible.get().vendor())) throw new ObjectListsRefused("OBJECT_LISTS_CHECK_POINT_ONLY");
        if (!repository.storedDomain(source, domain)) throw new ObjectListsRefused("OBJECT_LISTS_DOMAIN_UNKNOWN");
        CpPolicyGates.requireAll(gates);
        return repository.enqueue(source, domain, false, actor, PolicyCollectionRepository.Mode.OBJECTS);
    }
    /** The named policy is not a stored Check Point policy of that source and domain; no job was made. */
    public static final class UnknownPolicy extends RuntimeException {
        public UnknownPolicy() { super("POLICY_NOT_IN_SOURCE_DOMAIN"); }
    }
    /** Reads one stored Check Point policy alone; same commands, gates and audit action as the domain read. */
    public Optional<String> collectPolicy(String source, String domain, String policyId, String actor, PolicyCollectionRepository.Mode mode) {
        if (source == null || source.isBlank() || domain == null || domain.isEmpty() || domain.length() > 100
                || policyId == null || policyId.isEmpty() || policyId.length() > 100) throw new UnknownPolicy();
        var eligible = repository.sources().stream().filter(s -> s.sourceId().equals(source)).findFirst();
        if (eligible.isEmpty()) return Optional.empty();
        if (!"check_point".equals(eligible.get().vendor()) || !repository.storedPolicy(source, domain, policyId)) throw new UnknownPolicy();
        CpPolicyGates.requireAll(gates);
        return repository.enqueuePolicy(source, domain, policyId, actor, mode);
    }
}
