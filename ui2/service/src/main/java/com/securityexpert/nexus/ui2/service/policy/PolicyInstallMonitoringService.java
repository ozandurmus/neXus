package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.JooqDevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.*;
import java.util.function.Supplier;

/**
 * Operations &gt; Policy installation — Phase 1 (P1: Read-Only Monitoring) service
 * ({@code docs/design/OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md}, FROZEN).
 *
 * <p>Consumes only data already stored by existing collections from {@code SIGNED_OFF} command-gate
 * reads. Issues zero network-device commands and exposes zero write paths.</p>
 */
@Service
public final class PolicyInstallMonitoringService {

    /**
     * The newest backup of a device (outer alias {@code d}) with its saved-state relation. The relation is keyed by the
     * manifest's {@code backup_artefact.artefact_id} (V253); public so the integration test runs the very same join.
     */
    public static final String ASA_LATEST_BACKUP_RELATION_SQL = """
            select a.created_at, rel.relation
            from backup_artefact a
            left join asa_config_relation rel on rel.artefact_id = a.artefact_id
            where a.device_id = d.device_id::text
              and a.artefact_class = 'backup'
            order by a.created_at desc, a.artefact_id desc
            limit 1""";


    public static final String CONTRACT_REF =
            "docs/design/OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md";

    public static final String STATE_INSTALLED = "INSTALLED";
    public static final String STATE_OUT_OF_DATE = "OUT_OF_DATE";
    public static final String STATE_NOT_INSTALLED = "NOT_INSTALLED";
    public static final String STATE_SAVED = "SAVED";
    public static final String STATE_UNSAVED = "UNSAVED";
    public static final String STATE_NOT_APPLICABLE = "NOT_APPLICABLE";
    public static final String STATE_UNKNOWN = "UNKNOWN";

    public static final List<String> CLOSED_STATES = List.of(
            STATE_INSTALLED,
            STATE_OUT_OF_DATE,
            STATE_NOT_INSTALLED,
            STATE_SAVED,
            STATE_UNSAVED,
            STATE_NOT_APPLICABLE,
            STATE_UNKNOWN
    );

    public static final String PARITY_EQUAL = "EQUAL";
    public static final String PARITY_DIFFER = "DIFFER";
    public static final String PARITY_UNKNOWN = "UNKNOWN";

    public static final String VENDOR_CHECK_POINT = "check_point";
    public static final String VENDOR_PALO_ALTO = "palo_alto";
    public static final String VENDOR_CISCO_ASA = "cisco_asa";
    public static final String VENDOR_FORTINET = "fortinet";

    public static final Set<String> SUPPORTED_VENDORS = Set.of(
            VENDOR_CHECK_POINT,
            VENDOR_PALO_ALTO,
            VENDOR_CISCO_ASA,
            VENDOR_FORTINET
    );

    public static final String REASON_MANAGEMENT_ONLY = "MANAGEMENT_ONLY";
    /** GI-1 is approved and read (PO 2026-12-30); a target that no one reported virtual system name ties stays UNKNOWN. */
    public static final String REASON_VIRTUAL_SYSTEM_NOT_TIED =
            "Virtual system name is not reported by exactly one gateway or cluster";
    public static final String REASON_VIRTUAL_SYSTEM_NOT_READ = "Policy of this virtual system not read yet";
    public static final String REASON_VIRTUAL_SYSTEM_MEMBERS_DIFFER =
            "Members of the virtual system report different installed policies";
    public static final String REASON_VIRTUAL_SYSTEM_READ_FAILED = "Policy read of this virtual system gave no value: ";
    /** Starts every reason for a cut policy name that no one package could be tied to. */
    public static final String REASON_VIRTUAL_SYSTEM_NAME_CUT = "The policy name of this virtual system is cut off";
    public static final String REASON_NAME_CUT_SEVERAL = REASON_VIRTUAL_SYSTEM_NAME_CUT + " and fits several packages";
    public static final String REASON_NAME_CUT_NONE =
            REASON_VIRTUAL_SYSTEM_NAME_CUT + " and fits no package of this virtual system";
    public static final String REASON_NAME_CUT_NOT_SETTLED = REASON_VIRTUAL_SYSTEM_NAME_CUT
            + " and the installed policy that the management reports does not settle which package it is";
    /** Added to the reason of a row whose package name was completed from a cut one. */
    public static final String NOTE_NAME_CUT_MATCHED =
            " (the policy name was cut off in the virtual system table and matched to a package by its start)";
    public static final String REASON_NEEDS_UNAPPROVED_READ_GI2 =
            "needs a read not approved yet (GI-2: Panorama commit-all job history read)";
    public static final String REASON_NEEDS_UNAPPROVED_READ_GI3 =
            "needs a read not approved yet (GI-3: FortiManager package status not measured yet)";

    public static final int PAGE_SIZE = 200;

    public record Request(String vendor, String state, String q, int page) {
        public Request {
            vendor = vendor == null ? "" : vendor.trim().toLowerCase(Locale.ROOT);
            state = state == null ? "" : state.trim().toUpperCase(Locale.ROOT);
            q = q == null ? "" : q.trim();
        }
    }

    public record DerivedStatus(String state, String haParity, String reason) {
        public DerivedStatus {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(reason, "reason");
            if (!CLOSED_STATES.contains(state)) {
                throw new IllegalArgumentException("State outside closed vocabulary: " + state);
            }
        }
    }

    public record AsaInput(
            String deviceId,
            String hostname,
            String relation,
            Instant backupCreatedAt,
            Instant latestChangedConfigAt
    ) {}

    public record FortiGateInput(
            String deviceId,
            String hostname,
            String role,
            String checkStatus,
            String derivedChecksums,
            String derivedReason,
            Instant observedAt
    ) {}

    /** {@code collectedAt}: when the oldest of the gateway lists was read; null: not known. */
    public record DomainGatewayInventory(
            List<CpObjectInventory.Item> gateways,
            Map<String, String> linksByObjectUid,
            Instant collectedAt
    ) {
        public DomainGatewayInventory(List<CpObjectInventory.Item> gateways, Map<String, String> linksByObjectUid) {
            this(gateways, linksByObjectUid, null);
        }
    }

    /**
     * What a Check Point virtual system is read from (GI-1): the exact name its gateways report for a VSID
     * ({@link VirtualSystemLookup}, PO 2026-12-26), the devices that have an inventory run of their own, and the stored
     * per-virtual-system policy reads by member device.
     */
    public record VirtualSystems(
            VirtualSystemLookup lookup,
            Set<String> devicesWithInventory,
            Map<String, List<VirtualSystemPolicyInstall>> reads
    ) {}

    public record StoredEvidence(
            List<PolicySnapshot.Metadata> snapshots,
            Map<String, DomainGatewayInventory> cpDomainGateways,
            Map<String, Instant> packageLastChangeAt,
            Map<String, DevicePolicyInstall> deviceInstalls,
            List<AsaInput> asaGateways,
            List<FortiGateInput> fortinetDevices,
            VirtualSystems virtualSystems,
            /* Every stored package, also outside a narrowed read; null: {@code snapshots} is all of them. */
            List<PolicySnapshot.Metadata> allPackages
    ) {
        public StoredEvidence(
                List<PolicySnapshot.Metadata> snapshots,
                Map<String, DomainGatewayInventory> cpDomainGateways,
                Map<String, Instant> packageLastChangeAt,
                Map<String, DevicePolicyInstall> deviceInstalls,
                List<AsaInput> asaGateways,
                List<FortiGateInput> fortinetDevices,
                VirtualSystems virtualSystems
        ) {
            this(snapshots, cpDomainGateways, packageLastChangeAt, deviceInstalls, asaGateways, fortinetDevices,
                    virtualSystems, null);
        }

        public StoredEvidence(
                List<PolicySnapshot.Metadata> snapshots,
                Map<String, DomainGatewayInventory> cpDomainGateways,
                Map<String, Instant> packageLastChangeAt,
                Map<String, DevicePolicyInstall> deviceInstalls,
                List<AsaInput> asaGateways,
                List<FortiGateInput> fortinetDevices
        ) {
            this(snapshots, cpDomainGateways, packageLastChangeAt, deviceInstalls, asaGateways, fortinetDevices, null);
        }
    }

    /**
     * One virtual system's read over its members: {@code install} when every reporting member read the same policy,
     * otherwise the reason why not; {@code neverRead} when no member has any stored read of it. {@code cutName} is set
     * when every member saw only that start of the name: {@code install} then has no policy name yet.
     */
    record VirtualSystemRead(DevicePolicyInstall install, String unknownReason, boolean neverRead, String cutName,
            Instant newestInstall) {
        VirtualSystemRead(DevicePolicyInstall install, String unknownReason, boolean neverRead) {
            this(install, unknownReason, neverRead, null, null);
        }
    }

    private final TransactionBoundary transactions;
    private final PolicySnapshotRepository snapshotRepository;
    private final ObjectMapper mapper;
    private final TopologyNamePseudonymizer names;
    private final Supplier<StoredEvidence> evidenceSupplier;
    /** The evidence of the given packages only (a database read scoped to them); the test constructor ignores the scope. */
    private final java.util.function.Function<Set<String>, StoredEvidence> scopedEvidence;
    private volatile DevicePolicyInstallRepository installRepository;
    private volatile DeviceRepository devices;
    private volatile DeviceInventoryRepository inventory;
    private volatile PolicyFirewallNames firewalls;

    @Autowired
    public PolicyInstallMonitoringService(
            TransactionBoundary transactions,
            ObjectMapper mapper,
            TopologyNamePseudonymizer names
    ) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.snapshotRepository = new PolicySnapshotRepository(transactions);
        this.mapper = Objects.requireNonNull(mapper, "mapper");
        this.installRepository = new JooqDevicePolicyInstallRepository(transactions);
        this.names = Objects.requireNonNull(names, "names");
        this.evidenceSupplier = this::loadFromDatabase;
        this.scopedEvidence = this::load;
    }

    /** Package-private / test constructor with an explicit evidence supplier. */
    public PolicyInstallMonitoringService(Supplier<StoredEvidence> evidenceSupplier, TopologyNamePseudonymizer names) {
        this.transactions = null;
        this.snapshotRepository = null;
        this.mapper = new ObjectMapper();
        this.installRepository = DevicePolicyInstallRepository.NONE;
        this.names = Objects.requireNonNull(names, "names");
        this.evidenceSupplier = Objects.requireNonNull(evidenceSupplier, "evidenceSupplier");
        this.scopedEvidence = packages -> evidenceSupplier.get();
    }

    @Autowired(required = false)
    public void setDeviceRepository(DeviceRepository devices) {
        this.devices = devices;
        this.firewalls = devices == null ? null : new PolicyFirewallNames(devices);
    }

    @Autowired(required = false)
    public void setDeviceInventoryRepository(DeviceInventoryRepository inventory) {
        this.inventory = inventory;
    }

    @Autowired(required = false)
    public void setPolicyInstallRepository(DevicePolicyInstallRepository installRepository) {
        if (installRepository != null) {
            this.installRepository = installRepository;
        }
    }

    public void validate(Request request) {
        if (request.page() < 0) {
            throw new IllegalArgumentException("page must be non-negative");
        }
        if (!request.vendor().isEmpty() && !SUPPORTED_VENDORS.contains(request.vendor())) {
            throw new IllegalArgumentException("Unsupported vendor filter: " + request.vendor());
        }
        if (!request.state().isEmpty() && !CLOSED_STATES.contains(request.state())) {
            throw new IllegalArgumentException("Unsupported state filter: " + request.state());
        }
    }

    /**
     * Council Fix (a) &amp; (c): Check Point state derivation is computed strictly PER PACKAGE
     * (comparing the package's own {@code packageLastChangeAt} and {@code packageName} against the
     * gateway's direct {@code cpstat} read), never from the MDS domain's last-published session.
     * Contract 3.1 step 1 names the VS0 contexts ("", "0", "VS0", "physical"); any other context token (a
     * {@code vs_0} spelling included) is a virtual system, whose value never comes from the device's own read: called
     * with such a context this answers {@code UNKNOWN} with {@link #REASON_VIRTUAL_SYSTEM_NOT_TIED}. The virtual
     * system's own read (GI-1, {@link #virtualSystemRead}) is passed in with an empty context.
     */
    public static DerivedStatus deriveCheckPointState(
            String packageName,
            String targetContext,
            Boolean managementClaimedInstalled,
            DevicePolicyInstall directInstall,
            Instant packageLastChangeAt
    ) {
        if (requiresCheckPointPerVsRead(targetContext)) {
            return new DerivedStatus(STATE_UNKNOWN, null, REASON_VIRTUAL_SYSTEM_NOT_TIED);
        }
        if (directInstall == null) {
            if (Boolean.TRUE.equals(managementClaimedInstalled)) {
                return new DerivedStatus(STATE_UNKNOWN, null, REASON_MANAGEMENT_ONLY);
            }
            return new DerivedStatus(STATE_UNKNOWN, null, "Direct gateway cpstat policy read not collected yet");
        }
        String reportedPolicy = directInstall.policyName().map(String::trim).orElse("");
        if (reportedPolicy.isEmpty() || "-".equals(reportedPolicy) || "none".equalsIgnoreCase(reportedPolicy)) {
            return new DerivedStatus(STATE_NOT_INSTALLED, null, "Gateway reports no installed policy");
        }
        if (packageName == null || !reportedPolicy.equals(packageName)) {
            return new DerivedStatus(
                    STATE_NOT_INSTALLED,
                    null,
                    "Gateway reports a different installed policy name than this package"
            );
        }
        if (directInstall.installedAt().isEmpty()) {
            return new DerivedStatus(STATE_UNKNOWN, null, "Gateway cpstat policy read has no parseable install timestamp");
        }
        if (packageLastChangeAt == null) {
            return new DerivedStatus(STATE_UNKNOWN, null, "Package last change timestamp is unknown");
        }
        Instant installedAt = directInstall.installedAt().get();
        if (packageLastChangeAt.isAfter(installedAt)) {
            return new DerivedStatus(STATE_OUT_OF_DATE, null, "Package changed after gateway installation timestamp");
        }
        return new DerivedStatus(STATE_INSTALLED, null, "Direct gateway cpstat corroborates package name and install timestamp");
    }

    public static boolean requiresCheckPointPerVsRead(String targetContext) {
        if (targetContext == null) {
            return false;
        }
        String normalized = targetContext.trim();
        if (normalized.isEmpty()) {
            return false;
        }
        return !("0".equals(normalized)
                || "vs0".equalsIgnoreCase(normalized)
                || "physical".equalsIgnoreCase(normalized));
    }

    /**
     * Palo Alto Panorama state derivation: management {@code IN_SYNC} never produces {@code INSTALLED}
     * without direct firewall runtime commit corroboration ({@code MANAGEMENT_ONLY}).
     */
    public static DerivedStatus derivePaloAltoState(
            String dgName,
            String panoramaSyncStatus,
            boolean targetEnrolled,
            DevicePolicyInstall directInstall,
            Instant dgLastChangeAt
    ) {
        String sync = panoramaSyncStatus == null ? "" : panoramaSyncStatus.trim().toUpperCase(Locale.ROOT);
        if ("OUT_OF_SYNC".equals(sync)) {
            return new DerivedStatus(STATE_OUT_OF_DATE, null, "Panorama device-group shared policy status is OUT_OF_SYNC");
        }
        if ("IN_SYNC".equals(sync)) {
            if (!targetEnrolled || directInstall == null || directInstall.installedAt().isEmpty()) {
                return new DerivedStatus(STATE_UNKNOWN, null, REASON_MANAGEMENT_ONLY);
            }
            if (directInstall.policyName().isPresent()) {
                String reported = directInstall.policyName().get().trim();
                if (!reported.isEmpty() && !reported.equals(dgName)) {
                    return new DerivedStatus(STATE_NOT_INSTALLED, null, "Firewall reports a different policy container");
                }
            }
            Instant installedAt = directInstall.installedAt().get();
            if (dgLastChangeAt != null && dgLastChangeAt.isAfter(installedAt)) {
                return new DerivedStatus(STATE_OUT_OF_DATE, null, "Device group rules changed after firewall's latest commit timestamp");
            }
            return new DerivedStatus(STATE_INSTALLED, null, "Panorama IN_SYNC corroborated by direct firewall commit job timestamp");
        }
        return new DerivedStatus(STATE_UNKNOWN, null, REASON_NEEDS_UNAPPROVED_READ_GI2);
    }

    /**
     * Council Fix (b): Cisco ASA rows display {@code SAVED} or {@code UNSAVED}, never {@code INSTALLED}. The verdict is the
     * worker's normalised running-vs-startup relation of the latest backup (contract section 3.3, amendment 2026-11-18):
     * {@code MATCH}, {@code MISMATCH} or {@code NOT_EVALUABLE}; null when that backup has none.
     */
    public static DerivedStatus deriveCiscoAsaState(String relation, boolean newerChangedConfigurationRunExists) {
        String r = relation == null ? "" : relation.trim().toUpperCase(java.util.Locale.ROOT);
        if (r.isEmpty()) {
            return new DerivedStatus(STATE_UNKNOWN, null,
                    "Running vs startup comparison not measured for the latest backup yet");
        }
        if ("NOT_EVALUABLE".equals(r)) {
            return new DerivedStatus(STATE_UNKNOWN, null,
                    "Running vs startup comparison not possible: the backup lacks one of the two configuration texts");
        }
        if (newerChangedConfigurationRunExists) {
            return new DerivedStatus(STATE_UNKNOWN, null,
                    "Configuration changed after the last backup; saved state not measured since");
        }
        if ("MISMATCH".equals(r)) {
            return new DerivedStatus(STATE_UNSAVED, null,
                    "running-config differs from startup-config (unsaved running configuration changes)");
        }
        if ("MATCH".equals(r)) {
            return new DerivedStatus(STATE_SAVED, null, "running-config matches startup-config");
        }
        return new DerivedStatus(STATE_UNKNOWN, null, "Running vs startup comparison has an unrecognised result");
    }

    /**
     * Council Fix (b): Directly managed FortiGate rows display {@code NOT_APPLICABLE} plus an HA
     * parity indicator ({@code EQUAL}, {@code DIFFER}, or {@code UNKNOWN}) derived from
     * {@code fgt_failover_checksum_cluster}.
     */
    public static DerivedStatus deriveFortiGateDirectState(
            String checkStatus,
            String derivedChecksums,
            String derivedReason
    ) {
        if ("MATCH".equalsIgnoreCase(derivedChecksums)
                || ("PASS".equalsIgnoreCase(checkStatus) && (derivedChecksums == null || derivedChecksums.isBlank()))) {
            return new DerivedStatus(
                    STATE_NOT_APPLICABLE,
                    PARITY_EQUAL,
                    "FortiOS applies changes immediately; HA cluster checksums equal"
            );
        }
        if ("MISMATCH".equalsIgnoreCase(derivedChecksums) || "CHECKSUM_DIFFERS".equalsIgnoreCase(derivedReason)) {
            return new DerivedStatus(
                    STATE_NOT_APPLICABLE,
                    PARITY_DIFFER,
                    "FortiOS applies changes immediately; HA cluster checksums differ"
            );
        }
        return new DerivedStatus(
                STATE_NOT_APPLICABLE,
                PARITY_UNKNOWN,
                "FortiOS applies changes immediately; HA cluster checksum parity unknown"
        );
    }

    /**
     * Council Fix (b) &amp; (c): FortiManager-managed policy status remains {@code UNKNOWN} until
     * measured and approved ({@code GI-3}).
     */
    public static DerivedStatus deriveFortiManagerState() {
        return new DerivedStatus(STATE_UNKNOWN, null, REASON_NEEDS_UNAPPROVED_READ_GI3);
    }

    public Map<String, Object> status(Request request, boolean masked) {
        validate(request);
        StoredEvidence evidence = evidenceSupplier.get();
        List<Map<String, Object>> allRows = buildRows(evidence, masked);

        String needle = request.q().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> vendorAndQueryFiltered = allRows.stream()
                .filter(row -> request.vendor().isEmpty() || request.vendor().equals(row.get("vendor")))
                .filter(row -> needle.isEmpty() || matchesSearch(row, needle))
                .toList();

        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String state : CLOSED_STATES) {
            counts.put(state, 0);
        }
        for (Map<String, Object> row : vendorAndQueryFiltered) {
            String rowState = String.valueOf(row.get("state"));
            counts.computeIfPresent(rowState, (k, v) -> v + 1);
        }

        List<Map<String, Object>> filtered = vendorAndQueryFiltered.stream()
                .filter(row -> request.state().isEmpty() || request.state().equals(row.get("state")))
                .toList();

        List<Map<String, Object>> paged = filtered.stream()
                .skip((long) request.page() * PAGE_SIZE)
                .limit(PAGE_SIZE)
                .toList();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("counts", Collections.unmodifiableMap(counts));
        response.put("total", filtered.size());
        response.put("page", request.page());
        response.put("page_size", PAGE_SIZE);
        response.put("masked", masked);
        response.put("contract_ref", CONTRACT_REF);
        response.put("rows", paged);
        return Collections.unmodifiableMap(response);
    }

    /**
     * Read-only, additive: the derived rows (the very rows {@link #status} builds, raw and unmasked, so {@code device_id} and
     * {@code context} are the stored ones) of the given policy packages only, for a caller that needs the state of a few
     * packages now (the Policy Change Investigation). One evidence read per call, scoped to those packages: no per-row or
     * per-device read, and no Cisco ASA or FortiGate read. A package that is not stored simply has no row.
     */
    public List<Map<String, Object>> rowsForPackages(Set<String> packageIds) {
        StoredEvidence all = scopedEvidence.apply(Set.copyOf(packageIds));
        List<PolicySnapshot.Metadata> everyPackage = allPackages(all);
        List<PolicySnapshot.Metadata> snapshots = (all.snapshots() == null ? List.<PolicySnapshot.Metadata>of() : all.snapshots()).stream()
                .filter(m -> packageIds.contains(m.id())).toList();
        StoredEvidence narrowed = new StoredEvidence(snapshots, all.cpDomainGateways(), all.packageLastChangeAt(), all.deviceInstalls(),
                List.of(), List.of(), all.virtualSystems(), everyPackage);
        return buildRows(narrowed, false);
    }

    private static List<PolicySnapshot.Metadata> allPackages(StoredEvidence evidence) {
        if (evidence.allPackages() != null) {
            return evidence.allPackages();
        }
        return evidence.snapshots() == null ? List.of() : evidence.snapshots();
    }

    private static boolean matchesSearch(Map<String, Object> row, String needle) {
        for (String key : List.of("hostname", "container_name", "package_name", "policy_name", "reason", "vendor", "state")) {
            Object val = row.get(key);
            if (val != null && String.valueOf(val).toLowerCase(Locale.ROOT).contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private List<Map<String, Object>> buildRows(StoredEvidence evidence, boolean masked) {
        List<BuiltRow> rows = new ArrayList<>();
        Map<String, Instant> lastChanges = evidence.packageLastChangeAt() == null ? Map.of() : evidence.packageLastChangeAt();
        Map<String, DevicePolicyInstall> installs = evidence.deviceInstalls() == null ? Map.of() : evidence.deviceInstalls();
        Map<String, DomainGatewayInventory> cpDomains = evidence.cpDomainGateways() == null ? Map.of() : evidence.cpDomainGateways();

        for (PolicySnapshot.Metadata snapshot : evidence.snapshots() == null ? List.<PolicySnapshot.Metadata>of() : evidence.snapshots()) {
            String snapshotVendor = snapshot.vendor() == null ? "" : snapshot.vendor();
            Instant pkgLastChange = lastChanges.get(snapshot.id());
            if ("CP".equalsIgnoreCase(snapshotVendor)) {
                buildCheckPointRowsForPackage(snapshot, allPackages(evidence), cpDomains, installs, evidence.virtualSystems(),
                        pkgLastChange, masked, rows);
            } else if ("PAN".equalsIgnoreCase(snapshotVendor)) {
                buildPaloAltoRowsForDeviceGroup(snapshot, installs, pkgLastChange, masked, rows);
            }
        }

        for (AsaInput asa : evidence.asaGateways() == null ? List.<AsaInput>of() : evidence.asaGateways()) {
            boolean newerChanged = asa.latestChangedConfigAt() != null
                    && (asa.backupCreatedAt() == null || asa.latestChangedConfigAt().isAfter(asa.backupCreatedAt()));
            DerivedStatus derived = deriveCiscoAsaState(asa.relation(), newerChanged);
            Instant lastChange = asa.latestChangedConfigAt() != null ? asa.latestChangedConfigAt() : asa.backupCreatedAt();
            rows.add(toRowMap(
                    "asa:",
                    asa.deviceId(),
                    false,
                    asa.deviceId(),
                    asa.hostname(),
                    "",
                    VENDOR_CISCO_ASA,
                    asa.deviceId(),
                    "running-config vs startup-config",
                    "asa-config:" + asa.deviceId(),
                    "running-config / startup-config",
                    derived,
                    null,
                    asa.backupCreatedAt(),
                    lastChange,
                    masked
            ));
        }

        for (FortiGateInput fgt : evidence.fortinetDevices() == null ? List.<FortiGateInput>of() : evidence.fortinetDevices()) {
            boolean isManager = "management_server".equalsIgnoreCase(fgt.role());
            DerivedStatus derived = isManager
                    ? deriveFortiManagerState()
                    : deriveFortiGateDirectState(fgt.checkStatus(), fgt.derivedChecksums(), fgt.derivedReason());
            String containerLabel = isManager ? "FortiManager ADOM" : "Direct FortiOS (cfg-save automatic)";
            String pkgLabel = isManager ? "FortiManager policy package" : "Local firewall policy";
            rows.add(toRowMap(
                    "fgt:",
                    fgt.deviceId(),
                    false,
                    fgt.deviceId(),
                    fgt.hostname(),
                    "",
                    VENDOR_FORTINET,
                    fgt.deviceId(),
                    containerLabel,
                    "fgt-policy:" + fgt.deviceId(),
                    pkgLabel,
                    derived,
                    null,
                    fgt.observedAt(),
                    null,
                    masked
            ));
        }

        List<Map<String, Object>> finished = finishRowIds(rows, masked);
        finished.sort(Comparator
                .comparing((Map<String, Object> r) -> String.valueOf(r.getOrDefault("vendor", "")))
                .thenComparing(r -> String.valueOf(r.getOrDefault("container_name", "")))
                .thenComparing(r -> String.valueOf(r.getOrDefault("package_name", "")))
                .thenComparing(r -> String.valueOf(r.getOrDefault("hostname", "")))
                .thenComparing(r -> String.valueOf(r.getOrDefault("row_id", ""))));
        return finished;
    }

    /**
     * One row as built, with what a masked answer needs to keep {@code row_id} unique: the id as the unmasked answer
     * shows it, and the masked id in two parts (head ends after the target segment, tail is the context part).
     */
    private record BuiltRow(Map<String, Object> row, String rawRowId, String maskedHead, String maskedTail) {}

    /**
     * The unmasked answer keeps every row id as built. In a masked answer two different raw ids can still show the
     * same id (the pseudonym registry matches names without case, so two target names that differ only in case share
     * one hostname pseudonym): the raw ids of such a group, in their natural order, get {@code ~2}, {@code ~3} ... after
     * the target segment, the first keeping the plain id. The order depends on the colliding raw ids alone, never on
     * the input order, and the suffix says nothing about a name.
     */
    private static List<Map<String, Object>> finishRowIds(List<BuiltRow> built, boolean masked) {
        List<Map<String, Object>> out = new ArrayList<>(built.size());
        if (!masked) {
            built.forEach(b -> out.add(b.row()));
            return out;
        }
        Map<String, TreeSet<String>> rawIdsByMaskedId = new HashMap<>();
        for (BuiltRow b : built) {
            rawIdsByMaskedId.computeIfAbsent(String.valueOf(b.row().get("row_id")), k -> new TreeSet<>()).add(b.rawRowId());
        }
        for (BuiltRow b : built) {
            TreeSet<String> group = rawIdsByMaskedId.get(String.valueOf(b.row().get("row_id")));
            if (group.size() == 1) {
                out.add(b.row());
                continue;
            }
            int ordinal = group.headSet(b.rawRowId()).size() + 1;
            if (ordinal == 1) {
                out.add(b.row());
                continue;
            }
            Map<String, Object> changed = new LinkedHashMap<>(b.row());
            changed.put("row_id", b.maskedHead() + "~" + ordinal + b.maskedTail());
            out.add(Collections.unmodifiableMap(changed));
        }
        return out;
    }

    private void buildCheckPointRowsForPackage(
            PolicySnapshot.Metadata snapshot,
            List<PolicySnapshot.Metadata> everyPackage,
            Map<String, DomainGatewayInventory> cpDomains,
            Map<String, DevicePolicyInstall> installs,
            VirtualSystems virtualSystems,
            Instant pkgLastChange,
            boolean masked,
            List<BuiltRow> out
    ) {
        String domainKey = snapshot.sourceId() + ":" + snapshot.containerId();
        DomainGatewayInventory domainInv = cpDomains.get(domainKey);
        DomainPackages domain = new DomainPackages(everyPackage.stream()
                .filter(m -> "CP".equalsIgnoreCase(m.vendor()) && Objects.equals(m.sourceId(), snapshot.sourceId())
                        && Objects.equals(m.containerId(), snapshot.containerId()))
                .toList(), domainInv);
        Map<String, PolicySnapshot.Target> targetsByDeviceId = new LinkedHashMap<>();
        Map<String, PolicySnapshot.Target> targetsByName = new LinkedHashMap<>();
        for (PolicySnapshot.Target target : snapshot.targets() == null ? List.<PolicySnapshot.Target>of() : snapshot.targets()) {
            if (target.deviceId() != null && !target.deviceId().isBlank()) {
                targetsByDeviceId.putIfAbsent(target.deviceId(), target);
            }
            if (target.name() != null && !target.name().isBlank()) {
                targetsByName.putIfAbsent(target.name(), target);
            }
        }

        Set<String> emittedKeys = new HashSet<>();
        if (domainInv != null && domainInv.gateways() != null) {
            Map<String, String> links = domainInv.linksByObjectUid() == null ? Map.of() : domainInv.linksByObjectUid();
            for (CpObjectInventory.Item gw : domainInv.gateways()) {
                for (CpObjectInventory.Installation inst : gw.policyInstallations()) {
                    if (!Objects.equals(inst.policyName(), snapshot.name())) {
                        continue;
                    }
                    String deviceId = links.get(gw.uid());
                    PolicySnapshot.Target matchedTarget = (deviceId != null ? targetsByDeviceId.get(deviceId) : null);
                    if (matchedTarget == null) {
                        matchedTarget = targetsByName.get(gw.name());
                    }
                    if (deviceId == null && matchedTarget != null && matchedTarget.deviceId() != null && !matchedTarget.deviceId().isBlank()) {
                        deviceId = matchedTarget.deviceId();
                    }
                    String context = matchedTarget != null && matchedTarget.context() != null ? matchedTarget.context() : "";
                    CheckPointRead read = checkPointRead(snapshot.name(), context, inst.installed(), deviceId, gw.name(),
                            installs, virtualSystems, pkgLastChange, domain);
                    DevicePolicyInstall direct = read.install();
                    DerivedStatus derived = read.derived();
                    String targetKey = deviceId != null && !deviceId.isBlank() ? deviceId : gw.uid();
                    emittedKeys.add(targetKey + ":" + context);
                    if (matchedTarget != null && matchedTarget.name() != null) {
                        emittedKeys.add(matchedTarget.name() + ":" + context);
                    }
                    // gw.uid() is the vendor's opaque object id, not a management name: it stays in the id as is.
                    out.add(toRowMap(
                            "cp:" + snapshot.id() + ":",
                            targetKey,
                            false,
                            deviceId,
                            gw.name(),
                            context,
                            VENDOR_CHECK_POINT,
                            snapshot.containerId(),
                            snapshot.containerName(),
                            snapshot.id(),
                            snapshot.name(),
                            derived,
                            direct == null ? null : direct.policyName().orElse(null),
                            direct == null ? null : direct.installedAt().orElse(null),
                            pkgLastChange,
                            masked
                    ));
                }
            }
        }

        for (PolicySnapshot.Target target : snapshot.targets() == null ? List.<PolicySnapshot.Target>of() : snapshot.targets()) {
            String context = target.context() == null ? "" : target.context();
            String deviceId = target.deviceId() != null && !target.deviceId().isBlank() ? target.deviceId() : null;
            String dedupById = (deviceId == null ? "" : deviceId) + ":" + context;
            String dedupByName = (target.name() == null ? "" : target.name()) + ":" + context;
            if ((deviceId != null && emittedKeys.contains(dedupById)) || emittedKeys.contains(dedupByName)) {
                continue;
            }
            Boolean mgmtClaimed = isManagementClaimedInstalled(target.syncStatus());
            CheckPointRead read = checkPointRead(snapshot.name(), context, mgmtClaimed, deviceId, target.name(),
                    installs, virtualSystems, pkgLastChange, domain);
            DevicePolicyInstall direct = read.install();
            DerivedStatus derived = read.derived();
            String targetKey = deviceId != null ? deviceId : (target.name() == null ? "unknown" : target.name());
            out.add(toRowMap(
                    "cp:" + snapshot.id() + ":",
                    targetKey,
                    deviceId == null && target.name() != null && !target.name().isBlank(),
                    deviceId,
                    target.name() == null || target.name().isBlank() ? targetKey : target.name(),
                    context,
                    VENDOR_CHECK_POINT,
                    snapshot.containerId(),
                    snapshot.containerName(),
                    snapshot.id(),
                    snapshot.name(),
                    derived,
                    direct == null ? null : direct.policyName().orElse(null),
                    direct == null ? null : direct.installedAt().orElse(null),
                    pkgLastChange,
                    masked
            ));
        }
    }

    /** The read a Check Point row shows and the state derived from it. */
    private record CheckPointRead(DevicePolicyInstall install, DerivedStatus derived) {}

    /**
     * A target that is a virtual system takes the virtual system's own read, any other the device's. A virtual system is a
     * target in a non-VS0 context, or one without an inventory run of its own whose exact name the gateways report
     * (the rule of {@code VirtualSystemTie}, PO 2026-12-26).
     */
    private static CheckPointRead checkPointRead(String packageName, String context, Boolean claimed, String deviceId,
            String targetName, Map<String, DevicePolicyInstall> installs, VirtualSystems virtualSystems, Instant lastChange,
            DomainPackages domain) {
        boolean virtualSystem = requiresCheckPointPerVsRead(context)
                || virtualSystems != null && targetName != null
                        && (deviceId == null || !virtualSystems.devicesWithInventory().contains(deviceId))
                        && virtualSystems.lookup().locate(targetName).isPresent();
        if (!virtualSystem) {
            DevicePolicyInstall direct = deviceId == null ? null : installs.get(deviceId);
            return new CheckPointRead(direct, deriveCheckPointState(packageName, context, claimed, direct, lastChange));
        }
        VirtualSystemRead read = virtualSystemRead(targetName, virtualSystems);
        if (read.cutName() != null) {
            CutNameMatch match = domain.match(targetName, read.cutName(), read.newestInstall());
            if (match.packageName() == null) {
                return new CheckPointRead(null, new DerivedStatus(STATE_UNKNOWN, null, match.unknownReason()));
            }
            DevicePolicyInstall cut = read.install();
            DevicePolicyInstall matched = new DevicePolicyInstall(cut.deviceId(), Optional.of(match.packageName()),
                    cut.installedAtText(), cut.installedAt(), cut.sourceRead(), cut.observedAt());
            DerivedStatus derived = deriveCheckPointState(packageName, "", claimed, matched, lastChange);
            return new CheckPointRead(matched,
                    new DerivedStatus(derived.state(), derived.haParity(), derived.reason() + NOTE_NAME_CUT_MATCHED));
        }
        if (read.unknownReason() == null) {
            return new CheckPointRead(read.install(), deriveCheckPointState(packageName, "", claimed, read.install(), lastChange));
        }
        String reason = read.neverRead() && Boolean.TRUE.equals(claimed) ? REASON_MANAGEMENT_ONLY : read.unknownReason();
        return new CheckPointRead(null, new DerivedStatus(STATE_UNKNOWN, null, reason));
    }

    /**
     * The stored GI-1 reads of the virtual system of this exact name, over every member that reports it. Every one of them
     * must have read the same policy; the install time shown is the oldest one, and there is none when any member's time
     * is missing. Nothing here ever comes from a device's own (VS 0) read.
     */
    static VirtualSystemRead virtualSystemRead(String name, VirtualSystems virtualSystems) {
        Optional<VirtualSystemLookup.Located> located = virtualSystems == null || name == null
                ? Optional.empty() : virtualSystems.lookup().locate(name);
        if (located.isEmpty()) {
            return new VirtualSystemRead(null, REASON_VIRTUAL_SYSTEM_NOT_TIED, false);
        }
        List<String> members = located.get().deviceIds();
        List<VirtualSystemPolicyInstall> reads = new ArrayList<>();
        for (String member : members) {
            virtualSystems.reads().getOrDefault(member, List.of()).stream()
                    .filter(r -> r.context().equals(located.get().vsid()))
                    .findFirst()
                    .ifPresent(reads::add);
        }
        if (reads.isEmpty()) {
            return new VirtualSystemRead(null, REASON_VIRTUAL_SYSTEM_NOT_READ, true);
        }
        if (reads.size() < members.size()) {
            return new VirtualSystemRead(null, REASON_VIRTUAL_SYSTEM_NOT_READ + " on " + (members.size() - reads.size())
                    + " of " + members.size() + " members", false);
        }
        for (VirtualSystemPolicyInstall read : reads) {
            if (read.policyName().isEmpty() && read.cutPolicyName().isEmpty()) {
                return new VirtualSystemRead(null,
                        REASON_VIRTUAL_SYSTEM_READ_FAILED + read.unknownReason().orElse("no policy name"), false);
            }
        }
        // Every member must show the same full name, the same cut start, or a full name that the cut start fits.
        List<String> fullNames = reads.stream().flatMap(r -> r.policyName().stream()).map(String::trim).distinct().toList();
        List<String> cutNames = reads.stream().filter(r -> r.policyName().isEmpty())
                .flatMap(r -> r.cutPolicyName().stream()).distinct().toList();
        if (fullNames.size() > 1 || cutNames.size() > 1
                || !fullNames.isEmpty() && !cutNames.isEmpty() && !completes(fullNames.get(0), cutNames.get(0))) {
            return new VirtualSystemRead(null, REASON_VIRTUAL_SYSTEM_MEMBERS_DIFFER, false);
        }
        VirtualSystemPolicyInstall oldest = reads.stream().allMatch(r -> r.installedAt().isPresent())
                ? reads.stream().min(Comparator.comparing((VirtualSystemPolicyInstall r) -> r.installedAt().orElseThrow())).orElseThrow()
                : reads.stream().filter(r -> r.installedAt().isEmpty()).findFirst().orElseThrow();
        Optional<Instant> observed = reads.stream().flatMap(r -> r.observedAt().stream()).min(Comparator.naturalOrder());
        DevicePolicyInstall install = new DevicePolicyInstall(members.get(0), fullNames.stream().findFirst(),
                oldest.installedAtText(), oldest.installedAt(), "cp_cpstat_policy_vs", observed);
        if (!fullNames.isEmpty()) {
            return new VirtualSystemRead(install, null, false);
        }
        Instant newest = reads.stream().flatMap(r -> r.installedAt().stream()).max(Comparator.naturalOrder()).orElse(null);
        return new VirtualSystemRead(install, null, false, cutNames.get(0), newest);
    }

    private static boolean completes(String fullName, String cutName) {
        return fullName.length() > cutName.length() && fullName.startsWith(cutName);
    }

    /** The package a cut name stands for, or why none is named. */
    private record CutNameMatch(String packageName, String unknownReason) {}

    /** Every stored package of one management domain and its gateway list: what a cut policy name is completed from. */
    private record DomainPackages(List<PolicySnapshot.Metadata> packages, DomainGatewayInventory inventory) {

        /**
         * Candidates are the packages whose name the cut start fits and that target this virtual system (by its exact
         * name, or all targets) or that the gateway list names as installed on it. An installed policy named there must be
         * exactly one and one of the candidates; among several candidates it decides only when the list was read at or
         * after the newest install time, because an older list cannot speak for a later install. Without it only a single
         * candidate counts.
         */
        CutNameMatch match(String virtualSystem, String cutName, Instant newestInstall) {
            Set<String> installed = new HashSet<>();
            if (inventory != null && inventory.gateways() != null) {
                for (CpObjectInventory.Item gateway : inventory.gateways()) {
                    if (virtualSystem.equals(gateway.name())) {
                        gateway.policyInstallations().stream()
                                .filter(i -> Boolean.TRUE.equals(i.installed()) && !i.policyName().isBlank())
                                .forEach(i -> installed.add(i.policyName()));
                    }
                }
            }
            Set<String> candidates = new HashSet<>();
            for (PolicySnapshot.Metadata pkg : packages) {
                if (pkg.name() == null || !completes(pkg.name(), cutName)) {
                    continue;
                }
                boolean targeted = pkg.targets() != null && pkg.targets().stream()
                        .anyMatch(t -> virtualSystem.equals(t.name()) || "ALL".equals(t.name()));
                if (targeted || installed.contains(pkg.name())) {
                    candidates.add(pkg.name());
                }
            }
            if (candidates.isEmpty()) {
                return new CutNameMatch(null, REASON_NAME_CUT_NONE);
            }
            if (installed.isEmpty()) {
                return candidates.size() == 1
                        ? new CutNameMatch(candidates.iterator().next(), null)
                        : new CutNameMatch(null, REASON_NAME_CUT_SEVERAL);
            }
            String reported = installed.size() == 1 ? installed.iterator().next() : null;
            boolean current = inventory.collectedAt() != null && newestInstall != null
                    && !inventory.collectedAt().isBefore(newestInstall);
            return reported != null && candidates.contains(reported) && (candidates.size() == 1 || current)
                    ? new CutNameMatch(reported, null)
                    : new CutNameMatch(null, REASON_NAME_CUT_NOT_SETTLED);
        }
    }

    private static Boolean isManagementClaimedInstalled(String syncStatus) {
        if (syncStatus == null) {
            return null;
        }
        String normalized = syncStatus.trim().toUpperCase(Locale.ROOT);
        if ("INSTALLED".equals(normalized) || "IN_SYNC".equals(normalized)
                || "TRUE".equals(normalized) || "MANAGEMENT_ONLY".equals(normalized)) {
            return Boolean.TRUE;
        }
        return null;
    }

    private void buildPaloAltoRowsForDeviceGroup(
            PolicySnapshot.Metadata snapshot,
            Map<String, DevicePolicyInstall> installs,
            Instant dgLastChange,
            boolean masked,
            List<BuiltRow> out
    ) {
        PolicyFirewallNames fwNames = this.firewalls;
        for (PolicySnapshot.Target target : snapshot.targets() == null ? List.<PolicySnapshot.Target>of() : snapshot.targets()) {
            String deviceId = target.deviceId() != null && !target.deviceId().isBlank() ? target.deviceId() : null;
            boolean enrolled = deviceId != null;
            String rawTargetName = fwNames != null
                    ? fwNames.targetName(deviceId, target.name())
                    : (target.name() == null ? "" : target.name());
            DevicePolicyInstall direct = enrolled ? installs.get(deviceId) : null;
            DerivedStatus derived = derivePaloAltoState(
                    snapshot.name(),
                    target.syncStatus(),
                    enrolled,
                    direct,
                    dgLastChange
            );
            String context = target.context() == null ? "" : target.context();
            String targetKey = enrolled ? deviceId : (rawTargetName.isEmpty() ? "unknown" : rawTargetName);
            String policyName = direct != null && direct.policyName().isPresent()
                    ? direct.policyName().get()
                    : snapshot.name();
            out.add(toRowMap(
                    "pan:" + snapshot.id() + ":",
                    targetKey,
                    !enrolled && !rawTargetName.isBlank(),
                    deviceId,
                    rawTargetName.isEmpty() ? targetKey : rawTargetName,
                    context,
                    VENDOR_PALO_ALTO,
                    snapshot.containerId(),
                    snapshot.containerName(),
                    snapshot.id(),
                    snapshot.name(),
                    derived,
                    policyName,
                    direct == null ? null : direct.installedAt().orElse(null),
                    dgLastChange,
                    masked
            ));
        }
    }

    /**
     * @param rowIdPrefix   vendor tag and snapshot id, e.g. {@code cp:<snapshot>:}
     * @param targetKey     the id's target segment: the device id, an opaque vendor object id, or (for a target without
     *                      a device id) the raw management name
     * @param targetKeyIsName whether {@code targetKey} is a raw management name; the masked answer then shows the same
     *                      pseudonym as the row's {@code hostname}, never the name
     */
    private BuiltRow toRowMap(
            String rowIdPrefix,
            String targetKey,
            boolean targetKeyIsName,
            String deviceId,
            String rawHostname,
            String context,
            String vendor,
            String containerId,
            String rawContainerName,
            String packageId,
            String rawPackageName,
            DerivedStatus derived,
            String rawPolicyName,
            Instant installedAt,
            Instant lastChangeAt,
            boolean masked
    ) {
        String rawContextForId = context == null ? "" : context;
        String rowId = rowIdPrefix + targetKey + (rawContextForId.isEmpty() ? "" : ":" + rawContextForId);
        String targetTokenSeed = (deviceId != null && !deviceId.isBlank())
                ? deviceId
                : (rawHostname == null || rawHostname.isBlank() ? rowId : rawHostname);
        String displayHostname = masked
                ? names.maskDeviceName(targetTokenSeed, null, deviceId)
                : (rawHostname == null ? "" : rawHostname);

        String displayContainerName;
        String displayPackageName;
        if (VENDOR_CISCO_ASA.equals(vendor) || VENDOR_FORTINET.equals(vendor)) {
            displayContainerName = rawContainerName == null ? "" : rawContainerName;
            displayPackageName = rawPackageName == null ? "" : rawPackageName;
        } else {
            String domainSeed = (containerId != null && !containerId.isBlank()) ? containerId : rawContainerName;
            displayContainerName = masked
                    ? names.maskDomainName(domainSeed == null || domainSeed.isBlank() ? rowId : domainSeed)
                    : (rawContainerName == null ? "" : rawContainerName);
            String pkgSeed = (rawPackageName != null && !rawPackageName.isBlank()) ? rawPackageName : packageId;
            displayPackageName = masked
                    ? names.maskPolicyName("policy", pkgSeed == null || pkgSeed.isBlank() ? rowId : pkgSeed)
                    : (rawPackageName == null ? "" : rawPackageName);
        }

        String displayPolicyName = null;
        if (rawPolicyName != null && !rawPolicyName.isBlank()) {
            displayPolicyName = masked ? names.maskPolicyName("policy", rawPolicyName) : rawPolicyName;
        }

        // A virtual-system or VDOM name is configuration text: the replay viewer sees the same pseudonym the other
        // screens use (PolicyLookupController, ZoneMatrixService), in the context column and in the row id built from it.
        String rawContext = context == null ? "" : context;
        String displayContext = masked && !rawContext.isEmpty() ? names.maskVirtualSystem(rawContext, null) : rawContext;
        String maskedHead = rowIdPrefix + (targetKeyIsName ? displayHostname : targetKey);
        String maskedTail = rawContext.isEmpty() ? "" : ":" + displayContext;
        String displayRowId = masked ? maskedHead + maskedTail : rowId;
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("row_id", displayRowId);
        row.put("device_id", deviceId);
        row.put("hostname", displayHostname);
        row.put("context", displayContext);
        row.put("vendor", vendor);
        row.put("container_id", containerId == null ? "" : containerId);
        row.put("container_name", displayContainerName);
        row.put("package_id", packageId == null ? "" : packageId);
        row.put("package_name", displayPackageName);
        row.put("state", derived.state());
        row.put("ha_parity", derived.haParity());
        row.put("policy_name", displayPolicyName);
        row.put("installed_at", installedAt == null ? null : installedAt.toString());
        row.put("last_change_at", lastChangeAt == null ? null : lastChangeAt.toString());
        row.put("reason", derived.reason());
        return new BuiltRow(Collections.unmodifiableMap(row), rowId, maskedHead, maskedTail);
    }

    private StoredEvidence loadFromDatabase() {
        return load(null);
    }

    /** One read of the devices, their latest run headers and the stored per-virtual-system reads; null when not wired. */
    private VirtualSystems loadVirtualSystems() {
        DeviceRepository repository = this.devices;
        DeviceInventoryRepository runsRepository = this.inventory;
        if (repository == null || runsRepository == null) {
            return null;
        }
        List<DeviceSummaryRecord> listed = repository.listAll();
        Map<String, InventoryRun> runs = new HashMap<>();
        runsRepository.findLatestRunHeaders(listed.stream().map(DeviceSummaryRecord::deviceId).toList())
                .forEach(run -> runs.putIfAbsent(run.deviceId(), run));
        return new VirtualSystems(new VirtualSystemLookup(listed, id -> Optional.ofNullable(runs.get(id))), runs.keySet(),
                installRepository.findAllVirtualSystems());
    }

    /** {@code onlyPackages == null}: everything the P1 screen shows; otherwise the Check Point / Palo Alto packages named only. */
    private StoredEvidence load(Set<String> onlyPackages) {
        List<PolicySnapshot.Metadata> snapshots = new ArrayList<>();
        List<PolicySnapshot.Metadata> everyPackage = new ArrayList<>();
        for (String json : snapshotRepository.catalog()) {
            try {
                PolicySnapshot.Metadata parsed = mapper.readValue(json, PolicySnapshot.Metadata.class);
                everyPackage.add(parsed);
                if (onlyPackages == null || onlyPackages.contains(parsed.id())) {
                    snapshots.add(parsed);
                }
            } catch (IOException ignored) {
            }
        }
        Map<String, DomainGatewayInventory> cpDomains = new LinkedHashMap<>();

        for (PolicySnapshot.Metadata m : snapshots) {
            if ("CP".equalsIgnoreCase(m.vendor())) {
                String domainKey = m.sourceId() + ":" + m.containerId();
                if (!cpDomains.containsKey(domainKey)) {
                    List<CpObjectInventory.Item> gateways = new ArrayList<>();
                    List<Instant> listsReadAt = new ArrayList<>();
                    boolean ageKnown = true;
                    for (String invJson : snapshotRepository.inventories(m.sourceId(), m.containerId())) {
                        try {
                            CpObjectInventory inv = mapper.readValue(invJson, CpObjectInventory.class);
                            if ("gateways-and-servers".equals(inv.type()) && inv.objects() != null) {
                                gateways.addAll(inv.objects());
                                Instant readAt = parsedInstant(inv.collectedAt());
                                ageKnown &= readAt != null;
                                if (readAt != null) {
                                    listsReadAt.add(readAt);
                                }
                            }
                        } catch (IOException ignored) {
                        }
                    }
                    Map<String, String> links = new LinkedHashMap<>();
                    for (PolicySnapshotRepository.InventoryLink link : snapshotRepository.inventoryLinks(m.sourceId(), m.containerId())) {
                        if (link.uid() != null && !link.uid().isEmpty() && link.deviceId() != null) {
                            links.putIfAbsent(link.uid(), link.deviceId());
                        }
                        if (link.name() != null && !link.name().isEmpty() && link.deviceId() != null) {
                            links.putIfAbsent(link.name(), link.deviceId());
                        }
                    }
                    cpDomains.put(domainKey, new DomainGatewayInventory(gateways, links,
                            ageKnown ? listsReadAt.stream().min(Comparator.naturalOrder()).orElse(null) : null));
                }
            }
        }

        Map<String, DevicePolicyInstall> installs = installRepository.findAll();
        VirtualSystems virtualSystems = snapshots.stream().anyMatch(m -> "CP".equalsIgnoreCase(m.vendor()))
                ? loadVirtualSystems() : null;

        return transactions.inTransaction(dsl -> {
            Map<String, Instant> packageLastChanges = new LinkedHashMap<>();
            dsl.fetch("""
                    select policy_id,
                           max(case when not initial_capture then coalesce(fn_policy_change_time(changed_on), collected_at)
                                    else fn_policy_change_time(changed_on) end) as last_change_at
                    from policy_rule_history
                    group by policy_id
                    """).forEach(r -> {
                String policyId = r.get("policy_id", String.class);
                Instant at = toInstant(r.get("last_change_at"));
                if (policyId != null && at != null) {
                    packageLastChanges.put(policyId, at);
                }
            });

            List<AsaInput> asaGateways = onlyPackages != null ? List.of() : dsl.fetch("""
                    select d.device_id::text as device_id,
                           coalesce(nullif(d.observed_hostname, ''), d.device_id::text) as hostname,
                           b.created_at as backup_created_at,
                           b.relation,
                           cfg.latest_changed_at
                    from devices d
                    left join lateral (""" + ASA_LATEST_BACKUP_RELATION_SQL + """
                    ) b on true
                    left join lateral (
                        select max(r.collected_at) as latest_changed_at
                        from device_configuration_run r
                        where r.device_id = d.device_id::text
                          and r.read_kind = 'show_configuration'
                          and r.change_state = 'changed'
                    ) cfg on true
                    where d.vendor_hint = 'cisco_asa'
                      and d.role in ('gateway', 'firewall')
                      and not d.disabled
                      and d.enrollment_state in ('ENROLLED', 'DEGRADED')
                    order by d.device_id
                    """).map(r -> new AsaInput(
                    r.get("device_id", String.class),
                    r.get("hostname", String.class),
                    r.get("relation", String.class),
                    toInstant(r.get("backup_created_at")),
                    toInstant(r.get("latest_changed_at"))
            ));

            List<FortiGateInput> fortinetDevices = onlyPackages != null ? List.of() : dsl.fetch("""
                    select d.device_id::text as device_id,
                           coalesce(nullif(d.observed_hostname, ''), d.device_id::text) as hostname,
                           d.role,
                           chk.status as check_status,
                           chk.checksums as derived_checksums,
                           chk.reason as derived_reason,
                           chk.observed_at
                    from devices d
                    left join lateral (
                        select c.status,
                               c.derived->>'checksums' as checksums,
                               c.derived->>'reason' as reason,
                               c.observed_at
                        from failover_check_result c
                        join failover_run r on r.run_id = c.run_id
                        where r.vendor = 'fortinet'
                          and r.run_kind = 'READINESS'
                          and r.state in ('DONE', 'STOPPED')
                          and c.phase = 'pre'
                          and c.check_no = 4
                          and c.member_ref = d.device_id::text
                        order by c.observed_at desc, c.result_id desc
                        limit 1
                    ) chk on true
                    where d.vendor_hint = 'fortinet'
                      and d.role in ('gateway', 'firewall', 'management_server')
                      and not d.disabled
                      and d.enrollment_state in ('ENROLLED', 'DEGRADED')
                    order by d.device_id
                    """).map(r -> new FortiGateInput(
                    r.get("device_id", String.class),
                    r.get("hostname", String.class),
                    r.get("role", String.class),
                    r.get("check_status", String.class),
                    r.get("derived_checksums", String.class),
                    r.get("derived_reason", String.class),
                    toInstant(r.get("observed_at"))
            ));

            return new StoredEvidence(
                    snapshots,
                    cpDomains,
                    packageLastChanges,
                    installs,
                    asaGateways,
                    fortinetDevices,
                    virtualSystems,
                    everyPackage
            );
        });
    }

    private static Instant parsedInstant(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(text);
        } catch (java.time.format.DateTimeParseException unreadable) {
            return null;
        }
    }

    private static Instant toInstant(Object raw) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof Instant instant) {
            return instant;
        }
        if (raw instanceof OffsetDateTime odt) {
            return odt.toInstant();
        }
        if (raw instanceof Timestamp ts) {
            return ts.toInstant();
        }
        return Instant.parse(String.valueOf(raw));
    }
}
