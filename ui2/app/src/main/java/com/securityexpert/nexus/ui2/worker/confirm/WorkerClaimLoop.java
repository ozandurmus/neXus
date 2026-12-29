package com.securityexpert.nexus.ui2.worker.confirm;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.ConfigurationCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.DiscoveryCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.InventoryCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRow;
import com.securityexpert.nexus.ui2.worker.backup.BackupJobExecutor;
import com.securityexpert.nexus.ui2.worker.backup.BackupRequest;
import com.securityexpert.nexus.ui2.worker.configuration.ConfigurationJobExecutor;
import com.securityexpert.nexus.ui2.worker.configuration.ConfigurationRequest;
import com.securityexpert.nexus.ui2.worker.discovery.DiscoveryJobExecutor;
import com.securityexpert.nexus.ui2.worker.inventory.InventoryJobExecutor;
import com.securityexpert.nexus.ui2.worker.inventory.InventoryRequest;

/**
 * The worker's claim loop (contract scope "worker runtime": "claim the next
 * admitted job through the C2 lease, heartbeat, execute... release").
 * Bounded concurrency of 1 (CURRENT_STATE "concurrency budget stays at 1
 * per vendor") -- this class claims and fully runs one job to completion
 * before ever claiming another, by construction (no thread pool, no
 * concurrent {@link #claimAndExecuteOnce}). The policy program runs one such
 * loop per kind of policy read ({@link #policyLoopCapabilities}).
 */
public final class WorkerClaimLoop {

    /** Cisco ASA failover readiness (readiness only; no execution capability exists for ASA). */
    public static final String ASA_FAILOVER_READINESS = "asa_cluster_failover";
    /** FortiGate (FGCP) failover readiness (readiness only; no execution capability exists for FortiGate). */
    public static final String FGT_FAILOVER_READINESS = "fgt_failover_readiness";
    /** FortiGate failover execution (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md, FROZEN); its own executor. */
    public static final String FGT_FAILOVER_EXECUTION = com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository.FGT_FAILOVER_JOB;
    private static final List<String> ALL_CAPABILITY_IDS = List.of(
            "cp_policy_collect", "pan_policy_collect",
            "cp_cluster_failover", "pan_cluster_failover", "cp_failover_readiness", "pan_failover_readiness",
            ASA_FAILOVER_READINESS, FGT_FAILOVER_READINESS, FGT_FAILOVER_EXECUTION,
            com.securityexpert.nexus.ui2.persistence.failover.JooqPanConfigSyncRepository.JOB_TYPE,
            com.securityexpert.nexus.ui2.jobs.diagnostic.DiagnosticRead.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.PanSyslogMeasure.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.PanSystemLogCollect.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.systemlog.CpSystemLogCollect.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.supportbundle.CpSupportBundle.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.supportbundle.PanSupportBundle.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.supportbundle.AsaSupportBundle.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.supportbundle.FgtSupportBundle.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.systemlog.CpSpikeLayoutReview.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC,
            com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC,
            com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP,
            com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.pathvalidation.PathValidation.CAPABILITY,
            com.securityexpert.nexus.ui2.jobs.staticroute.StaticRoutePreview.CAPABILITY,
            ConfirmCapabilityIds.DEVICE_CONFIRM_CHECK_POINT, ConfirmCapabilityIds.DEVICE_CONFIRM_PALO_ALTO,
            ConfirmCapabilityIds.DEVICE_CONFIRM_HTTPS, BackupCapabilityIds.HTTPS_VENDOR_BACKUP,
            ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ASA, InventoryCapabilityIds.ASA_INVENTORY_COLLECT, BackupCapabilityIds.ASA_CONFIG_BACKUP,
            ConfirmCapabilityIds.DEVICE_CONFIRM_FORTIGATE, InventoryCapabilityIds.FGT_INVENTORY_COLLECT, BackupCapabilityIds.FGT_CONFIG_BACKUP,
            ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS, com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.CAPABILITY,
            ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ROUTER, com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead.CAPABILITY,
            ConfigurationCapabilityIds.FGT_CONFIGURATION_COLLECT,
            ConfigurationCapabilityIds.ASA_CONFIGURATION_COLLECT,
            ConfigurationCapabilityIds.PROXYSG_CONFIGURATION_COLLECT,
            com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead.CAPABILITY,
            InventoryCapabilityIds.CP_INVENTORY_COLLECT, InventoryCapabilityIds.PAN_INVENTORY_COLLECT, InventoryCapabilityIds.HTTPS_INVENTORY_COLLECT,
            JobAdmissionService.FMG_INTERFACE_DETAIL,
            ConfigurationCapabilityIds.CP_CONFIGURATION_COLLECT, ConfigurationCapabilityIds.PAN_CONFIGURATION_COLLECT,
            DiscoveryCapabilityIds.CP_DISCOVERY_ENUMERATE, DiscoveryCapabilityIds.PAN_DISCOVERY_ENUMERATE,
            DiscoveryCapabilityIds.RDW_DISCOVERY_ENUMERATE, DiscoveryCapabilityIds.FMG_DISCOVERY_ENUMERATE,
            DiscoveryCapabilityIds.BCMC_DISCOVERY_ENUMERATE,
            BackupCapabilityIds.CP_GAIA_BACKUP_LOCAL, BackupCapabilityIds.CP_SPARK_SFTP_BACKUP, BackupCapabilityIds.CP_GAIA_SNAPSHOT,
            BackupCapabilityIds.PAN_DEVICE_STATE_BACKUP, BackupCapabilityIds.CP_MDS_EXPORT, BackupCapabilityIds.RDW_CC_CONFIG_BACKUP,
            BackupCapabilityIds.CREDENTIAL_CANARY);
    public static final List<String> BACKUP_CAPABILITY_IDS = List.of(
            BackupCapabilityIds.CP_GAIA_BACKUP_LOCAL, BackupCapabilityIds.CP_SPARK_SFTP_BACKUP,
            BackupCapabilityIds.CP_GAIA_SNAPSHOT, BackupCapabilityIds.PAN_DEVICE_STATE_BACKUP,
            BackupCapabilityIds.CP_MDS_EXPORT, BackupCapabilityIds.HTTPS_VENDOR_BACKUP,
            BackupCapabilityIds.RDW_CC_CONFIG_BACKUP, BackupCapabilityIds.ASA_CONFIG_BACKUP,
            BackupCapabilityIds.FGT_CONFIG_BACKUP, BackupCapabilityIds.CREDENTIAL_CANARY);
    /** Every capability the general worker can claim, for the purpose-classification guard test. */
    public static List<String> allCapabilityIds() { return ALL_CAPABILITY_IDS; }
    private List<String> eligibleCapabilityIds = claimCapabilities("general", false);
    public static List<String> claimCapabilities(String role, boolean fallback) {
        if ("policy".equals(role)) return fallback ? List.of() : List.of("cp_policy_collect", "pan_policy_collect");
        if ("backup".equals(role)) return fallback ? List.of() : BACKUP_CAPABILITY_IDS;
        return claimCapabilities(role, fallback, true);
    }
    public static List<String> claimCapabilities(String role, boolean policyFallback, boolean backupFallback) {
        if ("policy".equals(role)) return policyFallback ? List.of() : List.of("cp_policy_collect", "pan_policy_collect");
        if ("backup".equals(role)) return backupFallback ? List.of() : BACKUP_CAPABILITY_IDS;
        if (!"general".equals(role)) throw new IllegalArgumentException("UNKNOWN_WORKER_ROLE");
        return ALL_CAPABILITY_IDS.stream()
                .filter(id -> policyFallback || !List.of("cp_policy_collect", "pan_policy_collect").contains(id))
                .filter(id -> backupFallback || !BACKUP_CAPABILITY_IDS.contains(id))
                .toList();
    }
    /**
     * What each claim loop of the policy program takes (PO 2026-12-29). With {@code panOwnQueue} one loop takes only
     * Check Point reads and the other only Panorama reads: a Panorama read no longer waits behind a Check Point read, and
     * two reads of one kind never run side by side. Without it, or with nothing to claim (the general fallback): one loop.
     */
    public static List<List<String>> policyLoopCapabilities(boolean panOwnQueue, boolean fallback) {
        List<String> capabilities = claimCapabilities("policy", fallback);
        if (!panOwnQueue || capabilities.isEmpty()) return List.of(capabilities);
        return capabilities.stream().map(List::of).toList();
    }
    /** Narrows this loop to part of what its role claims; it can never add a job type to it. */
    public WorkerClaimLoop claimingOnly(List<String> capabilities) {
        if (!eligibleCapabilityIds.containsAll(capabilities)) throw new IllegalArgumentException("CAPABILITY_OUTSIDE_ROLE");
        eligibleCapabilityIds = List.copyOf(capabilities);
        return this;
    }
    public WorkerClaimLoop withRole(String role, boolean policyFallback) {
        eligibleCapabilityIds = claimCapabilities(role, policyFallback);
        return this;
    }
    public WorkerClaimLoop withRole(String role, boolean policyFallback, boolean backupFallback) {
        eligibleCapabilityIds = claimCapabilities(role, policyFallback, backupFallback);
        return this;
    }
    private static final int DEFAULT_SSH_PORT = 22;

    private final JobLeaseRepository leaseRepository;
    private final JobRecordDao jobRecordDao;
    private final DeviceRepository deviceRepository;
    private com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository platformFactsRepository =
            com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository.NONE;

    public WorkerClaimLoop withPlatformFacts(com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository repository) {
        this.platformFactsRepository = Objects.requireNonNull(repository);
        return this;
    }

    private Optional<String> modelOrPlatform(String deviceId) {
        Optional<String> platform = platformFactsRepository.find(deviceId)
                .flatMap(com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts::platformFamily);
        if (platform.filter("gaia_embedded"::equals).isPresent()) return platform;
        return deviceRepository.findSummary(deviceId)
                .flatMap(com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord::observedModel);
    }
    private final ConfirmJobExecutor confirmJobExecutor;
    private final InventoryJobExecutor inventoryJobExecutor;
    private final ConfigurationJobExecutor configurationJobExecutor;
    private final DiscoveryJobExecutor discoveryJobExecutor;
    private com.securityexpert.nexus.ui2.worker.policy.PolicyCollectionJobExecutor policyCollection;
    public WorkerClaimLoop withPolicyCollection(com.securityexpert.nexus.ui2.worker.policy.PolicyCollectionJobExecutor executor) {
        this.policyCollection = executor;
        return this;
    }
    private final BackupJobExecutor backupJobExecutor;
    private com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorConfirmJobExecutor httpsConfirmJobExecutor;

    /** V64: the enrollment confirm for vendors reached over HTTPS (Infoblox, Radware). */
    public WorkerClaimLoop withHttpsConfirm(com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorConfirmJobExecutor executor) {
        this.httpsConfirmJobExecutor = executor;
        return this;
    }

    private com.securityexpert.nexus.ui2.worker.backup.https.HttpsInventoryJobExecutor httpsInventoryJobExecutor;
    private com.securityexpert.nexus.ui2.worker.diagnostic.DiagnosticJobExecutor readDiagnosticExecutor;
    private com.securityexpert.nexus.ui2.worker.failover.CpFailoverJobExecutor cpFailoverExecutor;
    public WorkerClaimLoop withCpFailover(com.securityexpert.nexus.ui2.worker.failover.CpFailoverJobExecutor executor) {
        this.cpFailoverExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.failover.PanConfigSyncJobExecutor panConfigSyncExecutor;
    /** PAN HA configuration sync (docs/design/PAN_CONFIG_SYNC_REMEDIATION_2026_10_24.md). */
    public WorkerClaimLoop withPanConfigSync(com.securityexpert.nexus.ui2.worker.failover.PanConfigSyncJobExecutor executor) {
        this.panConfigSyncExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.failover.PanFailoverJobExecutor panFailoverExecutor;
    private com.securityexpert.nexus.ui2.worker.failover.AsaFailoverJobExecutor asaFailoverExecutor;
    private com.securityexpert.nexus.ui2.worker.failover.FgtFailoverJobExecutor fgtFailoverExecutor;
    public WorkerClaimLoop withFgtFailover(com.securityexpert.nexus.ui2.worker.failover.FgtFailoverJobExecutor executor) {
        this.fgtFailoverExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.failover.FgtFailoverExecutionJobExecutor fgtFailoverExecution;
    public WorkerClaimLoop withFgtFailoverExecution(com.securityexpert.nexus.ui2.worker.failover.FgtFailoverExecutionJobExecutor executor) {
        this.fgtFailoverExecution=executor; return this;
    }
    public WorkerClaimLoop withAsaFailover(com.securityexpert.nexus.ui2.worker.failover.AsaFailoverJobExecutor executor) {
        this.asaFailoverExecutor=executor; return this;
    }
    public WorkerClaimLoop withPanFailover(com.securityexpert.nexus.ui2.worker.failover.PanFailoverJobExecutor executor) {
        this.panFailoverExecutor=executor; return this;
    }
    public WorkerClaimLoop withDiagnosticReads(com.securityexpert.nexus.ui2.worker.diagnostic.DiagnosticJobExecutor executor) {
        this.readDiagnosticExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.PanSyslogMeasureJobExecutor panSyslogMeasureExecutor;
    /** System-log programme phase A, M3/M4: the Palo Alto system/config log measurement. */
    public WorkerClaimLoop withPanSyslogMeasure(com.securityexpert.nexus.ui2.worker.diagnostic.PanSyslogMeasureJobExecutor executor) {
        this.panSyslogMeasureExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.PanSystemLogCollectJobExecutor panSystemLogCollectExecutor;
    /** System-log programme phase B: the Palo Alto incremental system/config log collection. */
    public WorkerClaimLoop withPanSystemLogCollect(com.securityexpert.nexus.ui2.worker.diagnostic.PanSystemLogCollectJobExecutor executor) {
        this.panSystemLogCollectExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.CpSystemLogCollectJobExecutor cpSystemLogCollectExecutor;
    /** System-log programme phase B: the Check Point incremental log, crash listing and daily file collection. */
    public WorkerClaimLoop withCpSystemLogCollect(com.securityexpert.nexus.ui2.worker.diagnostic.CpSystemLogCollectJobExecutor executor) {
        this.cpSystemLogCollectExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.supportbundle.CpSupportBundleJobExecutor cpSupportBundleExecutor;
    /** Support bundle collection, Check Point light items (V230, step S2). */
    public WorkerClaimLoop withCpSupportBundle(com.securityexpert.nexus.ui2.worker.supportbundle.CpSupportBundleJobExecutor executor) {
        this.cpSupportBundleExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.persistence.supportbundle.JooqSupportBundleStore supportBundleAdmission;
    private java.time.Instant lastSupportBundleSweep = java.time.Instant.EPOCH;
    /** Step S6: claim time admission of support bundle jobs (HA peer, fleet cap of two heavy runs, three hour give up). */
    public WorkerClaimLoop withSupportBundleAdmission(com.securityexpert.nexus.ui2.persistence.supportbundle.JooqSupportBundleStore store) {
        this.supportBundleAdmission=store; return this;
    }
    private static boolean isSupportBundle(String capability) {
        return com.securityexpert.nexus.ui2.jobs.supportbundle.CpSupportBundle.CAPABILITY.equals(capability)
            || com.securityexpert.nexus.ui2.jobs.supportbundle.PanSupportBundle.CAPABILITY.equals(capability)
            || com.securityexpert.nexus.ui2.jobs.supportbundle.AsaSupportBundle.CAPABILITY.equals(capability)
            || com.securityexpert.nexus.ui2.jobs.supportbundle.FgtSupportBundle.CAPABILITY.equals(capability);
    }
    /** @return false when the job was put back or ended and must not run now. */
    private boolean supportBundleAdmitted(ClaimedJob claimed) {
        if (supportBundleAdmission == null) return true;
        var job = jobRecordDao.find(claimed.jobId());
        if (job.isEmpty() || !isSupportBundle(job.get().capabilityId())) return true;
        var decision = supportBundleAdmission.claimDecision(claimed.jobId(), java.time.Instant.now(),
            com.securityexpert.nexus.ui2.persistence.supportbundle.JooqSupportBundleStore.HEAVY_FLEET_CAP);
        if (decision instanceof com.securityexpert.nexus.ui2.persistence.supportbundle.JooqSupportBundleStore.ClaimDecision.Defer defer) {
            LOGGER.log(System.Logger.Level.INFO, "support bundle job deferred: " + defer.reason());
            return !supportBundleAdmission.deferClaimed(claimed.jobId(), claimed.leaseEpoch(), defer.until(), defer.reason());
        }
        if (decision instanceof com.securityexpert.nexus.ui2.persistence.supportbundle.JooqSupportBundleStore.ClaimDecision.GiveUp) {
            return !supportBundleAdmission.giveUpClaimed(claimed.jobId(), claimed.leaseEpoch());
        }
        return true;
    }
    private void sweepSupportBundles() {
        if (supportBundleAdmission == null) return;
        var now = java.time.Instant.now();
        if (now.isBefore(lastSupportBundleSweep.plusSeconds(60))) return;
        lastSupportBundleSweep = now;
        try { supportBundleAdmission.giveUpStale(now); } catch (RuntimeException ignored) { /* retried next minute */ }
    }
    private com.securityexpert.nexus.ui2.worker.supportbundle.PanSupportBundleJobExecutor panSupportBundleExecutor;
    /** Support bundle collection, Palo Alto tech support file (V237, step S3). */
    public WorkerClaimLoop withPanSupportBundle(com.securityexpert.nexus.ui2.worker.supportbundle.PanSupportBundleJobExecutor executor) {
        this.panSupportBundleExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.supportbundle.AsaSupportBundleJobExecutor asaSupportBundleExecutor;
    /** Support bundle collection, Cisco ASA (V237, step S4). */
    public WorkerClaimLoop withAsaSupportBundle(com.securityexpert.nexus.ui2.worker.supportbundle.AsaSupportBundleJobExecutor executor) {
        this.asaSupportBundleExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.supportbundle.FgtSupportBundleJobExecutor fgtSupportBundleExecutor;
    /** Support bundle collection, FortiGate (V237, step S5). */
    public WorkerClaimLoop withFgtSupportBundle(com.securityexpert.nexus.ui2.worker.supportbundle.FgtSupportBundleJobExecutor executor) {
        this.fgtSupportBundleExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.CpHitCountRetentionMeasurementJobExecutor cpHitCountRetentionExecutor;
    /** The one-time Check Point hit-count retention measurement (PO 2026-12-16, V404): off until the server setting names a domain. */
    public WorkerClaimLoop withCpHitCountRetentionMeasurement(com.securityexpert.nexus.ui2.worker.diagnostic.CpHitCountRetentionMeasurementJobExecutor executor) {
        this.cpHitCountRetentionExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.F5BigIpCommandMeasurementJobExecutor f5CommandMeasurementExecutor;
    /** F5 BIG-IP read-only request measurement (PO 2026-12-17, V408): every row off until the server setting names it. */
    public WorkerClaimLoop withF5CommandMeasurement(
            com.securityexpert.nexus.ui2.worker.diagnostic.F5BigIpCommandMeasurementJobExecutor executor) {
        this.f5CommandMeasurementExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.F5BigIpSshMeasurementJobExecutor f5SshMeasurementExecutor;
    /** F5 BIG-IP measurement over SSH (PO 2026-12-24, V437): every row off until the server setting names it. */
    public WorkerClaimLoop withF5SshMeasurement(
            com.securityexpert.nexus.ui2.worker.diagnostic.F5BigIpSshMeasurementJobExecutor executor) {
        this.f5SshMeasurementExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.CitrixAdcCommandMeasurementJobExecutor citrixAdcCommandMeasurementExecutor;
    /** Citrix ADC read-only request measurement (PO 2026-12-23, V421): every row off until the server setting names it. */
    public WorkerClaimLoop withCitrixAdcCommandMeasurement(
            com.securityexpert.nexus.ui2.worker.diagnostic.CitrixAdcCommandMeasurementJobExecutor executor) {
        this.citrixAdcCommandMeasurementExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.NexusCommandMeasurementJobExecutor nexusCommandMeasurementExecutor;
    /** Cisco Nexus read-only command measurement (PO 2026-12-16, V396): every row off until the server setting names it. */
    private com.securityexpert.nexus.ui2.worker.diagnostic.RouterCommandTrialJobExecutor routerCommandTrialExecutor;
    public WorkerClaimLoop withRouterCommandTrial(
            com.securityexpert.nexus.ui2.worker.diagnostic.RouterCommandTrialJobExecutor executor) {
        this.routerCommandTrialExecutor = executor; return this;
    }

    private com.securityexpert.nexus.ui2.worker.inventory.nxosread.NxosSwitchJobExecutor nxosSwitchExecutor;
    public WorkerClaimLoop withNxosSwitch(com.securityexpert.nexus.ui2.worker.inventory.nxosread.NxosSwitchJobExecutor executor) {
        this.nxosSwitchExecutor = executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.inventory.routerread.CiscoRouterReadJobExecutor ciscoRouterExecutor;
    public WorkerClaimLoop withCiscoRouter(com.securityexpert.nexus.ui2.worker.inventory.routerread.CiscoRouterReadJobExecutor executor) {
        this.ciscoRouterExecutor = executor; return this;
    }

    private com.securityexpert.nexus.ui2.worker.inventory.nxosread.NxosSwitchConfigJobExecutor nxosSwitchConfigExecutor;
    /** The configuration text read of the one approved switch (PO 2026-12-24, V445). */
    public WorkerClaimLoop withNxosSwitchConfig(
            com.securityexpert.nexus.ui2.worker.inventory.nxosread.NxosSwitchConfigJobExecutor executor) {
        this.nxosSwitchConfigExecutor = executor; return this;
    }
    public WorkerClaimLoop withNexusCommandMeasurement(
            com.securityexpert.nexus.ui2.worker.diagnostic.NexusCommandMeasurementJobExecutor executor) {
        this.nexusCommandMeasurementExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.ApicCommandMeasurementJobExecutor apicCommandMeasurementExecutor;
    /** Cisco ACI APIC read-only request measurement (PO 2026-12-17, V410): every row off until the server setting names it. */
    private com.securityexpert.nexus.ui2.worker.diagnostic.ApicSourceJobExecutor apicSourceExecutor;

    /** The Cisco ACI APIC enrolment confirm and the regular read (contract 2026-12-24 lane A4). */
    public WorkerClaimLoop withApicSource(com.securityexpert.nexus.ui2.worker.diagnostic.ApicSourceJobExecutor executor) {
        this.apicSourceExecutor = executor;
        return this;
    }

    private com.securityexpert.nexus.ui2.worker.diagnostic.F5SourceJobExecutor f5SourceExecutor;

    /** The F5 BIG-IP enrolment confirm (contract 2026-12-25 lane R5). */
    public WorkerClaimLoop withF5Source(com.securityexpert.nexus.ui2.worker.diagnostic.F5SourceJobExecutor executor) {
        this.f5SourceExecutor = executor;
        return this;
    }

    private com.securityexpert.nexus.ui2.worker.diagnostic.NetscalerSourceJobExecutor netscalerSourceExecutor;

    /** The NetScaler enrolment confirm and the regular read (contract 2026-12-24 lanes N5 and N6). */
    public WorkerClaimLoop withNetscalerSource(com.securityexpert.nexus.ui2.worker.diagnostic.NetscalerSourceJobExecutor executor) {
        this.netscalerSourceExecutor = executor;
        return this;
    }

    public WorkerClaimLoop withApicCommandMeasurement(
            com.securityexpert.nexus.ui2.worker.diagnostic.ApicCommandMeasurementJobExecutor executor) {
        this.apicCommandMeasurementExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.diagnostic.CpSpikeLayoutReviewJobExecutor cpSpikeLayoutReviewExecutor;
    /** The one-off Spike Detective layout review (contract section 8.3; PO approval 2026-10-19). */
    private com.securityexpert.nexus.ui2.worker.backup.CredentialCanaryJobExecutor credentialCanaryExecutor;

    /** V207: the nightly credential canary (authentication only, no command). */
    public WorkerClaimLoop withCredentialCanary(com.securityexpert.nexus.ui2.worker.backup.CredentialCanaryJobExecutor executor) {
        this.credentialCanaryExecutor = executor;
        return this;
    }

    public WorkerClaimLoop withCpSpikeLayoutReview(com.securityexpert.nexus.ui2.worker.diagnostic.CpSpikeLayoutReviewJobExecutor executor) {
        this.cpSpikeLayoutReviewExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.pathvalidation.PathValidationJobExecutor pathValidationExecutor;
    /** Path analysis stage A6: one computed hop checked against its device's own read-only matcher(s). */
    public WorkerClaimLoop withPathValidation(com.securityexpert.nexus.ui2.worker.pathvalidation.PathValidationJobExecutor executor) {
        this.pathValidationExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.staticroute.StaticRoutePreviewJobExecutor staticRoutePreviewExecutor;
    /** Operations static route phase R0: approved CLASS_0 reads, Stage B pre-checks, before-path lookup, and command preview. */
    public WorkerClaimLoop withStaticRoutePreview(com.securityexpert.nexus.ui2.worker.staticroute.StaticRoutePreviewJobExecutor executor) {
        this.staticRoutePreviewExecutor=executor; return this;
    }
    private com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiManagerDiagnosticJobExecutor diagnosticJobExecutor;

    public WorkerClaimLoop withFortiManagerDiagnostic(
            com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiManagerDiagnosticJobExecutor executor) {
        this.diagnosticJobExecutor = executor;
        return this;
    }

    /** PO 2026-09-25: the inventory job for vendors reached over HTTPS. */
    public WorkerClaimLoop withHttpsInventory(com.securityexpert.nexus.ui2.worker.backup.https.HttpsInventoryJobExecutor executor) {
        this.httpsInventoryJobExecutor = executor;
        return this;
    }

    /** An HTTPS endpoint's port: the one in the address, else 443 (never the SSH default). */
    /** The HTTPS executor's vendor key: a Radware management server is a Cyber Controller, a Blue Coat one a Management Center. */
    static String httpsVendorOf(String vendorHint, String role) {
        if ("management_server".equals(role) && "radware".equals(vendorHint)) {
            return "radware_cyber_controller";
        }
        if ("management_server".equals(role) && "bluecoat".equals(vendorHint)) {
            return "bluecoat_mc";
        }
        if ("management_server".equals(role) && "fortinet".equals(vendorHint)) {
            return "fortimanager";
        }
        if ("gateway".equals(role) && "bluecoat".equals(vendorHint)) {
            return "bluecoat_proxysg"; // read through its Management Center
        }
        return vendorHint;
    }

    /** A Management Center's REST listens on 8082 unless the address names a port. */
    static int httpsPortOf(String addressRef, String httpsVendor) {
        if ("cisco_asa".equals(httpsVendor) || "fortinet".equals(httpsVendor)) {
            return portOf(addressRef);
        }
        if ("bluecoat_mc".equals(httpsVendor) && addressRef.lastIndexOf(':') < 0) {
            return com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorPlan.MC_DEFAULT_PORT;
        }
        return httpsPortOf(addressRef);
    }

    static int httpsPortOf(String addressRef) {
        return com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.port(addressRef, 443);
    }
    private final String workerId;
    private final Duration leaseDuration;
    private final String checkPointTrustRuleRef;
    private final String paloAltoTrustRuleRef;
    /** BK-11: the distinct backup credential reference, never {@code device.credentialReferenceId()} -- empty means unconfigured (fails closed inside {@code BackupCapabilityExecutor}). */
    private final Optional<String> backupCredentialRef;

    /** WORKER.md "one worker process serves both vendors" (0159): the same claim loop now also serves every job kind. */
    public WorkerClaimLoop(JobLeaseRepository leaseRepository, JobRecordDao jobRecordDao,
            DeviceRepository deviceRepository, ConfirmJobExecutor confirmJobExecutor,
            InventoryJobExecutor inventoryJobExecutor, ConfigurationJobExecutor configurationJobExecutor,
            DiscoveryJobExecutor discoveryJobExecutor, BackupJobExecutor backupJobExecutor, String workerId,
            Duration leaseDuration, String checkPointTrustRuleRef, String paloAltoTrustRuleRef,
            Optional<String> backupCredentialRef) {
        this.leaseRepository = Objects.requireNonNull(leaseRepository, "leaseRepository");
        this.jobRecordDao = Objects.requireNonNull(jobRecordDao, "jobRecordDao");
        this.deviceRepository = Objects.requireNonNull(deviceRepository, "deviceRepository");
        this.confirmJobExecutor = Objects.requireNonNull(confirmJobExecutor, "confirmJobExecutor");
        this.inventoryJobExecutor = Objects.requireNonNull(inventoryJobExecutor, "inventoryJobExecutor");
        this.configurationJobExecutor = Objects.requireNonNull(configurationJobExecutor, "configurationJobExecutor");
        this.discoveryJobExecutor = Objects.requireNonNull(discoveryJobExecutor, "discoveryJobExecutor");
        this.backupJobExecutor = Objects.requireNonNull(backupJobExecutor, "backupJobExecutor");
        this.workerId = Objects.requireNonNull(workerId, "workerId");
        this.leaseDuration = Objects.requireNonNull(leaseDuration, "leaseDuration");
        this.checkPointTrustRuleRef = Objects.requireNonNull(checkPointTrustRuleRef, "checkPointTrustRuleRef");
        this.paloAltoTrustRuleRef = Objects.requireNonNull(paloAltoTrustRuleRef, "paloAltoTrustRuleRef");
        this.backupCredentialRef = Objects.requireNonNull(backupCredentialRef, "backupCredentialRef");
    }

    private WorkerClaimLoop(JobLeaseRepository leases, JobRecordDao jobs, DeviceRepository devices,
            com.securityexpert.nexus.ui2.worker.policy.PolicyCollectionJobExecutor policy, String instance,
            String cpTrust, String panTrust, boolean fallback) {
        leaseRepository = Objects.requireNonNull(leases); jobRecordDao = Objects.requireNonNull(jobs);
        deviceRepository = Objects.requireNonNull(devices); policyCollection = Objects.requireNonNull(policy);
        confirmJobExecutor = null; inventoryJobExecutor = null; configurationJobExecutor = null;
        discoveryJobExecutor = null; backupJobExecutor = null; workerId = instance;
        leaseDuration = Duration.ofMinutes(10); checkPointTrustRuleRef = cpTrust; paloAltoTrustRuleRef = panTrust;
        backupCredentialRef = Optional.empty(); withRole("policy", fallback);
    }
    public static WorkerClaimLoop policy(JobLeaseRepository leases, JobRecordDao jobs, DeviceRepository devices,
            com.securityexpert.nexus.ui2.worker.policy.PolicyCollectionJobExecutor policy, String instance,
            String cpTrust, String panTrust, boolean fallback) {
        return new WorkerClaimLoop(leases, jobs, devices, policy, instance, cpTrust, panTrust, fallback);
    }

    private WorkerClaimLoop(JobLeaseRepository leases, JobRecordDao jobs, DeviceRepository devices,
            BackupJobExecutor backup, String instance, Duration leaseDuration, String cpTrust, String panTrust,
            Optional<String> backupCredentialRef, boolean fallback) {
        leaseRepository = Objects.requireNonNull(leases); jobRecordDao = Objects.requireNonNull(jobs);
        deviceRepository = Objects.requireNonNull(devices); backupJobExecutor = Objects.requireNonNull(backup);
        confirmJobExecutor = null; inventoryJobExecutor = null; configurationJobExecutor = null;
        discoveryJobExecutor = null; workerId = Objects.requireNonNull(instance);
        this.leaseDuration = Objects.requireNonNull(leaseDuration);
        checkPointTrustRuleRef = Objects.requireNonNull(cpTrust);
        paloAltoTrustRuleRef = Objects.requireNonNull(panTrust);
        this.backupCredentialRef = Objects.requireNonNull(backupCredentialRef);
        withRole("backup", fallback);
    }
    public static WorkerClaimLoop backup(JobLeaseRepository leases, JobRecordDao jobs, DeviceRepository devices,
            BackupJobExecutor backup, String instance, Duration leaseDuration, String cpTrust, String panTrust,
            Optional<String> backupCredentialRef, boolean fallback) {
        return new WorkerClaimLoop(leases, jobs, devices, backup, instance, leaseDuration, cpTrust, panTrust,
                backupCredentialRef, fallback);
    }

    private com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository endpointAdmission;
    private com.securityexpert.nexus.ui2.persistence.runtime.ModuleRuntimeRepository moduleRuntime;
    public WorkerClaimLoop withRuntimeAdmission(
            com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository admission,
            com.securityexpert.nexus.ui2.persistence.runtime.ModuleRuntimeRepository runtime) {
        endpointAdmission = admission; moduleRuntime = runtime; return this;
    }
    private com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime admissionScope(ClaimedJob claim) {
        if (endpointAdmission == null) return null; // Offline claim-loop fixtures use no real transport.
        var job = jobRecordDao.find(claim.jobId()).orElseThrow();
        String capability = job.capabilityId();
        String purpose = purposeOf(capability);
        String ownerRole = workerId.startsWith("policy-") ? "policy"
            : workerId.startsWith("backup-") ? "backup" : "general";
        boolean checkPointPolicy = capability.equals("cp_policy_collect");
        return com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.open(
            new com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository.Owner(
                claim.jobId(), claim.leaseEpoch(), null, 0, ownerRole,
                workerId, moduleRuntime.generation(claim.jobId(), claim.leaseEpoch()), purpose, checkPointPolicy,
                checkPointPolicy ? com.securityexpert.nexus.ui2.worker.policy.CheckPointPolicyCollector.configuredMaxSessions() : 4));
    }

    /**
     * The endpoint-admission purpose of a job type. The PAN config sync is a per-endpoint configuration write, never
     * FAILOVER_EXECUTION: it must not take the estate-wide 'fleet.failover.execution' task lease, which an uncertain
     * outcome would leave quarantined (Argon review 2026-10-24 P0-1; PAN_CONFIG_SYNC_REMEDIATION_2026_10_24.md §5).
     */
    public static String purposeOf(String capability) {
        if (com.securityexpert.nexus.ui2.persistence.failover.JooqPanConfigSyncRepository.JOB_TYPE.equals(capability)) return "CONFIGURATION_WRITE";
        if (ASA_FAILOVER_READINESS.equals(capability) || FGT_FAILOVER_READINESS.equals(capability)) return "FAILOVER_READINESS";
        return capability.contains("policy") ? "POLICY"
            : capability.contains("backup") || BACKUP_CAPABILITY_IDS.contains(capability) ? "BACKUP"
            : capability.contains("configuration") ? "CONFIGURATION"
            : capability.contains("discovery") ? "DISCOVERY"
            : capability.contains("confirm") ? "ENROLLMENT"
            : capability.contains("readiness") ? "FAILOVER_READINESS"
            : capability.contains("failover") ? "FAILOVER_EXECUTION"
            : capability.equals("diagnostic_read") || capability.equals("fmg_interface_detail")
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.PanSyslogMeasure.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.PanSystemLogCollect.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.systemlog.CpSystemLogCollect.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.supportbundle.CpSupportBundle.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.supportbundle.PanSupportBundle.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.supportbundle.AsaSupportBundle.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.supportbundle.FgtSupportBundle.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.systemlog.CpSpikeLayoutReview.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.pathvalidation.PathValidation.CAPABILITY)
            || capability.equals(com.securityexpert.nexus.ui2.jobs.staticroute.StaticRoutePreview.CAPABILITY) ? "DIAGNOSTIC" : "INVENTORY";
    }

    private static final System.Logger LOGGER = System.getLogger(WorkerClaimLoop.class.getName());

    /**
     * Drain flag: once set, this loop claims nothing more but finishes the job it is on.
     * Measured live (2026-09-22): a rollout that killed the worker mid fleet-backup left three
     * jobs EXECUTING on a dead lease and failed two more with a closed SSH session. The pod's
     * shutdown hook sets this, then waits for the in-flight jobs (Ui2WorkerMain).
     */
    private volatile boolean stopRequested;

    public void requestStop() {
        stopRequested = true;
    }

    /** Kubelet liveness marker (WorkerHealth): ticked every iteration, busy while a claimed job runs. No DB call. */
    private volatile com.securityexpert.nexus.ui2.worker.health.LoopBeat liveness = com.securityexpert.nexus.ui2.worker.health.LoopBeat.NONE;

    public WorkerClaimLoop withLiveness(com.securityexpert.nexus.ui2.worker.health.LoopBeat beat) {
        this.liveness = Objects.requireNonNull(beat);
        return this;
    }

    /** Runs until the thread is interrupted or {@link #requestStop()} was called, sleeping {@code pollInterval} whenever the queue was empty. */
    public void runUntilInterrupted(Duration pollInterval) {
        try {
            runLoop(pollInterval);
        } finally {
            liveness.stopped();
        }
    }

    private void runLoop(Duration pollInterval) {
        while (!Thread.currentThread().isInterrupted() && !stopRequested) {
            try {
                boolean claimed;
                liveness.tick();
                try {
                    claimed = claimAndExecuteOnce();
                } finally {
                    liveness.idle();
                }
                if (!claimed) {
                    try {
                        Thread.sleep(pollInterval.toMillis());
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            } catch (Throwable t) {
                LOGGER.log(System.Logger.Level.ERROR, "Unexpected error in worker claim loop: " + t.getMessage(), t);
                try {
                    Thread.sleep(pollInterval.toMillis());
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    /** @return {@code true} if a job was claimed and run to some outcome; {@code false} if the queue was empty. */
    public boolean claimAndExecuteOnce() {
        sweepSupportBundles();
        Optional<ClaimedJob> claim = leaseRepository.claimNext(workerId, eligibleCapabilityIds, leaseDuration);
        if (claim.isEmpty()) {
            return false;
        }
        ClaimedJob claimed = claim.get();
        liveness.jobStarted();
        // C2 "lease, heartbeat, execute, release": the lease is renewed while the job runs. Measured
        // live 2026-09-22: a 1.4 GB Gaia backup outlived the 10-minute lease, the reconciler requeued
        // it while it was still running, a second thread started the same backup on the same device,
        // and the pair looped until the fifth epoch failed it.
        java.util.concurrent.ScheduledFuture<?> heartbeat = scheduleHeartbeat(claimed);
        try (var jobLog = com.securityexpert.nexus.ui2.platform.logging.JobLogContext.open(String.valueOf(claimed.jobId()));
             var admission = admissionScope(claimed);
             var cancellation = new com.securityexpert.nexus.ui2.worker.JobCancellationScope(
                () -> leaseRepository.cancellationRequested(claimed.jobId(), claimed.leaseEpoch()))) {
            com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
            if (rejectedForPausedManager(claimed)) return true;
            if (admission != null) {
                admission.acquireFleet();
                var job = jobRecordDao.find(claimed.jobId()).orElseThrow();
                com.securityexpert.nexus.ui2.platform.logging.JobLogContext.setJobKind(job.capabilityId());
                if ("discovery_run".equals(job.targetKind())) {
                    moduleRuntime.discoveryEndpointKey(job.targetRef()).ifPresent(admission::preflight);
                } else deviceRepository.findEndpointByDeviceId(job.targetDeviceId()).ifPresent(endpoint -> {
                    int port = endpoint.transportKind().toLowerCase(java.util.Locale.ROOT).contains("ssh") ? 22 : 443;
                    var device = deviceRepository.find(job.targetDeviceId());
                    if (device.isPresent() && "bluecoat".equals(device.get().vendorHint())) port = 8082;
                    admission.preflight(com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.key(endpoint.addressRef(), port));
                });
            }
            if (!supportBundleAdmitted(claimed)) return true;
            return executeClaimed(claimed);
        } catch (com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.LeaseLost lost) {
            LOGGER.log(System.Logger.Level.WARNING, "ENDPOINT_LEASE_LOST; checkpoints retained for fenced recovery");
            return true;
        } catch (com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.AdmissionWait waiting) {
            if (endpointAdmission != null) endpointAdmission.defer(claimed.jobId(), claimed.leaseEpoch());
            return true;
        } catch (com.securityexpert.nexus.ui2.worker.JobCancellationScope.Cancelled cancelled) {
            return true;
        } finally {
            heartbeat.cancel(false);
            if (leaseRepository.cancellationRequested(claimed.jobId(), claimed.leaseEpoch())) {
                leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(),
                    com.securityexpert.nexus.ui2.jobs.JobState.EXECUTING, com.securityexpert.nexus.ui2.jobs.JobState.CANCELLED,
                    "system:worker", "job_cancel_finish", "CANCELLED");
            }
        }
    }

    /**
     * V458, the last check before contact: a job queued before the reads of its manager were paused is rejected with the
     * closed reason, whatever its type, and nothing is sent to any device.
     */
    private boolean rejectedForPausedManager(ClaimedJob claimed) {
        if (!leaseRepository.managerReadsPaused(claimed.jobId())) return false;
        leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(),
            com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED, com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,
            "system:worker", "job_claim_check_manager_reads", com.securityexpert.nexus.ui2.platform.ManagerReadsPaused.CODE);
        LOGGER.log(System.Logger.Level.INFO, "[WORKER_CLAIM] job " + claimed.jobId() + " rejected: "
            + com.securityexpert.nexus.ui2.platform.ManagerReadsPaused.CODE);
        return true;
    }

    private static final java.util.concurrent.ScheduledExecutorService HEARTBEATS =
            java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "job-lease-heartbeat");
                t.setDaemon(true);
                return t;
            });

    private java.util.concurrent.ScheduledFuture<?> scheduleHeartbeat(ClaimedJob claimed) {
        long periodSeconds = Math.max(5, leaseDuration.toSeconds() / 3);
        return HEARTBEATS.scheduleAtFixedRate(() -> {
            try {
                if (!leaseRepository.heartbeat(claimed.jobId(), claimed.leaseEpoch(), leaseDuration)) {
                    LOGGER.log(System.Logger.Level.WARNING, "[WORKER_HEARTBEAT] lease for job {0} epoch {1} is no longer "
                            + "ours; the run continues only until its next fenced write", claimed.jobId(), claimed.leaseEpoch());
                }
            } catch (RuntimeException e) {
                LOGGER.log(System.Logger.Level.WARNING, "[WORKER_HEARTBEAT] renewal failed: " + e.getMessage());
            }
        }, periodSeconds, periodSeconds, java.util.concurrent.TimeUnit.SECONDS);
    }

    private boolean executeClaimed(ClaimedJob claimed) {
        // job_id on every JSON log line written by this thread while the job runs (NEXUS_LOG_FORMAT=json).
        try (var jobLog = com.securityexpert.nexus.ui2.platform.logging.JobLogContext.open(String.valueOf(claimed.jobId()));
             var warnings = com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateWarnings.open()) {
            return executeWithCertificateWarnings(claimed);
        }
    }

    private boolean executeWithCertificateWarnings(ClaimedJob claimed) {
        long claimMs = System.currentTimeMillis();
        long startNanos = System.nanoTime();
        Optional<JobRow> jobOpt = jobRecordDao.find(claimed.jobId());
        if (jobOpt.isEmpty()) {
            LOGGER.log(System.Logger.Level.WARNING, "Claimed job has no row: " + claimed.jobId());
            return true;
        }
        JobRow job = jobOpt.get();
        com.securityexpert.nexus.ui2.platform.logging.JobLogContext.setJobKind(job.capabilityId());
        LOGGER.log(System.Logger.Level.INFO,
                "[WORKER_CLAIM] Worker {0} claimed job {1} ({2}) for device {3} leaseEpoch={4}",
                workerId, claimed.jobId(), job.capabilityId(), job.targetDeviceId(), claimed.leaseEpoch());

        if ("cp_policy_collect".equals(job.capabilityId()) || "pan_policy_collect".equals(job.capabilityId())) {
            try {
                if (policyCollection == null || !"discovery_run".equals(job.targetKind())) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "policy_collect_rejected");
                    recordJobMetrics(claimed.jobId(), job.capabilityId(), startNanos, "REJECTED");
                } else {
                    policyCollection.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetRef());
                    recordJobMetrics(claimed.jobId(), job.capabilityId(), startNanos, "COMPLETED");
                }
            } catch (RuntimeException e) {
                recordJobMetrics(claimed.jobId(), job.capabilityId(), startNanos, "FAILED");
                throw e;
            }
            return true;
        }

        // 14F DR-1: a discovery job's target is a discovery_run row, not a device -- dispatched before any
        // device/endpoint resolution below, which would otherwise crash on a job with no target_device_id.
        if (DiscoveryCapabilityIds.isDiscoveryCapability(job.capabilityId())) {
            boolean discoveryFailed = false;
            try {
                discoveryJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetRef());
            } catch (RuntimeException e) {
                discoveryFailed = true;
                throw e;
            } finally {
                recordJobMetrics(claimed.jobId(), job.capabilityId(), startNanos, discoveryFailed ? "FAILED" : "COMPLETED");
                long totalJobTime = System.currentTimeMillis() - claimMs;
                LOGGER.log(System.Logger.Level.INFO,
                        "[WORKER_RELEASE] Worker {0} finished discovery job {1} in {2}ms",
                        workerId, claimed.jobId(), totalJobTime);
            }
            return true;
        }

        Optional<DeviceRecord> deviceOpt = deviceRepository.find(job.targetDeviceId());
        if (deviceOpt.isEmpty()) {
            LOGGER.log(System.Logger.Level.WARNING, "Claimed job targets an unknown device: " + job.targetDeviceId());
            leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                    com.securityexpert.nexus.ui2.jobs.JobState.FAILED, "system:worker", "claim_device_check",
                    "claimed job targets an unknown device: " + job.targetDeviceId());
            recordJobMetrics(claimed.jobId(), job.capabilityId(), startNanos, "FAILED");
            return true;
        }
        DeviceRecord device = deviceOpt.get();

        Optional<EndpointRecord> endpointOpt = deviceRepository.findEndpointByDeviceId(job.targetDeviceId());
        if (endpointOpt.isEmpty()) {
            LOGGER.log(System.Logger.Level.WARNING, "Claimed job device has no endpoint: " + job.targetDeviceId());
            leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                    com.securityexpert.nexus.ui2.jobs.JobState.FAILED, "system:worker", "claim_endpoint_check",
                    "claimed job's device has no endpoint: " + job.targetDeviceId());
            recordJobMetrics(claimed.jobId(), job.capabilityId(), startNanos, "FAILED");
            return true;
        }
        EndpointRecord endpoint = endpointOpt.get();

        boolean unhandledFailure = false;
        try {
            if ("cp_cluster_failover".equals(job.capabilityId())) {
                if (cpFailoverExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(),
                        com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker",
                        "cp_failover_claim_check","EXECUTOR_UNAVAILABLE");
                } else cpFailoverExecutor.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if ("cp_failover_readiness".equals(job.capabilityId())) {
                if (cpFailoverExecutor == null) leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),
                    com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,
                    "system:worker","cp_readiness_claim_check","EXECUTOR_UNAVAILABLE");
                else cpFailoverExecutor.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if ("pan_cluster_failover".equals(job.capabilityId())) {
                if (panFailoverExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(),
                        com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker",
                        "pan_failover_claim_check","EXECUTOR_UNAVAILABLE");
                } else panFailoverExecutor.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if (com.securityexpert.nexus.ui2.persistence.failover.JooqPanConfigSyncRepository.JOB_TYPE.equals(job.capabilityId())) {
                if (panConfigSyncExecutor == null) leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),
                    com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,
                    "system:worker","pan_config_sync_claim_check","EXECUTOR_UNAVAILABLE");
                else panConfigSyncExecutor.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if (ASA_FAILOVER_READINESS.equals(job.capabilityId())) {
                if (asaFailoverExecutor == null) leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),
                    com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,
                    "system:worker","asa_readiness_claim_check","EXECUTOR_UNAVAILABLE");
                else asaFailoverExecutor.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if (FGT_FAILOVER_EXECUTION.equals(job.capabilityId())) {
                if (fgtFailoverExecution == null) leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),
                    com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,
                    "system:worker","fgt_failover_claim_check","EXECUTOR_UNAVAILABLE");
                else fgtFailoverExecution.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if (FGT_FAILOVER_READINESS.equals(job.capabilityId())) {
                if (fgtFailoverExecutor == null) leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),
                    com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,
                    "system:worker","fgt_readiness_claim_check","EXECUTOR_UNAVAILABLE");
                else fgtFailoverExecutor.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if ("pan_failover_readiness".equals(job.capabilityId())) {
                if (panFailoverExecutor == null) leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),
                    com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,
                    "system:worker","pan_readiness_claim_check","EXECUTOR_UNAVAILABLE");
                else panFailoverExecutor.execute(claimed.jobId(),claimed.leaseEpoch());
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.DiagnosticRead.CAPABILITY.equals(job.capabilityId())) {
                if (readDiagnosticExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","diagnostic_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    readDiagnosticExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),"management_server".equals(device.role()) ? 22 : portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.PanSyslogMeasure.CAPABILITY.equals(job.capabilityId())) {
                if (panSyslogMeasureExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","syslog_measure_claim_check","EXECUTOR_UNAVAILABLE");
                } else panSyslogMeasureExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId());
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.systemlog.CpSystemLogCollect.CAPABILITY.equals(job.capabilityId())) {
                if (cpSystemLogCollectExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","syslog_collect_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    cpSystemLogCollectExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.supportbundle.CpSupportBundle.CAPABILITY.equals(job.capabilityId())) {
                if (cpSupportBundleExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","support_bundle_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    cpSupportBundleExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.supportbundle.PanSupportBundle.CAPABILITY.equals(job.capabilityId())) {
                if (panSupportBundleExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","support_bundle_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    panSupportBundleExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.supportbundle.AsaSupportBundle.CAPABILITY.equals(job.capabilityId())) {
                if (asaSupportBundleExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","support_bundle_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    asaSupportBundleExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.supportbundle.FgtSupportBundle.CAPABILITY.equals(job.capabilityId())) {
                if (fgtSupportBundleExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","support_bundle_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    fgtSupportBundleExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.systemlog.CpSpikeLayoutReview.CAPABILITY.equals(job.capabilityId())) {
                if (cpSpikeLayoutReviewExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","spike_review_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    cpSpikeLayoutReviewExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.CAPABILITY.equals(job.capabilityId())) {
                if (cpHitCountRetentionExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","cp_retention_measurement_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    cpHitCountRetentionExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),"management_server".equals(device.role()) ? 22 : portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.CAPABILITY.equals(job.capabilityId())) {
                if (f5CommandMeasurementExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","f5_measurement_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    f5CommandMeasurementExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),httpsPortOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.CAPABILITY.equals(job.capabilityId())) {
                if (f5SshMeasurementExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","f5_ssh_measurement_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    // The unit is registered by its HTTPS endpoint; this job uses SSH on the same address.
                    f5SshMeasurementExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.SSH_PORT,
                        device.credentialReferenceId());
                }
                return true;
            }
            boolean f5Confirm = ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP.equals(job.capabilityId());
            if (f5Confirm || com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.CAPABILITY.equals(job.capabilityId())) {
                if (f5SourceExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker",
                            f5Confirm ? "confirm_claim_time_device_check" : "f5_read_claim_check", "EXECUTOR_UNAVAILABLE");
                } else if (f5Confirm) {
                    // The unit is registered by its HTTPS endpoint; the confirm and the read use SSH on the same address.
                    f5SourceExecutor.confirm(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.SSH_PORT,
                            device.credentialReferenceId());
                } else {
                    f5SourceExecutor.read(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.SSH_PORT,
                            device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.CAPABILITY.equals(job.capabilityId())) {
                if (citrixAdcCommandMeasurementExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","citrix_measurement_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    citrixAdcCommandMeasurementExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),httpsPortOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            // Cisco router command trial (V456): hand-started only, one SSH session on the registered endpoint.
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.CAPABILITY.equals(job.capabilityId())) {
                if (routerCommandTrialExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "router_trial_claim_check",
                            "EXECUTOR_UNAVAILABLE");
                } else {
                    routerCommandTrialExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()), device.credentialReferenceId());
                }
                return true;
            }
            // Cisco NX-OS switch (V442): its own confirm and read, both over SSH; never the generic confirm or inventory paths.
            boolean nxosConfirm = ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS.equals(job.capabilityId());
            if (nxosConfirm || com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.CAPABILITY.equals(job.capabilityId())) {
                if (nxosSwitchExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "nxos_switch_claim_check",
                            "EXECUTOR_UNAVAILABLE");
                } else if (nxosConfirm) {
                    nxosSwitchExecutor.confirm(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()), device.credentialReferenceId());
                } else {
                    nxosSwitchExecutor.read(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()), device.credentialReferenceId());
                }
                return true;
            }
            // Cisco IOS XR and IOS routers (V459): their own confirm and read over SSH.
            boolean routerConfirm = ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ROUTER.equals(job.capabilityId());
            if (routerConfirm || com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead.CAPABILITY.equals(job.capabilityId())) {
                if (ciscoRouterExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "cisco_router_claim_check",
                            "EXECUTOR_UNAVAILABLE");
                } else if (routerConfirm) {
                    ciscoRouterExecutor.confirm(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()), device.credentialReferenceId());
                } else {
                    ciscoRouterExecutor.read(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()), device.credentialReferenceId());
                }
                return true;
            }
            // Its own job and executor, so a failure of the text read never touches the eight-command read.
            if (com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead.CAPABILITY.equals(job.capabilityId())) {
                if (nxosSwitchConfigExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "nxos_configuration_claim_check",
                            "EXECUTOR_UNAVAILABLE");
                } else {
                    nxosSwitchConfigExecutor.read(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()), device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.CAPABILITY.equals(job.capabilityId())) {
                if (nexusCommandMeasurementExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","nexus_measurement_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    nexusCommandMeasurementExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.CAPABILITY.equals(job.capabilityId())) {
                if (apicCommandMeasurementExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","apic_measurement_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    apicCommandMeasurementExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),httpsPortOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.CAPABILITY.equals(job.capabilityId())
                    || ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC.equals(job.capabilityId())) {
                if (apicSourceExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "apic_read_claim_check",
                            "EXECUTOR_UNAVAILABLE");
                } else if (ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC.equals(job.capabilityId())) {
                    apicSourceExecutor.confirm(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), httpsPortOf(endpoint.addressRef()), device.credentialReferenceId());
                } else {
                    apicSourceExecutor.read(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), httpsPortOf(endpoint.addressRef()), device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.CAPABILITY.equals(job.capabilityId())
                    || ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC.equals(job.capabilityId())) {
                if (netscalerSourceExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "netscaler_read_claim_check",
                            "EXECUTOR_UNAVAILABLE");
                } else if (ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC.equals(job.capabilityId())) {
                    netscalerSourceExecutor.confirm(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), httpsPortOf(endpoint.addressRef()), device.credentialReferenceId());
                } else {
                    netscalerSourceExecutor.read(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            hostOf(endpoint.addressRef()), httpsPortOf(endpoint.addressRef()), device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.pathvalidation.PathValidation.CAPABILITY.equals(job.capabilityId())) {
                if (pathValidationExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","path_validation_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    pathValidationExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.staticroute.StaticRoutePreview.CAPABILITY.equals(job.capabilityId())) {
                if (staticRoutePreviewExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","static_route_preview_claim_check","EXECUTOR_UNAVAILABLE");
                } else {
                    staticRoutePreviewExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId(),
                        hostOf(endpoint.addressRef()),portOf(endpoint.addressRef()),device.credentialReferenceId());
                }
                return true;
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.PanSystemLogCollect.CAPABILITY.equals(job.capabilityId())) {
                if (panSystemLogCollectExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(),claimed.leaseEpoch(),com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                        com.securityexpert.nexus.ui2.jobs.JobState.REJECTED,"system:worker","syslog_collect_claim_check","EXECUTOR_UNAVAILABLE");
                } else panSystemLogCollectExecutor.execute(claimed.jobId(),claimed.leaseEpoch(),job.targetDeviceId());
                return true;
            }
            if (JobAdmissionService.FMG_INTERFACE_DETAIL.equals(job.capabilityId())) {
                if (diagnosticJobExecutor == null || !"fortinet".equals(device.vendorHint())
                        || !"management_server".equals(device.role())) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(),
                            com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "diagnostic_claim_check",
                            "DIAGNOSTIC_TARGET_UNAVAILABLE");
                    return true;
                }
                diagnosticJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                        new com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient.Target(
                                hostOf(endpoint.addressRef()), httpsPortOf(endpoint.addressRef(), "fortimanager")),
                        device.credentialReferenceId());
                return true;
            }
            if (ConfirmCapabilityIds.DEVICE_CONFIRM_HTTPS.equals(job.capabilityId())
                    || ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ASA.equals(job.capabilityId())
                    || ConfirmCapabilityIds.DEVICE_CONFIRM_FORTIGATE.equals(job.capabilityId())) {
                if (httpsConfirmJobExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.FAILED, "system:worker", "claim_https_check",
                            "no HTTPS confirm executor in this worker");
                    return true;
                }
                // A Radware management server is a Cyber Controller: its confirm is the REST login and device list (V67).
                String httpsVendor = httpsVendorOf(device.vendorHint(), device.role());
                httpsConfirmJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(), httpsVendor,
                        new com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient.Target(hostOf(endpoint.addressRef()),
                                httpsPortOf(endpoint.addressRef(), httpsVendor)), device.credentialReferenceId());
                return true;
            }
            if (InventoryCapabilityIds.HTTPS_INVENTORY_COLLECT.equals(job.capabilityId())
                    || InventoryCapabilityIds.ASA_INVENTORY_COLLECT.equals(job.capabilityId())
                    || InventoryCapabilityIds.FGT_INVENTORY_COLLECT.equals(job.capabilityId())) {
                if (httpsInventoryJobExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.FAILED, "system:worker", "claim_https_check",
                            "no HTTPS inventory executor in this worker");
                    return true;
                }
                String httpsVendor = httpsVendorOf(device.vendorHint(), device.role());
                httpsInventoryJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(), httpsVendor,
                        new com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient.Target(hostOf(endpoint.addressRef()),
                                httpsPortOf(endpoint.addressRef(), httpsVendor)), device.credentialReferenceId());
                return true;
            }
            if (BackupCapabilityIds.HTTPS_VENDOR_BACKUP.equals(job.capabilityId())
                    || BackupCapabilityIds.ASA_CONFIG_BACKUP.equals(job.capabilityId())
                    || BackupCapabilityIds.FGT_CONFIG_BACKUP.equals(job.capabilityId())) {
                BackupRequest httpsRequest = new BackupRequest(new ConnectionTarget(endpoint.endpointId(), hostOf(endpoint.addressRef()),
                        httpsPortOf(endpoint.addressRef(), httpsVendorOf(device.vendorHint(), device.role()))),
                        Optional.ofNullable(device.credentialReferenceId()), "https");
                backupJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(), httpsRequest, job.capabilityId());
                return true;
            }
            if (InventoryCapabilityIds.isInventoryCapability(job.capabilityId())) {
                Optional<String> inventoryModelHint = modelOrPlatform(job.targetDeviceId());
                InventoryRequest inventoryRequest = buildInventoryRequest(job.capabilityId(), endpoint.endpointId(),
                        endpoint.addressRef(), device.credentialReferenceId(), inventoryModelHint,
                        "management_server".equals(device.role()));
                inventoryJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(), inventoryRequest,
                        false);
                return true;
            }

            if (ConfigurationCapabilityIds.isConfigurationCapability(job.capabilityId())) {
                ConfigurationRequest configurationRequest = buildConfigurationRequest(job.capabilityId(),
                        endpoint.endpointId(), endpoint.addressRef(), device.credentialReferenceId());
                configurationJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                        configurationRequest, false);
                return true;
            }

            if (BackupCapabilityIds.RDW_CC_CONFIG_BACKUP.equals(job.capabilityId())) {
                // V69: the Cyber Controller's own login credential, SSH on 22 whatever port its HTTPS address carries.
                String host = hostOf(endpoint.addressRef());
                String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(host, DEFAULT_SSH_PORT);
                BackupRequest ccRequest = new BackupRequest(new ConnectionTarget(endpoint.endpointId(), host, DEFAULT_SSH_PORT),
                        Optional.ofNullable(device.credentialReferenceId()), trustRuleRef);
                backupJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(), ccRequest, job.capabilityId());
                return true;
            }
            if (BackupCapabilityIds.CREDENTIAL_CANARY.equals(job.capabilityId())) {
                if (credentialCanaryExecutor == null) {
                    leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(), com.securityexpert.nexus.ui2.jobs.JobState.CLAIMED,
                            com.securityexpert.nexus.ui2.jobs.JobState.REJECTED, "system:worker", "credential_canary_claim_check", "EXECUTOR_UNAVAILABLE");
                } else {
                    // The same connection target, trust rule and distinct backup credential the backup itself uses (BK-11).
                    String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                            hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()));
                    credentialCanaryExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(),
                            new BackupRequest(new ConnectionTarget(endpoint.endpointId(), hostOf(endpoint.addressRef()),
                                    portOf(endpoint.addressRef())), backupCredentialRef, trustRuleRef));
                }
                return true;
            }
            if (BackupCapabilityIds.isBackupCapability(job.capabilityId())) {
                // BK-11: the distinct backup credential, never device.credentialReferenceId() (the collection credential).
                String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                        hostOf(endpoint.addressRef()), portOf(endpoint.addressRef()));
                BackupRequest backupRequest = new BackupRequest(
                        new ConnectionTarget(endpoint.endpointId(), hostOf(endpoint.addressRef()), portOf(endpoint.addressRef())),
                        backupCredentialRef, trustRuleRef);
                backupJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(), backupRequest, job.capabilityId());
                return true;
            }

            Optional<String> modelHint = modelOrPlatform(job.targetDeviceId());
            // A Panorama is confirmed over the same capability as a firewall, but only a Panorama may still be sent
            // show system info (PO 2026-10-21): the role travels with the request.
            boolean managementServer = "management_server".equals(device.role());
            ConfirmRequest primaryRequest = buildRequest(job.capabilityId(), endpoint.endpointId(), endpoint.addressRef(),
                    device.credentialReferenceId(), modelHint, managementServer);
            var peerRequestFactory = peerRequestFactoryFor(job.capabilityId(), device.credentialReferenceId(), managementServer);

            confirmJobExecutor.execute(claimed.jobId(), claimed.leaseEpoch(), job.targetDeviceId(), primaryRequest,
                    peerRequestFactory, false);
            return true;
        } catch (Throwable t) {
            unhandledFailure = true;
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(t);
            LOGGER.log(System.Logger.Level.ERROR,
                    "Worker {0} caught unhandled error executing job {1}: {2}",
                    workerId, claimed.jobId(), t.getMessage(), t);
            try {
                leaseRepository.transitionState(claimed.jobId(), claimed.leaseEpoch(),
                        com.securityexpert.nexus.ui2.jobs.JobState.EXECUTING, com.securityexpert.nexus.ui2.jobs.JobState.FAILED,
                        "system:worker", "unhandled_exception", "unhandled_exception: " + t.getMessage());
            } catch (Exception transitionEx) {
                LOGGER.log(System.Logger.Level.ERROR,
                        "Failed to transition job {0} to FAILED: {1}",
                        claimed.jobId(), transitionEx.getMessage());
            }
            throw t;
        } finally {
            recordJobMetrics(claimed.jobId(), job.capabilityId(), startNanos, unhandledFailure ? "FAILED" : "COMPLETED");
            long totalJobTime = System.currentTimeMillis() - claimMs;
            LOGGER.log(System.Logger.Level.INFO,
                    "[WORKER_RELEASE] Worker {0} finished job {1} in {2}ms",
                    workerId, claimed.jobId(), totalJobTime);
        }
    }

    private void recordJobMetrics(String jobId, String capabilityId, long startNanos, String fallbackState) {
        try {
            String state = fallbackState;
            Optional<JobRow> latest = jobRecordDao.find(jobId);
            if (latest.isPresent() && latest.get().state() != null
                    && !"CLAIMED".equals(latest.get().state()) && !"EXECUTING".equals(latest.get().state())) {
                state = latest.get().state();
            }
            Duration elapsed = Duration.ofNanos(Math.max(0L, System.nanoTime() - startNanos));
            com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.recordJobState(capabilityId, state);
            com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.recordJobDuration(capabilityId, state, elapsed);
        } catch (RuntimeException ignored) {
            // metrics never break job execution
        }
    }

    private InventoryRequest buildInventoryRequest(String capabilityId, String endpointId, String addressRef,
            String credentialRef, Optional<String> modelHint, boolean managementServer) {
        if (InventoryCapabilityIds.CP_INVENTORY_COLLECT.equals(capabilityId)) {
            String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                    hostOf(addressRef), portOf(addressRef));
            ConnectionTarget target = new ConnectionTarget(endpointId, hostOf(addressRef), portOf(addressRef));
            return managementServer
                    ? InventoryRequest.checkPointManagementServer(target, credentialRef, trustRuleRef, modelHint)
                    : InventoryRequest.checkPoint(target, credentialRef, trustRuleRef, modelHint);
        }
        if (InventoryCapabilityIds.PAN_INVENTORY_COLLECT.equals(capabilityId)) {
            return managementServer ? InventoryRequest.panorama(new ApiTarget(endpointId, addressRef), credentialRef)
                    : InventoryRequest.paloAlto(new ApiTarget(endpointId, addressRef), credentialRef);
        }
        throw new IllegalStateException("claimed job for an inventory capability the worker does not recognize: "
                + capabilityId);
    }

    private ConfigurationRequest buildConfigurationRequest(String capabilityId, String endpointId, String addressRef,
            String credentialRef) {
        if (ConfigurationCapabilityIds.CP_CONFIGURATION_COLLECT.equals(capabilityId)) {
            String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                    hostOf(addressRef), portOf(addressRef));
            return ConfigurationRequest.checkPoint(new ConnectionTarget(endpointId, hostOf(addressRef), portOf(addressRef)),
                    credentialRef, trustRuleRef);
        }
        if (ConfigurationCapabilityIds.PAN_CONFIGURATION_COLLECT.equals(capabilityId)) {
            return ConfigurationRequest.paloAlto(new ApiTarget(endpointId, addressRef), credentialRef);
        }
        if (ConfigurationCapabilityIds.FGT_CONFIGURATION_COLLECT.equals(capabilityId)) {
            String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                    hostOf(addressRef), portOf(addressRef));
            return ConfigurationRequest.fortiGate(new ConnectionTarget(endpointId, hostOf(addressRef), portOf(addressRef)),
                    credentialRef, trustRuleRef);
        }
        if (ConfigurationCapabilityIds.ASA_CONFIGURATION_COLLECT.equals(capabilityId)) {
            String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                    hostOf(addressRef), portOf(addressRef));
            return ConfigurationRequest.ciscoAsa(new ConnectionTarget(endpointId, hostOf(addressRef), portOf(addressRef)),
                    credentialRef, trustRuleRef);
        }
        if (ConfigurationCapabilityIds.PROXYSG_CONFIGURATION_COLLECT.equals(capabilityId)) {
            return ConfigurationRequest.proxySg(new ConnectionTarget(endpointId, hostOf(addressRef),
                    httpsPortOf(addressRef, "bluecoat_proxysg")));
        }
        throw new IllegalStateException("claimed job for a configuration capability the worker does not recognize: "
                + capabilityId);
    }

    private PeerFollowResolver.ConfirmRequestFactory peerRequestFactoryFor(String capabilityId, String credentialRef,
            boolean managementServer) {
        if (ConfirmCapabilityIds.DEVICE_CONFIRM_CHECK_POINT.equals(capabilityId)) {
            return managementAddress -> {
                String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                        managementAddress, DEFAULT_SSH_PORT);
                return ConfirmRequest.checkPoint(
                        new ConnectionTarget(UUID.randomUUID().toString(), managementAddress, DEFAULT_SSH_PORT),
                        credentialRef, trustRuleRef);
            };
        }
        return managementAddress -> buildRequest(capabilityId, "peer", managementAddress, credentialRef, Optional.empty(),
                managementServer);
    }

    private ConfirmRequest buildRequest(String capabilityId, String endpointId, String addressRef,
            String credentialRef, Optional<String> modelHint, boolean managementServer) {
        if (ConfirmCapabilityIds.DEVICE_CONFIRM_CHECK_POINT.equals(capabilityId)) {
            String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver.scopeRef(
                    hostOf(addressRef), portOf(addressRef));
            return ConfirmRequest.checkPoint(new ConnectionTarget(endpointId, hostOf(addressRef), portOf(addressRef)),
                    credentialRef, trustRuleRef, modelHint);
        }
        if (ConfirmCapabilityIds.DEVICE_CONFIRM_PALO_ALTO.equals(capabilityId)) {
            return managementServer ? ConfirmRequest.panorama(new ApiTarget(endpointId, addressRef), credentialRef)
                    : ConfirmRequest.paloAlto(new ApiTarget(endpointId, addressRef), credentialRef);
        }
        throw new IllegalStateException("claimed job for a capability the worker does not recognize: " + capabilityId);
    }

    private static String hostOf(String addressRef) {
        return com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.host(addressRef);
    }
    private static int portOf(String addressRef) {
        return com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.port(addressRef, DEFAULT_SSH_PORT);
    }
}
