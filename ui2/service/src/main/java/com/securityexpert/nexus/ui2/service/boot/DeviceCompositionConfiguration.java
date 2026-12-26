package com.securityexpert.nexus.ui2.service.boot;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import java.util.List;
import java.util.Optional;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.capability.Capability;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistryLoader;
import com.securityexpert.nexus.ui2.capability.CapabilitySpec;
import com.securityexpert.nexus.ui2.capability.CapabilityStep;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.MaturityState;
import com.securityexpert.nexus.ui2.capability.StepKind;
import com.securityexpert.nexus.ui2.capability.TransportKind;
import com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.ConfigurationCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.DiscoveryCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.InventoryCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionRepository;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.admission.PersistenceJobAdmissionRepository;
import com.securityexpert.nexus.ui2.jobs.capability.PersistenceGateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentReadPort;
import com.securityexpert.nexus.ui2.jobs.device.PersistenceDeviceEnrollmentReadPort;
import com.securityexpert.nexus.ui2.jobs.discovery.DiscoveryRunReadPort;
import com.securityexpert.nexus.ui2.jobs.discovery.PersistenceDiscoveryRunReadPort;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactManifestRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupArtefactManifestRepository;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDiscoveryMatchRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.JooqCredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceDiscoveryMatchRepository;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationNotificationRepository;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.persistence.device.configuration.JooqConfigurationNotificationRepository;
import com.securityexpert.nexus.ui2.persistence.device.configuration.JooqDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.JooqDeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRunRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.JooqDiscoveryRunRepository;
import com.securityexpert.nexus.ui2.persistence.gates.JooqGateRegistryDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.service.device.DeviceAddSingleService;
import com.securityexpert.nexus.ui2.service.device.DeviceDeletionService;
import com.securityexpert.nexus.ui2.service.device.DeviceQueryService;
import com.securityexpert.nexus.ui2.service.device.DeviceRegistrationService;
import com.securityexpert.nexus.ui2.service.device.backup.BackupCollectService;
import com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationCollectService;
import com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationQueryService;
import com.securityexpert.nexus.ui2.service.device.inventory.InventoryCollectService;
import com.securityexpert.nexus.ui2.service.device.inventory.InventoryQueryService;
import com.securityexpert.nexus.ui2.service.discovery.DiscoveryRunService;

/**
 * Composition root for single-device add and its two read routes (WORKER.md
 * "Composition"): wires {@link JobAdmissionService} for the first time in
 * {@code service} (SESSION_START baseline: "No JobAdmissionService bean is
 * wired in the service composition today") alongside the {@code devices}/
 * {@code jobs} read/list beans the new controller needs.
 *
 * <p>{@link #deviceCapabilityRegistry} duplicates {@code worker}'s own
 * {@code ConfirmCapabilities}/{@code InventoryCapabilities} builders rather
 * than depending on them: {@code service} may never import a {@code
 * worker} class (DIR-2). The enrollment confirm capabilities stay the
 * gate-free connect/disconnect placeholder they always were (unchanged by
 * NXS-LOCAL-0164, out of this movement's scope); the two inventory
 * capabilities now carry the real 14D CF-3/14E PF-1 literals with real
 * gate references, resolved against the real {@code gate_registry} table
 * (V15-seeded) through {@link PersistenceGateRegistryPort} -- the same
 * literal set {@code worker.inventory.InventoryReadPlan}/{@code
 * InventoryCapabilities} carry, duplicated here because {@code service}
 * cannot import {@code worker}. Keep all three in sync if any capability's
 * id/vendor/transport/literal set ever changes.</p>
 */
@Configuration
public class DeviceCompositionConfiguration {

    @Bean
    public com.securityexpert.nexus.ui2.persistence.lifecycle.LifecycleCatalogRepository lifecycleCatalogRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.lifecycle.JooqLifecycleCatalogRepository(transactionBoundary);
    }

    /** The vendor side of the lifecycle catalog (V219, docs/design/LIFECYCLE_CATALOG_SOURCES_CONTRACT.md). */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.lifecycle.LifecycleVendorRepository lifecycleVendorRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.lifecycle.JooqLifecycleVendorRepository(transactionBoundary);
    }

    /** The advisory store (V205, docs/design/ADVISORY_MATCHING_CONTRACT.md section 5). */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository advisoryRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.advisory.JooqAdvisoryRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.lifecycle.DeviceLifecycleRepository deviceLifecycleRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.lifecycle.JooqDeviceLifecycleRepository(transactionBoundary);
    }

    // Mirrors worker.inventory.InventoryReadPlan.CHECK_POINT_PHYSICAL_READS
    // exactly (14D CF-3, CF-2's bare/physical form) -- kept here only
    // because DIR-2 forbids importing that worker class from service.
    private static final List<String> CHECK_POINT_PHYSICAL_READS = List.of(
            "fw getifs", "ip -4 addr show", "ip -4 route show table all", "cphaprob stat", "cphaprob -a if", "vsx stat -v");

    // Mirrors worker.inventory.InventoryReadPlan.PALO_ALTO_BASE_STEPS exactly (14E PF-1). The identity read is
    // type=version (gate row pan_identity_version, V172): show system info is retired for firewalls by the PO on
    // 2026-10-21 (PanSystemInfoRetirement, gate row BLOCKED by V171).
    private static final List<String> PALO_ALTO_BASE_STEPS = List.of(
            "type=version", "<show><high-availability><state/></high-availability></show>",
            "<show><interface>all</interface></show>", "<show><routing><route/></routing></show>");

    // Mirrors worker.configuration.ConfigurationReadPlan.CHECK_POINT_IDENTITY_READS + CP_SHOW_CONFIGURATION (14G CG-1).
    private static final List<String> CHECK_POINT_CONFIGURATION_READS = List.of(
            "clish -c 'show hostname'", "clish -c 'show version all'", "clish -c 'cpstat os -f hw_info'",
            "clish -c 'show configuration'");

    // Mirrors worker.configuration.ConfigurationReadPlan's Palo Alto literals (14G CG-4): the identity refresh is
    // type=version (V172), not the show system info the PO retired for firewalls on 2026-10-21.
    private static final List<String> PALO_ALTO_CONFIGURATION_READS = List.of(
            "type=version", "type=config&action=show&xpath=/config",
            "<show><config><effective-running/></config></show>", "<show><config><merged/></config></show>");

    // Mirrors worker.backup.BackupReadPlan's exec/poll literals exactly (14H
    // section 5 entries 1, 2, 3, 6, 7 -- entry 4 is governed but not issued,
    // entry 5's SFTP fetch is gate_not_applicable, neither is a step here).
    private static final List<String> CHECK_POINT_BACKUP_LITERALS = List.of("clish -c \"show diskspace\"",
            "clish -c \"add backup local\"", "clish -c \"show backup status\"", "sha256sum <name>",
            "clish -c \"delete backup <name>\"");

    @Bean
    public DeviceRepository deviceRepository(TransactionBoundary transactionBoundary) {
        return new JooqDeviceRepository(transactionBoundary);
    }

    /** M-07: one start-up warning with the number of stored Palo Alto endpoints that name plain http://. Never rewrites them. */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.PlainHttpPaloAltoEndpointCount plainHttpPaloAltoEndpointCount(
            TransactionBoundary transactionBoundary) {
        var count = new com.securityexpert.nexus.ui2.persistence.device.PlainHttpPaloAltoEndpointCount(transactionBoundary);
        PlainHttpEndpointStartupWarning.warnIfAny(count::count);
        return count;
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository cpFailoverRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository(transactionBoundary);
    }

    /** PAN HA configuration sync records (V178; docs/design/PAN_CONFIG_SYNC_REMEDIATION_2026_10_24.md). */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.failover.JooqPanConfigSyncRepository panConfigSyncRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.failover.JooqPanConfigSyncRepository(transactionBoundary);
    }

    /** Device IDs and their hostnames for the masking layer, so two devices never share a pseudonym (F-1, 2026-10-18). */
    @Bean
    public com.securityexpert.nexus.ui2.service.privacy.MaskingDeviceDirectory maskingDeviceDirectory(
            DeviceRepository deviceRepository) {
        return () -> deviceRepository.listNameIdentities().stream()
                .map(d -> new com.securityexpert.nexus.ui2.service.privacy.MaskingDeviceDirectory.Entry(
                        d.deviceId(), d.hostname().orElse(null), d.clusterMemberRef().orElse(null)))
                .toList();
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.privacy.PseudonymRegistry pseudonymRegistry(TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.service.privacy.JooqPseudonymRegistry(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository deviceSecretReferenceRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDeviceSecretReferenceRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository devicePolicyInstallRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDevicePolicyInstallRepository(transactionBoundary);
    }

    /** V229: the zone names of each Palo Alto virtual system, joined into the policy analysis (PolicyQueryService). */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.PanVsysZoneRepository panVsysZoneRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqPanVsysZoneRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheckRepository deviceIdentityCheckRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDeviceIdentityCheckRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository devicePlatformFactsRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDevicePlatformFactsRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DeviceSoftwareHistoryRepository deviceSoftwareHistoryRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDeviceSoftwareHistoryRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DeviceInstallEventRepository deviceInstallEventRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDeviceInstallEventRepository(transactionBoundary);
    }

    @Bean
    public CredentialReferenceRepository credentialReferenceRepository(TransactionBoundary transactionBoundary) {
        return new JooqCredentialReferenceRepository(transactionBoundary);
    }

    @Bean
    public DeviceRegistrationService deviceRegistrationService(DeviceRepository deviceRepository,
            CredentialReferenceRepository credentialReferenceRepository) {
        return new DeviceRegistrationService(deviceRepository, credentialReferenceRepository);
    }

    @Bean
    public JobRecordDao jobRecordDao(TransactionBoundary transactionBoundary) {
        return new JooqJobRecordDao(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository systemLogMeasurementRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.diagnostic.JooqSystemLogMeasurementRepository(transactionBoundary);
    }

    @Bean
    public GateRegistryPort gateRegistryPort(TransactionBoundary transactionBoundary) {
        return new PersistenceGateRegistryPort(new JooqGateRegistryDao(transactionBoundary));
    }

    @Bean
    public CapabilityRegistry deviceCapabilityRegistry(GateRegistryPort gateRegistryPort) {
        return CapabilityRegistry.of(List.of(
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_CHECK_POINT, "check_point", "cp_gaia_gateway",
                        TransportKind.SSH_EXEC),
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_PALO_ALTO, "palo_alto", "pan_firewall",
                        TransportKind.PAN_XML_API),
                // V64: HTTPS vendors -- confirm and backup run by the worker's HttpsVendorExecutor over the closed
                // request set in HttpsVendorPlan (gate rows V64); placeholder steps, as for discovery below.
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_HTTPS, "https_vendor", "https_appliance", TransportKind.HTTPS),
                confirmCapability(BackupCapabilityIds.HTTPS_VENDOR_BACKUP, "https_vendor", "https_appliance", TransportKind.HTTPS),
                // PO 2026-09-25: inventory for HTTPS vendors is its own job (HttpsInventoryJobExecutor), never a backup side effect.
                confirmCapability(InventoryCapabilityIds.HTTPS_INVENTORY_COLLECT, "https_vendor", "https_appliance", TransportKind.HTTPS),
                // Cisco ASA over SSH (CISCO_ASA_CONTRACT.md, gate rows V78): run by the worker's CiscoAsaExecutor.
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ASA, "cisco_asa", "cisco_asa_firewall", TransportKind.SSH_EXEC),
                confirmCapability(InventoryCapabilityIds.ASA_INVENTORY_COLLECT, "cisco_asa", "cisco_asa_firewall", TransportKind.SSH_EXEC),
                confirmCapability(BackupCapabilityIds.ASA_CONFIG_BACKUP, "cisco_asa", "cisco_asa_firewall", TransportKind.SSH_EXEC),
                confirmCapability(ConfigurationCapabilityIds.ASA_CONFIGURATION_COLLECT, "cisco_asa", "cisco_asa_firewall", TransportKind.SSH_EXEC),
                confirmCapability(ConfigurationCapabilityIds.PROXYSG_CONFIGURATION_COLLECT, "bluecoat", "proxysg", TransportKind.HTTPS),
                // FortiGate over SSH (FORTINET_CONTRACT.md, gate rows V80); a FortiManager uses the HTTPS jobs above.
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_FORTIGATE, "fortinet", "fortigate", TransportKind.SSH_EXEC),
                confirmCapability(InventoryCapabilityIds.FGT_INVENTORY_COLLECT, "fortinet", "fortigate", TransportKind.SSH_EXEC),
                confirmCapability(BackupCapabilityIds.FGT_CONFIG_BACKUP, "fortinet", "fortigate", TransportKind.SSH_EXEC),
                confirmCapability(ConfigurationCapabilityIds.FGT_CONFIGURATION_COLLECT, "fortinet", "fortigate", TransportKind.SSH_EXEC),
                com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates.capability(gateRegistryPort),
                fortiManagerDiagnosticCapability(gateRegistryPort),
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.DiagnosticRead.CAPABILITY,
                        "diagnostic", "reviewed_read", TransportKind.SSH_EXEC),
                // Path analysis A6 (V188): placeholder steps like diagnostic_read; the worker resolves each of the five
                // path_validation_* gates against the live registry before it sends anything.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.pathvalidation.PathValidation.CAPABILITY,
                        "path_validation", "reviewed_read", TransportKind.SSH_EXEC),
                // Operations static route phase R0 (V252): placeholder capability like path_validation; the worker
                // resolves each approved CLASS_0 ReadGate against the live registry before it sends anything.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.staticroute.StaticRoutePreview.CAPABILITY,
                        "static_route_preview", "reviewed_read", TransportKind.SSH_EXEC),
                com.securityexpert.nexus.ui2.jobs.diagnostic.PanSyslogMeasure.capability(gateRegistryPort),
                com.securityexpert.nexus.ui2.jobs.diagnostic.PanSystemLogCollect.capability(gateRegistryPort),
                com.securityexpert.nexus.ui2.jobs.systemlog.CpSystemLogCollect.capability(gateRegistryPort),
                com.securityexpert.nexus.ui2.jobs.supportbundle.CpSupportBundle.capability(gateRegistryPort),
                // Support bundle collection, steps S3-S5 (V237): placeholder capabilities like the other vendor jobs; the
                // worker resolves every P/A/F gate row against the live registry before it sends anything.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.supportbundle.PanSupportBundle.CAPABILITY, "palo_alto",
                        "pan_firewall", TransportKind.PAN_XML_API),
                confirmCapability(com.securityexpert.nexus.ui2.jobs.supportbundle.AsaSupportBundle.CAPABILITY, "cisco_asa",
                        "cisco_asa_firewall", TransportKind.SSH_EXEC),
                confirmCapability(com.securityexpert.nexus.ui2.jobs.supportbundle.FgtSupportBundle.CAPABILITY, "fortinet",
                        "fortigate", TransportKind.SSH_EXEC),
                com.securityexpert.nexus.ui2.jobs.systemlog.CpSpikeLayoutReview.capability(gateRegistryPort),
                // Cisco Nexus command measurement (PO 2026-12-16, V396): placeholder steps like the support bundles; the worker resolves
                // each enabled MEASUREMENT_ONLY row against the live registry, and refuses before any session when none is enabled.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                // Cisco router command trial (PO 2026-12-26, V456): placeholder steps like the Nexus measurement; the worker's
                // RouterCommandTrialJobExecutor resolves each MEASUREMENT_ONLY row of the router's kind before it logs in.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.VENDOR_IOSXR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.VENDOR_IOSXR, TransportKind.SSH_EXEC),
                // Cisco NX-OS switch enrolment and regular read (PO 2026-12-24, V442): placeholder steps; the worker's
                // NxosSwitchJobExecutor resolves each of the eight signed-off gate rows before it sends anything.
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS,
                        com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                confirmCapability(com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                // Cisco router confirm and regular read (PO 2026-12-26, V459): placeholder steps; the worker's
                // CiscoRouterReadJobExecutor resolves each signed-off gate row of the router's kind before it logs in.
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ROUTER,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.VENDOR_IOSXR,
                        com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead.platformRoleScope(
                                com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.VENDOR_IOSXR), TransportKind.SSH_EXEC),
                confirmCapability(com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.VENDOR_IOSXR,
                        com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead.platformRoleScope(
                                com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.VENDOR_IOSXR), TransportKind.SSH_EXEC),
                // Configuration text read of the one registered switch (PO 2026-12-24, V445): a placeholder step; the worker's
                // NxosSwitchConfigJobExecutor resolves the one signed-off gate row before it sends anything.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                // One-time Check Point hit-count retention measurement (PO 2026-12-16, V405): placeholder steps like the Nexus measurement;
                // the worker resolves the MEASUREMENT_ONLY row against the live registry and refuses before any session when the
                // domain setting is empty.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                // F5 BIG-IP command measurement (PO 2026-12-17, V408): placeholder steps like the Nexus measurement; the worker resolves
                // each enabled MEASUREMENT_ONLY row against the live registry, and refuses before any contact when none is enabled or
                // no bank-CA channel exists (2026-11-14 Q4; none in this build).
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.PLATFORM_ROLE_SCOPE, TransportKind.HTTPS),
                // F5 BIG-IP measurement over SSH (PO 2026-12-24, V437): placeholder steps like the Nexus measurement; the worker
                // resolves each enabled MEASUREMENT_ONLY tmsh row and refuses before any session when none is enabled.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                // F5 BIG-IP enrolment confirm (contract 2026-12-25 lane R5, V453): placeholder steps; the worker resolves the S1
                // SIGNED_OFF gate row against the live registry right before it sends the command.
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                // F5 BIG-IP regular read (contract 2026-12-25 lane R6, V455): placeholder steps; the worker resolves each of
                // the ten SIGNED_OFF gate rows against the live registry right before it sends the command.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.PLATFORM_ROLE_SCOPE, TransportKind.SSH_EXEC),
                // Cisco ACI APIC command measurement (PO 2026-12-17, V409): placeholder steps like the Nexus measurement; the worker
                // resolves each enabled MEASUREMENT_ONLY row against the live registry, and refuses before any contact when none is
                // enabled or no bank-CA channel exists (2026-11-14 Q4; none in this build).
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.PLATFORM_ROLE_SCOPE, TransportKind.HTTPS),
                // Cisco ACI APIC confirm and regular read (contract 2026-12-24 lane A4, V443): placeholder steps; the worker resolves
                // each of the sixteen SIGNED_OFF gate rows against the live registry right before it sends the request.
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.PLATFORM_ROLE_SCOPE, TransportKind.HTTPS),
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.PLATFORM_ROLE_SCOPE, TransportKind.HTTPS),
                confirmCapability(ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.PLATFORM_ROLE_SCOPE, TransportKind.HTTPS),
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.PLATFORM_ROLE_SCOPE, TransportKind.HTTPS),
                // Citrix ADC command measurement (PO 2026-12-23, V421): placeholder steps like the Nexus measurement; the worker
                // resolves each enabled MEASUREMENT_ONLY row against the live registry, and refuses before any contact when none is
                // enabled.
                confirmCapability(com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.CAPABILITY,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.VENDOR,
                        com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.PLATFORM_ROLE_SCOPE, TransportKind.HTTPS),
                checkPointInventoryCapability(gateRegistryPort),
                paloAltoInventoryCapability(gateRegistryPort),
                checkPointConfigurationCapability(gateRegistryPort),
                paloAltoConfigurationCapability(gateRegistryPort),
                checkPointBackupCapability(gateRegistryPort),
                checkPointSparkBackupCapability(gateRegistryPort),
                paloAltoBackupCapability(gateRegistryPort),
                paloAltoSetConfigCapability(gateRegistryPort),
                checkPointMdsExportCapability(gateRegistryPort),
                radwareCyberControllerBackupCapability(gateRegistryPort),
                // V207: the credential canary authenticates and disconnects; it sends no command, so it has no gate rows
                // (placeholder steps, class 0 read) -- the worker's CredentialCanaryJobExecutor never calls exec or fetch.
                confirmCapability(BackupCapabilityIds.CREDENTIAL_CANARY, "check_point", "cp_gaia_gateway", TransportKind.SSH_EXEC),
                // 14F DR-1: admitted through JobAdmissionService#submitForRun
                // against a discovery_run row, never a device -- same
                // gate-free placeholder shape (StepExecutor never runs
                // either capability's own step list; the worker's
                // DiscoveryJobExecutor drives the closed command set
                // instead, mirroring the two above).
                confirmCapability(DiscoveryCapabilityIds.CP_DISCOVERY_ENUMERATE, "check_point",
                        "cp_multi_domain_server", TransportKind.SSH_EXEC),
                confirmCapability(DiscoveryCapabilityIds.PAN_DISCOVERY_ENUMERATE, "palo_alto", "panorama",
                        TransportKind.PAN_XML_API),
                confirmCapability(DiscoveryCapabilityIds.RDW_DISCOVERY_ENUMERATE, "radware", "radware_cyber_controller",
                        TransportKind.HTTPS),
                confirmCapability(DiscoveryCapabilityIds.FMG_DISCOVERY_ENUMERATE, "fortinet", "fortimanager",
                        TransportKind.HTTPS),
                confirmCapability(DiscoveryCapabilityIds.BCMC_DISCOVERY_ENUMERATE, "bluecoat", "bluecoat_management_center",
                        TransportKind.HTTPS)));
    }

    private static Capability confirmCapability(String capabilityId, String vendor, String platformRoleScope,
            TransportKind transportKind) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilitySpec spec = new CapabilitySpec(capabilityId, vendor, platformRoleScope, transportKind,
                MaturityState.CAP_OFFLINE, List.of(connect), List.of(disconnect), "UNKNOWN", List.of(), false);
        return new CapabilityRegistryLoader(key -> List.of()).load(spec);
    }

    private static Capability fortiManagerDiagnosticCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep read = new CapabilityStep(StepKind.EXEC, "cli", "diagnose fmnetwork interface detail <interface>", false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilitySpec spec = new CapabilitySpec(JobAdmissionService.FMG_INTERFACE_DETAIL, "fortinet", "fortimanager",
                TransportKind.SSH_EXEC, MaturityState.CAP_OFFLINE, List.of(connect, read), List.of(disconnect),
                "FMG_DIAGNOSTIC", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    /** NXS-LOCAL-0164: 14D CF-3's physical reads, in CF-2's bare form, each gated (docs/design/CP_INVENTORY_COMMAND_GATE_ENTRIES.md). */
    private static Capability checkPointInventoryCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        List<CapabilityStep> steps = new java.util.ArrayList<>();
        steps.add(connect);
        for (String read : CHECK_POINT_PHYSICAL_READS) {
            steps.add(new CapabilityStep(StepKind.EXEC, "expert", read, false, Optional.empty(), Optional.empty(),
                    Optional.empty()));
        }
        CapabilitySpec spec = new CapabilitySpec(InventoryCapabilityIds.CP_INVENTORY_COLLECT, "check_point",
                "cp_gaia_gateway", TransportKind.SSH_EXEC, MaturityState.CAP_VALIDATED, steps, List.of(disconnect),
                "14D", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    /** NXS-LOCAL-0164: 14E PF-1's unscoped requests (type=version replaces show system info since 2026-10-21), each gated (docs/design/PAN_INVENTORY_API_ROUTE_GATE_ENTRIES.md). */
    private static Capability paloAltoInventoryCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        List<CapabilityStep> steps = new java.util.ArrayList<>();
        steps.add(connect);
        for (String request : PALO_ALTO_BASE_STEPS) {
            steps.add(new CapabilityStep(StepKind.XML_API_CALL, "not_applicable", request, false, Optional.empty(),
                    Optional.empty(), Optional.empty()));
        }
        CapabilitySpec spec = new CapabilitySpec(InventoryCapabilityIds.PAN_INVENTORY_COLLECT, "palo_alto",
                "pan_firewall", TransportKind.PAN_XML_API, MaturityState.CAP_VALIDATED, steps, List.of(disconnect),
                "14E", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    /** NXS-LOCAL-0165: 14G CG-1's identity-refresh + configuration reads, each gated (docs/design/CP_CONFIGURATION_COMMAND_GATE_ENTRIES.md). */
    private static Capability checkPointConfigurationCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        List<CapabilityStep> steps = new java.util.ArrayList<>();
        steps.add(connect);
        for (String read : CHECK_POINT_CONFIGURATION_READS) {
            steps.add(new CapabilityStep(StepKind.EXEC, "expert", read, false, Optional.empty(), Optional.empty(),
                    Optional.empty()));
        }
        CapabilitySpec spec = new CapabilitySpec(ConfigurationCapabilityIds.CP_CONFIGURATION_COLLECT, "check_point",
                "cp_gaia_gateway", TransportKind.SSH_EXEC, MaturityState.CAP_VALIDATED, steps, List.of(disconnect),
                "14G", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    /** NXS-LOCAL-0165: 14G CG-4's requests (type=version replaces show system info since 2026-10-21), each gated (docs/design/PAN_CONFIGURATION_API_ROUTE_GATE_ENTRIES.md). */
    private static Capability paloAltoConfigurationCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        List<CapabilityStep> steps = new java.util.ArrayList<>();
        steps.add(connect);
        for (String request : PALO_ALTO_CONFIGURATION_READS) {
            steps.add(new CapabilityStep(StepKind.XML_API_CALL, "not_applicable", request, false, Optional.empty(),
                    Optional.empty(), Optional.empty()));
        }
        CapabilitySpec spec = new CapabilitySpec(ConfigurationCapabilityIds.PAN_CONFIGURATION_COLLECT, "palo_alto",
                "pan_firewall", TransportKind.PAN_XML_API, MaturityState.CAP_VALIDATED, steps, List.of(disconnect),
                "14G", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    /**
     * NXS-LOCAL-0175: 14H section 5's gated literals, mirroring {@code
     * worker.backup.BackupCapabilities.checkPoint} exactly (docs/design/
     * CP_BACKUP_COMMAND_GATE_ENTRIES.md). {@link #CHECK_POINT_BACKUP_LITERALS}
     * carries entries 1, 2, 3, 6, 7 in order -- entry 3 (index 2) is the one
     * {@code poll} kind step; entry 5 (the SFTP fetch) is declared {@code
     * gate_not_applicable} per C4 section 2.3's sftp_get/prior-step rule,
     * not looped from the literal list.
     */
    /** Mirrors {@code worker.backup.BackupCapabilities.paloAltoSetConfig} exactly (V43 gate rows). */
    private static Capability paloAltoSetConfigCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        List<CapabilityStep> steps = new java.util.ArrayList<>();
        steps.add(connect);
        for (String command : List.of("set cli scripting-mode on", "set cli pager off",
                "set cli config-output-format set", "show config running")) {
            steps.add(new CapabilityStep(StepKind.EXEC, "operational", command, false, Optional.empty(),
                    Optional.empty(), Optional.empty()));
        }
        CapabilitySpec spec = new CapabilitySpec(BackupCapabilityIds.PAN_SET_CONFIG_READ, "palo_alto",
                "pan_firewall", TransportKind.SSH_EXEC, MaturityState.CAP_VALIDATED, List.copyOf(steps),
                List.of(disconnect), "14H", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    /** Mirrors {@code worker.backup.BackupCapabilities.checkPointMdsExport} and {@code MdsExportPlan.LITERALS} exactly (V61). */
    private static final String MDS_CP_ENV = com.securityexpert.nexus.ui2.capability.CheckPointCommand.PREFIX;
    static final List<String> MDS_EXPORT_LITERALS = List.of("clish -c 'show version all'", "df -P /var/log", "mkdir -p %s",
            MDS_CP_ENV + "mdsstat > %s/mdsstat.txt 2>&1", "clish -c 'show configuration' > %s/gaia_config.txt",
            MDS_CP_ENV + "cplic print -x > %s/cplic.txt 2>&1", "netstat -rn > %s/netstat.txt", "uname -a > %s/uname.txt",
            MDS_CP_ENV + "cd /var/log && setsid nohup bash --noprofile --norc -c \"$CPMDIR/scripts/mds_backup -b -l -d %1$s"
                    + " > %1$s/mds_backup.log 2>&1; echo \\$? > %1$s/mds_backup.rc\" </dev/null >/dev/null 2>&1 &",
            "cat %s/mds_backup.rc", "ls %s", "cd %1$s && tar -czf %1$s.tgz .", "sha256sum %s.tgz", "rm -rf %1$s %1$s.tgz");

    /** Mirrors {@code worker.backup.BackupCapabilities.radwareCyberControllerBackup} and {@code CyberControllerBackupPlan.LITERALS} (V69). */
    static final List<String> CC_BACKUP_LITERALS = List.of("system backup config create %s", "system backup config export %s %s",
            "system backup config list", "system backup config delete %s");

    private static Capability radwareCyberControllerBackupCapability(GateRegistryPort gateRegistryPort) {
        List<CapabilityStep> steps = new java.util.ArrayList<>();
        steps.add(new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false, Optional.empty(), Optional.empty(), Optional.empty()));
        for (String literal : CC_BACKUP_LITERALS) {
            steps.add(new CapabilityStep(StepKind.EXEC, "cc_cli", literal, false, Optional.empty(), Optional.empty(), Optional.empty()));
        }
        CapabilitySpec spec = new CapabilitySpec(BackupCapabilityIds.RDW_CC_CONFIG_BACKUP, "radware", "radware_cyber_controller",
                TransportKind.SSH_EXEC, MaturityState.CAP_VALIDATED, List.copyOf(steps),
                List.of(new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false, Optional.empty(), Optional.empty(), Optional.empty())),
                "14H", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    private static Capability checkPointMdsExportCapability(GateRegistryPort gateRegistryPort) {
        List<CapabilityStep> steps = new java.util.ArrayList<>();
        steps.add(new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false, Optional.empty(), Optional.empty(), Optional.empty()));
        for (String literal : MDS_EXPORT_LITERALS) {
            steps.add(new CapabilityStep(literal.startsWith("cat ") ? StepKind.POLL : StepKind.EXEC, "expert", literal, false,
                    Optional.empty(), Optional.empty(), Optional.empty()));
        }
        steps.add(new CapabilityStep(StepKind.SFTP_GET, "not_applicable", null, true, Optional.empty(), Optional.empty(), Optional.empty()));
        CapabilitySpec spec = new CapabilitySpec(BackupCapabilityIds.CP_MDS_EXPORT, "check_point", "cp_multi_domain_server",
                TransportKind.SSH_EXEC, MaturityState.CAP_VALIDATED, List.copyOf(steps),
                List.of(new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false, Optional.empty(), Optional.empty(), Optional.empty())),
                "14H", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    /** Mirrors {@code worker.backup.BackupCapabilities.paloAlto} exactly (V40 gate rows). */
    private static Capability paloAltoBackupCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        List<CapabilityStep> steps = List.of(connect,
                new CapabilityStep(StepKind.XML_API_CALL, "not_applicable", "type=config&action=show", false,
                        Optional.empty(), Optional.empty(), Optional.empty()),
                new CapabilityStep(StepKind.XML_API_CALL, "not_applicable", "type=export&category=device-state", false,
                        Optional.empty(), Optional.empty(), Optional.empty()));
        CapabilitySpec spec = new CapabilitySpec(BackupCapabilityIds.PAN_DEVICE_STATE_BACKUP, "palo_alto",
                "pan_firewall", TransportKind.PAN_XML_API, MaturityState.CAP_VALIDATED, steps, List.of(disconnect),
                "14H", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    private static Capability checkPointBackupCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep sftpGet = new CapabilityStep(StepKind.SFTP_GET, "not_applicable", null, true, Optional.empty(),
                Optional.empty(), Optional.empty());
        List<CapabilityStep> steps = List.of(connect,
                // cp_configuration_show_version_all: the run's own version read (C7 §3.3); mirrors BackupCapabilities.checkPoint.
                new CapabilityStep(StepKind.EXEC, "expert", "clish -c 'show version all'", false,
                        Optional.empty(), Optional.empty(), Optional.empty()),
                new CapabilityStep(StepKind.EXEC, "expert", CHECK_POINT_BACKUP_LITERALS.get(0), false,
                        Optional.empty(), Optional.empty(), Optional.empty()),
                // cp_backup_df_var_log (V40): the Expert fallback entry 1 names; mirrors BackupCapabilities.checkPoint.
                new CapabilityStep(StepKind.EXEC, "expert", "df -P /var/log", false,
                        Optional.empty(), Optional.empty(), Optional.empty()),
                new CapabilityStep(StepKind.EXEC, "expert", CHECK_POINT_BACKUP_LITERALS.get(1), false,
                        Optional.empty(), Optional.empty(), Optional.empty()),
                new CapabilityStep(StepKind.POLL, "expert", CHECK_POINT_BACKUP_LITERALS.get(2), false,
                        Optional.empty(), Optional.empty(), Optional.empty()),
                sftpGet,
                new CapabilityStep(StepKind.EXEC, "expert", CHECK_POINT_BACKUP_LITERALS.get(3), false,
                        Optional.empty(), Optional.empty(), Optional.empty()),
                new CapabilityStep(StepKind.EXEC, "expert", CHECK_POINT_BACKUP_LITERALS.get(4), false,
                        Optional.empty(), Optional.empty(), Optional.empty()));
        CapabilitySpec spec = new CapabilitySpec(BackupCapabilityIds.CP_GAIA_BACKUP_LOCAL, "check_point",
                "cp_gaia_gateway", TransportKind.SSH_EXEC, MaturityState.CAP_VALIDATED, steps, List.of(disconnect),
                "14H", List.of(), false);
        return new CapabilityRegistryLoader(gateRegistryPort).load(spec);
    }

    private static Capability checkPointSparkBackupCapability(GateRegistryPort gateRegistryPort) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        String read = "show backup-settings-log";
        String push = "backup settings to sftp server %s filename %s file-encryption on password %s "
                + "backup-policy on username nexus-cc password %s";
        List<CapabilityStep> steps = List.of(connect,
                new CapabilityStep(StepKind.EXEC, "clish", read, false, Optional.empty(), Optional.empty(), Optional.empty()),
                new CapabilityStep(StepKind.EXEC, "clish", push, false, Optional.empty(), Optional.empty(), Optional.empty()),
                new CapabilityStep(StepKind.EXEC, "clish", read, false, Optional.empty(), Optional.empty(), Optional.empty()));
        return new CapabilityRegistryLoader(gateRegistryPort).load(new CapabilitySpec(BackupCapabilityIds.CP_SPARK_SFTP_BACKUP,
                "check_point", "gaia_embedded", TransportKind.SSH_EXEC, MaturityState.CAP_VALIDATED, steps,
                List.of(disconnect), "Quantum Spark backup", List.of(), false));
    }

    @Bean
    public DeviceEnrollmentReadPort deviceEnrollmentReadPort(DeviceRepository deviceRepository) {
        return new PersistenceDeviceEnrollmentReadPort(deviceRepository);
    }

    @Bean
    public JobAdmissionRepository jobAdmissionRepository(JobRecordDao jobRecordDao) {
        return new PersistenceJobAdmissionRepository(jobRecordDao);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository managementEndpointSshTrustRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.discovery.JooqManagementEndpointSshTrustRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.discovery.ManagementEndpointSshTrustService managementEndpointSshTrustService(
            com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository repository) {
        return new com.securityexpert.nexus.ui2.service.discovery.ManagementEndpointSshTrustService(repository);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointPanCertTrustRepository managementEndpointPanCertTrustRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.discovery.JooqManagementEndpointPanCertTrustRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.discovery.ManagementEndpointPanCertTrustService managementEndpointPanCertTrustService(
            com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointPanCertTrustRepository repository) {
        return new com.securityexpert.nexus.ui2.service.discovery.ManagementEndpointPanCertTrustService(repository);
    }

    @Bean
    public DiscoveryRunRepository discoveryRunRepository(TransactionBoundary transactionBoundary) {
        return new JooqDiscoveryRunRepository(transactionBoundary);
    }

    @Bean
    public DiscoveryRunReadPort discoveryRunReadPort(DiscoveryRunRepository discoveryRunRepository) {
        return new PersistenceDiscoveryRunReadPort(discoveryRunRepository);
    }

    @Bean
    public DeviceDiscoveryMatchRepository deviceDiscoveryMatchRepository(TransactionBoundary transactionBoundary) {
        return new JooqDeviceDiscoveryMatchRepository(transactionBoundary);
    }

    /** 14F DR-1: the four-arg constructor so {@code submitForRun} can resolve a real {@code discovery_run} row -- one bean serves both {@link JobAdmissionService#submit} and {@link JobAdmissionService#submitForRun} callers. */
    @Bean
    public JobAdmissionService jobAdmissionService(CapabilityRegistry deviceCapabilityRegistry,
            DeviceEnrollmentReadPort deviceEnrollmentReadPort, DiscoveryRunReadPort discoveryRunReadPort,
            JobAdmissionRepository jobAdmissionRepository) {
        return new JobAdmissionService(deviceCapabilityRegistry, deviceEnrollmentReadPort, discoveryRunReadPort,
                jobAdmissionRepository);
    }

    @Bean
    public DeviceAddSingleService deviceAddSingleService(TransactionBoundary transactionBoundary,
            DeviceRegistrationService deviceRegistrationService, JobAdmissionService jobAdmissionService,
            DeviceRepository deviceRepository,
            com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository deviceSecretReferenceRepository,
            com.securityexpert.nexus.ui2.persistence.device.DeviceOnboardingRepository deviceOnboardingRepository) {
        return new DeviceAddSingleService(transactionBoundary, deviceRegistrationService, jobAdmissionService,
                deviceRepository).withSecrets(deviceSecretReferenceRepository).withOnboarding(deviceOnboardingRepository);
    }

    /** V401: a device's declared name, read for the registry list and detail (presentation only, never an identity). */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository deviceDeclaredNameRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDeviceDeclaredNameRepository(transactionBoundary);
    }

    /** PO 2026-12-16: POST /devices/add-batch, each item through the add-single path. */
    @Bean
    public com.securityexpert.nexus.ui2.service.device.DeviceAddBatchService deviceAddBatchService(
            DeviceAddSingleService deviceAddSingleService) {
        return new com.securityexpert.nexus.ui2.service.device.DeviceAddBatchService(deviceAddSingleService);
    }

    /** V77: the device onboarding flow (docs/design/DEVICE_ONBOARDING_FLOW_CONTRACT.md). */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.device.DeviceOnboardingRepository deviceOnboardingRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.device.JooqDeviceOnboardingRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService onboardingFlowService(
            com.securityexpert.nexus.ui2.persistence.device.DeviceOnboardingRepository deviceOnboardingRepository,
            DeviceRepository deviceRepository, JobRecordDao jobRecordDao, InventoryCollectService inventoryCollectService,
            ConfigurationCollectService configurationCollectService, DeviceAddSingleService deviceAddSingleService) {
        return new com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService(deviceOnboardingRepository,
                deviceRepository, jobRecordDao, inventoryCollectService, configurationCollectService, deviceAddSingleService);
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowScheduler onboardingFlowScheduler(
            com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService onboardingFlowService) {
        return new com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowScheduler(onboardingFlowService);
    }

    @Bean
    public DeviceDeletionService deviceDeletionService(DeviceRepository deviceRepository) {
        return new DeviceDeletionService(deviceRepository);
    }

    @Bean
    public DeviceQueryService deviceQueryService(DeviceRepository deviceRepository, JobRecordDao jobRecordDao) {
        return new DeviceQueryService(deviceRepository, jobRecordDao);
    }

    @Bean
    public DeviceInventoryRepository deviceInventoryRepository(TransactionBoundary transactionBoundary) {
        return new JooqDeviceInventoryRepository(transactionBoundary);
    }

    @Bean
    public InventoryQueryService inventoryQueryService(DeviceRepository deviceRepository, JobRecordDao jobRecordDao,
            DeviceInventoryRepository deviceInventoryRepository,
            com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer topologyNamePseudonymizer) {
        return new InventoryQueryService(deviceRepository, jobRecordDao, deviceInventoryRepository, topologyNamePseudonymizer);
    }

    @Bean
    public InventoryCollectService inventoryCollectService(DeviceRepository deviceRepository,
            JobAdmissionService jobAdmissionService) {
        return new InventoryCollectService(deviceRepository, jobAdmissionService);
    }

    @Bean
    public DeviceConfigurationRepository deviceConfigurationRepository(TransactionBoundary transactionBoundary) {
        return new JooqDeviceConfigurationRepository(transactionBoundary);
    }

    @Bean
    public ConfigurationNotificationRepository configurationNotificationRepository(
            TransactionBoundary transactionBoundary) {
        return new JooqConfigurationNotificationRepository(transactionBoundary);
    }

    @Bean
    public ConfigurationQueryService configurationQueryService(DeviceRepository deviceRepository,
            DeviceConfigurationRepository deviceConfigurationRepository, TransactionBoundary transactionBoundary) {
        return new ConfigurationQueryService(deviceRepository, deviceConfigurationRepository)
                .withAdminAccounts(new com.securityexpert.nexus.ui2.persistence.device.configuration
                        .JooqDeviceAdminAccountRepository(transactionBoundary));
    }

    /** The Backups major-change window as an operator setting (PO 2026-12-02 configurable-not-constant): none stored is 7 days. */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.artefact.BackupDeviationSettingsRepository backupDeviationSettingsRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupDeviationSettingsRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.device.backup.BackupDeviationSettingsService backupDeviationSettingsService(
            com.securityexpert.nexus.ui2.persistence.artefact.BackupDeviationSettingsRepository repository) {
        return new com.securityexpert.nexus.ui2.service.device.backup.BackupDeviationSettingsService(repository,
                java.time.Clock.systemUTC());
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.device.configuration.BackupDeviationService backupDeviationService(
            DeviceConfigurationRepository deviceConfigurationRepository, DeviceRepository deviceRepository,
            com.securityexpert.nexus.ui2.service.device.backup.BackupDeviationSettingsService settings) {
        return new com.securityexpert.nexus.ui2.service.device.configuration.BackupDeviationService(
                deviceConfigurationRepository, deviceRepository::listAll, java.time.Clock.systemUTC(), settings);
    }

    /** V253: the saved-vs-running relation of each ASA's newest backup, shown on the deviations read (counts only). */
    @Bean
    public com.securityexpert.nexus.ui2.service.device.configuration.AsaConfigRelationViewService asaConfigRelationViewService(
            TransactionBoundary transactionBoundary, DeviceRepository deviceRepository) {
        return new com.securityexpert.nexus.ui2.service.device.configuration.AsaConfigRelationViewService(
                new com.securityexpert.nexus.ui2.persistence.device.AsaConfigRelationReader(transactionBoundary)::latestPerDevice,
                deviceRepository::listAll);
    }

    /** V180 (PO decision 2026-10-30): open backup size anomalies on the deviations card and "accept new size". */
    @Bean
    public com.securityexpert.nexus.ui2.service.device.configuration.BackupSizeAnomalyService backupSizeAnomalyService(
            TransactionBoundary transactionBoundary, DeviceRepository deviceRepository,
            com.securityexpert.nexus.ui2.service.security.RbacEvaluator rbacEvaluator) {
        return new com.securityexpert.nexus.ui2.service.device.configuration.BackupSizeAnomalyService(
                new com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupSizeAnomalyRepository(transactionBoundary),
                deviceRepository::listAll, rbacEvaluator);
    }

    @Bean
    public ConfigurationCollectService configurationCollectService(DeviceRepository deviceRepository,
            JobAdmissionService jobAdmissionService) {
        return new ConfigurationCollectService(deviceRepository, jobAdmissionService);
    }

    @Bean
    public BackupArtefactManifestRepository backupArtefactManifestRepository(TransactionBoundary transactionBoundary) {
        return new JooqBackupArtefactManifestRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactEntryRepository backupArtefactEntryRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupArtefactEntryRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.device.backup.BackupCompareService backupCompareService(
            BackupArtefactManifestRepository manifestRepository,
            com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactEntryRepository entryRepository) {
        return new com.securityexpert.nexus.ui2.service.device.backup.BackupCompareService(manifestRepository, entryRepository);
    }

    /**
     * PO decision record 2026-09-22 (backup HTTP download with RBAC): the
     * service decrypts a backup artefact for {@code POST /backups/{id}/download}.
     * The artefact-store key and volume are mounted on the service pod for
     * that one purpose; when either env var is absent the download route
     * answers 503 {@code ARTEFACT_STORE_NOT_MOUNTED} rather than failing at boot.
     */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStoreQuotaRepository artefactStoreQuotaRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.artefact.JooqArtefactStoreQuotaRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.artefact.BackupPolicyRepository backupPolicyRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupPolicyRepository(transactionBoundary);
    }

    @Bean
    public com.securityexpert.nexus.ui2.persistence.artefact.BackupBaselineRepository backupBaselineRepository(
            TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupBaselineRepository(transactionBoundary);
    }

    /** V44: the cron-driven fleet backup; {@link BackupScheduleTrigger} calls it once a minute. */
    @Bean
    public com.securityexpert.nexus.ui2.service.device.backup.BackupScheduler backupScheduler(
            com.securityexpert.nexus.ui2.persistence.artefact.BackupPolicyRepository policyRepository,
            BackupCollectService collectService,
            com.securityexpert.nexus.ui2.service.schedule.FamilySwitch switches,
            com.securityexpert.nexus.ui2.service.device.backup.MdsExportEligibility mdsExportEligibility,
            TransactionBoundary transactionBoundary) {
        // PO 2026-11-18: the scheduled MDS export; UI2_CP_MDS_EXPORT_SCHEDULE=true turns it on (code default off).
        var queue = new com.securityexpert.nexus.ui2.persistence.jobrecords.ScheduledBackupQueueRepository(transactionBoundary);
        collectService.withBackupHistory(queue::lastSuccessfulBackups);
        return new com.securityexpert.nexus.ui2.service.device.backup.BackupScheduler(policyRepository, collectService, switches)
                .withMissedWindowSweep(queue)
                .withMdsExport(mdsExportEligibility,
                        () -> "true".equalsIgnoreCase(OverwatchEnv.getOrDefault("UI2_CP_MDS_EXPORT_SCHEDULE", "false")));
    }

    @Bean
    public BackupScheduleTrigger backupScheduleTrigger(
            com.securityexpert.nexus.ui2.service.device.backup.BackupScheduler scheduler) {
        return new BackupScheduleTrigger(scheduler);
    }

    /** Minute trigger within the daily backup window; the scheduler durably claims the local day. */
    public static final class BackupScheduleTrigger {
        private static final java.util.logging.Logger LOG =
                java.util.logging.Logger.getLogger(BackupScheduleTrigger.class.getName());
        private final com.securityexpert.nexus.ui2.service.device.backup.BackupScheduler scheduler;

        BackupScheduleTrigger(com.securityexpert.nexus.ui2.service.device.backup.BackupScheduler scheduler) {
            this.scheduler = scheduler;
        }

        @org.springframework.scheduling.annotation.Scheduled(
                cron = com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy.CRON, zone = JobWindowPolicy.ZONE)
        public void tick() {
            try {
                scheduler.tick(java.time.Instant.now());
            } catch (RuntimeException e) {
                LOG.warning("[BACKUP_SCHEDULE] tick failed: " + e.getMessage());
            }
            try {
                scheduler.mdsExportTick(java.time.Instant.now());
            } catch (RuntimeException e) {
                LOG.warning("[BACKUP_SCHEDULE] MDS export tick failed: " + e.getMessage());
            }
        }

        /** Every five minutes: ends scheduled jobs whose backup window closed before a worker claimed them. */
        @org.springframework.scheduling.annotation.Scheduled(cron = "0 */5 * * * *", zone = JobWindowPolicy.ZONE)
        public void sweepTick() {
            try {
                scheduler.sweepMissedWindows(java.time.Instant.now());
            } catch (RuntimeException e) {
                LOG.warning("[BACKUP_SCHEDULE] missed window sweep failed: " + e.getMessage());
            }
        }

        /** 00:45-00:59: the credential canary, 75 minutes before the fleet slot (see ScheduledBackupWindowPolicy.CANARY_ACTOR). */
        @org.springframework.scheduling.annotation.Scheduled(
                cron = com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy.CANARY_CRON, zone = JobWindowPolicy.ZONE)
        public void canaryTick() {
            try {
                scheduler.canaryTick(java.time.Instant.now());
            } catch (RuntimeException e) {
                LOG.warning("[BACKUP_SCHEDULE] credential canary failed: " + e.getMessage());
            }
        }
    }

    /** The service's artefact store, or {@code storeOrNull() == null} when the pod has no key/volume mounted. */
    public record ArtefactStoreAccess(com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore storeOrNull) {
    }

    @Bean
    public ArtefactStoreAccess artefactStoreAccess() {
        String keyFile = OverwatchEnv.getOrDefault("UI2_ARTEFACT_STORE_KEY_FILE", "");
        String root = OverwatchEnv.getOrDefault("UI2_ARTEFACT_STORE_ROOT", "");
        if (keyFile.isBlank() || root.isBlank()) {
            return new ArtefactStoreAccess(null);
        }
        String keyBase64 = com.securityexpert.nexus.ui2.platform.SecretFile.readRequired(
                java.nio.file.Path.of(keyFile), "artefact_store_key");
        return new ArtefactStoreAccess(new com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore(
                java.nio.file.Path.of(root),
                com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher.fromBase64Key(keyBase64)));
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.device.backup.BackupDownloadService backupDownloadService(
            BackupArtefactManifestRepository manifestRepository, TransactionBoundary transactionBoundary,
            ArtefactStoreAccess artefactStoreAccess) {
        return new com.securityexpert.nexus.ui2.service.device.backup.BackupDownloadService(
                artefactStoreAccess.storeOrNull(), manifestRepository,
                new com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupArtefactRetrievalRepository(
                        transactionBoundary));
    }

    /**
     * V41 "List now": lists an artefact stored before content listing existed (or whose listing
     * failed) on the service, through the same lister the worker runs after every backup. Null
     * when the pod has no store, and the route then answers 503.
     */
    @Bean
    public com.securityexpert.nexus.ui2.service.device.backup.BackupRelistService backupRelistService(
            BackupArtefactManifestRepository manifestRepository,
            com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactEntryRepository entryRepository,
            ArtefactStoreAccess artefactStoreAccess) {
        com.securityexpert.nexus.ui2.persistence.artefact.content.ArchiveContentListingService lister =
                artefactStoreAccess.storeOrNull() == null ? null
                        : new com.securityexpert.nexus.ui2.persistence.artefact.content.ArchiveContentListingService(
                                artefactStoreAccess.storeOrNull(), entryRepository);
        return new com.securityexpert.nexus.ui2.service.device.backup.BackupRelistService(manifestRepository, lister);
    }

    /**
     * 14H BK-1: the pilot-device allowlist, an env-backed configuration
     * list -- {@code UI2_BACKUP_PILOT_DEVICE_IDS}, comma-separated,
     * empty by default (WORKER.md: "empty means every backup is refused").
     * Read the same way {@code Ui2WorkerMain}'s own trust-rule-ref env
     * vars are, since neither carries a secret.
     */
    @Bean
    public BackupCollectService backupCollectService(DeviceRepository deviceRepository,
            JobAdmissionService jobAdmissionService,
            com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository platformFacts,
            TransactionBoundary transactionBoundary,
            com.securityexpert.nexus.ui2.service.security.RbacEvaluator rbacEvaluator) {
        java.util.Set<String> allowlist = parseCsvEnv("UI2_BACKUP_PILOT_DEVICE_IDS");
        boolean backupCredentialConfigured = !OverwatchEnv.getOrDefault("UI2_CP_BACKUP_CREDENTIAL_REF", "").isBlank();
        return new BackupCollectService(deviceRepository, jobAdmissionService, allowlist, backupCredentialConfigured)
                .withPlatformFacts(platformFacts)
                // V207: scheduled backups skip a credential with an open authentication-failure alert; the canary tests it.
                .withCredentialAlerts(new com.securityexpert.nexus.ui2.persistence.artefact.JooqCredentialFailureAlertRepository(
                        transactionBoundary), java.util.Optional.ofNullable(OverwatchEnv.get("UI2_CP_BACKUP_CREDENTIAL_REF")))
                // BK-12 / BW-4: the requester's authority is kept with the job and checked again when a worker claims it.
                .withRequesterAuthority(backupRequesterAuthority(rbacEvaluator));
    }

    private static BackupCollectService.RequesterAuthority backupRequesterAuthority(
            com.securityexpert.nexus.ui2.service.security.RbacEvaluator rbac) {
        return actor -> {
            var decision = rbac.evaluate(actor,
                    java.util.Optional.of(com.securityexpert.nexus.ui2.platform.RoleToken.BACKUP_ADMIN), java.time.Instant.now());
            return decision.outcome().proceeds()
                    ? decision.authority().map(authority -> new BackupCollectService.RequesterAuthority.Grant(authority,
                            decision.bindingId().orElse(null)))
                    : java.util.Optional.empty();
        };
    }

    private static java.util.Set<String> parseCsvEnv(String name) {
        String raw = OverwatchEnv.getOrDefault(name, "");
        java.util.Set<String> values = new java.util.LinkedHashSet<>();
        for (String value : raw.split(",")) {
            String trimmed = value.strip();
            if (!trimmed.isEmpty()) {
                values.add(trimmed);
            }
        }
        return values;
    }

    @Bean
    public DiscoveryRunService discoveryRunService(TransactionBoundary transactionBoundary,
            DiscoveryRunRepository discoveryRunRepository, JobAdmissionService jobAdmissionService,
            CredentialReferenceRepository credentialReferenceRepository, DeviceAddSingleService deviceAddSingleService,
            DeviceDiscoveryMatchRepository deviceDiscoveryMatchRepository) {
        return new DiscoveryRunService(transactionBoundary, discoveryRunRepository, jobAdmissionService,
                credentialReferenceRepository, deviceAddSingleService, deviceDiscoveryMatchRepository);
    }

    @Bean
    public com.securityexpert.nexus.ui2.service.compliance.ComplianceService complianceService(
            ConfigurationQueryService configurationQueryService,
            DeviceRepository deviceRepository,
            com.securityexpert.nexus.ui2.persistence.TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.service.compliance.ComplianceService(configurationQueryService, deviceRepository,
                new com.securityexpert.nexus.ui2.service.compliance.JooqComplianceEvaluationStore(transactionBoundary));
    }
}
