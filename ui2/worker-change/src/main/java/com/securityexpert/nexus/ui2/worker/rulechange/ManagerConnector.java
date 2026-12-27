package com.securityexpert.nexus.ui2.worker.rulechange;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;

import com.securityexpert.nexus.ui2.persistence.credential.CredentialRecord;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRepository;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialKind;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.worker.rulechange.cp.CpConnector;
import com.securityexpert.nexus.ui2.worker.rulechange.cp.CpRuleChangeClient;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanConnector;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanManagerPin;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRuleChangeClient;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;

/**
 * The connection of an approved job: the stored manager address, the chosen credential store entry and the manager's own
 * pinned certificate of the rule change program. Nothing is contacted until the client sends an admitted request.
 */
final class ManagerConnector implements PanConnector, CpConnector {

    private static final int HTTPS = 443;

    private final DeviceRepository devices;
    private final CredentialReferenceRepository references;
    private final CredentialRepository credentials;
    private final CredentialStoreCipher cipher;
    private final RuleChangeSettingsRepository settings;
    private final GateRegistryPort gates;
    private final RuleChangeRequestGate gate;
    private final BiFunction<String, String, Map<String, List<String>>> packagesOfLayers;
    private final int port;

    /** @param packagesOfLayers by job and Check Point domain, the packages of each access layer of the job's list */
    ManagerConnector(DeviceRepository devices, CredentialReferenceRepository references,
            CredentialRepository credentials, CredentialStoreCipher cipher, RuleChangeSettingsRepository settings,
            GateRegistryPort gates, RuleChangeRequestGate gate,
            BiFunction<String, String, Map<String, List<String>>> packagesOfLayers) {
        this(devices, references, credentials, cipher, settings, gates, gate, packagesOfLayers, HTTPS);
    }

    /** Another port: only for a simulated manager. */
    ManagerConnector(DeviceRepository devices, CredentialReferenceRepository references,
            CredentialRepository credentials, CredentialStoreCipher cipher, RuleChangeSettingsRepository settings,
            GateRegistryPort gates, RuleChangeRequestGate gate,
            BiFunction<String, String, Map<String, List<String>>> packagesOfLayers, int port) {
        this.port = port;
        this.devices = Objects.requireNonNull(devices, "devices");
        this.references = Objects.requireNonNull(references, "references");
        this.credentials = Objects.requireNonNull(credentials, "credentials");
        this.cipher = Objects.requireNonNull(cipher, "cipher");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.gates = Objects.requireNonNull(gates, "gates");
        this.gate = Objects.requireNonNull(gate, "gate");
        this.packagesOfLayers = Objects.requireNonNull(packagesOfLayers, "packagesOfLayers");
    }

    @Override
    public PanConnector.Connection connect(ApprovedJobs.ApprovedJob job, BooleanSupplier switchedOn) {
        String address = address(job);
        CredentialRecord credential = credential(job);
        PanManagerPin pin = shown -> HttpsCertificateTrustRepository.Acceptance.valueOf(settings.observe(
                job.managerDeviceId(), new RuleChangeSettingsRepository.Certificate(shown.fingerprintSha256(),
                        shown.subjectCn(), shown.issuerCn(), shown.notAfter()),
                ManagerCertificateTrust.ACTOR).name());
        return new PanConnector.Connection(new PanRuleChangeClient(address, port, gates, switchedOn, pin),
                credential.username(), password(credential));
    }

    @Override
    public CpConnector.Connection connect(ApprovedJobs.ApprovedJob job, String domain) {
        String address = address(job);
        CredentialRecord credential = credential(job);
        CpRuleChangeClient client = new CpRuleChangeClient(gate, new ManagerCertificateTrust(settings::observe),
                new RuleChangeRequestGate.Scope(RuleChangeVendor.CHECK_POINT, job.managerDeviceId(), domain,
                        job.credentialReferenceId()),
                address, port);
        Map<String, List<String>> packages = packagesOfLayers.apply(job.jobId(), domain);
        return new CpConnector.Connection(client, credential.username(), password(credential),
                layer -> packages.getOrDefault(layer, List.of()));
    }

    private String address(ApprovedJobs.ApprovedJob job) {
        return devices.findEndpointByDeviceId(job.managerDeviceId())
                .orElseThrow(() -> new IllegalStateException("the manager has no stored address")).addressRef();
    }

    private CredentialRecord credential(ApprovedJobs.ApprovedJob job) {
        return references.find(job.credentialReferenceId())
                .flatMap(reference -> credentials.findById(reference.backendPointer()))
                .filter(found -> found.kind() == CredentialKind.SSH_PASSWORD
                        || found.kind() == CredentialKind.API_PASSWORD)
                .orElseThrow(() -> new IllegalStateException("the credential cannot be used"));
    }

    private char[] password(CredentialRecord credential) {
        return cipher.decrypt(credential.encryptedSecret()).toCharArray();
    }
}
