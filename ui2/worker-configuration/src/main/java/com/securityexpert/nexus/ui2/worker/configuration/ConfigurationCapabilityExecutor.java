package com.securityexpert.nexus.ui2.worker.configuration;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.xml.stream.XMLStreamException;

import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiStreamOutcome;
import com.securityexpert.nexus.ui2.platform.WorkerActor;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationArtefactRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationReadKind;
import com.securityexpert.nexus.ui2.worker.confirm.IdentityMismatchEvaluator;
import com.securityexpert.nexus.ui2.worker.confirm.PresentedIdentity;
import com.securityexpert.nexus.ui2.worker.backup.https.CyberControllers;
import com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorExecutor;
import com.securityexpert.nexus.ui2.worker.configuration.cp.CheckPointGaiaConfigProcessor;
import com.securityexpert.nexus.ui2.worker.configuration.pan.PaloAltoConfigStreamProcessor;
import com.securityexpert.nexus.ui2.worker.configuration.pan.PanoramaCrossCheckPort;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The configuration-collect device contact (14G CG-1/CG-4, 13F CF-1/CF-2):
 * {@code connect}/identity-refresh/{@code show configuration}/{@code
 * disconnect} for Check Point, or the key dance plus the three XML reads
 * for Palo Alto -- mirrors {@code worker.inventory.InventoryCapabilityExecutor}'s
 * own connect/exec/disconnect shape.
 *
 * <p>Identity mismatch (13F ID-M1..M4) reuses {@link
 * IdentityMismatchEvaluator} exactly as inventory collection does:
 * {@code WARN_AND_CONTINUE}/{@code MATCH}/{@code NO_BASELINE} all continue
 * to the read plan; {@code REFUSE} (the strict posture, off by default)
 * stops before any read runs.</p>
 *
 * <p>CG-1's three identity-refresh reads run and are gated, but -- like
 * {@code InventoryCapabilityExecutor}'s own {@code cphaprob stat} -- are
 * not deeply parsed here: the identity this movement compares against the
 * recorded baseline is the SSH session's own presented host key (Check
 * Point) or the {@code type=version} serial (Palo Alto firewall), exactly as
 * inventory collection already does.</p>
 */
public final class ConfigurationCapabilityExecutor {

    private static final System.Logger LOG = System.getLogger(ConfigurationCapabilityExecutor.class.getName());
    private static final java.time.Duration IDENTITY_TIMEOUT = java.time.Duration.ofSeconds(30);
    private static final java.time.Duration CP_CONFIG_TIMEOUT = java.time.Duration.ofSeconds(60);
    private static final java.time.Duration PAN_EFFECTIVE_RUNNING_TIMEOUT = java.time.Duration.ofSeconds(120);
    private static final java.time.Duration PAN_OTHER_TIMEOUT = java.time.Duration.ofSeconds(60);
    private static final Pattern API_KEY = Pattern.compile("<key>([^<]+)</key>");

    private final DeviceTransport transport;
    private final PanCredentialResolver panCredentialResolver;
    private final ArtefactStore artefactStore;
    private final DeviceRepository deviceRepository;
    private final PanoramaCrossCheckPort panoramaCrossCheck;
    private final com.securityexpert.nexus.ui2.worker.configuration.server.ConfigurationServiceClient configServiceClient;
    private HttpsVendorExecutor httpsVendorExecutor;

    public ConfigurationCapabilityExecutor withHttpsVendorExecutor(HttpsVendorExecutor executor) {
        this.httpsVendorExecutor = Objects.requireNonNull(executor, "executor");
        return this;
    }

    public ConfigurationCapabilityExecutor(DeviceTransport transport, PanCredentialResolver panCredentialResolver,
            ArtefactStore artefactStore, PanoramaCrossCheckPort panoramaCrossCheck) {
        this(transport, panCredentialResolver, artefactStore, panoramaCrossCheck,
                com.securityexpert.nexus.ui2.worker.configuration.server.ConfigurationServiceClient.fromEnvironment());
    }

    public ConfigurationCapabilityExecutor(DeviceTransport transport, PanCredentialResolver panCredentialResolver,
            ArtefactStore artefactStore, PanoramaCrossCheckPort panoramaCrossCheck,
            com.securityexpert.nexus.ui2.worker.configuration.server.ConfigurationServiceClient configServiceClient) {
        this(transport, panCredentialResolver, artefactStore, panoramaCrossCheck, configServiceClient, null);
    }

    public ConfigurationCapabilityExecutor(DeviceTransport transport, PanCredentialResolver panCredentialResolver,
            ArtefactStore artefactStore, PanoramaCrossCheckPort panoramaCrossCheck,
            com.securityexpert.nexus.ui2.worker.configuration.server.ConfigurationServiceClient configServiceClient,
            DeviceRepository deviceRepository) {
        this.transport = Objects.requireNonNull(transport, "transport");
        this.panCredentialResolver = panCredentialResolver;
        this.artefactStore = Objects.requireNonNull(artefactStore, "artefactStore");
        this.deviceRepository = deviceRepository;
        this.panoramaCrossCheck = panoramaCrossCheck == null ? PanoramaCrossCheckPort.NONE : panoramaCrossCheck;
        this.configServiceClient = configServiceClient != null ? configServiceClient
                : com.securityexpert.nexus.ui2.worker.configuration.server.ConfigurationServiceClient.fromEnvironment();
    }

    public ConfigurationResult collect(ConfigurationRequest request, String deviceId, String jobId,
            Optional<PresentedIdentity> recordedIdentity, boolean strictRefuseEnabled) {
        return switch (request.vendor()) {
            case CHECK_POINT -> collectCheckPoint(request, deviceId, jobId, recordedIdentity, strictRefuseEnabled);
            case PALO_ALTO -> collectPaloAlto(request, deviceId, jobId, recordedIdentity, strictRefuseEnabled);
            case FORTINET -> collectFortiGate(request, deviceId, jobId);
            case CISCO_ASA -> collectCiscoAsa(request, deviceId, jobId);
            case BLUECOAT -> collectProxySg(request, deviceId, jobId);
        };
    }

    private ConfigurationResult collectProxySg(ConfigurationRequest request, String deviceId, String jobId) {
        ConnectionTarget target = request.connectionTarget()
                .orElseThrow(() -> new IllegalArgumentException("bluecoat configuration collect requires a connectionTarget"));
        if (httpsVendorExecutor == null || deviceRepository == null) {
            return new ConfigurationResult.ConnectFailed("Management Center configuration reader unavailable");
        }
        Optional<String> raw = Optional.empty();
        for (CyberControllers.Ref mc : CyberControllers.managers(deviceRepository, "bluecoat")) {
            raw = httpsVendorExecutor.configurationProxySgViaManagementCenter(mc.target(), mc.credentialRef(), target.host());
            if (raw.isPresent()) break;
        }
        if (raw.isEmpty() || raw.get().isBlank()) {
            return new ConfigurationResult.ConnectFailed("no enrolled Management Center returned ProxySG configuration");
        }
        var processed = com.securityexpert.nexus.ui2.worker.configuration.bluecoat.ProxySgConfigProcessor.process(raw.get());
        ArtefactStore.ArtefactHandle handle = null;
        try {
            handle = artefactStore.open(deviceId, jobId, "bluecoat", false);
            handle.sink().write(raw.get().getBytes(StandardCharsets.UTF_8));
            ArtefactStore.ArtefactMetadata metadata = handle.finish();
            ConfigurationRunData runData = new ConfigurationRunData(ConfigurationReadKind.SHOW_CONFIGURATION, true,
                    processed.canonicalHash(), processed.withheldLineCount(), Optional.of(processed.sanitizedText()),
                    processed.index(), List.of(), toRecord(metadata, deviceId, jobId, "bluecoat"));
            return new ConfigurationResult.Completed(List.of(runData));
        } catch (IOException e) {
            closeQuietly(handle);
            return new ConfigurationResult.ArtefactStoreFailed("artefact store write failed: " + e.getMessage());
        }
    }

    private ConfigurationResult collectCheckPoint(ConfigurationRequest request, String deviceId, String jobId,
            Optional<PresentedIdentity> recordedIdentity, boolean strictRefuseEnabled) {
        ConnectionTarget target = request.connectionTarget()
                .orElseThrow(() -> new IllegalArgumentException("check_point configuration collect requires a connectionTarget"));
        ConnectSpec spec = new ConnectSpec(request.credentialRef(), request.trustRuleRef(), Optional.empty());
        ConnectResult connectResult;
        try {
            connectResult = transport.connect(target, spec, IDENTITY_TIMEOUT);
        } catch (IllegalStateException credentialUnresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(credentialUnresolvable);
            return new ConfigurationResult.CredentialUnresolvable(String.valueOf(credentialUnresolvable.getMessage()));
        }
        if (!(connectResult instanceof ConnectResult.Authenticated authenticated)) {
            return new ConfigurationResult.ConnectFailed(describeConnect(connectResult));
        }
        TransportSession session = authenticated.session();
        try {
            PresentedIdentity presented = new PresentedIdentity(session.presentedIdentity().orElse(""), Optional.empty());
            IdentityMismatchEvaluator.Decision decision =
                    IdentityMismatchEvaluator.evaluate(recordedIdentity, presented, strictRefuseEnabled);
            if (decision == IdentityMismatchEvaluator.Decision.REFUSE) {
                return new ConfigurationResult.IdentityMismatchRefused(
                        "presented identity does not match the recorded baseline; strict posture refused the contact");
            }

            // CG-1 identity refresh: read in every run; since 2026-09-24 kept, so a device whose first-contact read
            // came back empty (an MDS) gets its hostname and version from here.
            java.util.Map<String, String> identity = new java.util.HashMap<>();
            for (String read : ConfigurationReadPlan.CHECK_POINT_IDENTITY_READS) {
                identity.put(read, execOutput(session, read, IDENTITY_TIMEOUT));
            }
            ConfigurationResult.ObservedIdentity observed = new ConfigurationResult.ObservedIdentity(
                    parseHostname(identity.get(ConfigurationReadPlan.CP_SHOW_HOSTNAME)),
                    com.securityexpert.nexus.ui2.worker.backup.BackupReadPlan.parseGaiaVersion(
                            identity.get(ConfigurationReadPlan.CP_SHOW_VERSION_ALL)));
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.yieldAtUnitBoundary(); // Drain yield before the long configuration read.
            String rawConfig = execOutput(session, ConfigurationReadPlan.CP_SHOW_CONFIGURATION, CP_CONFIG_TIMEOUT);

            CheckPointGaiaConfigProcessor.Processed processed = configServiceClient.parseCheckPoint(deviceId, rawConfig);
            ArtefactStore.ArtefactHandle handle = null;
            try {
                handle = artefactStore.open(deviceId, jobId, "check_point", false);
                handle.sink().write(rawConfig.getBytes(StandardCharsets.UTF_8));
                ArtefactStore.ArtefactMetadata metadata = handle.finish();
                ConfigurationRunData runData = new ConfigurationRunData(ConfigurationReadKind.SHOW_CONFIGURATION, true,
                        processed.canonicalHash(), processed.withheldLineCount(), Optional.of(processed.sanitizedText()),
                        processed.index(), List.of(), toRecord(metadata, deviceId, jobId, "check_point"),
                        com.securityexpert.nexus.ui2.worker.configuration.admin.AdminAccountExtractor.gaiaUsers(rawConfig));
                return new ConfigurationResult.Completed(List.of(runData), observed);
            } catch (IOException e) {
                closeQuietly(handle);
                return new ConfigurationResult.ArtefactStoreFailed("artefact store write failed: " + e.getMessage());
            }
        } finally {
            transport.disconnect(session);
        }
    }

    /**
     * FortiGate (FORTINET_CONTRACT.md; PO 2026-09-26 "Fortilerde config yok"): one interactive shell, "get system status"
     * for the observed identity, then the top-level "show" -- the same read the backup takes, here parsed to sections and
     * settings with secrets withheld. Paging is answered in the session; nothing is written to the device.
     */
    private ConfigurationResult collectFortiGate(ConfigurationRequest request, String deviceId, String jobId) {
        ConnectionTarget target = request.connectionTarget()
                .orElseThrow(() -> new IllegalArgumentException("fortinet configuration collect requires a connectionTarget"));
        ConnectSpec spec = new ConnectSpec(request.credentialRef(), request.trustRuleRef(), Optional.empty());
        ConnectResult connectResult;
        try {
            connectResult = transport.connect(target, spec, IDENTITY_TIMEOUT);
        } catch (IllegalStateException credentialUnresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(credentialUnresolvable);
            return new ConfigurationResult.CredentialUnresolvable(String.valueOf(credentialUnresolvable.getMessage()));
        }
        if (!(connectResult instanceof ConnectResult.Authenticated authenticated)) {
            return new ConfigurationResult.ConnectFailed(describeConnect(connectResult));
        }
        TransportSession session = authenticated.session();
        try {
            String status = interactiveOutput(session, com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.GET_SYSTEM_STATUS, IDENTITY_TIMEOUT);
            if (status == null || !status.contains("Version:")) {
                transport.execInteractive(session, new ExecSpec(com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.CONFIG_GLOBAL, true), IDENTITY_TIMEOUT);
                status = interactiveOutput(session, com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.GET_SYSTEM_STATUS, IDENTITY_TIMEOUT);
                transport.execInteractive(session, new ExecSpec(com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.END, true), IDENTITY_TIMEOUT);
            }
            var st = com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.parseStatus(status);
            ConfigurationResult.ObservedIdentity observed = new ConfigurationResult.ObservedIdentity(st.hostname(), st.version());
            String rawConfig = interactiveOutput(session, com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.SHOW, java.time.Duration.ofSeconds(600));
            if (rawConfig == null || !com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.isConfiguration(rawConfig)) {
                return new ConfigurationResult.ConnectFailed("show gave no FortiOS configuration (no #config-version header)");
            }
            for (String section : List.of("system global", "system interface", "system ha")) {
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.yieldAtUnitBoundary(); // Drain yield between sections.
                String command = "show full-configuration " + section;
                String full = interactiveOutput(session, command, java.time.Duration.ofSeconds(600));
                if (full == null || com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.isCliError(full)) {
                    transport.execInteractive(session, new ExecSpec("config global", true), IDENTITY_TIMEOUT);
                    try {
                        full = interactiveOutput(session, command, java.time.Duration.ofSeconds(600));
                    } finally {
                        transport.execInteractive(session, new ExecSpec("end", true), IDENTITY_TIMEOUT);
                    }
                }
                if (full == null || full.isBlank() || com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan.isCliError(full)) {
                    LOG.log(System.Logger.Level.WARNING, "[FGT] full section unavailable: {0}", section);
                    continue;
                }
                LOG.log(System.Logger.Level.INFO, "[FGT] full section {0}: lines={1} startsGlobal={2}",
                        section, full.lines().count(), full.stripLeading().startsWith("config system global"));
                rawConfig = com.securityexpert.nexus.ui2.worker.configuration.fortinet.FortiGateConfigProcessor
                        .replaceFullSection(rawConfig, section, full);
            }
            var processed = com.securityexpert.nexus.ui2.worker.configuration.fortinet.FortiGateConfigProcessor.process(rawConfig);
            ArtefactStore.ArtefactHandle handle = null;
            try {
                handle = artefactStore.open(deviceId, jobId, "fortinet", false);
                handle.sink().write(rawConfig.getBytes(StandardCharsets.UTF_8));
                ArtefactStore.ArtefactMetadata metadata = handle.finish();
                ConfigurationRunData runData = new ConfigurationRunData(ConfigurationReadKind.SHOW_CONFIGURATION, true,
                        processed.canonicalHash(), processed.withheldLineCount(), Optional.of(processed.sanitizedText()),
                        processed.index(), List.of(), toRecord(metadata, deviceId, jobId, "fortinet"),
                        com.securityexpert.nexus.ui2.worker.configuration.admin.AdminAccountExtractor.fortiGate(rawConfig));
                return new ConfigurationResult.Completed(List.of(runData), observed);
            } catch (IOException e) {
                closeQuietly(handle);
                return new ConfigurationResult.ArtefactStoreFailed("artefact store write failed: " + e.getMessage());
            }
        } finally {
            transport.disconnect(session);
        }
    }

    private ConfigurationResult collectCiscoAsa(ConfigurationRequest request, String deviceId, String jobId) {
        ConnectionTarget target = request.connectionTarget()
                .orElseThrow(() -> new IllegalArgumentException("cisco_asa configuration collect requires a connectionTarget"));
        com.securityexpert.nexus.ui2.worker.backup.asa.CiscoAsaExecutor.ConfigurationRead read;
        try {
            read = new com.securityexpert.nexus.ui2.worker.backup.asa.CiscoAsaExecutor(transport, null)
                    .configuration(new com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient.Target(
                            target.host(), target.port()), request.credentialRef());
        } catch (IllegalStateException credentialUnresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(credentialUnresolvable);
            return new ConfigurationResult.CredentialUnresolvable(String.valueOf(credentialUnresolvable.getMessage()));
        }
        if (read.text().isEmpty()) {
            return new ConfigurationResult.ConnectFailed(read.refusal());
        }
        String rawConfig = read.text().get();
        var processed = com.securityexpert.nexus.ui2.worker.configuration.asa.AsaConfigProcessor.process(rawConfig);
        ArtefactStore.ArtefactHandle handle = null;
        try {
            handle = artefactStore.open(deviceId, jobId, "cisco_asa", false);
            handle.sink().write(rawConfig.getBytes(StandardCharsets.UTF_8));
            ArtefactStore.ArtefactMetadata metadata = handle.finish();
            ConfigurationRunData runData = new ConfigurationRunData(ConfigurationReadKind.SHOW_CONFIGURATION, true,
                    processed.canonicalHash(), processed.withheldLineCount(), Optional.of(processed.sanitizedText()),
                    processed.index(), List.of(), toRecord(metadata, deviceId, jobId, "cisco_asa"),
                    com.securityexpert.nexus.ui2.worker.configuration.admin.AdminAccountExtractor.ciscoAsa(rawConfig));
            var pair = com.securityexpert.nexus.ui2.worker.backup.asa.CiscoAsaPlan.failoverPairReference(rawConfig, target.host());
            if (pair.ambiguous()) {
                System.getLogger(ConfigurationCapabilityExecutor.class.getName()).log(System.Logger.Level.WARNING,
                        "[ASA] failover pairing ambiguous: {0} lines", pair.matchingLines());
            } else if (pair.reference().isPresent()) {
                String unit;
                try {
                    unit = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                            .digest(target.host().getBytes(StandardCharsets.UTF_8)), 0, 8);
                } catch (java.security.NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }
                Objects.requireNonNull(deviceRepository, "deviceRepository").recordHaPairClaim(deviceId, pair.reference().get() + "|" + unit,
                        WorkerActor.RESERVED_ACTOR_FINGERPRINT, "asa_failover_claim");
                System.getLogger(ConfigurationCapabilityExecutor.class.getName()).log(System.Logger.Level.INFO,
                        "[ASA] failover pair claim recorded");
            }
            return new ConfigurationResult.Completed(List.of(runData));
        } catch (IOException e) {
            closeQuietly(handle);
            return new ConfigurationResult.ArtefactStoreFailed("artefact store write failed: " + e.getMessage());
        }
    }

    private String interactiveOutput(TransportSession session, String command, java.time.Duration timeout) {
        ExecResult r = transport.execInteractive(session, new ExecSpec(command, true), timeout);
        if (r instanceof ExecResult.Completed c) {
            String text = c.output();
            int nl = text.indexOf('\n');
            if (nl >= 0 && text.substring(0, nl).strip().equals(command)) {
                text = text.substring(nl + 1);
            }
            int last = text.lastIndexOf('\n');
            if (last >= 0 && text.substring(last + 1).strip().endsWith("#")) {
                text = text.substring(0, last + 1);
            }
            return text;
        }
        return null;
    }

    private ConfigurationResult collectPaloAlto(ConfigurationRequest request, String deviceId, String jobId,
            Optional<PresentedIdentity> recordedIdentity, boolean strictRefuseEnabled) {
        ApiTarget target = request.apiTarget()
                .orElseThrow(() -> new IllegalArgumentException("palo_alto configuration collect requires an apiTarget"));
        PanCredentialMaterial credential;
        try {
            credential = panCredentialResolver.resolve(request.credentialRef());
        } catch (IllegalStateException credentialUnresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(credentialUnresolvable);
            return new ConfigurationResult.CredentialUnresolvable(String.valueOf(credentialUnresolvable.getMessage()));
        }

        XmlApiResult keyResult = transport.xmlApiCall(target,
                new XmlApiSpec("POST", "keygen", "", "",
                        Map.of("user", credential.username(), "password", new String(credential.password())),
                        Map.of()),
                IDENTITY_TIMEOUT);
        Optional<String> apiKey = xmlOutput(keyResult).flatMap(ConfigurationCapabilityExecutor::extractApiKey);
        if (apiKey.isEmpty()) {
            return new ConfigurationResult.ConnectFailed("palo alto key generation did not return a usable key");
        }
        Map<String, String> headers = Map.of("X-PAN-KEY", apiKey.get());

        // PO 2026-10-21: show system info is never sent to a firewall (PanSystemInfoRetirement). The serial comes from the
        // documented XML API request type=version instead (PanTypeVersion, gate row pan_identity_version) and feeds the
        // identity check and the Panorama name-override cross-check. No usable serial: the identity check is
        // NOT_EVALUABLE (never a guessed match; the strict posture refuses) and the cross-check names no override source.
        com.securityexpert.nexus.ui2.worker.inventory.pan.PaloAltoTypeVersionParser.Info version =
                com.securityexpert.nexus.ui2.worker.inventory.pan.PaloAltoTypeVersionParser.parse(
                        xmlOutput(transport.xmlApiCall(target,
                                com.securityexpert.nexus.ui2.worker.inventory.pan.PaloAltoTypeVersionParser.request(headers),
                                IDENTITY_TIMEOUT)).orElse(""));
        IdentityMismatchEvaluator.Decision decision = version.hasSerial()
                ? IdentityMismatchEvaluator.evaluate(recordedIdentity,
                        new PresentedIdentity(version.serial().get(), Optional.empty()), strictRefuseEnabled)
                : IdentityMismatchEvaluator.evaluateWithoutPresentedIdentity(strictRefuseEnabled);
        if (decision == IdentityMismatchEvaluator.Decision.REFUSE) {
            return new ConfigurationResult.IdentityMismatchRefused(version.hasSerial()
                    ? "presented serial does not match the recorded baseline; strict posture refused the contact"
                    : com.securityexpert.nexus.ui2.persistence.device.PanSystemInfoRetirement
                            .IDENTITY_NOT_EVALUABLE_NO_TYPE_VERSION_SERIAL + "; strict posture refused the contact");
        }
        String serial = version.serial().orElse("");

        try {
            List<ConfigurationRunData> runs = new ArrayList<>();

            String activeOutput = xmlApiOutputForm(target, ConfigurationReadPlan.PAN_ACTIVE_FORM_PARAMS, headers,
                    PAN_OTHER_TIMEOUT);
            runs.add(buildSimpleRun(deviceId, jobId, ConfigurationReadKind.ACTIVE, false, activeOutput));

            ConfigurationRunData effectiveRunning = collectEffectiveRunningStreamed(target, headers, deviceId, jobId, serial);
            runs.add(effectiveRunning);

            String mergedOutput = xmlApiOutput(target, ConfigurationReadPlan.PAN_MERGED, headers, PAN_OTHER_TIMEOUT);
            runs.add(buildSimpleRun(deviceId, jobId, ConfigurationReadKind.MERGED, false, mergedOutput));

            return new ConfigurationResult.Completed(runs);
        } catch (IOException e) {
            return new ConfigurationResult.ArtefactStoreFailed("artefact store write failed: " + e.getMessage());
        }
    }

    private ConfigurationRunData collectEffectiveRunningStreamed(ApiTarget target, Map<String, String> headers,
            String deviceId, String jobId, String deviceSerial) throws IOException {
        ArtefactStore.ArtefactHandle handle = artefactStore.open(deviceId, jobId, "palo_alto", true);
        try {
            XmlApiSpec spec = new XmlApiSpec("POST", "op", "", "direct_firewall",
                    Map.of("cmd", ConfigurationReadPlan.PAN_EFFECTIVE_RUNNING), headers);
            XmlApiStreamOutcome<PaloAltoConfigStreamProcessor.Processed> outcome = transport.xmlApiCallStreaming(target,
                    spec, PAN_EFFECTIVE_RUNNING_TIMEOUT, inputStream -> {
                        InputStream teed = new TeeInputStream(inputStream, handle.sink());
                        InputStream nonClosing = new java.io.FilterInputStream(teed) {
                            @Override
                            public void close() {
                                // Do not close teed or sink here so trailing bytes can be drained
                            }
                        };
                        try {
                            PaloAltoConfigStreamProcessor.Processed processed = PaloAltoConfigStreamProcessor.process(nonClosing);
                            try {
                                teed.readAllBytes(); // drain any trailing bytes past the document end into the artefact sink
                            } catch (IOException ignored) {
                            }
                            return processed;
                        } catch (XMLStreamException e) {
                            throw new IOException("effective-running could not be parsed as XML", e);
                        }
                    });
            if (!(outcome instanceof XmlApiStreamOutcome.Completed<PaloAltoConfigStreamProcessor.Processed> completed)) {
                closeQuietly(handle);
                throw new IOException("effective-running streaming call failed: "
                        + (outcome instanceof XmlApiStreamOutcome.Failed<?> failed ? failed.reason() : "unknown"));
            }
            if (completed.httpStatus() != 200) {
                closeQuietly(handle);
                throw new IOException("effective-running streaming call returned HTTP " + completed.httpStatus());
            }
            ArtefactStore.ArtefactMetadata metadata = handle.finish();
            List<com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationOverride> overrides =
                    panoramaCrossCheck.nameOverrideSources(deviceSerial, completed.handled().overrides());
            // Effective-running stores no sanitized text: every reader (the Configuration screen, compliance)
            // serves the active read's text, and a full effective-running document runs to 20+ MB per device --
            // stored as text it exhausted both the worker's and the service's heap (2026-09-22). The artefact
            // store keeps the whole document.
            Optional<String> sanitized = Optional.empty();
            return new ConfigurationRunData(ConfigurationReadKind.EFFECTIVE_RUNNING, true, metadata.plaintextSha256(),
                    0, sanitized, completed.handled().index(), overrides,
                    toRecord(metadata, deviceId, jobId, "palo_alto"), completed.handled().adminAccounts());
        } catch (IOException e) {
            closeQuietly(handle);
            throw e;
        }
    }

    private ConfigurationRunData buildSimpleRun(String deviceId, String jobId, String readKind, boolean primary,
            String rawText) throws IOException {
        ArtefactStore.ArtefactHandle handle = artefactStore.open(deviceId, jobId, "palo_alto", false);
        try {
            handle.sink().write(rawText.getBytes(StandardCharsets.UTF_8));
            ArtefactStore.ArtefactMetadata metadata = handle.finish();
            Optional<String> sanitized = (ConfigurationReadKind.ACTIVE.equals(readKind) || primary)
                    ? Optional.of(sanitizePaloAltoXml(rawText))
                    : Optional.empty();
            return new ConfigurationRunData(readKind, primary, metadata.plaintextSha256(), 0, sanitized,
                    List.of(), List.of(), toRecord(metadata, deviceId, jobId, "palo_alto"));
        } catch (IOException e) {
            closeQuietly(handle);
            throw e;
        }
    }

    static String sanitizePaloAltoXml(String xml) {
        if (xml == null || xml.isBlank()) {
            return xml;
        }
        return xml.replaceAll("(?is)<(phash|admin-password|pre-shared-key|private-key|community|passphrase|bind-password|secret|shared-secret|auth-key|priv-key|authpwd|privpwd|snmp-community-string)>.*?</\\1>",
                "<$1>[REDACTED]</$1>");
    }

    private static ConfigurationArtefactRecord toRecord(ArtefactStore.ArtefactMetadata metadata, String deviceId,
            String jobId, String vendor) {
        return new ConfigurationArtefactRecord(metadata.ref().value(), deviceId, jobId, vendor,
                metadata.plaintextSha256(), metadata.plaintextBytes(), metadata.ciphertextSha256(),
                metadata.ciphertextBytes(), metadata.compression(), metadata.keyId(), metadata.wrappedDataKey());
    }

    private static void closeQuietly(ArtefactStore.ArtefactHandle handle) {
        if (handle == null) {
            return;
        }
        try {
            handle.close();
        } catch (IOException ignored) {
            // best-effort cleanup of a temp artefact file after a write failure
        }
    }

    private static final java.util.regex.Pattern HOSTNAME_TOKEN = java.util.regex.Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$");

    private static final java.util.regex.Pattern CLINFR_LINE = java.util.regex.Pattern.compile("^CLINFR[0-9]+(\\s.*)?$");

    /** True for a Gaia CLI message line ({@code CLINFR<digits> ...}, an error or warning), never a hostname. */
    public static boolean isCliMessageLine(String line) {
        return line != null && CLINFR_LINE.matcher(line.strip()).matches();
    }

    /** True when the whole stripped line is one hostname token. */
    public static boolean isHostnameToken(String line) {
        return line != null && HOSTNAME_TOKEN.matcher(line.strip()).matches();
    }

    /**
     * {@code show hostname}: one token on one line; anything else (a CLI error, a prompt) is no hostname. Known Gaia CLI
     * message lines ({@code CLINFR<digits> ...}) are skipped wherever they stand, so a warning printed before or after the
     * name does not hide it; the first remaining non-empty line must still be exactly one token (never an arbitrary token
     * picked from a longer line).
     */
    public static java.util.Optional<String> parseHostname(String output) {
        if (output == null) {
            return java.util.Optional.empty();
        }
        for (String line : output.split("\\R")) {
            String t = line.strip();
            if (t.isEmpty() || isCliMessageLine(t)) {
                continue;
            }
            return HOSTNAME_TOKEN.matcher(t).matches() ? java.util.Optional.of(t) : java.util.Optional.empty();
        }
        return java.util.Optional.empty();
    }

    private String execOutput(TransportSession session, String command, java.time.Duration timeout) {
        ExecResult result = transport.exec(session, new ExecSpec(command), timeout);
        return switch (result) {
            case ExecResult.Completed completed -> completed.output();
            case ExecResult.TimedOut ignored -> "";
            case ExecResult.ChannelFailed ignored -> "";
        };
    }

    private String xmlApiOutput(ApiTarget target, String cmd, Map<String, String> headers, java.time.Duration timeout) {
        XmlApiResult result = transport.xmlApiCall(target,
                new XmlApiSpec("GET", "op", "", "direct_firewall", Map.of("cmd", cmd), headers), timeout);
        return xmlOutput(result).orElse("");
    }

    private String xmlApiOutputForm(ApiTarget target, Map<String, String> formParams, Map<String, String> headers,
            java.time.Duration timeout) {
        XmlApiResult result = transport.xmlApiCall(target,
                new XmlApiSpec("GET", "config", "", "direct_firewall", formParams, headers), timeout);
        return xmlOutput(result).orElse("");
    }

    private static Optional<String> xmlOutput(XmlApiResult result) {
        return result instanceof XmlApiResult.Completed completed ? Optional.of(completed.body()) : Optional.empty();
    }

    private static Optional<String> extractApiKey(String body) {
        Matcher matcher = API_KEY.matcher(body);
        return matcher.find() ? Optional.of(matcher.group(1)) : Optional.empty();
    }

    private static Optional<String> firstMatch(Pattern pattern, String text) {
        if (text == null) {
            return Optional.empty();
        }
        Matcher matcher = pattern.matcher(text);
        return matcher.find() ? Optional.of(matcher.group(1)) : Optional.empty();
    }

    private static String describeConnect(ConnectResult result) {
        return switch (result) {
            case ConnectResult.AuthenticationFailed failed -> "authentication_failed: " + failed.reason();
            case ConnectResult.HostKeyRejected rejected -> rejected.reason().startsWith("host_key_mismatch:")
                    ? rejected.reason()
                    : "host_key_rejected: " + rejected.reason();
            case ConnectResult.TimedOut timedOut -> timedOut.reason();
            case ConnectResult.Authenticated ignored -> "authenticated";
        };
    }
}
