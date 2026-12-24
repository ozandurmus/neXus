package com.securityexpert.nexus.ui2.worker.backup.pan;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.artefact.content.TarWriter;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiStreamOutcome;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress;
import com.securityexpert.nexus.ui2.worker.backup.BackupResult;
import com.securityexpert.nexus.ui2.worker.backup.diff.SemanticDeviationEngine;

/**
 * Backup executor for Palo Alto Networks firewalls (PAN-OS 11.x) and Panorama.
 *
 * <p>Streams the complete {@code device-state} bundle directly from the XML API
 * into encrypted vault storage with zero local disk footprint on the target firewall.
 * Concurrently extracts the {@code running-config.xml} for AST semantic deviation analysis.</p>
 */
public final class PaloAltoBackupExecutor {

    private static final Duration EXPORT_TIMEOUT = Duration.ofMinutes(15);
    private static final Duration CONFIG_TIMEOUT = Duration.ofMinutes(3);

    private final DeviceTransport transport;
    private final ArtefactStore artefactStore;
    private final SemanticDeviationEngine deviationEngine;
    private final com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver credentialResolver;
    private static final java.util.regex.Pattern API_KEY = java.util.regex.Pattern.compile("<key>([^<]+)</key>");
    private static final java.util.regex.Pattern XML_MSG = java.util.regex.Pattern.compile("<msg>([^<]{0,160})");
    private static final java.util.regex.Pattern XML_CODE = java.util.regex.Pattern.compile("code\\s*=\\s*['\"]([0-9]{1,4})['\"]");

    /** Fail-closed: without a credential resolver no key can be generated and every backup is refused. */
    public PaloAltoBackupExecutor(DeviceTransport transport, ArtefactStore artefactStore) {
        this(transport, artefactStore, null);
    }

    public PaloAltoBackupExecutor(DeviceTransport transport, ArtefactStore artefactStore,
            com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver credentialResolver) {
        this.transport = Objects.requireNonNull(transport, "transport");
        this.artefactStore = Objects.requireNonNull(artefactStore, "artefactStore");
        this.deviationEngine = new SemanticDeviationEngine();
        this.credentialResolver = credentialResolver;
    }

    public record PanBackupResult(
            boolean success,
            String artefactId,
            ArtefactStore.ArtefactMetadata metadata,
            SemanticDeviationEngine.DeviationOutcome deviationOutcome,
            String errorMessage,
            /** A part of the bundle that could not be read (stored without it; the job reports it). */
            String missing,
            /** The device rejected the SSH sign-in for the text configuration after the XML API had accepted the credential. */
            boolean sshSignInRejected
    ) {
        public PanBackupResult(boolean success, String artefactId, ArtefactStore.ArtefactMetadata metadata,
                SemanticDeviationEngine.DeviationOutcome deviationOutcome, String errorMessage) {
            this(success, artefactId, metadata, deviationOutcome, errorMessage, null, false);
        }
    }

    public static final String BUNDLE_RUNNING_CONFIG_XML = "running-config.xml";

    /** A Panorama (PO 2026-09-25): device-state first, its running configuration XML when that is refused. */
    public PanBackupResult executePanoramaBackup(ApiTarget target, String credentialRef, String deviceId, String jobId, String previousConfigXml) {
        return executeBackup(target, credentialRef, deviceId, jobId, previousConfigXml, true);
    }

    /**
     * @param credentialRef the device's credential reference (Admin > Credentials), resolved here
     *     and exchanged for a session API key through {@code type=keygen} -- measured live
     *     (2026-09-22): the reference id itself had been sent as X-PAN-KEY, so the device answered
     *     a 108-byte XML error which was then stored as a "V1 backup".
     */
    public PanBackupResult executeBackup(ApiTarget target, String credentialRef, String deviceId, String jobId, String previousConfigXml) {
        return executeBackup(target, credentialRef, deviceId, jobId, previousConfigXml, false);
    }

    private PanBackupResult executeBackup(ApiTarget target, String credentialRef, String deviceId, String jobId, String previousConfigXml,
            boolean panorama) {
        com.securityexpert.nexus.ui2.worker.backup.BackupTranscript.note("PAN backup: precheck started");
        PanBackupResult result = executeRecorded(target, credentialRef, deviceId, jobId, previousConfigXml, panorama);
        if (result.metadata() != null)
            com.securityexpert.nexus.ui2.worker.backup.BackupTranscript.stored("pan-backup.tgz", result.metadata());
        com.securityexpert.nexus.ui2.worker.backup.BackupTranscript.note("PAN backup: "
                + (result.success() ? "stored" : "failed: " + result.errorMessage())
                + (result.missing() == null ? "" : "; missing: " + result.missing()));
        return result;
    }

    private PanBackupResult executeRecorded(ApiTarget target, String credentialRef, String deviceId, String jobId, String previousConfigXml,
            boolean panorama) {
        SemanticDeviationEngine.DeviationOutcome noDeviation = deviationEngine.evaluate("palo_alto", previousConfigXml, "");
        if (credentialResolver == null) {
            return new PanBackupResult(false, null, null, noDeviation, "PAN credential resolver not configured; refusing (fail-closed)");
        }
        com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial credential;
        try {
            credential = credentialResolver.resolve(credentialRef);
        } catch (RuntimeException unresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unresolvable);
            return new PanBackupResult(false, null, null, noDeviation, "credential_unresolvable: " + unresolvable.getMessage());
        }
        XmlApiResult keyResult = transport.xmlApiCall(target,
                new XmlApiSpec("POST", "keygen", "", "",
                        Map.of("user", credential.username(), "password", new String(credential.password())),
                        Map.of()),
                CONFIG_TIMEOUT);
        String apiKey = null;
        if (keyResult instanceof XmlApiResult.Completed keyCompleted && keyCompleted.httpStatus() == 200 && keyCompleted.body() != null) {
            java.util.regex.Matcher m = API_KEY.matcher(keyCompleted.body());
            if (m.find()) {
                apiKey = m.group(1);
            }
        }
        if (apiKey == null) {
            String why = keyResult instanceof XmlApiResult.Failed failed ? failed.reason()
                    : keyResult instanceof XmlApiResult.Completed c ? describeXmlError(c.body(), "HTTP " + c.httpStatus()) : "no key";
            return new PanBackupResult(false, null, null, noDeviation, "palo alto key generation failed: " + why);
        }

        com.securityexpert.nexus.ui2.worker.backup.BackupTranscript.note("PAN authentication succeeded; reading companion configuration");
        // 1. Fetch companion running-config XML for semantic AST deviation diffing
        XmlApiSpec configSpec = new XmlApiSpec(
                "POST",
                "config",
                "show",
                null,
                Map.of(
                        "type", "config",
                        "action", "show"
                ),
                Map.of("X-PAN-KEY", apiKey)
        );

        XmlApiResult configResult = transport.xmlApiCall(target, configSpec, CONFIG_TIMEOUT);
        String currentConfigXml = "";
        if (configResult instanceof XmlApiResult.Completed completed && completed.httpStatus() == 200) {
            String body = completed.body();
            if (body != null && !body.contains("status=\"error\"") && !body.contains("status='error'")) {
                currentConfigXml = body;
            }
        }

        SemanticDeviationEngine.DeviationOutcome deviationOutcome =
                deviationEngine.evaluate("palo_alto", previousConfigXml, currentConfigXml);

        // 2. Device-state export, validated, held in a bounded buffer: the bundle written below needs
        //    each member's size up front (tar), and a firewall's device-state is a few MB (measured
        //    0.6-2.9 MB live) -- MAX_BUFFERED_DEVICE_STATE_BYTES refuses anything absurd.
        java.io.ByteArrayOutputStream deviceState = new java.io.ByteArrayOutputStream(4 << 20);
        XmlApiSpec exportSpec = new XmlApiSpec(
                "POST",
                "export",
                "device-state",
                null,
                Map.of(
                        "type", "export",
                        "category", "device-state"
                ),
                Map.of("X-PAN-KEY", apiKey)
        );
        XmlApiStreamOutcome<StreamedExport> streamOutcome;
        try {
            streamOutcome = transport.xmlApiCallStreaming(target, exportSpec, EXPORT_TIMEOUT,
                    is -> copyValidatedExport(is, new BoundedOutputStream(deviceState, MAX_BUFFERED_DEVICE_STATE_BYTES)));
        } catch (Exception e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            return new PanBackupResult(false, null, null, deviationOutcome, "Device state export failed: stream transfer error");
        }
        if (!(streamOutcome instanceof XmlApiStreamOutcome.Completed<StreamedExport> completed)) {
            String why = streamOutcome instanceof XmlApiStreamOutcome.Failed<StreamedExport> failed ? failed.reason() : "transport stream incomplete";
            return new PanBackupResult(false, null, null, deviationOutcome, "Streaming export failed: " + why);
        }
        StreamedExport export = completed.handled();
        // A device-state export is a gzip archive; anything else (an XML <response status="error">
        // for a wrong key, a role without export rights, an unknown category...) is a refusal and
        // is never stored as a backup (measured live, 2026-09-22: 108-byte XML errors stored as V1).
        boolean deviceStateOk = true;
        if (completed.httpStatus() != 200 || export.xmlErrorSnippet() != null || !export.gzip() || export.bytes() <= 0) {
            String why = export.xmlErrorSnippet() != null
                    ? describeXmlError(export.xmlErrorSnippet(), "HTTP " + completed.httpStatus())
                    : "HTTP " + completed.httpStatus() + ", " + export.bytes() + " bytes, gzip=" + export.gzip();
            if (!panorama || currentConfigXml.isEmpty()) {
                return new PanBackupResult(false, null, null, deviationOutcome, "device-state export refused by the device: " + why);
            }
            // MEASURE FIRST (VENDOR_BACKUP_CONTRACTS §3): a Panorama that refuses device-state is backed up by its
            // running configuration XML, already read above; logged so the first run records which one it answered.
            java.util.logging.Logger.getLogger(PaloAltoBackupExecutor.class.getName())
                    .info("[PANORAMA_BACKUP] device-state refused (" + why + "); running configuration XML is the member");
            deviceStateOk = false;
        }

        // 3. The set-format running configuration over the CLI (Product Owner P0, 2026-09-22: "PAN'daki
        //    show kısmını da bu backupun içine ekleyelim"). Part of the bundle, so its absence fails the
        //    run with its reason -- a backup that silently lacks half its content is not a backup.
        // The API port never applies to SSH; an IPv6 address loses its brackets here, as the trust rule records it.
        String sshHost = EndpointAddress.host(target.baseUrl());
        ConnectionTarget sshTarget = new ConnectionTarget(target.endpointId(), sshHost, SSH_PORT);
        String trustRuleRef = com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver
                .scopeRef(sshHost, SSH_PORT);
        PanSetConfigReader.Outcome setConfig = new PanSetConfigReader(transport).read(sshTarget, credentialRef, trustRuleRef);
        String setText = null;
        boolean hierarchical = false;
        String missing = null;
        boolean sshSignInRejected = false;
        if (setConfig instanceof PanSetConfigReader.Outcome.Read read) {
            setText = read.setFormatText();
            hierarchical = read.hierarchical();
        } else {
            PanSetConfigReader.Outcome.Unavailable unavailable = (PanSetConfigReader.Outcome.Unavailable) setConfig;
            String why = unavailable.reason();
            sshSignInRejected = unavailable.authentication();
            if (!panorama) {
                return new PanBackupResult(false, null, null, deviationOutcome, "pan_set_config_unavailable: " + why,
                        null, sshSignInRejected);
            }
            missing = "running-config.set (" + why + ")"; // a Panorama backup keeps its XML and names the gap
        }

        // 4. One bundle artefact: a gzip tar holding both members, so the download is one file, the
        //    listing shows both and a compare tells which of the two changed.
        ArtefactStore.ArtefactHandle handle;
        try {
            handle = artefactStore.open(deviceId, jobId, "palo_alto", false);
        } catch (ArtefactStore.QuotaExceededException e) {
            return new PanBackupResult(false, null, null, deviationOutcome, e.getMessage());
        } catch (IOException e) {
            return new PanBackupResult(false, null, null, deviationOutcome, "Failed to open artefact store");
        }
        try {
            try (TarWriter tar = new TarWriter(new java.util.zip.GZIPOutputStream(handle.sink()))) {
                if (deviceStateOk) {
                    tar.file(BUNDLE_DEVICE_STATE, deviceState.toByteArray());
                }
                if (panorama && !currentConfigXml.isEmpty()) {
                    tar.file(BUNDLE_RUNNING_CONFIG_XML, currentConfigXml.getBytes(StandardCharsets.UTF_8));
                }
                if (setText != null) {
                    tar.file(hierarchical ? BUNDLE_RUNNING_CONFIG_TEXT : BUNDLE_RUNNING_CONFIG_SET,
                            setText.getBytes(StandardCharsets.UTF_8));
                }
            }
            ArtefactStore.ArtefactMetadata metadata = handle.finish();
            return new PanBackupResult(true, metadata.ref().value(), metadata, deviationOutcome, null, missing,
                    sshSignInRejected);
        } catch (ArtefactStore.QuotaExceededException e) {
            try {
                handle.close();
            } catch (IOException ignored) {
            }
            return new PanBackupResult(false, null, null, deviationOutcome, e.getMessage());
        } catch (Exception e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            try {
                handle.close();
            } catch (IOException ignored) {
            }
            return new PanBackupResult(false, null, null, deviationOutcome, "bundle could not be stored: " + e.getClass().getSimpleName());
        }
    }

    public static final String BUNDLE_DEVICE_STATE = "device-state.tgz";
    public static final String BUNDLE_RUNNING_CONFIG_SET = "running-config.set";
    /** The brace-format running config (PAN-OS 11.1 op-mode `show config running`), PO option A 2026-09-27. */
    public static final String BUNDLE_RUNNING_CONFIG_TEXT = "running-config.txt";
    private static final int SSH_PORT = 22;
    private static final long MAX_BUFFERED_DEVICE_STATE_BYTES = 256L * 1024 * 1024;

    /** Refuses, mid-stream, a body larger than the bundle is willing to hold in memory. */
    private static final class BoundedOutputStream extends java.io.FilterOutputStream {
        private final long limit;
        private long written;

        BoundedOutputStream(OutputStream out, long limit) {
            super(out);
            this.limit = limit;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            written += len;
            if (written > limit) {
                throw new IOException("device-state export exceeds " + limit + " bytes");
            }
            out.write(b, off, len);
        }
    }

    private static final long MAX_PAN_DEVICE_STATE_BYTES = 10L * 1024L * 1024L * 1024L; // 10 GB limit

    /** What the export stream turned out to be: a gzip archive of {@code bytes}, or an XML body
     * (kept only as a short, message-only snippet for the failure reason -- never stored). */
    record StreamedExport(long bytes, boolean gzip, String xmlErrorSnippet) {
    }

    static StreamedExport copyValidatedExport(InputStream from, OutputStream to) throws IOException {
        java.io.PushbackInputStream in = new java.io.PushbackInputStream(from, 2);
        int b1 = in.read();
        int b2 = b1 == -1 ? -1 : in.read();
        if (b1 == -1) {
            return new StreamedExport(0, false, null);
        }
        if (b1 == 0x1f && b2 == 0x8b) {
            in.unread(b2);
            in.unread(b1);
            return new StreamedExport(copyStream(in, to), true, null);
        }
        if (b2 != -1) {
            in.unread(b2);
        }
        in.unread(b1);
        byte[] head = in.readNBytes(4096);
        String text = new String(head, java.nio.charset.StandardCharsets.UTF_8);
        // Drain the rest so the connection closes cleanly; nothing of it is kept.
        long rest = head.length;
        byte[] buffer = new byte[65536];
        int read;
        while ((read = in.read(buffer)) != -1) {
            rest += read;
        }
        return new StreamedExport(rest, false, text.trim().startsWith("<") ? text : "non-gzip, non-xml body");
    }

    /** Status code and {@code <msg>} text only -- never the whole body. */
    static String describeXmlError(String body, String fallback) {
        if (body == null) {
            return fallback;
        }
        java.util.regex.Matcher code = XML_CODE.matcher(body);
        java.util.regex.Matcher msg = XML_MSG.matcher(body);
        String c = code.find() ? "code " + code.group(1) : fallback;
        return msg.find() ? c + ": " + msg.group(1).trim() : c;
    }

    private static long copyStream(InputStream from, OutputStream to) throws IOException {
        byte[] buffer = new byte[65536];
        long total = 0;
        int read;
        while ((read = from.read(buffer)) != -1) {
            total += read;
            if (total > MAX_PAN_DEVICE_STATE_BYTES) {
                throw new IOException("Stream exceeded maximum allowable size (" + MAX_PAN_DEVICE_STATE_BYTES + " bytes)");
            }
            to.write(buffer, 0, read);
        }
        to.flush();
        return total;
    }
}
