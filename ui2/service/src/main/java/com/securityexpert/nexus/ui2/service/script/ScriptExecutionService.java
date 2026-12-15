package com.securityexpert.nexus.ui2.service.script;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.springframework.beans.factory.annotation.Autowired;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactClass;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptExecutionSettings;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptSecretFinding;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.ScriptCredentialAliases;
import com.securityexpert.nexus.ui2.platform.ScriptExecutionJob;
import com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Application service for Script Execution slice 1 ({@code SCRIPT_EXECUTION_CONTRACT.md} sections 3.1, 3.6, 3.7, 7
 * and Amendment 2026-11-18 in {@code PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md}).
 *
 * <ul>
 *   <li>Supported kinds: {@code sh}, {@code bash}, {@code py}, {@code jar}, {@code js}, {@code mjs}, {@code pl},
 *       {@code rb}, {@code ps1}, {@code bin}. {@code .bat} and {@code .cmd} are refused with
 *       {@link #BAT_CMD_REFUSAL_REASON}.</li>
 *   <li>Every uploaded body is size-checked (at most {@link #MAX_SCRIPT_BYTES}), UTF-8 validated for text kinds,
 *       scanned with {@link ScriptSecretScanner} (producing a warning and storing {@code secret_findings}, never a
 *       refusal), and written encrypted at rest to {@link ArtefactStore} under class {@link ArtefactClass#SCRIPT_BODY}.
 *       Plaintext script bodies are never persisted in the database, logged, or returned by any read method.</li>
 *   <li>Declared {@code egress} entries ({@code host:port}) are correlated against stored enrolled device management
 *       addresses; matches are recorded in {@code egress_device_targets} and surfaced as a warning, never refused.</li>
 *   <li>Declared {@code credential_refs} are validated against {@link CredentialReferenceRepository#exists(String)}.</li>
 * </ul>
 */
public final class ScriptExecutionService {

    private static final Logger LOG = Logger.getLogger(ScriptExecutionService.class.getName());

    /** Maximum script upload size: 10 MiB (10,485,760 bytes). */
    public static final int MAX_SCRIPT_BYTES = 10 * 1024 * 1024;
    /**
     * The contract default of the raw-evidence retention for captured script_output artefacts and inline output_tail
     * (contract sections 2, 4 item 3): 30 days. Since the output retention became an operator setting (V338) this is the
     * value a fresh install starts with and the value the service falls back to when the setting cannot be read; the live
     * value is {@link #outputRetentionDays(Instant)}.
     */
    public static final int DEFAULT_OUTPUT_RETENTION_DAYS = ScriptExecutionSettings.DEFAULT_OUTPUT_RETENTION_DAYS;
    /** How long a read of the stored retention is reused before the repository is asked again. */
    static final Duration SETTINGS_CACHE_TTL = Duration.ofSeconds(60);
    public static final String RETENTION_ACTOR = "system:script_retention";
    /** Refusal code of a download whose output is past the output retention (see {@link #outputRetentionDays(Instant)}) (HTTP 410). */
    public static final String OUTPUT_EXPIRED_CODE = "SCRIPT_OUTPUT_EXPIRED";
    /** Consecutive failing passes of one run's artefact delete before the first ERROR (PO 2026-11-30, B2 clause 3). */
    static final int RETENTION_STUCK_PASSES = 3;
    /** After the first ERROR it repeats on every Nth consecutive failing pass (about daily at the hourly default). */
    static final int RETENTION_STUCK_REPEAT_PASSES = 24;
    /** Runs read per retention batch. */
    static final int RETENTION_BATCH = 200;
    /** Runs one retention pass attempts at most; a pass that reaches it logs {@code script_output_retention_scan_capped}. */
    static final int RETENTION_PASS_CAP = 5000;
    /** The shipped timeout of a new script (contract section 2); the stored default ({@link #defaultTimeoutSeconds(Instant)}) replaces it. */
    public static final int DEFAULT_TIMEOUT_SECONDS = ScriptExecutionSettings.DEFAULT_DEFAULT_TIMEOUT_SECONDS;
    /** The shipped scheduler catch-up window (contract section 3.4): 1 h, also the ceiling an operator may not exceed. */
    public static final int DEFAULT_CATCH_UP_WINDOW_SECONDS = ScriptExecutionSettings.DEFAULT_CATCH_UP_WINDOW_SECONDS;
    public static final int MAX_TIMEOUT_SECONDS = 3600;
    public static final String DEFAULT_NOTIFY = "none";
    public static final String DEFAULT_RUN_AS = ScriptExecutionJob.DEFAULT_RUN_AS;
    static final String RUN_AS_MESSAGE = "run_as must be one of " + ScriptExecutionJob.RUN_AS_ALLOWLIST
            + " (a role, never a user name, never role:security_admin)";
    public static final String BAT_CMD_REFUSAL_REASON = "cannot run on the Linux runner; use PowerShell (.ps1)";
    /**
     * Technical refusal (SCRIPT_EXECUTION_CONTRACT.md Amendment 2026-11-18 (b) item 8): PowerShell 7 is not in the
     * execution image (no pinned offline package the image build can install), so a {@code .ps1} cannot run yet.
     */
    public static final String PS1_REFUSAL_REASON = "cannot run yet: PowerShell 7 (pwsh) is not installed in the "
            + "script execution image (no pinned offline package is available to the image build)";
    /** Kinds the execution image can run today: {@link #SUPPORTED_KINDS} minus {@code ps1}. */
    public static final Set<String> RUNNABLE_KINDS = Set.of("sh", "bash", "py", "jar", "js", "mjs", "pl", "rb", "bin");

    public static final Set<String> SUPPORTED_KINDS = Set.of(
            "sh", "bash", "py", "jar", "js", "mjs", "pl", "rb", "ps1", "bin");
    public static final Set<String> TEXT_KINDS = Set.of(
            "sh", "bash", "py", "js", "mjs", "pl", "rb", "ps1");
    public static final Set<String> BINARY_KINDS = Set.of("jar", "bin");
    public static final Set<String> NOTIFY_MODES = Set.of("syslog", "smtp", "both", "none");
    /** Warned, not refused (PO 2026-11-18): the option only narrows the run-end mail (contract section 3.5). */
    public static final String MAIL_ON_FAILURE_ONLY_WITHOUT_MAIL_WARNING = "\"Mail on failure only\" is set but this "
            + "script sends no mail (notify is neither smtp nor both), so it was not stored; choose smtp or both to use it.";

    public record ScriptDetails(
            ScriptRecord script,
            List<ScriptVersionRecord> versions,
            List<Instant> nextFiveFires,
            List<String> warnings) {
    }

    /** {@code reason} and {@code detail} are closed words, null when {@code valid}; fires are empty unless a schedule is given. */
    public record SchedulePreview(
            boolean valid,
            boolean hasSchedule,
            String reason,
            String detail,
            List<Instant> nextFiveFires,
            String zone) {
    }

    public record CreateScriptCommand(
            String name,
            String fileName,
            String kind,
            byte[] body,
            String schedule,
            Boolean enabled,
            Integer timeoutSeconds,
            List<String> egress,
            List<String> credentialRefs,
            String notifyMode,
            String runAs,
            Boolean notifyMailOnFailureOnly) {

        /** Without the V266 "mail on failure only" option (false). */
        public CreateScriptCommand(String name, String fileName, String kind, byte[] body, String schedule,
                Boolean enabled, Integer timeoutSeconds, List<String> egress, List<String> credentialRefs,
                String notifyMode, String runAs) {
            this(name, fileName, kind, body, schedule, enabled, timeoutSeconds, egress, credentialRefs, notifyMode,
                    runAs, null);
        }
    }

    public record NewVersionCommand(
            String fileName,
            String kind,
            byte[] body,
            List<String> credentialRefs) {
    }

    public record UpdateSettingsCommand(
            Optional<String> schedule,
            boolean clearSchedule,
            Optional<Boolean> enabled,
            Optional<Integer> timeoutSeconds,
            Optional<List<String>> egress,
            Optional<List<String>> credentialRefs,
            Optional<String> notifyMode,
            Optional<String> runAs,
            Optional<Boolean> notifyMailOnFailureOnly) {

        public UpdateSettingsCommand {
            notifyMailOnFailureOnly = notifyMailOnFailureOnly == null ? Optional.empty() : notifyMailOnFailureOnly;
        }

        /** Without the V266 "mail on failure only" option (left unchanged). */
        public UpdateSettingsCommand(Optional<String> schedule, boolean clearSchedule, Optional<Boolean> enabled,
                Optional<Integer> timeoutSeconds, Optional<List<String>> egress,
                Optional<List<String>> credentialRefs, Optional<String> notifyMode, Optional<String> runAs) {
            this(schedule, clearSchedule, enabled, timeoutSeconds, egress, credentialRefs, notifyMode, runAs,
                    Optional.empty());
        }
    }

    public sealed interface Outcome {
        record Ok(ScriptDetails details) implements Outcome {
        }

        record Refused(int status, String code, String message) implements Outcome {
        }
    }

    public sealed interface RunOutcome {
        record RunSubmitted(ScriptRunRecord run) implements RunOutcome {
        }

        record Refused(int status, String code, String message) implements RunOutcome {
        }
    }

    public sealed interface OutputOutcome {
        record OutputReady(ScriptRunRecord run, byte[] plaintextBytes) implements OutputOutcome {
            public OutputReady {
                Objects.requireNonNull(run, "run");
                plaintextBytes = plaintextBytes == null ? new byte[0] : plaintextBytes.clone();
            }

            @Override
            public byte[] plaintextBytes() {
                return plaintextBytes.clone();
            }
        }

        record Refused(int status, String code, String message) implements OutputOutcome {
        }
    }

    private final ScriptRepository scriptRepository;
    private final CredentialReferenceRepository credentialReferences;
    private final DeviceRepository deviceRepository;
    private final ArtefactStore artefactStore;
    private final Clock clock;
    private final int maxScriptBytes;
    /** Consecutive failing retention passes per run id (artefact delete only); in memory, reset by a restart. */
    private final Map<String, Integer> deleteFailurePasses = new HashMap<>();
    private volatile CachedSettings retentionCache;
    private volatile boolean retentionReadFailureLogged;
    private volatile ScriptCredentialSource credentialSource;
    private volatile BooleanSupplier runnerTokenConfigured = () -> true;

    @Autowired
    public ScriptExecutionService(
            ScriptRepository scriptRepository,
            CredentialReferenceRepository credentialReferences,
            DeviceRepository deviceRepository,
            ArtefactStore artefactStore) {
        this(scriptRepository, credentialReferences, deviceRepository, artefactStore, Clock.systemUTC(), MAX_SCRIPT_BYTES);
    }

    public ScriptExecutionService(
            ScriptRepository scriptRepository,
            CredentialReferenceRepository credentialReferences,
            DeviceRepository deviceRepository,
            ArtefactStore artefactStore,
            Clock clock,
            int maxScriptBytes) {
        this.scriptRepository = Objects.requireNonNull(scriptRepository, "scriptRepository");
        this.credentialReferences = Objects.requireNonNull(credentialReferences, "credentialReferences");
        this.deviceRepository = deviceRepository;
        this.artefactStore = artefactStore;
        this.clock = Objects.requireNonNull(clock, "clock");
        if (maxScriptBytes <= 0 || maxScriptBytes > MAX_SCRIPT_BYTES) {
            throw new IllegalArgumentException("maxScriptBytes must be between 1 and " + MAX_SCRIPT_BYTES);
        }
        this.maxScriptBytes = maxScriptBytes;
    }

    /** Display names of declared refs, for the alias-collision warning (Amendment 2026-11-18 (b) item 10). */
    public void useCredentialSource(ScriptCredentialSource source) {
        this.credentialSource = source;
    }

    /** Whether the service has a configured runner token digest (reports runner_available = false until it exists). */
    public void useRunnerTokenConfigured(BooleanSupplier configured) {
        this.runnerTokenConfigured = Objects.requireNonNull(configured, "configured");
    }

    public List<ScriptDetails> list() {
        Instant now = clock.instant();
        List<ScriptRecord> scripts = scriptRepository.findAll();
        List<ScriptDetails> out = new ArrayList<>(scripts.size());
        for (ScriptRecord script : scripts) {
            List<ScriptVersionRecord> versions = scriptRepository.findVersions(script.scriptId());
            out.add(toDetails(script, versions, now));
        }
        return List.copyOf(out);
    }

    /**
     * Read-only answer for the create form's schedule field (contract section 3.6): the same {@link ScriptSchedule}
     * parser the save path uses, evaluated at the service clock. Stores nothing, runs nothing.
     */
    public SchedulePreview previewSchedule(String schedule) {
        String zone = ScriptSchedule.zone().getId();
        if (schedule == null || schedule.isBlank()) {
            return new SchedulePreview(true, false, null, null, List.of(), zone);
        }
        Optional<String> normalized = ScriptSchedule.normalizeFiveFieldCron(schedule);
        if (normalized.isEmpty()) {
            String detail = schedule.strip().split("\\s+").length == 5 ? "FIELD_NOT_UNDERSTOOD" : "FIELD_COUNT_NOT_FIVE";
            return new SchedulePreview(false, true, SCHEDULE_PREVIEW_INVALID, detail, List.of(), zone);
        }
        return new SchedulePreview(true, true, null, null,
                ScriptSchedule.nextFiveFires(normalized.get(), clock.instant(), ScriptSchedule.zone()), zone);
    }

    /** Closed reason word of an unreadable schedule (the save path refuses it with the same code). */
    public static final String SCHEDULE_PREVIEW_INVALID = "INVALID_SCHEDULE";

    public Optional<ScriptDetails> findById(String scriptId) {
        if (scriptId == null || scriptId.isBlank()) {
            return Optional.empty();
        }
        return scriptRepository.findById(scriptId.strip()).map(script -> {
            List<ScriptVersionRecord> versions = scriptRepository.findVersions(script.scriptId());
            return toDetails(script, versions, clock.instant());
        });
    }

    public Outcome create(CreateScriptCommand command, String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return new Outcome.Refused(403, "AUTHENTICATION_REQUIRED", "An authenticated security_admin is required");
        }
        if (command == null) {
            return new Outcome.Refused(400, "BODY_REQUIRED", "Request body is required");
        }
        Outcome.Refused kindOrBodyProblem = validateKindAndBody(command.fileName(), command.name(), command.kind(), command.body());
        if (kindOrBodyProblem != null) {
            return kindOrBodyProblem;
        }
        String resolvedKind = resolveKindInternal(command.fileName(), command.name(), command.kind()).orElseThrow();
        String resolvedName = resolveScriptName(command.name(), command.fileName());
        if (resolvedName == null || resolvedName.isBlank() || resolvedName.length() > 128
                || !resolvedName.matches("[A-Za-z0-9._-]+")) {
            return new Outcome.Refused(400, "INVALID_SCRIPT_NAME",
                    "Script name must be 1..128 characters of letters, digits, '.', '_' or '-'");
        }
        if (scriptRepository.findByName(resolvedName).isPresent()) {
            return new Outcome.Refused(409, "SCRIPT_NAME_EXISTS", "A script named '" + resolvedName + "' already exists");
        }

        Optional<String> schedule = Optional.empty();
        if (command.schedule() != null && !command.schedule().isBlank()) {
            schedule = ScriptSchedule.normalizeFiveFieldCron(command.schedule());
            if (schedule.isEmpty()) {
                return new Outcome.Refused(400, "INVALID_SCHEDULE",
                        "schedule must be a valid five-field cron expression (minute hour day-of-month month day-of-week)");
            }
        }

        int timeoutSeconds = command.timeoutSeconds() == null ? defaultTimeoutSeconds(clock.instant()) : command.timeoutSeconds();
        if (timeoutSeconds < 1 || timeoutSeconds > MAX_TIMEOUT_SECONDS) {
            return new Outcome.Refused(400, "INVALID_TIMEOUT",
                    "timeout_s must be between 1 and " + MAX_TIMEOUT_SECONDS + " seconds");
        }

        String notifyMode = command.notifyMode() == null || command.notifyMode().isBlank()
                ? DEFAULT_NOTIFY
                : command.notifyMode().strip().toLowerCase(Locale.ROOT);
        if (!NOTIFY_MODES.contains(notifyMode)) {
            return new Outcome.Refused(400, "INVALID_NOTIFY", "notify must be one of: syslog, smtp, both, none");
        }

        String runAs = command.runAs() == null || command.runAs().isBlank()
                ? DEFAULT_RUN_AS
                : command.runAs().strip();
        if (ScriptExecutionJob.isForbiddenRunAs(runAs)) {
            return new Outcome.Refused(400, "INVALID_RUN_AS", RUN_AS_MESSAGE);
        }

        EgressValidation egressValidation = validateAndCorrelateEgress(command.egress());
        if (egressValidation.refusal != null) {
            return egressValidation.refusal;
        }

        CredentialRefsValidation credValidation = validateCredentialRefs(command.credentialRefs());
        if (credValidation.refusal != null) {
            return credValidation.refusal;
        }

        if (artefactStore == null) {
            return new Outcome.Refused(503, "STORE_UNAVAILABLE",
                    "the service has no artefact store mounted (UI2_ARTEFACT_STORE_KEY_FILE / UI2_ARTEFACT_STORE_ROOT)");
        }

        boolean textKind = TEXT_KINDS.contains(resolvedKind);
        List<ScriptSecretFinding> findings = ScriptSecretScanner.scan(command.body(), textKind);

        String scriptId = UUID.randomUUID().toString();
        Instant now = clock.instant();
        ArtefactStore.ArtefactMetadata storedMeta;
        try (ArtefactStore.ArtefactHandle handle = artefactStore.open(
                scriptId, scriptId + "@v1", ArtefactClass.SCRIPT_BODY, false)) {
            handle.sink().write(command.body());
            storedMeta = handle.finish();
        } catch (ArtefactStore.QuotaExceededException e) {
            return new Outcome.Refused(507, "ARTEFACT_STORE_QUOTA_EXCEEDED", e.getMessage());
        } catch (IOException e) {
            return new Outcome.Refused(500, "ARTEFACT_STORE_WRITE_FAILED", "Could not store encrypted script body");
        }

        boolean enabled = Boolean.TRUE.equals(command.enabled());
        ScriptRecord script = new ScriptRecord(
                scriptId,
                resolvedName,
                resolvedKind,
                1,
                enabled,
                schedule,
                timeoutSeconds,
                egressValidation.normalizedEgress,
                egressValidation.deviceTargets,
                credValidation.normalizedRefs,
                notifyMode,
                runAs,
                actorFingerprint,
                now,
                now,
                Boolean.TRUE.equals(command.notifyMailOnFailureOnly())
                        && ("smtp".equals(notifyMode) || "both".equals(notifyMode)));
        ScriptVersionRecord initialVersion = new ScriptVersionRecord(
                scriptId,
                1,
                storedMeta.plaintextSha256(),
                storedMeta.plaintextBytes(),
                storedMeta.ref().value(),
                storedMeta.keyId(),
                storedMeta.wrappedDataKey(),
                findings,
                credValidation.normalizedRefs,
                egressValidation.deviceTargets,
                actorFingerprint,
                now);
        ScriptRecord saved = scriptRepository.create(script, initialVersion, actorFingerprint, ActionRegistry.SCRIPT_WRITE);
        List<ScriptVersionRecord> versions = scriptRepository.findVersions(scriptId);
        return new Outcome.Ok(withMailOnFailureWarning(toDetails(saved, versions, now),
                Boolean.TRUE.equals(command.notifyMailOnFailureOnly()), notifyMode));
    }

    public Outcome addVersion(String scriptId, NewVersionCommand command, String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return new Outcome.Refused(403, "AUTHENTICATION_REQUIRED", "An authenticated security_admin is required");
        }
        if (scriptId == null || scriptId.isBlank()) {
            return new Outcome.Refused(400, "INVALID_SCRIPT_ID", "script_id is required");
        }
        Optional<ScriptRecord> maybeExisting = scriptRepository.findById(scriptId.strip());
        if (maybeExisting.isEmpty()) {
            return new Outcome.Refused(404, "SCRIPT_NOT_FOUND", "No script with id '" + scriptId + "'");
        }
        ScriptRecord existing = maybeExisting.get();
        if (command == null) {
            return new Outcome.Refused(400, "BODY_REQUIRED", "Request body is required");
        }
        String effectiveKind = (command.kind() == null || command.kind().isBlank()) ? existing.kind() : command.kind();
        Outcome.Refused kindOrBodyProblem = validateKindAndBody(command.fileName(), null, effectiveKind, command.body());
        if (kindOrBodyProblem != null) {
            return kindOrBodyProblem;
        }
        String resolvedKind = resolveKindInternal(command.fileName(), null, effectiveKind).orElseThrow();
        if (!existing.kind().equals(resolvedKind)) {
            return new Outcome.Refused(400, "KIND_MISMATCH",
                    "Uploaded version kind '" + resolvedKind + "' does not match script kind '" + existing.kind() + "'");
        }

        List<String> credentialRefs = existing.credentialRefs();
        if (command.credentialRefs() != null) {
            CredentialRefsValidation credValidation = validateCredentialRefs(command.credentialRefs());
            if (credValidation.refusal != null) {
                return credValidation.refusal;
            }
            credentialRefs = credValidation.normalizedRefs;
        }

        if (artefactStore == null) {
            return new Outcome.Refused(503, "STORE_UNAVAILABLE",
                    "the service has no artefact store mounted (UI2_ARTEFACT_STORE_KEY_FILE / UI2_ARTEFACT_STORE_ROOT)");
        }

        boolean textKind = TEXT_KINDS.contains(existing.kind());
        List<ScriptSecretFinding> findings = ScriptSecretScanner.scan(command.body(), textKind);

        int nextVersion = existing.currentVersion() + 1;
        Instant now = clock.instant();
        ArtefactStore.ArtefactMetadata storedMeta;
        try (ArtefactStore.ArtefactHandle handle = artefactStore.open(
                existing.scriptId(), existing.scriptId() + "@v" + nextVersion, ArtefactClass.SCRIPT_BODY, false)) {
            handle.sink().write(command.body());
            storedMeta = handle.finish();
        } catch (ArtefactStore.QuotaExceededException e) {
            return new Outcome.Refused(507, "ARTEFACT_STORE_QUOTA_EXCEEDED", e.getMessage());
        } catch (IOException e) {
            return new Outcome.Refused(500, "ARTEFACT_STORE_WRITE_FAILED", "Could not store encrypted script body");
        }

        ScriptVersionRecord versionRecord = new ScriptVersionRecord(
                existing.scriptId(),
                nextVersion,
                storedMeta.plaintextSha256(),
                storedMeta.plaintextBytes(),
                storedMeta.ref().value(),
                storedMeta.keyId(),
                storedMeta.wrappedDataKey(),
                findings,
                credentialRefs,
                existing.egressDeviceTargets(),
                actorFingerprint,
                now);
        ScriptRecord updated = scriptRepository.appendVersion(
                existing.scriptId(), versionRecord, actorFingerprint, ActionRegistry.SCRIPT_WRITE);
        List<ScriptVersionRecord> versions = scriptRepository.findVersions(existing.scriptId());
        return new Outcome.Ok(toDetails(updated, versions, now));
    }

    public Outcome updateSettings(String scriptId, UpdateSettingsCommand command, String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return new Outcome.Refused(403, "AUTHENTICATION_REQUIRED", "An authenticated security_admin is required");
        }
        if (scriptId == null || scriptId.isBlank()) {
            return new Outcome.Refused(400, "INVALID_SCRIPT_ID", "script_id is required");
        }
        Optional<ScriptRecord> maybeExisting = scriptRepository.findById(scriptId.strip());
        if (maybeExisting.isEmpty()) {
            return new Outcome.Refused(404, "SCRIPT_NOT_FOUND", "No script with id '" + scriptId + "'");
        }
        ScriptRecord existing = maybeExisting.get();
        if (command == null) {
            return new Outcome.Refused(400, "BODY_REQUIRED", "Request body is required");
        }

        Optional<String> schedule = existing.schedule();
        if (command.clearSchedule()) {
            schedule = Optional.empty();
        } else if (command.schedule().isPresent()) {
            String rawSchedule = command.schedule().get();
            if (rawSchedule == null || rawSchedule.isBlank()) {
                schedule = Optional.empty();
            } else {
                schedule = ScriptSchedule.normalizeFiveFieldCron(rawSchedule);
                if (schedule.isEmpty()) {
                    return new Outcome.Refused(400, "INVALID_SCHEDULE",
                            "schedule must be a valid five-field cron expression (minute hour day-of-month month day-of-week)");
                }
            }
        }

        boolean enabled = command.enabled().orElse(existing.enabled());

        int timeoutSeconds = command.timeoutSeconds().orElse(existing.timeoutSeconds());
        if (timeoutSeconds < 1 || timeoutSeconds > MAX_TIMEOUT_SECONDS) {
            return new Outcome.Refused(400, "INVALID_TIMEOUT",
                    "timeout_s must be between 1 and " + MAX_TIMEOUT_SECONDS + " seconds");
        }

        List<String> egress = existing.egress();
        List<String> egressDeviceTargets = existing.egressDeviceTargets();
        if (command.egress().isPresent()) {
            EgressValidation egressValidation = validateAndCorrelateEgress(command.egress().get());
            if (egressValidation.refusal != null) {
                return egressValidation.refusal;
            }
            egress = egressValidation.normalizedEgress;
            egressDeviceTargets = egressValidation.deviceTargets;
        }

        List<String> credentialRefs = existing.credentialRefs();
        if (command.credentialRefs().isPresent()) {
            CredentialRefsValidation credValidation = validateCredentialRefs(command.credentialRefs().get());
            if (credValidation.refusal != null) {
                return credValidation.refusal;
            }
            credentialRefs = credValidation.normalizedRefs;
        }

        String notifyMode = existing.notifyMode();
        if (command.notifyMode().isPresent()) {
            notifyMode = command.notifyMode().get().strip().toLowerCase(Locale.ROOT);
            if (!NOTIFY_MODES.contains(notifyMode)) {
                return new Outcome.Refused(400, "INVALID_NOTIFY", "notify must be one of: syslog, smtp, both, none");
            }
        }

        String runAs = existing.runAs();
        if (command.runAs().isPresent()) {
            runAs = command.runAs().get().strip();
            if (ScriptExecutionJob.isForbiddenRunAs(runAs)) {
                return new Outcome.Refused(400, "INVALID_RUN_AS", RUN_AS_MESSAGE);
            }
        }

        Optional<ScriptRecord> updated = scriptRepository.updateSettings(
                existing.scriptId(),
                enabled,
                schedule,
                timeoutSeconds,
                egress,
                egressDeviceTargets,
                credentialRefs,
                notifyMode,
                command.notifyMailOnFailureOnly().orElse(existing.notifyMailOnFailureOnly()),
                runAs,
                actorFingerprint,
                ActionRegistry.SCRIPT_WRITE);
        if (updated.isEmpty()) {
            return new Outcome.Refused(404, "SCRIPT_NOT_FOUND", "No script with id '" + scriptId + "'");
        }
        ScriptRecord current = updated.get();
        // Credential refs are versioned (Amendment 2026-11-18 (b) item 10): a run injects exactly its version's refs, so
        // changing them here records a new version with the same encrypted body and the new refs.
        Optional<ScriptVersionRecord> currentVersion = scriptRepository.findVersion(current.scriptId(), current.currentVersion());
        if (command.credentialRefs().isPresent() && currentVersion.isPresent()
                && !currentVersion.get().credentialRefs().equals(credentialRefs)) {
            ScriptVersionRecord base = currentVersion.get();
            Instant now = clock.instant();
            ScriptVersionRecord refsVersion = new ScriptVersionRecord(
                    base.scriptId(),
                    current.currentVersion() + 1,
                    base.sha256(),
                    base.sizeBytes(),
                    base.artefactRef(),
                    base.keyId(),
                    base.wrappedDataKey(),
                    base.secretFindings(),
                    credentialRefs,
                    egressDeviceTargets,
                    actorFingerprint,
                    now);
            current = scriptRepository.appendVersion(current.scriptId(), refsVersion, actorFingerprint,
                    ActionRegistry.SCRIPT_WRITE);
        }
        List<ScriptVersionRecord> versions = scriptRepository.findVersions(existing.scriptId());
        return new Outcome.Ok(withMailOnFailureWarning(toDetails(current, versions, clock.instant()),
                command.notifyMailOnFailureOnly().orElse(false), notifyMode));
    }

    public Outcome setEnabled(String scriptId, boolean enabled, String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return new Outcome.Refused(403, "AUTHENTICATION_REQUIRED", "An authenticated security_admin is required");
        }
        if (scriptId == null || scriptId.isBlank()) {
            return new Outcome.Refused(400, "INVALID_SCRIPT_ID", "script_id is required");
        }
        Optional<ScriptRecord> updated = scriptRepository.setEnabled(
                scriptId.strip(), enabled, actorFingerprint, ActionRegistry.SCRIPT_WRITE);
        if (updated.isEmpty()) {
            return new Outcome.Refused(404, "SCRIPT_NOT_FOUND", "No script with id '" + scriptId + "'");
        }
        List<ScriptVersionRecord> versions = scriptRepository.findVersions(scriptId.strip());
        return new Outcome.Ok(toDetails(updated.get(), versions, clock.instant()));
    }

    /**
     * Submits an immediate manual {@code script_run} job for the current version of {@code scriptId}
     * ({@code SCRIPT_EXECUTION_CONTRACT.md} sections 3.3, 3.4, 3.6).
     */
    public RunOutcome runNow(String scriptId, String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return new RunOutcome.Refused(403, "AUTHENTICATION_REQUIRED", "An authenticated operator or administrator is required");
        }
        if (scriptId == null || scriptId.isBlank()) {
            return new RunOutcome.Refused(400, "INVALID_SCRIPT_ID", "script_id is required");
        }
        String trimmedId = scriptId.strip();
        Optional<ScriptRecord> scriptOpt = scriptRepository.findById(trimmedId);
        if (scriptOpt.isEmpty()) {
            return new RunOutcome.Refused(404, "SCRIPT_NOT_FOUND", "No script with id '" + trimmedId + "'");
        }
        ScriptRecord script = scriptOpt.get();
        if (!script.enabled()) {
            return new RunOutcome.Refused(409, "SCRIPT_DISABLED",
                    "Script '" + script.scriptId() + "' is disabled: enable it in its settings before starting a manual run");
        }
        if (ScriptExecutionJob.isForbiddenRunAs(script.runAs())) {
            return new RunOutcome.Refused(400, "INVALID_RUN_AS", RUN_AS_MESSAGE);
        }
        Optional<ScriptVersionRecord> versionOpt = scriptRepository.findVersion(script.scriptId(), script.currentVersion());
        if (versionOpt.isEmpty()) {
            return new RunOutcome.Refused(409, "SCRIPT_VERSION_MISSING",
                    "Current version " + script.currentVersion() + " not found for script '" + script.scriptId() + "'");
        }
        ScriptVersionRecord version = versionOpt.get();
        String jobId = UUID.randomUUID().toString();
        Instant now = clock.instant();
        // Egress is a script setting (not versioned): the run records the script's current list and its device targets.
        List<String> egressTargets = script.egressDeviceTargets();
        // A run injects exactly the refs of the version it runs (Amendment 2026-11-18 (b) item 10).
        List<String> credRefs = version.credentialRefs();
        Optional<ScriptRunRecord> admitted = scriptRepository.admitRun(
                jobId,
                script.scriptId(),
                version.version(),
                "MANUAL",
                Optional.empty(),
                script.runAs(),
                script.egress(),
                egressTargets,
                credRefs,
                now,
                actorFingerprint,
                ActionRegistry.SCRIPT_RUN);
        if (admitted.isEmpty()) {
            return new RunOutcome.Refused(500, "RUN_ADMISSION_FAILED", "Could not admit script_run job");
        }
        return new RunOutcome.RunSubmitted(admitted.get());
    }

    /**
     * Claims a scheduled slot {@code (script_id, slot)} and admits at most one {@code script_run} job
     * ({@code SCRIPT_EXECUTION_CONTRACT.md} section 3.4). Returns {@link Optional#empty()} if the script is disabled,
     * has no schedule, or the slot was already claimed.
     */
    public Optional<ScriptRunRecord> runScheduledSlot(ScriptRecord script, Instant slot) {
        if (script == null || slot == null || !script.enabled() || script.schedule().isEmpty()) {
            return Optional.empty();
        }
        if (ScriptExecutionJob.isForbiddenRunAs(script.runAs())) {
            return Optional.empty();
        }
        Optional<ScriptVersionRecord> versionOpt = scriptRepository.findVersion(script.scriptId(), script.currentVersion());
        if (versionOpt.isEmpty()) {
            return Optional.empty();
        }
        ScriptVersionRecord version = versionOpt.get();
        String jobId = UUID.randomUUID().toString();
        Instant now = clock.instant();
        // Egress is a script setting (not versioned): the run records the script's current list and its device targets.
        List<String> egressTargets = script.egressDeviceTargets();
        // A run injects exactly the refs of the version it runs (Amendment 2026-11-18 (b) item 10).
        List<String> credRefs = version.credentialRefs();
        return scriptRepository.admitRun(
                jobId,
                script.scriptId(),
                version.version(),
                "SCHEDULED",
                Optional.of(slot),
                script.runAs(),
                script.egress(),
                egressTargets,
                credRefs,
                now,
                "system:script_scheduler",
                ScriptExecutionJob.CAPABILITY);
    }

    public List<ScriptRunRecord> listRuns(String scriptId, int limit) {
        if (scriptId == null || scriptId.isBlank()) {
            return List.of();
        }
        return scriptRepository.findRunsByScriptId(scriptId.strip(), limit <= 0 ? 50 : Math.min(limit, 500));
    }

    /** The latest finished run of a script, or empty when it never finished one (queued/executing runs do not count). */
    public Optional<ScriptRunRecord> lastFinishedRun(String scriptId) {
        if (scriptId == null || scriptId.isBlank()) {
            return Optional.empty();
        }
        return scriptRepository.findLastFinishedRun(scriptId.strip());
    }

    public Optional<ScriptRunRecord> findRun(String runId) {
        if (runId == null || runId.isBlank()) {
            return Optional.empty();
        }
        return scriptRepository.findRunByJobId(runId.strip());
    }

    public OutputOutcome downloadRunOutput(String runId, String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return new OutputOutcome.Refused(403, "AUTHENTICATION_REQUIRED", "An authenticated session is required");
        }
        if (runId == null || runId.isBlank()) {
            return new OutputOutcome.Refused(400, "INVALID_RUN_ID", "run_id is required");
        }
        Optional<ScriptRunRecord> runOpt = scriptRepository.findRunByJobId(runId.strip());
        if (runOpt.isEmpty()) {
            return new OutputOutcome.Refused(404, "SCRIPT_RUN_NOT_FOUND", "No script run with id '" + runId + "'");
        }
        ScriptRunRecord run = runOpt.get();
        // Fail closed before the pruner runs: an output older than the retention is refused even when the artefact is
        // still stored (PO 2026-11-30, B2 clause 2; contract sections 2 and 4.3). 410 Gone: the output existed and is
        // permanently not served. No audit row is written, because no bytes are served.
        Instant downloadNow = clock.instant();
        int retentionDays = outputRetentionDays(downloadNow);
        if (expiredByRetention(run, downloadNow, retentionDays)) {
            return new OutputOutcome.Refused(410, OUTPUT_EXPIRED_CODE,
                    "Run output is kept " + retentionDays + " days and this run's output has expired");
        }
        if (run.outputArtefactRef().isEmpty() && run.failureReason().filter(
                ScriptRunDispatchService.OUTPUT_WITHHELD_REASON::equals).isPresent()) {
            return new OutputOutcome.Refused(404, "SCRIPT_OUTPUT_NOT_AVAILABLE",
                    "Run '" + run.jobId() + "' has no stored output: it was withheld because a declared credential"
                            + " could not be resolved when the run ended");
        }
        if (run.outputArtefactRef().isEmpty() || run.outputWrappedDataKey() == null) {
            return new OutputOutcome.Refused(404, "SCRIPT_OUTPUT_NOT_AVAILABLE",
                    "Run '" + run.jobId() + "' has no stored output artefact");
        }
        if (artefactStore == null) {
            return new OutputOutcome.Refused(503, "STORE_UNAVAILABLE", "the service has no artefact store mounted");
        }
        // One audit row per download, before the first byte (Amendment 2026-11-18 (b) item 11).
        try {
            scriptRepository.auditOutputDownload(run.jobId(), actorFingerprint);
        } catch (RuntimeException e) {
            return new OutputOutcome.Refused(500, "SCRIPT_OUTPUT_AUDIT_FAILED", "Could not record the download audit row");
        }
        try (var in = artefactStore.retrieve(
                new ArtefactRef(run.outputArtefactRef().get()),
                run.outputWrappedDataKey(),
                false)) {
            return new OutputOutcome.OutputReady(run, in.readAllBytes());
        } catch (IOException | RuntimeException e) {
            // Fail closed on every read failure after the audit row, including a wrapped data key that cannot be
            // unwrapped (ArtefactStoreCipher throws unchecked): no byte is served and the audit row stays.
            return new OutputOutcome.Refused(500, "SCRIPT_OUTPUT_READ_FAILED", "Could not read encrypted script output");
        }
    }

    /**
     * True when the run's output is older than the stored output retention at {@code now} (see
     * {@link #outputRetentionDays(Instant)}); see {@link #expiredByRetention(ScriptRunRecord, Instant, int)}.
     */
    public boolean expiredByRetention(ScriptRunRecord run, Instant now) {
        if (run == null || now == null || run.finishedAt().isEmpty()) {
            return false;
        }
        return expiredByRetention(run, now, outputRetentionDays(now));
    }

    /**
     * True when {@code finishedAt} is present and strictly before {@code now - days}. Time and days are parameters, never
     * read from a clock or a store here. A run without {@code finishedAt} is NOT treated as expired by this rule; it
     * keeps the behaviour it had before (the pruner still clears it when it is terminal and old enough).
     */
    public static boolean expiredByRetention(ScriptRunRecord run, Instant now, int days) {
        if (run == null || now == null || run.finishedAt().isEmpty()) {
            return false;
        }
        return run.finishedAt().get().isBefore(now.minus(Duration.ofDays(days)));
    }

    /**
     * The output retention in days at {@code now}: the stored setting (V338), read through the repository and reused for
     * {@link #SETTINGS_CACHE_TTL}. Any read failure, a missing row or a value outside 1..365 falls back to the contract
     * default of {@value #DEFAULT_OUTPUT_RETENTION_DAYS} days (fail to the contract default, never throw into a run list or
     * a download) and is logged once until a read succeeds again.
     */
    public int outputRetentionDays(Instant now) {
        return cachedSettings(now).outputRetentionDays();
    }

    /**
     * The scheduler catch-up window in seconds at {@code now} (contract section 3.4): the stored setting, 60 to 3600, read
     * through the same short cache as the output retention. Any read failure, a missing row or an out-of-range value gives
     * the contract value of {@value #DEFAULT_CATCH_UP_WINDOW_SECONDS} s; a run is never held back by this setting.
     */
    public int catchUpWindowSeconds(Instant now) {
        return cachedSettings(now).catchUpWindowSeconds();
    }

    /**
     * The timeout in seconds a new script starts with at {@code now} (contract section 2): the stored setting, 30 to 3600,
     * through the same cache; the shipped {@value #DEFAULT_TIMEOUT_SECONDS} s on any read failure or out-of-range value.
     */
    public int defaultTimeoutSeconds(Instant now) {
        return cachedSettings(now).defaultTimeoutSeconds();
    }

    private CachedSettings cachedSettings(Instant now) {
        CachedSettings cached = retentionCache;
        if (cached != null && now != null && now.isBefore(cached.readAt.plus(SETTINGS_CACHE_TTL))
                && !now.isBefore(cached.readAt)) {
            return cached;
        }
        StoredValues values = readStoredValues();
        CachedSettings fresh = new CachedSettings(now == null ? clock.instant() : now, values.outputRetentionDays(),
                values.catchUpWindowSeconds(), values.defaultTimeoutSeconds());
        retentionCache = fresh;
        return fresh;
    }

    /** The three values with each one that is missing or out of range replaced by its shipped default; no throw. */
    private StoredValues readStoredValues() {
        try {
            Optional<ScriptExecutionSettings> stored = scriptRepository.readExecutionSettings();
            if (stored != null && stored.isPresent()) {
                ScriptExecutionSettings row = stored.get();
                boolean allUsable = ScriptExecutionSettings.isAllowedDays(row.outputRetentionDays())
                        && ScriptExecutionSettings.isAllowedCatchUpWindowSeconds(row.catchUpWindowSeconds())
                        && ScriptExecutionSettings.isAllowedDefaultTimeoutSeconds(row.defaultTimeoutSeconds());
                if (allUsable) {
                    retentionReadFailureLogged = false;
                } else {
                    logRetentionFallback(null);
                }
                return new StoredValues(
                        ScriptExecutionSettings.isAllowedDays(row.outputRetentionDays())
                                ? row.outputRetentionDays() : DEFAULT_OUTPUT_RETENTION_DAYS,
                        ScriptExecutionSettings.isAllowedCatchUpWindowSeconds(row.catchUpWindowSeconds())
                                ? row.catchUpWindowSeconds() : DEFAULT_CATCH_UP_WINDOW_SECONDS,
                        ScriptExecutionSettings.isAllowedDefaultTimeoutSeconds(row.defaultTimeoutSeconds())
                                ? row.defaultTimeoutSeconds() : DEFAULT_TIMEOUT_SECONDS,
                        allUsable, row.updatedAt());
            }
            logRetentionFallback(null);
        } catch (RuntimeException e) {
            logRetentionFallback(e);
        }
        return StoredValues.DEFAULTS;
    }

    private void logRetentionFallback(RuntimeException e) {
        if (!retentionReadFailureLogged) {
            retentionReadFailureLogged = true;
            LOG.log(Level.WARNING, "script_execution_setting_unreadable: using the contract defaults ("
                    + DEFAULT_OUTPUT_RETENTION_DAYS + " days output retention, " + DEFAULT_CATCH_UP_WINDOW_SECONDS
                    + " s catch-up window, " + DEFAULT_TIMEOUT_SECONDS + " s default timeout)"
                    + (e == null ? " (no usable stored value)" : " (" + e.getClass().getSimpleName() + ")"));
        }
    }

    private record StoredValues(int outputRetentionDays, int catchUpWindowSeconds, int defaultTimeoutSeconds,
                                boolean stored, Instant updatedAt) {
        static final StoredValues DEFAULTS = new StoredValues(DEFAULT_OUTPUT_RETENTION_DAYS,
                DEFAULT_CATCH_UP_WINDOW_SECONDS, DEFAULT_TIMEOUT_SECONDS, false, null);
    }

    private record CachedSettings(Instant readAt, int outputRetentionDays, int catchUpWindowSeconds,
                                  int defaultTimeoutSeconds) {
    }

    /** The settings as the screen and the CLI show them. {@code stored} is false when a default is in use unread. */
    public record SettingsView(int outputRetentionDays, int catchUpWindowSeconds, int defaultTimeoutSeconds,
                               boolean stored, Instant updatedAt) {
        public int defaultOutputRetentionDays() {
            return DEFAULT_OUTPUT_RETENTION_DAYS;
        }

        public int minOutputRetentionDays() {
            return ScriptExecutionSettings.MIN_OUTPUT_RETENTION_DAYS;
        }

        public int maxOutputRetentionDays() {
            return ScriptExecutionSettings.MAX_OUTPUT_RETENTION_DAYS;
        }

        public int defaultCatchUpWindowSeconds() {
            return ScriptExecutionSettings.DEFAULT_CATCH_UP_WINDOW_SECONDS;
        }

        public int minCatchUpWindowSeconds() {
            return ScriptExecutionSettings.MIN_CATCH_UP_WINDOW_SECONDS;
        }

        public int maxCatchUpWindowSeconds() {
            return ScriptExecutionSettings.MAX_CATCH_UP_WINDOW_SECONDS;
        }

        public int defaultDefaultTimeoutSeconds() {
            return ScriptExecutionSettings.DEFAULT_DEFAULT_TIMEOUT_SECONDS;
        }

        public int minDefaultTimeoutSeconds() {
            return ScriptExecutionSettings.MIN_DEFAULT_TIMEOUT_SECONDS;
        }

        public int maxDefaultTimeoutSeconds() {
            return ScriptExecutionSettings.MAX_DEFAULT_TIMEOUT_SECONDS;
        }
    }

    /** Reads the stored settings fresh (not through the cache); the defaults, flagged not stored, when it cannot be read. */
    public SettingsView settings() {
        StoredValues values = readStoredValues();
        return new SettingsView(values.outputRetentionDays(), values.catchUpWindowSeconds(), values.defaultTimeoutSeconds(),
                values.stored(), values.updatedAt());
    }

    /** Result of {@link #updateExecutionSettings}: a stored view, or a refusal with an HTTP status and a closed code. */
    public sealed interface SettingsOutcome {
        record Stored(SettingsView view, boolean changed) implements SettingsOutcome {
        }

        record Refused(int status, String code, String message) implements SettingsOutcome {
        }
    }

    /** The JSON keys of the three settings. */
    public static final String KEY_OUTPUT_RETENTION_DAYS = "output_retention_days";
    public static final String KEY_CATCH_UP_WINDOW_SECONDS = "catch_up_window_seconds";
    public static final String KEY_DEFAULT_TIMEOUT_SECONDS = "default_timeout_seconds";

    /** Closed refusal codes of the settings write. */
    public static final String INVALID_OUTPUT_RETENTION_DAYS = "INVALID_OUTPUT_RETENTION_DAYS";
    public static final String INVALID_CATCH_UP_WINDOW_SECONDS = "INVALID_CATCH_UP_WINDOW_SECONDS";
    public static final String INVALID_DEFAULT_TIMEOUT_SECONDS = "INVALID_DEFAULT_TIMEOUT_SECONDS";
    /** A catch-up window longer than the contract's 1 h: a longer replay of a missed run is a Product Owner decision. */
    public static final String CATCH_UP_WINDOW_ABOVE_CONTRACT = "CATCH_UP_WINDOW_ABOVE_CONTRACT";
    public static final String SETTINGS_REQUIRED = "SETTINGS_REQUIRED";

    /** The words of the refusal of a value outside the allowed range or not a whole number. */
    public static final String RETENTION_RANGE_MESSAGE = "output_retention_days must be a whole number of days from "
            + ScriptExecutionSettings.MIN_OUTPUT_RETENTION_DAYS + " to " + ScriptExecutionSettings.MAX_OUTPUT_RETENTION_DAYS;
    public static final String CATCH_UP_RANGE_MESSAGE = "catch_up_window_seconds must be a whole number of seconds from "
            + ScriptExecutionSettings.MIN_CATCH_UP_WINDOW_SECONDS + " to " + ScriptExecutionSettings.MAX_CATCH_UP_WINDOW_SECONDS;
    public static final String CATCH_UP_CEILING_MESSAGE = "catch_up_window_seconds cannot be longer than the contract's "
            + ScriptExecutionSettings.MAX_CATCH_UP_WINDOW_SECONDS + " seconds: replaying a missed run after a longer outage"
            + " is a Product Owner decision";
    public static final String DEFAULT_TIMEOUT_RANGE_MESSAGE = "default_timeout_seconds must be a whole number of seconds from "
            + ScriptExecutionSettings.MIN_DEFAULT_TIMEOUT_SECONDS + " to " + ScriptExecutionSettings.MAX_DEFAULT_TIMEOUT_SECONDS;
    public static final String SETTINGS_REQUIRED_MESSAGE = "Name at least one of " + KEY_OUTPUT_RETENTION_DAYS + ", "
            + KEY_CATCH_UP_WINDOW_SECONDS + " or " + KEY_DEFAULT_TIMEOUT_SECONDS;

    /** Sets only the output retention; see {@link #updateExecutionSettings}. */
    public SettingsOutcome updateOutputRetentionDays(Object requested, String actorFingerprint) {
        Map<String, Object> body = new HashMap<>();
        body.put(KEY_OUTPUT_RETENTION_DAYS, requested);
        return updateExecutionSettings(body, actorFingerprint);
    }

    /** A whole JSON number as a long (a number too large for an int is Long.MAX_VALUE), or null when it is not one. */
    private static Long wholeNumber(Object raw) {
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            return ((Number) raw).longValue();
        }
        if (raw instanceof java.math.BigInteger big) {
            return big.bitLength() > 31 ? Long.MAX_VALUE : big.longValue();
        }
        return null;
    }

    /**
     * Sets any subset of the three settings in one audited write (security_admin). {@code body} is the raw JSON object; a
     * key that is present (even as null) must hold a whole number inside its range, a key that is absent stays as it is,
     * and at least one key is required. The WHOLE body is validated before anything is stored. A catch-up window above the
     * contract's 3600 s is refused with {@value #CATCH_UP_WINDOW_ABOVE_CONTRACT}. When every given value equals the stored
     * one nothing is written (so no audit row). The cache is dropped after a write, so this instance applies the new
     * values at once; the scheduler and the create path read them within {@link #SETTINGS_CACHE_TTL}.
     */
    public SettingsOutcome updateExecutionSettings(Map<String, Object> body, String actorFingerprint) {
        if (body == null || !(body.containsKey(KEY_OUTPUT_RETENTION_DAYS) || body.containsKey(KEY_CATCH_UP_WINDOW_SECONDS)
                || body.containsKey(KEY_DEFAULT_TIMEOUT_SECONDS))) {
            return new SettingsOutcome.Refused(400, SETTINGS_REQUIRED, SETTINGS_REQUIRED_MESSAGE);
        }
        Integer days = null;
        Integer catchUp = null;
        Integer timeout = null;
        if (body.containsKey(KEY_OUTPUT_RETENTION_DAYS)) {
            Long value = wholeNumber(body.get(KEY_OUTPUT_RETENTION_DAYS));
            if (value == null || value < ScriptExecutionSettings.MIN_OUTPUT_RETENTION_DAYS
                    || value > ScriptExecutionSettings.MAX_OUTPUT_RETENTION_DAYS) {
                return new SettingsOutcome.Refused(400, INVALID_OUTPUT_RETENTION_DAYS,
                        body.get(KEY_OUTPUT_RETENTION_DAYS) == null
                                ? KEY_OUTPUT_RETENTION_DAYS + " is required: " + RETENTION_RANGE_MESSAGE
                                : RETENTION_RANGE_MESSAGE);
            }
            days = value.intValue();
        }
        if (body.containsKey(KEY_CATCH_UP_WINDOW_SECONDS)) {
            Long value = wholeNumber(body.get(KEY_CATCH_UP_WINDOW_SECONDS));
            if (value != null && value > ScriptExecutionSettings.MAX_CATCH_UP_WINDOW_SECONDS) {
                return new SettingsOutcome.Refused(400, CATCH_UP_WINDOW_ABOVE_CONTRACT, CATCH_UP_CEILING_MESSAGE);
            }
            if (value == null || value < ScriptExecutionSettings.MIN_CATCH_UP_WINDOW_SECONDS) {
                return new SettingsOutcome.Refused(400, INVALID_CATCH_UP_WINDOW_SECONDS,
                        body.get(KEY_CATCH_UP_WINDOW_SECONDS) == null
                                ? KEY_CATCH_UP_WINDOW_SECONDS + " is required: " + CATCH_UP_RANGE_MESSAGE
                                : CATCH_UP_RANGE_MESSAGE);
            }
            catchUp = value.intValue();
        }
        if (body.containsKey(KEY_DEFAULT_TIMEOUT_SECONDS)) {
            Long value = wholeNumber(body.get(KEY_DEFAULT_TIMEOUT_SECONDS));
            if (value == null || value < ScriptExecutionSettings.MIN_DEFAULT_TIMEOUT_SECONDS
                    || value > ScriptExecutionSettings.MAX_DEFAULT_TIMEOUT_SECONDS) {
                return new SettingsOutcome.Refused(400, INVALID_DEFAULT_TIMEOUT_SECONDS,
                        body.get(KEY_DEFAULT_TIMEOUT_SECONDS) == null
                                ? KEY_DEFAULT_TIMEOUT_SECONDS + " is required: " + DEFAULT_TIMEOUT_RANGE_MESSAGE
                                : DEFAULT_TIMEOUT_RANGE_MESSAGE);
            }
            timeout = value.intValue();
        }
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return new SettingsOutcome.Refused(403, "AUTHENTICATION_REQUIRED", "An authenticated security_admin is required");
        }
        SettingsView current = settings();
        if (current.stored()
                && (days == null || current.outputRetentionDays() == days)
                && (catchUp == null || current.catchUpWindowSeconds() == catchUp)
                && (timeout == null || current.defaultTimeoutSeconds() == timeout)) {
            return new SettingsOutcome.Stored(current, false);
        }
        try {
            ScriptExecutionSettings written = scriptRepository.writeExecutionSettings(days, catchUp, timeout, actorFingerprint);
            retentionCache = null;
            retentionReadFailureLogged = false;
            return new SettingsOutcome.Stored(new SettingsView(written.outputRetentionDays(), written.catchUpWindowSeconds(),
                    written.defaultTimeoutSeconds(), true, written.updatedAt()), true);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "script_execution_setting_write_failed: " + e.getClass().getSimpleName());
            return new SettingsOutcome.Refused(500, "SETTINGS_WRITE_FAILED", "Could not store the script execution settings");
        }
    }

    /** The instant before which a run's output is expired: {@code now - days}. Time and days are parameters. */
    public static Instant retentionCutoff(Instant now, int days) {
        return now.minus(Duration.ofDays(days));
    }

    /** Whether the run's output is expired by the retention rule at the service clock's current instant. */
    public boolean outputExpired(ScriptRunRecord run) {
        return expiredByRetention(run, clock.instant());
    }

    /**
     * Records the mandatory {@code audit_script_output_download} row when serving captured script output (full output
     * download or {@code output_tail} on {@code GET /api/v2/scripts/runs/{runId}}). Returns {@code false} if the audit
     * row could not be written, and also, writing nothing, for a run whose output is past the output retention (see {@link #outputRetentionDays(Instant)})
     * (no bytes are served for it, so no read is audited; PO 2026-11-30, B2 clause 2).
     */
    public boolean auditOutputRead(String runId, String actorFingerprint) {
        if (runId == null || runId.isBlank() || actorFingerprint == null || actorFingerprint.isBlank()) {
            return false;
        }
        try {
            Optional<ScriptRunRecord> run = scriptRepository.findRunByJobId(runId.strip());
            if (run.isPresent() && expiredByRetention(run.get(), clock.instant())) {
                return false;
            }
            scriptRepository.auditOutputDownload(runId.strip(), actorFingerprint);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * The count of {@code script_output_download} audit rows already written for one run and the time of the newest
     * (R09 of the real-environment checklist). Empty means UNKNOWN (the count could not be read), never zero.
     */
    public Optional<ScriptRepository.OutputAuditReads> outputAuditReads(String runId) {
        if (runId == null || runId.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.ofNullable(scriptRepository.outputAuditReads(runId.strip()));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /**
     * Prunes {@code script_output} artefacts and clears {@code output_artefact_ref}, {@code output_key_id},
     * {@code output_wrapped_data_key} and {@code output_tail} on terminal {@code script_run} rows older than
     * the output retention (see {@link #outputRetentionDays(Instant)}; default 30 days, contract sections 2 and 4 item 3).
     *
     * <p>One pass reads batches of {@value #RETENTION_BATCH} oldest first and never offers a run it already attempted
     * in this pass, so artefacts whose delete keeps failing (kept and retried every pass) cannot hide a later expired
     * run. The pass stops at a short or empty batch, or after {@value #RETENTION_PASS_CAP} attempted runs.</p>
     *
     * <p>Stuck delete alert (PO 2026-11-30, B2 clause 3): for each run the service counts, in memory, the consecutive
     * passes in which the delete of its artefact failed. On the {@value #RETENTION_STUCK_PASSES}rd consecutive failing
     * pass it logs ERROR {@code script_output_retention_delete_stuck: job_id=... passes=...} and steps the
     * {@code nexus_script_output_delete_stuck_total} counter once; the ERROR (and the counter step) repeats on every
     * {@value #RETENTION_STUCK_REPEAT_PASSES}th pass after that, so a stuck file does not flood the log. The count is
     * reset when the delete succeeds or the run leaves the expired set (it was not offered in a pass). The counts live
     * in this service instance only: a restart resets them, so a stuck file is announced again three passes after it.
     * No e-mail, syslog line or table is involved; the counter is the alert hook.</p>
     */
    public int pruneExpiredOutputs(Instant now) {
        Instant reference = now == null ? clock.instant() : now;
        Instant cutoff = retentionCutoff(reference, outputRetentionDays(reference));
        Set<String> attempted = new HashSet<>();
        Set<String> failedThisPass = new HashSet<>();
        int pruned = 0;
        while (true) {
            List<ScriptRepository.ExpiredRunOutput> expired =
                    scriptRepository.findRunsWithOutputOlderThan(cutoff, attempted, RETENTION_BATCH);
            for (ScriptRepository.ExpiredRunOutput item : expired) {
                attempted.add(item.jobId());
                if (pruneOne(item, failedThisPass)) {
                    pruned++;
                }
            }
            if (expired.size() < RETENTION_BATCH) {
                break;
            }
            if (attempted.size() >= RETENTION_PASS_CAP) {
                LOG.log(Level.WARNING, "script_output_retention_scan_capped");
                break;
            }
        }
        recordDeletePasses(failedThisPass);
        return pruned;
    }

    /**
     * Advances the consecutive-failing-pass counts after one pass: a run whose delete failed in it moves up by one, any
     * other run (deleted, left the expired set, or never offered) is forgotten. Alerts on the third pass and then on
     * every 24th.
     */
    private void recordDeletePasses(Set<String> failedThisPass) {
        synchronized (deleteFailurePasses) {
            deleteFailurePasses.keySet().retainAll(failedThisPass);
            for (String jobId : failedThisPass) {
                int passes = deleteFailurePasses.merge(jobId, 1, Integer::sum);
                if (passes >= RETENTION_STUCK_PASSES
                        && (passes - RETENTION_STUCK_PASSES) % RETENTION_STUCK_REPEAT_PASSES == 0) {
                    LOG.log(Level.SEVERE, "script_output_retention_delete_stuck: job_id={0} passes={1}",
                            new Object[] {jobId, passes});
                    NexusMetrics.recordScriptOutputDeleteStuck();
                }
            }
        }
    }

    private boolean pruneOne(ScriptRepository.ExpiredRunOutput item, Set<String> failedThisPass) {
        if (item.outputArtefactRef().isPresent() && artefactStore != null) {
            try {
                artefactStore.delete(new ArtefactRef(item.outputArtefactRef().get()));
            } catch (IOException | RuntimeException e) {
                LOG.log(Level.WARNING, "script_output_retention_file_delete_failed: job_id={0}", item.jobId());
                failedThisPass.add(item.jobId());
                return false;
            }
        }
        try {
            return scriptRepository.clearExpiredRunOutput(item.jobId(), RETENTION_ACTOR);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "script_output_retention_db_clear_failed: job_id={0}", item.jobId());
            return false;
        }
    }

    /** True when the broker token exists and the broker heartbeated within the last minute (the screen's "runner available"). */
    public boolean runnerAvailable() {
        try {
            return runnerTokenConfigured.getAsBoolean() && scriptRepository.runnerAvailable();
        } catch (RuntimeException e) {
            return false;
        }
    }

    public ScriptRepository repository() {
        return scriptRepository;
    }

    private Outcome.Refused validateKindAndBody(String fileName, String scriptName, String explicitKind, byte[] body) {
        if (isBatOrCmd(fileName) || isBatOrCmd(scriptName) || isBatOrCmdKind(explicitKind)) {
            return new Outcome.Refused(400, "UNSUPPORTED_SCRIPT_KIND", BAT_CMD_REFUSAL_REASON);
        }
        Optional<String> fromFile = extensionKind(fileName).or(() -> extensionKind(scriptName));
        Optional<String> fromExplicit = normalizeKind(explicitKind);
        if (explicitKind != null && !explicitKind.isBlank() && fromExplicit.isEmpty()) {
            return new Outcome.Refused(400, "UNSUPPORTED_SCRIPT_KIND",
                    "Unsupported script kind '" + explicitKind + "'; supported kinds: " + SUPPORTED_KINDS);
        }
        if (fileName != null && !fileName.isBlank() && hasExtension(fileName) && fromFile.isEmpty()
                && fromExplicit.isEmpty()) {
            // An unfamiliar extension is only a technical impossibility when no kind can be resolved
            // another way (PO 2026-11-18, no refusals): an explicit kind or a name suffix decides.
            return new Outcome.Refused(400, "UNSUPPORTED_SCRIPT_KIND",
                    "Unknown file extension '" + extensionOf(fileName) + "'; choose a script kind (supported: "
                            + String.join(", ", new java.util.TreeSet<>(RUNNABLE_KINDS)) + ")");
        }
        if (fromFile.isPresent() && fromExplicit.isPresent() && !fromFile.get().equals(fromExplicit.get())) {
            return new Outcome.Refused(400, "KIND_EXTENSION_MISMATCH",
                    "File extension kind '" + fromFile.get() + "' does not match explicit kind '" + fromExplicit.get() + "'");
        }
        Optional<String> resolved = fromFile.or(() -> fromExplicit);
        if (resolved.isEmpty()) {
            return new Outcome.Refused(400, "UNSUPPORTED_SCRIPT_KIND",
                    "Could not determine script kind; supply a supported file extension or explicit kind");
        }
        if (!RUNNABLE_KINDS.contains(resolved.get())) {
            return new Outcome.Refused(400, "UNSUPPORTED_SCRIPT_KIND", PS1_REFUSAL_REASON);
        }
        if (body == null || body.length == 0) {
            return new Outcome.Refused(400, "EMPTY_SCRIPT_BODY", "Script body must not be empty");
        }
        if (body.length > maxScriptBytes) {
            return new Outcome.Refused(400, "SCRIPT_TOO_LARGE",
                    "Script body size (" + body.length + " bytes) exceeds limit of " + maxScriptBytes + " bytes");
        }
        if (TEXT_KINDS.contains(resolved.get()) && !isValidUtf8Text(body)) {
            return new Outcome.Refused(400, "INVALID_UTF8",
                    "Script body for text kind '" + resolved.get() + "' must be valid UTF-8 without NUL bytes");
        }
        return null;
    }

    private static Optional<String> resolveKindInternal(String fileName, String scriptName, String explicitKind) {
        return extensionKind(fileName).or(() -> extensionKind(scriptName)).or(() -> normalizeKind(explicitKind));
    }

    private static boolean isBatOrCmd(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        String lower = name.strip().toLowerCase(Locale.ROOT);
        return lower.endsWith(".bat") || lower.endsWith(".cmd");
    }

    private static boolean isBatOrCmdKind(String kind) {
        if (kind == null || kind.isBlank()) {
            return false;
        }
        String lower = kind.strip().toLowerCase(Locale.ROOT);
        if (lower.startsWith(".")) {
            lower = lower.substring(1);
        }
        return "bat".equals(lower) || "cmd".equals(lower);
    }

    private static boolean hasExtension(String fileName) {
        String base = simpleFileName(fileName);
        int dot = base.lastIndexOf('.');
        return dot > 0 && dot < base.length() - 1;
    }

    private static String extensionOf(String fileName) {
        String base = simpleFileName(fileName);
        return base.substring(base.lastIndexOf('.'));
    }

    private static Optional<String> extensionKind(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return Optional.empty();
        }
        String base = simpleFileName(fileName);
        int dot = base.lastIndexOf('.');
        if (dot <= 0 || dot == base.length() - 1) {
            return Optional.empty();
        }
        String ext = base.substring(dot + 1).toLowerCase(Locale.ROOT);
        return SUPPORTED_KINDS.contains(ext) ? Optional.of(ext) : Optional.empty();
    }

    private static Optional<String> normalizeKind(String kind) {
        if (kind == null || kind.isBlank()) {
            return Optional.empty();
        }
        String lower = kind.strip().toLowerCase(Locale.ROOT);
        if (lower.startsWith(".")) {
            lower = lower.substring(1);
        }
        return SUPPORTED_KINDS.contains(lower) ? Optional.of(lower) : Optional.empty();
    }

    private static String resolveScriptName(String explicitName, String fileName) {
        if (explicitName != null && !explicitName.isBlank()) {
            return explicitName.strip();
        }
        if (fileName == null || fileName.isBlank()) {
            return null;
        }
        String base = simpleFileName(fileName);
        int dot = base.lastIndexOf('.');
        return dot > 0 ? base.substring(0, dot) : base;
    }

    private static String simpleFileName(String path) {
        String normalized = path.strip().replace('\\', '/');
        int slash = normalized.lastIndexOf('/');
        return slash >= 0 ? normalized.substring(slash + 1) : normalized;
    }

    private static boolean isValidUtf8Text(byte[] bytes) {
        for (byte b : bytes) {
            if (b == 0) {
                return false;
            }
        }
        try {
            StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }

    private record EgressValidation(
            List<String> normalizedEgress,
            List<String> deviceTargets,
            Outcome.Refused refusal) {
    }

    private EgressValidation validateAndCorrelateEgress(List<String> rawEgress) {
        if (rawEgress == null || rawEgress.isEmpty()) {
            return new EgressValidation(List.of(), List.of(), null);
        }
        Set<String> normalized = new LinkedHashSet<>();
        List<String> hosts = new ArrayList<>();
        for (String item : rawEgress) {
            if (item == null || item.isBlank()) {
                return new EgressValidation(List.of(), List.of(),
                        new Outcome.Refused(400, "INVALID_EGRESS", "egress entries must be non-empty host:port values"));
            }
            String trimmed = item.strip();
            ParsedHostPort parsed = parseHostPort(trimmed);
            if (parsed == null) {
                return new EgressValidation(List.of(), List.of(),
                        new Outcome.Refused(400, "INVALID_EGRESS",
                                "Invalid egress entry '" + trimmed + "'; expected host:port with port 1..65535"));
            }
            normalized.add(parsed.canonical());
            hosts.add(parsed.host());
            normalizeLiteralAddress(parsed.host()).ifPresent(hosts::add);
        }
        Set<String> targets = new LinkedHashSet<>(scriptRepository.findEnrolledDeviceIdsByEndpointHosts(hosts));
        if (deviceRepository != null) {
            Set<String> declaredKeys = new LinkedHashSet<>();
            for (String host : hosts) {
                declaredKeys.add(host.toLowerCase(Locale.ROOT));
            }
            List<DeviceSummaryRecord> devices = deviceRepository.listAll();
            Set<String> enrolledIds = new LinkedHashSet<>();
            for (DeviceSummaryRecord summary : devices) {
                if (summary.enrollmentState() != DeviceEnrollmentState.DRAFT) {
                    enrolledIds.add(summary.deviceId());
                }
            }
            for (String host : hosts) {
                // The endpoint lookup knows no enrollment state: a DRAFT device is never an egress target (A1-2).
                deviceRepository.findDeviceIdByEndpointAddress(host).filter(enrolledIds::contains).ifPresent(targets::add);
            }
            for (DeviceSummaryRecord summary : devices) {
                if (summary.enrollmentState() == DeviceEnrollmentState.DRAFT) {
                    continue;
                }
                if (summary.managementIp().filter(ip -> storedAddressMatches(ip, declaredKeys)).isPresent()
                        || deviceRepository.findEndpointByDeviceId(summary.deviceId()).map(EndpointRecord::addressRef)
                                .filter(addr -> storedAddressMatches(addr, declaredKeys)).isPresent()) {
                    targets.add(summary.deviceId());
                }
            }
        }
        return new EgressValidation(List.copyOf(normalized), List.copyOf(targets), null);
    }

    /**
     * True when a stored endpoint address (a host, {@code host:port} or {@code [v6]:port}) denotes a declared egress
     * host: by case-insensitive text, or, for numeric literals, by the same normalised address on both sides. The
     * stored side goes through {@link #normalizeLiteralAddress} exactly like the declared side, so a compressed, an
     * expanded and an IPv4-mapped spelling of one address meet. No name is ever resolved.
     */
    private static boolean storedAddressMatches(String addressRef, Set<String> declaredKeys) {
        String whole = addressRef.strip().toLowerCase(Locale.ROOT);
        String host = stripPortFromEndpoint(addressRef).toLowerCase(Locale.ROOT);
        if (declaredKeys.contains(whole) || declaredKeys.contains(host)) {
            return true;
        }
        return normalizeLiteralAddress(host).filter(declaredKeys::contains).isPresent()
                || normalizeLiteralAddress(whole).filter(declaredKeys::contains).isPresent();
    }

    private static String stripPortFromEndpoint(String addressRef) {
        String trimmed = addressRef.strip();
        if (trimmed.startsWith("[")) {
            int close = trimmed.indexOf(']');
            return close > 1 ? trimmed.substring(1, close) : trimmed;
        }
        int colon = trimmed.indexOf(':');
        int lastColon = trimmed.lastIndexOf(':');
        if (colon > 0 && colon == lastColon) {
            return trimmed.substring(0, colon).strip();
        }
        return trimmed;
    }

    private record ParsedHostPort(String host, int port, String canonical) {
    }

    private static ParsedHostPort parseHostPort(String entry) {
        if (entry == null || entry.isBlank() || entry.contains("/") || entry.contains(" ") || entry.contains("\t")) {
            return null;
        }
        String host;
        String portPart;
        if (entry.startsWith("[")) {
            int close = entry.indexOf(']');
            if (close <= 1 || close + 1 >= entry.length() || entry.charAt(close + 1) != ':') {
                return null;
            }
            host = entry.substring(1, close);
            portPart = entry.substring(close + 2);
            if (!host.matches("[0-9a-fA-F:]+")) {
                return null;
            }
        } else {
            int colon = entry.lastIndexOf(':');
            if (colon <= 0 || colon == entry.length() - 1 || entry.indexOf(':') != colon) {
                return null;
            }
            host = entry.substring(0, colon);
            portPart = entry.substring(colon + 1);
            if (!host.matches("[A-Za-z0-9.-]+") || host.startsWith(".") || host.endsWith(".") || host.contains("..")) {
                return null;
            }
        }
        if (!portPart.matches("[0-9]+")) {
            return null;
        }
        int port;
        try {
            port = Integer.parseInt(portPart);
        } catch (NumberFormatException e) {
            return null;
        }
        if (port < 1 || port > 65535) {
            return null;
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        String canonical = (entry.startsWith("[") ? "[" + normalizedHost + "]" : normalizedHost) + ":" + port;
        return new ParsedHostPort(normalizedHost, port, canonical);
    }

    /**
     * Normalizes numeric IPv4 / IPv6 literals (including IPv4-mapped IPv6 such as {@code ::ffff:c000:0201}) without
     * issuing a DNS query, so device-egress correlation cannot be bypassed by alternate IP literal encodings. IPv4 is
     * read as the broker's resolver reads it (one to four decimal parts, as {@code InetAddress} does); a host that is
     * not a numeric literal is never handed to a resolver, which would send a DNS query for it.
     */
    private static Optional<String> normalizeLiteralAddress(String host) {
        if (host == null) {
            return Optional.empty();
        }
        String h = host.strip();
        if (h.contains(":")) {
            if (!h.matches("[0-9A-Fa-f:.]+")) {
                return Optional.empty();
            }
            try {
                // Bracketed, the JDK parses an IPv6 literal and never falls back to a name lookup.
                return Optional.of(InetAddress.getByName("[" + h + "]").getHostAddress().toLowerCase(Locale.ROOT));
            } catch (IOException | RuntimeException e) {
                return Optional.empty();
            }
        }
        if (!h.matches("[0-9]+(\\.[0-9]+){0,3}")) {
            return Optional.empty();
        }
        String[] parts = h.split("\\.");
        long value = 0;
        for (int i = 0; i < parts.length; i++) {
            java.math.BigInteger part = new java.math.BigInteger(parts[i]);
            boolean last = i == parts.length - 1;
            java.math.BigInteger limit = java.math.BigInteger.ONE
                    .shiftLeft(last ? 8 * (5 - parts.length) : 8).subtract(java.math.BigInteger.ONE);
            if (part.compareTo(limit) > 0) {
                return Optional.empty();
            }
            value = last ? value | part.longValue() : value | (part.longValue() << (8 * (3 - i)));
        }
        return Optional.of(((value >> 24) & 255) + "." + ((value >> 16) & 255) + "." + ((value >> 8) & 255) + "."
                + (value & 255));
    }

    private record CredentialRefsValidation(List<String> normalizedRefs, Outcome.Refused refusal) {
    }

    private CredentialRefsValidation validateCredentialRefs(List<String> rawRefs) {
        if (rawRefs == null || rawRefs.isEmpty()) {
            return new CredentialRefsValidation(List.of(), null);
        }
        Set<String> normalized = new LinkedHashSet<>();
        for (String ref : rawRefs) {
            if (ref == null || ref.isBlank()) {
                return new CredentialRefsValidation(List.of(),
                        new Outcome.Refused(400, "INVALID_CREDENTIAL_REFERENCE",
                                "credential_refs entries must not be blank"));
            }
            String trimmed = ref.strip();
            if (!credentialReferences.exists(trimmed)) {
                return new CredentialRefsValidation(List.of(),
                        new Outcome.Refused(400, "UNKNOWN_CREDENTIAL_REFERENCE",
                                "Credential reference '" + trimmed + "' does not exist in the credential store"));
            }
            normalized.add(trimmed);
        }
        return new CredentialRefsValidation(List.copyOf(normalized), null);
    }

    /**
     * "Mail on failure only" narrows the run-end mail (contract section 3.5); asked for with a channel that sends no mail
     * it is not stored, and the save is warned, never refused (PO 2026-11-18).
     */
    private static ScriptDetails withMailOnFailureWarning(ScriptDetails details, boolean requested, String notifyMode) {
        if (!requested || "smtp".equals(notifyMode) || "both".equals(notifyMode)) {
            return details;
        }
        List<String> warnings = new ArrayList<>(details.warnings());
        warnings.add(MAIL_ON_FAILURE_ONLY_WITHOUT_MAIL_WARNING);
        return new ScriptDetails(details.script(), details.versions(), details.nextFiveFires(), List.copyOf(warnings));
    }

    private ScriptDetails toDetails(ScriptRecord script, List<ScriptVersionRecord> versions, Instant now) {
        List<Instant> nextFires = script.schedule()
                .map(cron -> ScriptSchedule.nextFiveFires(cron, now, ScriptSchedule.zone()))
                .orElse(List.of());
        List<String> warnings = new ArrayList<>();
        ScriptVersionRecord latest = versions.stream()
                .filter(v -> v.version() == script.currentVersion())
                .findFirst()
                .orElse(versions.isEmpty() ? null : versions.get(0));
        if (latest != null && !latest.secretFindings().isEmpty()) {
            warnings.add(ScriptSecretScanner.formatWarning(latest.secretFindings()));
        }
        // PO 2026-12-15 (Mythos M-01): a user name or password in clear text in the current version; never the value.
        if (latest != null && ScriptCredentialPatterns.containsCredentials(latest.secretFindings())) {
            warnings.add(ScriptCredentialPatterns.WARNING);
        }
        if (!script.egressDeviceTargets().isEmpty()) {
            warnings.add("Declared egress targets enrolled device management address(es) "
                    + script.egressDeviceTargets()
                    + "; this is a direct path outside Overwatch command gates and will be recorded on each run.");
        }
        ScriptCredentialSource source = credentialSource;
        if (latest != null && source != null && latest.credentialRefs().size() > 1) {
            warnings.addAll(ScriptCredentialAliases.assign(latest.credentialRefs().stream()
                    .map(ref -> new ScriptCredentialAliases.DeclaredRef(ref, source.displayName(ref).orElse("")))
                    .toList()).warnings());
        }
        return new ScriptDetails(script, versions, nextFires, List.copyOf(warnings));
    }
}
