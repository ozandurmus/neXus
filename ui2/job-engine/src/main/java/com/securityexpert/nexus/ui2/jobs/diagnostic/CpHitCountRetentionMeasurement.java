package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

/**
 * The one-time Check Point hit-count retention measurement (PO approval 2026-12-16, poll answer B,
 * docs/design/PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md D5/D6; gate entry
 * docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 2-3; AGENTS.md PO Amendment 2026-09-26).
 *
 * <p>The only command is {@value #TEMPLATE} with {@code <DOMAIN>} replaced by ONE domain id: the id the server setting
 * {@value #DOMAIN_SETTING} names. The gate row {@value #GATE_ID} (migration V404) is {@link SignOffState#MEASUREMENT_ONLY}:
 * {@code GateResolver} resolves it UNKNOWN for every caller, so no policy collection or other job can issue it;
 * {@link #gate} is the only resolver that accepts it, and only for the row's own id, literal, key, class and timeout.
 * Empty or unset setting (the default) means nothing runs and nothing is contacted.</p>
 *
 * <p>No literal other than the one built by {@link #command} is accepted; there is no retry and no second command in a job. At most
 * {@link #MAX_ATTEMPTS} jobs ever send it (PO 2026-12-18, PO 2026-12-22).</p>
 */
public final class CpHitCountRetentionMeasurement {
    private CpHitCountRetentionMeasurement() {}

    public static final String CAPABILITY = "cp_hitcount_retention_measurement";
    public static final String VENDOR = "check_point";
    public static final String PLATFORM_ROLE_SCOPE = "cp_multi_domain_server";
    public static final String SHELL_CONTEXT = "expert";
    public static final String TRANSPORT_KIND = "SSH_EXEC";
    public static final String GATE_ID = "cp_policy_global_properties_hit_count";
    /** The {@code system_log_measurement.source} of the one stored projection (V404). */
    public static final String SOURCE = GATE_ID;
    public static final int TIMEOUT_S = 30;
    public static final String RETRY_RULE = "none";
    public static final String DOMAIN_PLACEHOLDER = "<DOMAIN>";
    /** The canonical literal, byte-identical to the gate proposal section 2 and to the V404 row. */
    public static final String TEMPLATE = "mgmt_cli -r true -d '<DOMAIN>' -f json show-global-properties";
    /** Upper bound on the answer held in memory; over it the transport stops and the outcome is TRANSPORT_ERROR. */
    public static final int MAX_BYTES = 16 * 1024 * 1024;
    /** The server setting: the id of the ONE domain the measurement may read. Empty or unset (the default) = nothing runs. */
    public static final String DOMAIN_SETTING = "UI2_CP_RETENTION_MEASURE_DOMAIN_ID";
    /**
     * At most this many recorded attempts, ever; each further attempt runs only when every recorded attempt stored a readable
     * non-OK outcome (PO 2026-12-18 and 2026-12-22 addenda of PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md).
     * Each attempt is one job: one session, one command, no retry.
     */
    public static final int MAX_ATTEMPTS = 4;
    /**
     * A domain id is an opaque uid-shaped token; no quote, space or shell character can reach the command. Kept as is on
     * 2026-12-18: the {@code mgmt_cli} help text ({@code -d}/{@code --domain}: "Name, uid or IP-address" of the domain) does not
     * show that the uid form is refused, so why the first attempt was refused is UNKNOWN until the masked failure shape says so.
     * The repository's policy and discovery reads pass the domain name; a name made only of letters, digits and hyphens, 8-64
     * characters, already fits this pattern and is placed into the command exactly as written (never normalised).
     * A UUID-shaped value also fits the pattern but is refused by {@link #validDomainId} (PO 2026-12-22: domain name only).
     */
    public static final Pattern DOMAIN_ID = Pattern.compile("[0-9A-Za-z-]{8,64}");
    /** The 8-4-4-4-12 hex shape of a uid or of Overwatch's own domain reference: never a domain name here. */
    private static final Pattern UUID_SHAPE =
            Pattern.compile("[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}");

    public static CanonicalCommandKey key() {
        return new CanonicalCommandKey(VENDOR, PLATFORM_ROLE_SCOPE, SHELL_CONTEXT, TRANSPORT_KIND, TEMPLATE);
    }

    /** True when {@code domainId} may be placed into the command. */
    public static boolean validDomainId(String domainId) {
        return domainId != null && DOMAIN_ID.matcher(domainId).matches() && !UUID_SHAPE.matcher(domainId).matches();
    }

    /** The one command for one domain id; empty when the id is outside the safe form. */
    public static Optional<String> command(String domainId) {
        if (!validDomainId(domainId)) return Optional.empty();
        return Optional.of(TEMPLATE.replace(DOMAIN_PLACEHOLDER, domainId));
    }

    /**
     * The MEASUREMENT_ONLY read gate; empty when the row is missing, ambiguous, signed off for something else, not a class 0
     * read, or carries another literal, scope, gate id, timeout or retry rule.
     */
    public static Optional<GateResolution.Known> gate(GateRegistryPort registry) {
        if (registry == null) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(key());
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = GATE_ID.equals(found.gateId()) && VENDOR.equals(found.vendor())
                    && PLATFORM_ROLE_SCOPE.equals(found.platformRoleScope()) && SHELL_CONTEXT.equals(found.shellContext())
                    && TRANSPORT_KIND.equals(found.transportKind()) && TEMPLATE.equals(found.canonicalCommandKey())
                    && found.signOffState() == SignOffState.MEASUREMENT_ONLY && found.actionClass() == ActionClass.CLASS_0_READ
                    && found.timeoutS() == TIMEOUT_S && RETRY_RULE.equals(found.retryRule())
                    && !found.violatesWriteMarkerDenylist();
            return exact ? Optional.of(new GateResolution.Known(found.gateId(), found.actionClass(), found.timeoutS()))
                    : Optional.empty();
        } catch (RuntimeException invalidGate) {
            return Optional.empty();
        }
    }

    /**
     * The gate a command may be sent under in this job: the domain id is exactly the one the setting names, and the
     * MEASUREMENT_ONLY row resolves. Every send goes through here.
     */
    public static Optional<GateResolution.Known> issuable(String domainId, Settings settings, GateRegistryPort registry) {
        if (settings == null || !validDomainId(domainId) || !settings.allowedDomain().filter(domainId::equals).isPresent()) {
            return Optional.empty();
        }
        return gate(registry);
    }

    /** The one server-side setting, read once per process; empty by default. */
    public static final class Settings {
        private final Optional<String> allowedDomain;
        private final boolean invalid;

        public Settings(String domain) {
            String value = domain == null ? "" : domain.strip();
            this.invalid = !value.isEmpty() && !validDomainId(value);
            this.allowedDomain = value.isEmpty() || invalid ? Optional.empty() : Optional.of(value);
        }

        public static Settings fromEnvironment() {
            return from(System::getenv);
        }

        public static Settings from(Function<String, String> environment) {
            return new Settings(OverwatchEnv.get(environment, DOMAIN_SETTING));
        }

        /** The one domain id the measurement may read; empty when the setting is unset, empty or not a domain id. */
        public Optional<String> allowedDomain() { return allowedDomain; }

        /** True when the setting held a value that is not a domain id: nothing runs. */
        public boolean invalid() { return invalid; }
    }
}
