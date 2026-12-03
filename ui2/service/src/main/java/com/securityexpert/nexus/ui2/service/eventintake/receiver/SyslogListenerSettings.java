package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * The direct syslog receiver's runtime listener setting: transport and port, or "not listening"
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2.1).
 *
 * <p>No port or transport is hard-coded: the value comes from the operator. With nothing set the
 * receiver does not listen ({@link #notListening()}). Closed values only: transport {@code UDP} or
 * {@code TCP}, port 1-65535.</p>
 */
public record SyslogListenerSettings(Transport transport, int port) {

    public static final int MIN_PORT = 1;
    public static final int MAX_PORT = 65_535;
    /** Ports below this number need a bind privilege in the pod; the operator is warned, not refused. */
    public static final int FIRST_UNPRIVILEGED_PORT = 1_024;

    /** Closed transport words. */
    public enum Transport {
        UDP,
        TCP
    }

    /** Closed refusal words of {@link #validate(String, String)}. */
    public enum Refusal {
        TRANSPORT_MISSING,
        TRANSPORT_NOT_ALLOWED,
        PORT_MISSING,
        PORT_NOT_A_NUMBER,
        PORT_OUT_OF_RANGE
    }

    /** Closed warning words of {@link #validate(String, String)}; a warning never blocks the setting. */
    public enum Warning {
        PRIVILEGED_PORT
    }

    /** Result of validating operator input: either settings (with warnings) or one refusal word. */
    public record Validation(SyslogListenerSettings settings, Refusal refusal, List<Warning> warnings) {
        public Validation {
            warnings = List.copyOf(warnings);
            if ((settings == null) == (refusal == null)) {
                throw new IllegalArgumentException("exactly one of settings or refusal");
            }
        }

        public boolean valid() {
            return settings != null;
        }
    }

    public SyslogListenerSettings {
        if (transport == null) {
            if (port != 0) {
                throw new IllegalArgumentException("a not-listening setting carries no port");
            }
        } else if (port < MIN_PORT || port > MAX_PORT) {
            throw new IllegalArgumentException("port must be 1-65535");
        }
    }

    /** The default when nothing is set: the receiver does not listen. */
    public static SyslogListenerSettings notListening() {
        return new SyslogListenerSettings(null, 0);
    }

    public static SyslogListenerSettings of(Transport transport, int port) {
        return new SyslogListenerSettings(Objects.requireNonNull(transport, "transport"), port);
    }

    /** {@code true} when a transport and port are set. */
    public boolean listens() {
        return transport != null;
    }

    /**
     * Validates operator input (settings screen or CLI). Transport is matched case-insensitively
     * against the closed words; the port must be a plain decimal number 1-65535.
     */
    public static Validation validate(String transportInput, String portInput) {
        if (transportInput == null || transportInput.isBlank()) {
            return refused(Refusal.TRANSPORT_MISSING);
        }
        Transport transport;
        switch (transportInput.strip().toUpperCase(Locale.ROOT)) {
            case "UDP" -> transport = Transport.UDP;
            case "TCP" -> transport = Transport.TCP;
            default -> {
                return refused(Refusal.TRANSPORT_NOT_ALLOWED);
            }
        }
        if (portInput == null || portInput.isBlank()) {
            return refused(Refusal.PORT_MISSING);
        }
        String digits = portInput.strip();
        if (digits.length() > 5 || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return refused(digits.length() > 5 && digits.chars().allMatch(c -> c >= '0' && c <= '9')
                    ? Refusal.PORT_OUT_OF_RANGE : Refusal.PORT_NOT_A_NUMBER);
        }
        int port = Integer.parseInt(digits);
        if (port < MIN_PORT || port > MAX_PORT) {
            return refused(Refusal.PORT_OUT_OF_RANGE);
        }
        List<Warning> warnings = port < FIRST_UNPRIVILEGED_PORT ? List.of(Warning.PRIVILEGED_PORT) : List.of();
        return new Validation(of(transport, port), null, warnings);
    }

    private static Validation refused(Refusal refusal) {
        return new Validation(null, refusal, List.of());
    }

    @Override
    public String toString() {
        return listens() ? transport + "/" + port : "NOT_LISTENING";
    }
}
