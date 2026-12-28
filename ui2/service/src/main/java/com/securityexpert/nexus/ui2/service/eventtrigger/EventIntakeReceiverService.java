package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.DuplicateSourceException;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.ListenerRow;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.SourceRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EnrolledSyslogSource;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SourceVendor;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerSettings;

/**
 * The stored setting and the enrolled sources of the direct syslog receiver, and the live receiver that follows
 * them ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} sections 2 and 2.1).
 *
 * <p>Every write is audited with the actor and a reason of {@value #REASON_MIN} to {@value #REASON_MAX} characters (the store
 * does the audit). Whether the caller may write is the route's decision (the same RBAC check that
 * {@code mayWrite} reports); this class never reads a role. Values are validated only through
 * {@link SyslogListenerSettings#validate} and {@link EnrolledSyslogSource}; a privileged port is a warning, never a refusal
 * (PO 2026-11-18). A write applies to the live receiver of this pod at once; {@link #sync()} (at start and every 30 seconds)
 * makes every pod follow the stored value. Nothing here submits a job. A refusal is a closed word, never the input.</p>
 */
public final class EventIntakeReceiverService {

    private static final Logger LOG = Logger.getLogger(EventIntakeReceiverService.class.getName());

    public static final int REASON_MIN = 8;
    public static final int REASON_MAX = 500;
    /** The transport word that switches the listener off. */
    public static final String TRANSPORT_NONE = "NONE";

    private static final Pattern IPV4 = Pattern.compile("^([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9A-Fa-f:.]{2,45}$");

    /** Closed refusal words of a write. */
    public enum Refusal {
        BODY_INVALID,
        TRANSPORT_MISSING,
        TRANSPORT_NOT_ALLOWED,
        PORT_MISSING,
        PORT_NOT_A_NUMBER,
        PORT_OUT_OF_RANGE,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        SOURCE_ID_INVALID,
        VENDOR_INVALID,
        SOURCE_ADDRESS_INVALID,
        DOMAIN_LABEL_INVALID,
        SOURCE_ID_DUPLICATE,
        SOURCE_ADDRESS_DUPLICATE,
        BINDING_NEEDS_CHECK_POINT_SOURCE,
        DOMAIN_NEEDS_MANAGER,
        MANAGER_UNKNOWN,
        MANAGER_DOMAIN_UNKNOWN,
        SOURCE_NOT_FOUND,
        STORE_UNAVAILABLE
    }

    /** The stored listener setting as the route shows it ({@code transport} and {@code port} null = not listening). */
    public record StoredListener(String transport, Integer port) {
    }

    /** One enrolled source as the service reads it; the binding is null when the source is not bound. */
    public record StoredSource(String sourceId, String vendor, InetAddress sourceAddress, String domainLabel,
            String managerDeviceId, String managerDomainRef) {
        public StoredSource(String sourceId, String vendor, InetAddress sourceAddress, String domainLabel) {
            this(sourceId, vendor, sourceAddress, domainLabel, null, null);
        }

        @Override
        public String toString() {
            return "StoredSource[sourceId=" + sourceId + "]";
        }
    }

    /**
     * Whether a binding names something that exists: an enrolled Check Point manager of the policy sources and, when given,
     * one of its stored domains. {@code null} = it does.
     */
    @FunctionalInterface
    public interface BindingCheck {
        Refusal check(String managerDeviceId, String managerDomainRef);
    }

    /** Exactly one of {@code value} and {@code refusal} is set; {@code warnings} are closed words that never block. */
    public record Result<T>(T value, Refusal refusal, List<String> warnings) {
        public Result {
            warnings = warnings == null ? List.of() : List.copyOf(warnings);
        }

        public boolean ok() {
            return refusal == null;
        }

        static <T> Result<T> refused(Refusal refusal) {
            return new Result<>(null, refusal, List.of());
        }
    }

    private final EventIntakeReceiverStore store;
    private final DirectSyslogReceiverRuntime runtime;
    private final BindingCheck bindings;
    /** Whether the newest {@link #sync()} read the store; before the first one the live state is not known. */
    private volatile boolean lastSyncRead;

    public EventIntakeReceiverService(EventIntakeReceiverStore store, DirectSyslogReceiverRuntime runtime) {
        // Without a check no manager is known, so every binding is refused.
        this(store, runtime, (manager, domain) -> Refusal.MANAGER_UNKNOWN);
    }

    public EventIntakeReceiverService(EventIntakeReceiverStore store, DirectSyslogReceiverRuntime runtime, BindingCheck bindings) {
        this.bindings = Objects.requireNonNull(bindings, "bindings");
        this.store = Objects.requireNonNull(store, "store");
        this.runtime = Objects.requireNonNull(runtime, "runtime");
    }

    /** The live receiver this service drives (the status source reads its state and counters). */
    public DirectSyslogReceiverRuntime runtime() {
        return runtime;
    }

    /**
     * Reads the stored setting and sources and applies them to the live receiver. Returns {@code false} when the store could
     * not be read (the live receiver is then left as it was). Never throws.
     */
    public boolean sync() {
        try {
            List<StoredSource> sources = readSources();
            runtime.apply(toSettings(store.readListener().orElse(null)), toEnrolled(sources));
            lastSyncRead = true;
            return true;
        } catch (RuntimeException failed) {
            lastSyncRead = false;
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] sync failed ({0})", failed.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * The live receiver state, or empty when the stored setting could not be read by the newest {@link #sync()} (UNKNOWN:
     * never "not listening"). Read-only; it never binds.
     */
    public Optional<DirectSyslogReceiverRuntime.Status> liveStatus() {
        return lastSyncRead ? Optional.of(runtime.status()) : Optional.empty();
    }

    /** The stored listener setting; empty when none was stored. Throws when the store cannot be read. */
    public Optional<StoredListener> readStoredListener() {
        return store.readListener().map(row -> new StoredListener(row.transport(), row.port()));
    }

    /** The enrolled sources, ordered by id. Throws when the store cannot be read. */
    public List<StoredSource> readSources() {
        List<SourceRow> rows = store.readSources();
        List<StoredSource> sources = new ArrayList<>(rows.size());
        for (SourceRow row : rows) {
            try {
                sources.add(new StoredSource(row.sourceId(), row.vendor(), InetAddress.getByName(row.sourceAddress()), row.domainLabel(),
                        row.managerDeviceId(), row.managerDomainRef()));
            } catch (UnknownHostException | RuntimeException unreadable) {
                // A stored address that cannot be read is skipped (the receiver then refuses that sender as unknown): fail closed.
                LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] a stored source address is unreadable; source skipped");
            }
        }
        return sources;
    }

    /**
     * Stores the listener setting and applies it to the live receiver at once.
     *
     * @param transportInput {@code UDP}, {@code TCP} or {@code NONE} (not listening; any port is ignored)
     * @param portInput      a whole number, as a number or as text
     */
    public Result<StoredListener> setListener(String actorFingerprint, String transportInput, Object portInput, String reasonInput) {
        Refusal reasonRefusal = reasonRefusal(reasonInput);
        if (reasonRefusal != null) return Result.refused(reasonRefusal);
        String transport;
        Integer port;
        List<String> warnings = List.of();
        if (transportInput != null && TRANSPORT_NONE.equals(transportInput.strip().toUpperCase(java.util.Locale.ROOT))) {
            transport = null;
            port = null;
        } else {
            SyslogListenerSettings.Validation validation = SyslogListenerSettings.validate(transportInput, portText(portInput));
            if (!validation.valid()) return Result.refused(Refusal.valueOf(validation.refusal().name()));
            transport = validation.settings().transport().name();
            port = validation.settings().port();
            warnings = validation.warnings().stream().map(Enum::name).toList();
        }
        try {
            ListenerRow row = store.writeListener(actorFingerprint, transport, port, reasonInput.strip());
            sync();
            return new Result<>(new StoredListener(row.transport(), row.port()), null, warnings);
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] listener write failed ({0})", failed.getClass().getSimpleName());
            return Result.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    /** {@link #addSource(String, String, String, String, String, String)} for a Check Point source. */
    public Result<StoredSource> addSource(String actorFingerprint, String sourceId, String sourceAddress, String domainLabel,
            String reasonInput) {
        return addSource(actorFingerprint, sourceId, null, sourceAddress, domainLabel, reasonInput);
    }

    /**
     * Enrolls one source and applies the new source list to the live receiver at once.
     *
     * @param vendorInput a {@link SourceVendor} word; {@code null} or blank = {@code CHECK_POINT} (callers before 2026-12-23)
     */
    public Result<StoredSource> addSource(String actorFingerprint, String sourceId, String vendorInput, String sourceAddress,
            String domainLabel, String reasonInput) {
        return addSource(actorFingerprint, sourceId, vendorInput, sourceAddress, domainLabel, reasonInput, null, null);
    }

    /** As above, with the source's binding (blank = not bound). */
    public Result<StoredSource> addSource(String actorFingerprint, String sourceId, String vendorInput, String sourceAddress,
            String domainLabel, String reasonInput, String managerInput, String managerDomainInput) {
        Refusal reasonRefusal = reasonRefusal(reasonInput);
        if (reasonRefusal != null) return Result.refused(reasonRefusal);
        SourceVendor vendor = vendorInput == null || vendorInput.isBlank()
                ? SourceVendor.CHECK_POINT : SourceVendor.fromWord(vendorInput.strip().toUpperCase(java.util.Locale.ROOT));
        if (vendor == null) return Result.refused(Refusal.VENDOR_INVALID);
        InetAddress address = parseLiteralAddress(sourceAddress);
        // The id is checked against a stand-in unicast address first, so an id refusal never reads as an address refusal.
        try {
            new EnrolledSyslogSource(sourceId, vendor, InetAddress.getLoopbackAddress(), null);
        } catch (IllegalArgumentException | NullPointerException invalidId) {
            return Result.refused(Refusal.SOURCE_ID_INVALID);
        }
        EnrolledSyslogSource candidate;
        try {
            if (address == null) return Result.refused(Refusal.SOURCE_ADDRESS_INVALID);
            candidate = new EnrolledSyslogSource(sourceId, vendor, address, null);
        } catch (IllegalArgumentException invalidAddress) {
            return Result.refused(Refusal.SOURCE_ADDRESS_INVALID);
        }
        String label = domainLabel == null ? null : domainLabel.strip();
        if (label != null && label.isEmpty()) label = null;
        if (label != null && (label.length() > EnrolledSyslogSource.MAX_DOMAIN_LABEL_LENGTH || hasControlCharacter(label))) {
            return Result.refused(Refusal.DOMAIN_LABEL_INVALID);
        }
        String manager = blankToNull(managerInput);
        String managerDomain = blankToNull(managerDomainInput);
        try {
            Refusal bindingRefusal = bindingRefusal(vendor.name(), manager, managerDomain);
            if (bindingRefusal != null) return Result.refused(bindingRefusal);
            SourceRow row = manager == null
                    ? store.addSource(actorFingerprint, candidate.sourceId(), vendor.name(), address.getHostAddress(), label,
                            reasonInput.strip())
                    : store.addSource(actorFingerprint, candidate.sourceId(), vendor.name(), address.getHostAddress(), label,
                            reasonInput.strip(), manager, managerDomain);
            sync();
            return new Result<>(new StoredSource(row.sourceId(), row.vendor(), address, row.domainLabel(), row.managerDeviceId(),
                    row.managerDomainRef()), null, List.of());
        } catch (DuplicateSourceException duplicate) {
            return Result.refused(duplicate.kind() == DuplicateSourceException.Kind.SOURCE_ID
                    ? Refusal.SOURCE_ID_DUPLICATE : Refusal.SOURCE_ADDRESS_DUPLICATE);
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] source enrollment failed ({0})", failed.getClass().getSimpleName());
            return Result.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    /**
     * Sets the binding of one enrolled source, or clears it with a blank manager. The value is the binding afterwards
     * ({@code false} = not bound). The kill-switch rows are not touched.
     */
    public Result<Boolean> bindSource(String actorFingerprint, String sourceId, String managerInput, String managerDomainInput,
            String reasonInput) {
        Refusal reasonRefusal = reasonRefusal(reasonInput);
        if (reasonRefusal != null) return Result.refused(reasonRefusal);
        if (sourceId == null || sourceId.isBlank()) return Result.refused(Refusal.SOURCE_NOT_FOUND);
        String manager = blankToNull(managerInput);
        String managerDomain = blankToNull(managerDomainInput);
        try {
            Optional<SourceRow> existing = store.readSources().stream().filter(row -> row.sourceId().equals(sourceId)).findFirst();
            if (existing.isEmpty()) return Result.refused(Refusal.SOURCE_NOT_FOUND);
            Refusal bindingRefusal = bindingRefusal(existing.get().vendor(), manager, managerDomain);
            if (bindingRefusal != null) return Result.refused(bindingRefusal);
            if (store.bindSource(actorFingerprint, sourceId, manager, managerDomain, reasonInput.strip()).isEmpty()) {
                return Result.refused(Refusal.SOURCE_NOT_FOUND);
            }
            return new Result<>(manager != null, null, List.of());
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] source binding failed ({0})", failed.getClass().getSimpleName());
            return Result.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    private Refusal bindingRefusal(String vendor, String manager, String managerDomain) {
        if (manager == null) return managerDomain == null ? null : Refusal.DOMAIN_NEEDS_MANAGER;
        if (!SourceVendor.CHECK_POINT.name().equals(vendor)) return Refusal.BINDING_NEEDS_CHECK_POINT_SOURCE;
        return bindings.check(manager, managerDomain);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    /** Removes one enrolled source and applies the new source list to the live receiver at once. */
    public Result<Boolean> removeSource(String actorFingerprint, String sourceId, String reasonInput) {
        Refusal reasonRefusal = reasonRefusal(reasonInput);
        if (reasonRefusal != null) return Result.refused(reasonRefusal);
        if (sourceId == null || sourceId.isBlank()) return Result.refused(Refusal.SOURCE_NOT_FOUND);
        try {
            if (!store.removeSource(actorFingerprint, sourceId, reasonInput.strip())) {
                return Result.refused(Refusal.SOURCE_NOT_FOUND);
            }
            sync();
            return new Result<>(Boolean.TRUE, null, List.of());
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] source removal failed ({0})", failed.getClass().getSimpleName());
            return Result.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    private static Refusal reasonRefusal(String reason) {
        int length = reason == null ? 0 : reason.strip().length();
        if (length < REASON_MIN) return Refusal.REASON_TOO_SHORT;
        if (length > REASON_MAX) return Refusal.REASON_TOO_LONG;
        return null;
    }

    /** A JSON number or text as the plain text {@link SyslogListenerSettings#validate} reads; a fraction stays text so it is refused. */
    private static String portText(Object portInput) {
        if (portInput == null) return null;
        if (portInput instanceof Integer || portInput instanceof Long || portInput instanceof Short) return portInput.toString();
        if (portInput instanceof Number number) {
            double value = number.doubleValue();
            return value == Math.rint(value) && Math.abs(value) < 1e9 ? Long.toString((long) value) : "x";
        }
        return portInput instanceof String text ? text : "x";
    }

    private static boolean hasControlCharacter(String text) {
        return text.chars().anyMatch(Character::isISOControl);
    }

    /**
     * A literal IPv4 or IPv6 address only: no host name is ever resolved, no scope id, no prefix length. Returns {@code null}
     * when the text is not exactly one such address.
     */
    static InetAddress parseLiteralAddress(String text) {
        if (text == null) return null;
        String value = text.strip();
        try {
            var v4 = IPV4.matcher(value);
            if (v4.matches()) {
                byte[] octets = new byte[4];
                for (int i = 0; i < 4; i++) {
                    int octet = Integer.parseInt(v4.group(i + 1));
                    if (octet > 255) return null;
                    octets[i] = (byte) octet;
                }
                return InetAddress.getByAddress(octets);
            }
            if (value.indexOf(':') >= 0 && IPV6_CHARS.matcher(value).matches()) {
                // Only characters of an IPv6 literal reach here, so the lookup never asks a name server.
                return InetAddress.getByName(value);
            }
        } catch (UnknownHostException | NumberFormatException notAnAddress) {
            return null;
        }
        return null;
    }

    private static SyslogListenerSettings toSettings(ListenerRow row) {
        if (row == null || row.transport() == null || row.port() == null) return SyslogListenerSettings.notListening();
        try {
            return SyslogListenerSettings.of(SyslogListenerSettings.Transport.valueOf(row.transport()), row.port());
        } catch (IllegalArgumentException invalidStored) {
            return SyslogListenerSettings.notListening();
        }
    }

    private static List<EnrolledSyslogSource> toEnrolled(List<StoredSource> sources) {
        List<EnrolledSyslogSource> enrolled = new ArrayList<>(sources.size());
        for (StoredSource source : sources) {
            try {
                // A stored word this image does not know leaves the source out (its sender is then refused as unknown).
                SourceVendor vendor = SourceVendor.fromWord(source.vendor());
                enrolled.add(new EnrolledSyslogSource(source.sourceId(), vendor, source.sourceAddress(), source.domainLabel()));
            } catch (IllegalArgumentException | NullPointerException invalidStored) {
                LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] a stored source is invalid; source skipped");
            }
        }
        return enrolled;
    }
}
