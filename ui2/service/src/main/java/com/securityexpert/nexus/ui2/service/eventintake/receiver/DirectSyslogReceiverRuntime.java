package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.SourceCounters;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

import java.io.Closeable;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The live direct syslog receiver of one service pod: the {@link DirectSyslogReceiver}, its {@link SyslogListenerManager} and
 * the enrolled sources the receiver looks senders up in
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} sections 2 and 2.1).
 *
 * <p>This class holds no store: the stored setting and the stored sources are handed in by {@link #apply}, which the service
 * calls at start, every 30 seconds and after each write, so every pod converges on the stored value. With no dedupe key the
 * receiver does not exist and nothing binds ({@link Problem#DEDUPE_KEY_MISSING}); no default or fallback key is ever used.
 * The sender lookup is an exact address match against the sources of the last {@link #apply}. Nothing here submits a job.</p>
 */
public final class DirectSyslogReceiverRuntime implements Closeable {

    /** Domain label of the key derivation, apart from {@link EventDedupeKeyHasher#DOMAIN}. */
    static final String KEY_DERIVATION_LABEL = "policy-event-dedupe-v1/direct-syslog-receiver";

    /** Closed problem words of {@link Status}. */
    public enum Problem {
        NONE,
        NOT_CONFIGURED,
        BIND_FAILED,
        DEDUPE_KEY_MISSING
    }

    /** The configured and the effective setting, whether the socket is bound, and the one problem word. */
    public record Status(SyslogListenerSettings configured, SyslogListenerSettings effective, boolean listening, Problem problem) {
        public Status {
            Objects.requireNonNull(configured, "configured");
            Objects.requireNonNull(effective, "effective");
            Objects.requireNonNull(problem, "problem");
        }
    }

    private final DirectSyslogReceiver receiver;
    private final SyslogListenerManager manager;
    private final WireSpeedShedder shedder;
    private volatile Map<InetAddress, EnrolledSyslogSource> sourcesByAddress = Map.of();
    private SyslogListenerSettings configured = SyslogListenerSettings.notListening();

    private DirectSyslogReceiverRuntime(DirectSyslogReceiver receiver, SyslogListenerManager manager, WireSpeedShedder shedder) {
        this.receiver = receiver;
        this.manager = manager;
        this.shedder = shedder;
    }

    /**
     * Builds the runtime.
     *
     * @param installationKey the installation's secret key (at least 32 bytes), or {@code null}/short when none is
     *                        configured: the runtime then never binds
     * @param bindAddress     local address to bind; {@code null} binds every local address
     */
    public static DirectSyslogReceiverRuntime create(Clock clock, byte[] installationKey, IntakeSink sink, InetAddress bindAddress) {
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(sink, "sink");
        byte[] dedupeKey = deriveDedupeKey(installationKey);
        if (dedupeKey == null) {
            return new DirectSyslogReceiverRuntime(null, null, null);
        }
        DirectSyslogReceiverRuntime[] holder = new DirectSyslogReceiverRuntime[1];
        WireSpeedShedder shedder = new WireSpeedShedder(clock);
        DirectSyslogReceiver receiver = new DirectSyslogReceiver(
                clock,
                address -> holder[0].lookup(address),
                new SyslogEventAllowlistParser(),
                new EventDedupeKeyHasher(dedupeKey),
                shedder,
                sink);
        holder[0] = new DirectSyslogReceiverRuntime(receiver, new SyslogListenerManager(receiver, shedder, bindAddress), shedder);
        return holder[0];
    }

    /**
     * A 32-byte key for the dedupe hash, derived from the installation key with its own domain label (so it is never the
     * installation key itself); {@code null} when no usable key is given.
     */
    static byte[] deriveDedupeKey(byte[] installationKey) {
        if (installationKey == null || installationKey.length < EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES) {
            return null;
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(installationKey, "HmacSHA256"));
            return mac.doFinal(KEY_DERIVATION_LABEL.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /** {@code true} when a dedupe key exists, so the receiver can run at all. */
    public boolean hasReceiver() {
        return receiver != null;
    }

    /**
     * Makes the live state match the stored one: replaces the enrolled sources, then binds, re-binds or closes the listener.
     * Never throws for a bind failure (that is {@link Problem#BIND_FAILED}).
     */
    public synchronized Status apply(SyslogListenerSettings stored, List<EnrolledSyslogSource> sources) {
        Objects.requireNonNull(stored, "stored");
        Objects.requireNonNull(sources, "sources");
        Map<InetAddress, EnrolledSyslogSource> byAddress = new HashMap<>();
        for (EnrolledSyslogSource source : sources) {
            byAddress.put(source.sourceAddress(), source);
        }
        sourcesByAddress = Map.copyOf(byAddress);
        configured = stored;
        if (receiver != null) {
            // This runs every 30 seconds, so a quiet hour's line is not held until the next message.
            receiver.writeUnlistedWords(false);
        }
        return manager == null ? status() : fromManager(manager.apply(stored));
    }

    /**
     * Applies the rate caps (per source and global rate and burst) to the running shedder without a restart; every other
     * shedder bound (queue, flood fuse, connections) stays a constant. A call with the caps already in force does nothing, so
     * the periodic sync never refills the buckets. The receiver's cumulative counters are kept. Returns {@code false} when no
     * receiver exists (nothing to apply to).
     */
    public synchronized boolean applyRateLimits(int perSourceRatePerSec, int perSourceBurst, int globalRatePerSec, int globalBurst) {
        if (shedder == null) {
            return false;
        }
        WireSpeedShedder.Config current = shedder.config();
        WireSpeedShedder.Config next = new WireSpeedShedder.Config(
                perSourceRatePerSec, perSourceBurst, globalRatePerSec, globalBurst,
                current.maxQueueSlots(), current.floodMaxMsgsPerSec(), current.floodMaxBytesPerSec(),
                current.floodSustainedSeconds(), current.floodCooldown(), current.maxTotalConnections(),
                current.maxConnectionsPerPeer());
        if (!next.equals(current)) {
            shedder.reconfigure(next);
        }
        return true;
    }

    /** The rate caps in force now as {@code [perSourceRate, perSourceBurst, globalRate, globalBurst]}; empty when no receiver exists. */
    public synchronized Optional<int[]> effectiveRateLimits() {
        if (shedder == null) {
            return Optional.empty();
        }
        WireSpeedShedder.Config c = shedder.config();
        return Optional.of(new int[] {(int) c.perSourceRatePerSec(), c.perSourceBurst(), (int) c.globalRatePerSec(), c.globalBurst()});
    }

    /** The live state as it is now; read-only (it never binds or re-binds). */
    public synchronized Status status() {
        if (manager == null) {
            return new Status(configured, SyslogListenerSettings.notListening(), false,
                    configured.listens() ? Problem.DEDUPE_KEY_MISSING : Problem.NOT_CONFIGURED);
        }
        return fromManager(manager.status());
    }

    private static Status fromManager(SyslogListenerManager.Status live) {
        return new Status(live.configured(), live.effective(), live.listening(), switch (live.problem()) {
            case NONE -> Problem.NONE;
            case NOT_CONFIGURED -> Problem.NOT_CONFIGURED;
            case BIND_FAILED -> Problem.BIND_FAILED;
        });
    }

    /** Counters of one enrolled source since this process started; zero counts and no times when it never sent a frame. */
    public SourceCounters countersFor(String sourceId) {
        return receiver == null ? new SourceCounters(sourceId, Map.of(), null, null) : receiver.countersFor(sourceId);
    }

    /** Counters of every source that sent a frame since this process started, by opaque source id; empty when no receiver exists. */
    public Map<String, SourceCounters> allSourceCounters() {
        return receiver == null ? Map.of() : receiver.allSourceCounters();
    }

    /** Counts of frames from senders that are not enrolled since this process started (no address is kept); empty when no receiver exists. */
    public Map<DirectSyslogReceiver.ReceiveOutcome, Long> unenrolledCounts() {
        return receiver == null ? Map.of() : receiver.unenrolledCounts();
    }

    /** The refused and unenrolled traffic since the receiver started; empty when no receiver exists (not measured, never zero). */
    public Optional<DirectSyslogReceiver.TrafficTotals> trafficTotals() {
        return receiver == null ? Optional.empty() : Optional.of(receiver.trafficTotals());
    }

    /** {@code false} when no receiver exists: counters are then not measured. */
    public boolean measuresCounters() {
        return receiver != null;
    }

    @Override
    public synchronized void close() {
        if (manager != null) {
            manager.close();
            receiver.writeUnlistedWords(true);
        }
    }

    private Optional<EnrolledSyslogSource> lookup(InetAddress address) {
        return Optional.ofNullable(sourcesByAddress.get(address));
    }
}
