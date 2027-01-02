package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.ChangeObjectType;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.UnenrolledTrafficCounter;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.UnenrolledTrafficCounter.AddressClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The per-frame pipeline of the direct (plain UDP/TCP) syslog feed
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2, extended to four vendors by
 * {@code PO_DECISION_RECORD_2026_12_23_SYSLOG_FEED_FOUR_VENDORS.md}).
 *
 * <p>Order, each step fail-closed: frame size cap ({@value #MAX_FRAME_BYTES} bytes) &rarr; sender
 * address must be an enrolled source, else {@link ReceiveOutcome#UNKNOWN_SOURCE}
 * &rarr; per-source and global rate cap ({@link WireSpeedShedder}) &rarr; the closed
 * {@link SyslogEventAllowlistParser} (only the allowlisted change ids of each vendor; traffic, threat and
 * every other message refused; outcome {@code UNKNOWN} unless an explicit field proves it) &rarr; the parsed
 * vendor must be the enrolled source's ({@link SourceVendor#accepts}) &rarr; keyed dedupe &rarr; one {@link DirectSyslogIntakeRecord} handed to the
 * {@link IntakeSink}.</p>
 *
 * <p>No raw frame, sender address, host name or free text leaves this class: the record and every
 * counter hold closed words, counts, times and opaque ids only; the one exception is the hourly log line of
 * {@link UnlistedMessageWords}, with three short plain words of Check Point audit messages that are on no list. This class never submits a job and
 * never reads the event-trigger kill switch; recording an event is not triggering a collection.</p>
 *
 * <p>A frame from a sender that is not enrolled ({@link ReceiveOutcome#UNKNOWN_SOURCE}) is also counted by the closed
 * {@link AddressClass} of its sender, classified at the moment of counting; the address itself is discarded. The class
 * totals are plain per-class sums since the receiver started, so they stay small and consistent with the outcome count.</p>
 */
public final class DirectSyslogReceiver {

    private static final Logger LOG = Logger.getLogger(DirectSyslogReceiver.class.getName());

    public static final int MAX_FRAME_BYTES = SyslogEventAllowlistParser.MAX_FRAME_BYTES;
    /** In-memory dedupe lookback (design section 4.7: 24 hours). */
    public static final Duration DEDUPE_WINDOW = Duration.ofHours(24);
    /** Bound on remembered dedupe keys; the oldest is forgotten first. The sink's own unique key is the backstop. */
    public static final int MAX_DEDUPE_KEYS = 10_000;

    /** Closed reason words for one received frame. Every word is counted. */
    public enum ReceiveOutcome {
        ACCEPTED,
        DUPLICATE,
        OVERSIZE,
        UNKNOWN_SOURCE,
        RATE_LIMITED_SOURCE,
        RATE_LIMITED_GLOBAL,
        QUEUE_FULL,
        FLOOD_FUSE,
        CONNECTION_LIMIT,
        FRAMING_ERROR,
        UNPARSABLE,
        NOT_ALLOWLISTED,
        NOT_EVALUABLE,
        VENDOR_MISMATCH,
        RECORD_FAILED,
        /** A publish of a session, stored; it starts nothing. */
        PUBLISH_MESSAGE,
        /** One object change of a session, taken in with its session; it starts nothing. */
        CHANGE_MESSAGE;

        public boolean accepted() {
            return this == ACCEPTED;
        }
    }

    /** Looks up the enrolled source for a sender address (exact address equality only). */
    @FunctionalInterface
    public interface SourceDirectory {
        Optional<EnrolledSyslogSource> byAddress(InetAddress senderAddress);
    }

    /** Where an accepted event is recorded. */
    @FunctionalInterface
    public interface IntakeSink {
        /** Closed result of one record attempt. */
        enum RecordResult {
            RECORDED,
            /** The store already holds this dedupe key. */
            DUPLICATE
        }

        RecordResult record(DirectSyslogIntakeRecord intakeRecord);
    }

    /** Point-in-time counters of one enrolled source since the receiver started. */
    public record SourceCounters(
            String sourceId,
            Map<ReceiveOutcome, Long> countsByOutcome,
            Instant lastFrameAt,
            Instant lastAcceptedAt) {
        public SourceCounters {
            countsByOutcome = copyOf(countsByOutcome);
        }

        public long count(ReceiveOutcome outcome) {
            return countsByOutcome.getOrDefault(outcome, 0L);
        }
    }

    /**
     * What the receiver refused or dropped since it started, one consistent read: frames of senders that are not enrolled by
     * address class (their sum is the unenrolled {@code UNKNOWN_SOURCE} count) and the frames its rate caps, queue bound and
     * flood fuse refused. Counts only; no address is carried.
     */
    public record TrafficTotals(
            Instant countedSince,
            long unenrolledRfc1918,
            long unenrolledOtherIpv4,
            long unenrolledIpv6,
            long refusedRateLimited,
            long refusedQueueFull,
            long refusedFloodFuse) {
        public TrafficTotals {
            Objects.requireNonNull(countedSince, "countedSince");
        }
    }

    private final Clock clock;
    private final SourceDirectory directory;
    private final SyslogEventAllowlistParser parser;
    private final EventDedupeKeyHasher dedupeHasher;
    private final WireSpeedShedder shedder;
    private final IntakeSink sink;

    private final Instant startedAt;
    private final EnumMap<AddressClass, Long> unenrolledByClass = new EnumMap<>(AddressClass.class);
    private final Map<String, MutableCounters> countersBySource = new HashMap<>();
    private final EnumMap<ReceiveOutcome, Long> unenrolledCounts = new EnumMap<>(ReceiveOutcome.class);
    private final LinkedHashMap<String, Instant> recentDedupeKeys = new LinkedHashMap<>();
    private final UnlistedMessageWords unlistedWords = new UnlistedMessageWords();

    public DirectSyslogReceiver(
            Clock clock,
            SourceDirectory directory,
            SyslogEventAllowlistParser parser,
            EventDedupeKeyHasher dedupeHasher,
            WireSpeedShedder shedder,
            IntakeSink sink) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.directory = Objects.requireNonNull(directory, "directory");
        this.parser = Objects.requireNonNull(parser, "parser");
        this.dedupeHasher = Objects.requireNonNull(dedupeHasher, "dedupeHasher");
        this.shedder = Objects.requireNonNull(shedder, "shedder");
        this.sink = Objects.requireNonNull(sink, "sink");
        this.startedAt = clock.instant();
    }

    /**
     * Processes one datagram or one TCP frame.
     *
     * @param senderAddress the packet's source address (UDP) or the connection's peer address (TCP)
     * @param frame         the frame bytes; read here only and never kept
     * @param wireLength    the length on the wire (a UDP datagram larger than the buffer reports more
     *                      than {@code frame.length})
     * @param connectionKey opaque connection key for the flood fuse (never an address)
     */
    public ReceiveOutcome receive(InetAddress senderAddress, byte[] frame, int wireLength, String connectionKey) {
        Objects.requireNonNull(senderAddress, "senderAddress");
        Objects.requireNonNull(frame, "frame");
        Pending pending;
        boolean slotHeld = false;
        Optional<EnrolledSyslogSource> source;
        synchronized (this) {
            Instant now = clock.instant();
            source = lookup(senderAddress);

            if (wireLength > MAX_FRAME_BYTES || frame.length > MAX_FRAME_BYTES) {
                // An enrolled sender's oversize frames still count against the rate caps and the flood fuse; a sender that is
                // not enrolled is UNKNOWN_SOURCE whatever its size (the same word the TCP path uses), counted by address class.
                return source.isPresent()
                        ? admitRefusal(source.get(), ReceiveOutcome.OVERSIZE, connectionKey, Math.max(wireLength, frame.length), now)
                        : count(source, ReceiveOutcome.UNKNOWN_SOURCE, now, senderAddress);
            }
            if (source.isEmpty()) {
                return count(source, ReceiveOutcome.UNKNOWN_SOURCE, now, senderAddress);
            }
            String sourceId = source.get().sourceId();

            WireSpeedShedder.FrameDecision admission = shedder.admitFrame(
                    connectionKey == null || connectionKey.isEmpty() ? "udp:" + sourceId : connectionKey,
                    sourceId, Math.max(wireLength, frame.length));
            if (admission != WireSpeedShedder.FrameDecision.ADMITTED) {
                return count(source, shedOutcome(admission), now);
            }
            slotHeld = true;
            try {
                pending = parse(source.get(), frame, now);
                if (pending.outcome != null) {
                    slotHeld = false;
                    shedder.releaseQueueSlot();
                    return count(source, pending.outcome, now);
                }
            } catch (RuntimeException | Error e) {
                if (slotHeld) {
                    shedder.releaseQueueSlot();
                }
                throw e;
            }
        }
        // The store write runs outside the receiver lock: a slow store must not stall other senders.
        ReceiveOutcome outcome;
        try {
            outcome = store(pending);
        } finally {
            shedder.releaseQueueSlot();
        }
        synchronized (this) {
            Instant now = clock.instant();
            if (outcome != ReceiveOutcome.RECORD_FAILED && pending.dedupeKey != null) {
                remember(pending.dedupeKey, now);
            }
            return count(source, outcome, now);
        }
    }

    /**
     * Counts a frame the transport refused before it had bytes to hand over (an octet-counted TCP
     * frame declaring more than {@value #MAX_FRAME_BYTES} bytes, a broken frame header, a TCP
     * connection from an address that is not enrolled, or one over the connection limits).
     */
    public synchronized ReceiveOutcome recordTransportRefusal(InetAddress senderAddress, ReceiveOutcome outcome) {
        Objects.requireNonNull(senderAddress, "senderAddress");
        if (outcome != ReceiveOutcome.OVERSIZE && outcome != ReceiveOutcome.FRAMING_ERROR
                && outcome != ReceiveOutcome.UNKNOWN_SOURCE && outcome != ReceiveOutcome.CONNECTION_LIMIT) {
            throw new IllegalArgumentException("not a transport refusal: " + outcome);
        }
        Optional<EnrolledSyslogSource> source = lookup(senderAddress);
        return count(source, source.isEmpty() ? ReceiveOutcome.UNKNOWN_SOURCE : outcome, clock.instant(), senderAddress);
    }

    /**
     * Like {@link #recordTransportRefusal(InetAddress, ReceiveOutcome)} for a frame the transport
     * refused after reading {@code wireBytes} from an open connection: an enrolled sender's oversize or
     * broken frames pass the shedder (rate caps, flood fuse), so a flood of them is shed like any other.
     * The caller closes the connection when the result is {@link ReceiveOutcome#FLOOD_FUSE}.
     */
    public synchronized ReceiveOutcome recordTransportRefusal(
            InetAddress senderAddress, ReceiveOutcome outcome, String connectionKey, int wireBytes) {
        Objects.requireNonNull(senderAddress, "senderAddress");
        if (outcome != ReceiveOutcome.OVERSIZE && outcome != ReceiveOutcome.FRAMING_ERROR) {
            throw new IllegalArgumentException("not a framing refusal: " + outcome);
        }
        Optional<EnrolledSyslogSource> source = lookup(senderAddress);
        Instant now = clock.instant();
        if (source.isEmpty()) {
            return count(source, ReceiveOutcome.UNKNOWN_SOURCE, now, senderAddress);
        }
        return admitRefusal(source.get(), outcome, connectionKey, wireBytes, now);
    }

    private ReceiveOutcome admitRefusal(
            EnrolledSyslogSource source, ReceiveOutcome outcome, String connectionKey, int wireBytes, Instant now) {
        String sourceId = source.sourceId();
        WireSpeedShedder.FrameDecision admission = shedder.admitFrame(
                connectionKey == null || connectionKey.isEmpty() ? "udp:" + sourceId : connectionKey,
                sourceId, Math.max(wireBytes, 1));
        if (admission == WireSpeedShedder.FrameDecision.ADMITTED) {
            shedder.releaseQueueSlot();
            return count(Optional.of(source), outcome, now);
        }
        return count(Optional.of(source), shedOutcome(admission), now);
    }

    private static ReceiveOutcome shedOutcome(WireSpeedShedder.FrameDecision admission) {
        return switch (admission) {
            case RATE_DROPPED -> ReceiveOutcome.RATE_LIMITED_SOURCE;
            case GLOBAL_RATE_DROPPED -> ReceiveOutcome.RATE_LIMITED_GLOBAL;
            case QUEUE_FULL -> ReceiveOutcome.QUEUE_FULL;
            case FLOOD_FUSE_TRIPPED -> ReceiveOutcome.FLOOD_FUSE;
            case ADMITTED -> throw new IllegalStateException("unreachable");
        };
    }

    /** Writes the hourly log line of unlisted words once its hour is over; {@code closing} writes an unfinished hour too. */
    public synchronized void writeUnlistedWords(boolean closing) {
        if (closing) {
            unlistedWords.write();
        } else {
            unlistedWords.writeWhenHourIsOver(clock.instant());
        }
    }

    /** The enrolled source for an address, if any (used by the TCP listener at accept time). */
    public Optional<EnrolledSyslogSource> enrolledSource(InetAddress senderAddress) {
        return lookup(senderAddress);
    }

    /** Counters of one enrolled source; zero counts and no times when it never sent a frame. */
    public synchronized SourceCounters countersFor(String sourceId) {
        MutableCounters counters = countersBySource.get(sourceId);
        if (counters == null) {
            return new SourceCounters(sourceId, Map.of(), null, null);
        }
        return new SourceCounters(sourceId, counters.counts, counters.lastFrameAt, counters.lastAcceptedAt);
    }

    /** Counters of every source that sent at least one frame since the receiver started, by opaque source id (read-only copy). */
    public synchronized Map<String, SourceCounters> allSourceCounters() {
        Map<String, SourceCounters> all = new LinkedHashMap<>();
        for (Map.Entry<String, MutableCounters> entry : countersBySource.entrySet()) {
            MutableCounters counters = entry.getValue();
            all.put(entry.getKey(), new SourceCounters(entry.getKey(), counters.counts, counters.lastFrameAt, counters.lastAcceptedAt));
        }
        return Collections.unmodifiableMap(all);
    }

    /** The refused and unenrolled traffic since this receiver started, read under one lock (no address is kept). */
    public synchronized TrafficTotals trafficTotals() {
        long rateLimited = 0;
        long queueFull = 0;
        long floodFuse = 0;
        for (MutableCounters counters : countersBySource.values()) {
            rateLimited += counters.counts.getOrDefault(ReceiveOutcome.RATE_LIMITED_SOURCE, 0L)
                    + counters.counts.getOrDefault(ReceiveOutcome.RATE_LIMITED_GLOBAL, 0L);
            queueFull += counters.counts.getOrDefault(ReceiveOutcome.QUEUE_FULL, 0L);
            floodFuse += counters.counts.getOrDefault(ReceiveOutcome.FLOOD_FUSE, 0L);
        }
        rateLimited += unenrolledCounts.getOrDefault(ReceiveOutcome.RATE_LIMITED_SOURCE, 0L)
                + unenrolledCounts.getOrDefault(ReceiveOutcome.RATE_LIMITED_GLOBAL, 0L);
        queueFull += unenrolledCounts.getOrDefault(ReceiveOutcome.QUEUE_FULL, 0L);
        floodFuse += unenrolledCounts.getOrDefault(ReceiveOutcome.FLOOD_FUSE, 0L);
        return new TrafficTotals(startedAt,
                unenrolledByClass.getOrDefault(AddressClass.RFC1918, 0L),
                unenrolledByClass.getOrDefault(AddressClass.OTHER_IPV4, 0L),
                unenrolledByClass.getOrDefault(AddressClass.IPV6, 0L),
                rateLimited, queueFull, floodFuse);
    }

    /** Counts of frames from senders that are not enrolled (no address is kept). */
    public synchronized Map<ReceiveOutcome, Long> unenrolledCounts() {
        return copyOf(unenrolledCounts);
    }

    private static Map<ReceiveOutcome, Long> copyOf(Map<ReceiveOutcome, Long> counts) {
        EnumMap<ReceiveOutcome, Long> copy = new EnumMap<>(ReceiveOutcome.class);
        copy.putAll(counts);
        return Collections.unmodifiableMap(copy);
    }

    /** Parse result: a final outcome, or a record still to be stored. */
    private record Pending(ReceiveOutcome outcome, DirectSyslogIntakeRecord intakeRecord, String dedupeKey) {
        static Pending done(ReceiveOutcome outcome) {
            return new Pending(outcome, null, null);
        }
    }

    private Pending parse(EnrolledSyslogSource source, byte[] frame, Instant now) {
        String sourceId = source.sourceId();
        SyslogEventParseResult parsed = parser.parse(frame);
        switch (parsed.disposition()) {
            case OVERSIZE:
                return Pending.done(ReceiveOutcome.OVERSIZE);
            case UNPARSABLE:
                return Pending.done(ReceiveOutcome.UNPARSABLE);
            case NOT_ALLOWLISTED:
                unlistedWords.notAllowlisted(source.vendor(),
                        source.vendor() == SourceVendor.CHECK_POINT ? parser.auditWords(frame) : null, now);
                return Pending.done(ReceiveOutcome.NOT_ALLOWLISTED);
            case NOT_EVALUABLE:
                return Pending.done(ReceiveOutcome.NOT_EVALUABLE);
            case ACCEPTED:
                break;
            default:
                return Pending.done(ReceiveOutcome.UNPARSABLE);
        }
        if (!source.vendor().accepts(parsed.vendor(), parsed.eventClass())) {
            return Pending.done(ReceiveOutcome.VENDOR_MISMATCH);
        }
        EventClass eventClass = parsed.eventClass();
        EventOutcome eventOutcome = parsed.eventOutcome() == null ? EventOutcome.UNKNOWN : parsed.eventOutcome();
        String dedupeKey = parsed.dedupable()
                ? dedupeHasher.compute(sourceId, sourceId, eventClass, parsed.vendorDedupeToken())
                : null;
        if (dedupeKey != null && seenRecently(dedupeKey, now)) {
            return Pending.done(ReceiveOutcome.DUPLICATE);
        }
        if (parsed.session() != null && parsed.session().objectType() == ChangeObjectType.OTHER) {
            unlistedWords.unlistedObjectType(source.vendor(), parser.auditWords(frame), now);
        }
        Instant eventTime = parsed.session() == null ? null : SyslogEventAllowlistParser.eventInstant(parsed.deviceEventTime());
        return new Pending(null,
                new DirectSyslogIntakeRecord(sourceId, source.vendor(), eventClass, eventOutcome, dedupeKey, now,
                        parsed.session(), eventTime),
                dedupeKey);
    }

    private ReceiveOutcome store(Pending pending) {
        IntakeSink.RecordResult result;
        try {
            result = sink.record(pending.intakeRecord);
        } catch (RuntimeException e) {
            // Closed word only: the exception text could carry stored values.
            LOG.log(Level.WARNING, "direct syslog intake record failed: {0}", e.getClass().getSimpleName());
            return ReceiveOutcome.RECORD_FAILED;
        }
        if (result == null) {
            return ReceiveOutcome.RECORD_FAILED;
        }
        if (result == IntakeSink.RecordResult.DUPLICATE) {
            return ReceiveOutcome.DUPLICATE;
        }
        // ACCEPTED keeps its meaning (an install, commit or push event); publish and change frames have their own words.
        return switch (pending.intakeRecord.eventClass()) {
            case POLICY_PUBLISHED -> ReceiveOutcome.PUBLISH_MESSAGE;
            case POLICY_CHANGE -> ReceiveOutcome.CHANGE_MESSAGE;
            default -> ReceiveOutcome.ACCEPTED;
        };
    }

    private boolean seenRecently(String dedupeKey, Instant now) {
        Instant cutoff = now.minus(DEDUPE_WINDOW);
        Iterator<Map.Entry<String, Instant>> it = recentDedupeKeys.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().isBefore(cutoff)) {
                it.remove();
            } else {
                break;
            }
        }
        return recentDedupeKeys.containsKey(dedupeKey);
    }

    private void remember(String dedupeKey, Instant now) {
        recentDedupeKeys.remove(dedupeKey);
        recentDedupeKeys.put(dedupeKey, now);
        while (recentDedupeKeys.size() > MAX_DEDUPE_KEYS) {
            Iterator<String> it = recentDedupeKeys.keySet().iterator();
            it.next();
            it.remove();
        }
    }

    private Optional<EnrolledSyslogSource> lookup(InetAddress senderAddress) {
        Optional<EnrolledSyslogSource> found;
        try {
            found = directory.byAddress(senderAddress);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "direct syslog source lookup failed: {0}", e.getClass().getSimpleName());
            return Optional.empty();
        }
        if (found == null || found.isEmpty()) {
            return Optional.empty();
        }
        // Exact address equality only; the directory must not widen the match.
        return found.get().sourceAddress().equals(senderAddress) ? found : Optional.empty();
    }

    private ReceiveOutcome count(Optional<EnrolledSyslogSource> source, ReceiveOutcome outcome, Instant now) {
        return count(source, outcome, now, null);
    }

    /** @param senderAddress classified into its address class when it is an unenrolled sender's {@code UNKNOWN_SOURCE} frame, then dropped */
    private ReceiveOutcome count(Optional<EnrolledSyslogSource> source, ReceiveOutcome outcome, Instant now, InetAddress senderAddress) {
        if (source.isEmpty()) {
            unenrolledCounts.merge(outcome, 1L, Long::sum);
            if (outcome == ReceiveOutcome.UNKNOWN_SOURCE && senderAddress != null) {
                unenrolledByClass.merge(UnenrolledTrafficCounter.classify(senderAddress), 1L, Long::sum);
            }
            return outcome;
        }
        MutableCounters counters = countersBySource.computeIfAbsent(source.get().sourceId(), k -> new MutableCounters());
        counters.counts.merge(outcome, 1L, Long::sum);
        counters.lastFrameAt = now;
        if (outcome.accepted()) {
            counters.lastAcceptedAt = now;
        }
        return outcome;
    }

    private static final class MutableCounters {
        private final EnumMap<ReceiveOutcome, Long> counts = new EnumMap<>(ReceiveOutcome.class);
        private Instant lastFrameAt;
        private Instant lastAcceptedAt;
    }
}
