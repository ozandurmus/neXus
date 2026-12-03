package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.DegradationCounters;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.MdsExporterHealth;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.SourceSnapshot;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.TransportKind;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.SourceCounters;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.function.UnaryOperator;

/**
 * Operator status row of one enrolled direct-syslog source: last accepted time, counts by reason
 * word and liveness ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md}).
 *
 * <p>For {@code aiview} the source address is replaced by {@link #MASKED_ADDRESS} and the domain
 * label goes through the caller's pseudonymizer (in production
 * {@code TopologyNamePseudonymizer::maskDomainName}); the address text never enters the row.</p>
 *
 * <p>Counts are frames counted since the receiver process started (not a 7-day window). A plain
 * syslog source has no heartbeat, so liveness is at best {@code PASSIVE_NO_HEARTBEAT}, and
 * {@code DEGRADED} once any frame of it was oversize, rate-limited, connection-limited, queue-full or flood-fused.</p>
 */
public record DirectSyslogSourceView(
        String sourceId,
        String vendor,
        String sourceAddress,
        String domainLabel,
        Instant lastAcceptedAt,
        Instant lastFrameAt,
        Map<ReceiveOutcome, Long> countsByReason,
        EventPipelineLivenessState liveness) {

    public static final String MASKED_ADDRESS = "masked";

    private static final EventPipelineLivenessEvaluator LIVENESS = new EventPipelineLivenessEvaluator();

    public DirectSyslogSourceView {
        countsByReason = Map.copyOf(countsByReason);
    }

    /**
     * Builds the row.
     *
     * @param aiview       {@code true} for the masked {@code aiview} projection
     * @param domainMasker pseudonymizer for the domain label; used only when {@code aiview}
     */
    public static DirectSyslogSourceView of(
            EnrolledSyslogSource source,
            SourceCounters counters,
            Instant now,
            boolean aiview,
            UnaryOperator<String> domainMasker) {
        // UDP_LEGACY is the evaluator's passive, no-heartbeat class; it is the right one for plain syslog
        // over TCP too (the evaluator has no separate plain-TCP kind, and the relay kinds expect a heartbeat).
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(counters, "counters");
        Objects.requireNonNull(now, "now");
        if (!source.sourceId().equals(counters.sourceId())) {
            throw new IllegalArgumentException("counters belong to another source");
        }
        String address = aiview ? MASKED_ADDRESS : source.sourceAddress().getHostAddress();
        String domain = source.domainLabel();
        if (domain != null && aiview) {
            domain = Objects.requireNonNull(domainMasker, "domainMasker").apply(domain);
        }
        DegradationCounters degradation = new DegradationCounters(
                counters.count(ReceiveOutcome.FLOOD_FUSE),
                counters.count(ReceiveOutcome.RATE_LIMITED_SOURCE) + counters.count(ReceiveOutcome.RATE_LIMITED_GLOBAL)
                        + counters.count(ReceiveOutcome.CONNECTION_LIMIT),
                counters.count(ReceiveOutcome.OVERSIZE),
                counters.count(ReceiveOutcome.QUEUE_FULL),
                // Evaluator slots reused as "framing broke" and "an accepted event could not be stored":
                // either one must show DEGRADED, never a quiet PASSIVE_NO_HEARTBEAT.
                counters.count(ReceiveOutcome.FRAMING_ERROR),
                counters.count(ReceiveOutcome.RECORD_FAILED));
        SourceSnapshot snapshot = new SourceSnapshot(
                true, TransportKind.UDP_LEGACY, false, 0, null, null, MdsExporterHealth.NOT_APPLICABLE, degradation);
        return new DirectSyslogSourceView(
                source.sourceId(),
                source.vendor().name(),
                address,
                domain,
                counters.lastAcceptedAt(),
                counters.lastFrameAt(),
                counters.countsByOutcome(),
                LIVENESS.evaluate(snapshot, now));
    }
}
