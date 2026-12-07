package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Instant;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink.RecordResult;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;

class InMemoryCountingIntakeSinkTest {

    @Test
    void countsPerSourceAndClassKeepsTheNewestTimeAndAlwaysSaysRecorded() {
        InMemoryCountingIntakeSink sink = new InMemoryCountingIntakeSink();
        EventClass eventClass = EventClass.values()[0];
        Instant early = Instant.parse("2026-12-05T10:00:00Z");
        Instant late = Instant.parse("2026-12-05T10:05:00Z");
        assertEquals(RecordResult.RECORDED, sink.record(
                new DirectSyslogIntakeRecord("cp-src-1", Vendor.CHECK_POINT, eventClass, EventOutcome.UNKNOWN, null, late)));
        assertEquals(RecordResult.RECORDED, sink.record(
                new DirectSyslogIntakeRecord("cp-src-1", Vendor.CHECK_POINT, eventClass, EventOutcome.UNKNOWN, null, early)));
        var totals = sink.totalsFor("cp-src-1");
        assertEquals(2L, totals.recorded());
        assertEquals(late, totals.lastReceivedAt());
        assertEquals(Map.of(eventClass, 2L), totals.byEventClass());
        var none = sink.totalsFor("cp-src-2");
        assertEquals(0L, none.recorded());
        assertNull(none.lastReceivedAt());
    }
}
