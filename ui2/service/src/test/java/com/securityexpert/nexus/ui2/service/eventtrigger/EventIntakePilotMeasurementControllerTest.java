package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.HourRow;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * The pilot measurement route: UNKNOWN is never 0 (a day without a heartbeat has null counts), an incomplete day says so, the
 * share of accepted frames is only given for a complete day, the days range is closed, an unreadable store is a 503 and the
 * answer never carries an address or an unmasked source id for the aiview persona. Time is the injected clock.
 */
class EventIntakePilotMeasurementControllerTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:20:00Z");
    private static final LocalDate TODAY = NOW.atZone(ZoneOffset.UTC).toLocalDate();
    private static final byte[] SYNTHETIC_HMAC_KEY = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
    private static final String RAW_SOURCE = "src-raw-ident-7";
    private static final Pattern IPV4 = Pattern.compile("[0-9]{1,3}(\\.[0-9]{1,3}){3}");

    private static final class FakeStore implements EventIntakeCounterStore {
        final List<HourRow> rows = new ArrayList<>();
        boolean unreadable;

        @Override
        public void addHourCounts(Instant hourBucket, List<Delta> deltas) {
        }

        @Override
        public List<HourRow> readRange(Instant fromInclusive, Instant toExclusive) {
            if (unreadable) {
                throw new IllegalStateException("store down");
            }
            return rows.stream().filter(r -> !r.hourBucket().isBefore(fromInclusive) && r.hourBucket().isBefore(toExclusive)).toList();
        }

        @Override
        public int deleteOlderThan(Instant cutoff, int limit) {
            return 0;
        }

        void tick(LocalDate day, int hour) {
            rows.add(new HourRow(hourOf(day, hour), "", FLUSH_TICK, 120));
        }

        void count(LocalDate day, int hour, String source, String outcome, long count) {
            rows.add(new HourRow(hourOf(day, hour), source, outcome, count));
        }
    }

    private static Instant hourOf(LocalDate day, int hour) {
        return day.atStartOfDay(ZoneOffset.UTC).plusHours(hour).toInstant();
    }

    private final FakeStore store = new FakeStore();
    private int retentionDays = 90;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(SYNTHETIC_HMAC_KEY);
        EventIntakePilotMeasurementService service = new EventIntakePilotMeasurementService(store, names, Clock.fixed(NOW, ZoneOffset.UTC), () -> retentionDays);
        ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());
        mvc = MockMvcBuilders.standaloneSetup(new EventIntakePilotMeasurementController(service))
                .setControllerAdvice(new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(SYNTHETIC_HMAC_KEY), names))
                .setMessageConverters(new MappingJackson2HttpMessageConverter(mapper)).build();
    }

    private String day(int daysAgo, String path) {
        return "$.days[?(@.date == '" + TODAY.minusDays(daysAgo) + "')]" + path;
    }

    private static void completeDay(FakeStore s, LocalDate d) {
        for (int h = 0; h < 24; h++) {
            s.tick(d, h);
        }
    }

    @Test
    void retentionDaysIsTheEffectiveStoredValue() throws Exception {
        retentionDays = 30;
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.retention_days").value(30));
    }

    @Test
    void aDayWithoutAHeartbeatIsNotRecordedWithNullCountsNeverZero() throws Exception {
        LocalDate yesterday = TODAY.minusDays(1);
        // counts exist but no tick: the hours are not recorded, so the counts are not shown
        store.count(yesterday, 3, RAW_SOURCE, "ACCEPTED", 5);
        String body = mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=3"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.window_days").value(3))
                .andExpect(jsonPath("$.days.length()").value(3))
                .andExpect(jsonPath("$.days[0].date").value(TODAY.minusDays(2).toString()))
                .andExpect(jsonPath(day(1, ".state")).value("NOT_RECORDED"))
                .andExpect(jsonPath(day(1, ".hours_recorded")).value(0))
                .andExpect(jsonPath(day(1, ".hours_missing")).value(24))
                .andExpect(jsonPath(day(1, ".frames_by_outcome")).value((Object) null))
                .andExpect(jsonPath(day(1, ".accepted_share_percent")).value((Object) null))
                .andExpect(jsonPath(day(1, ".source_frames_by_outcome")).value((Object) null))
                .andExpect(jsonPath(day(1, ".unenrolled_frames_by_outcome")).value((Object) null))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(RAW_SOURCE);
    }

    @Test
    void aDayWithTwentyOfTwentyFourHeartbeatsIsIncompleteAndHasNoShare() throws Exception {
        LocalDate d = TODAY.minusDays(1);
        for (int h = 0; h < 20; h++) {
            store.tick(d, h);
        }
        store.count(d, 2, RAW_SOURCE, "ACCEPTED", 3);
        store.count(d, 2, "", "UNKNOWN_SOURCE", 2);
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(day(1, ".state")).value("INCOMPLETE"))
                .andExpect(jsonPath(day(1, ".hours_recorded")).value(20))
                .andExpect(jsonPath(day(1, ".hours_expected")).value(24))
                .andExpect(jsonPath(day(1, ".hours_missing")).value(4))
                .andExpect(jsonPath(day(1, ".accepted_share_percent")).value((Object) null))
                .andExpect(jsonPath(day(1, ".frames_by_outcome.ACCEPTED")).value(3))
                .andExpect(jsonPath(day(1, ".frames_by_outcome.UNKNOWN_SOURCE")).value(2))
                .andExpect(jsonPath(day(1, ".unenrolled_frames_by_outcome.UNKNOWN_SOURCE")).value(2));
    }

    @Test
    void theShareOfAcceptedFramesIsExactOnACompleteDay() throws Exception {
        LocalDate d = TODAY.minusDays(1);
        completeDay(store, d);
        store.count(d, 1, RAW_SOURCE, "ACCEPTED", 2);
        store.count(d, 5, RAW_SOURCE, "ACCEPTED", 1);
        store.count(d, 5, RAW_SOURCE, "NOT_ALLOWLISTED", 1);
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=2"))
                .andExpect(jsonPath(day(1, ".state")).value("COMPLETE"))
                .andExpect(jsonPath(day(1, ".accepted_share_percent")).value(75.0))
                .andExpect(jsonPath(day(1, ".frames_by_outcome.NOT_ALLOWLISTED")).value(1))
                .andExpect(jsonPath(day(1, ".frames_by_outcome.DUPLICATE")).value(0))
                .andExpect(jsonPath(day(1, ".source_frames_by_outcome[0].source_ref")).value(RAW_SOURCE))
                .andExpect(jsonPath(day(1, ".source_frames_by_outcome[0].frames_by_outcome.ACCEPTED")).value(3));
    }

    @Test
    void aCompleteDayThatCountedNothingHasZeroCountsButNoShare() throws Exception {
        completeDay(store, TODAY.minusDays(1));
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=2"))
                .andExpect(jsonPath(day(1, ".state")).value("COMPLETE"))
                .andExpect(jsonPath(day(1, ".frames_by_outcome.ACCEPTED")).value(0))
                .andExpect(jsonPath(day(1, ".accepted_share_percent")).value((Object) null));
    }

    @Test
    void todayIsPartialAndExpectsTheHoursThatHaveStarted() throws Exception {
        for (int h = 0; h <= 10; h++) {
            store.tick(TODAY, h);
        }
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=1"))
                .andExpect(jsonPath("$.days.length()").value(1))
                .andExpect(jsonPath("$.days[0].partial").value(true))
                .andExpect(jsonPath("$.days[0].hours_expected").value(11))
                .andExpect(jsonPath("$.days[0].hours_recorded").value(11))
                .andExpect(jsonPath("$.days[0].state").value("COMPLETE"));
        store.rows.removeIf(r -> r.hourBucket().equals(hourOf(TODAY, 4)) && r.outcome().equals("FLUSH_TICK"));
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=1"))
                .andExpect(jsonPath("$.days[0].state").value("INCOMPLETE"))
                .andExpect(jsonPath("$.days[0].hours_missing").value(1));
    }

    @Test
    void theDefaultWindowIsFourteenDaysOldestFirst() throws Exception {
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.window_days").value(14))
                .andExpect(jsonPath("$.days.length()").value(14))
                .andExpect(jsonPath("$.days[0].date").value(TODAY.minusDays(13).toString()))
                .andExpect(jsonPath("$.days[13].date").value(TODAY.toString()))
                .andExpect(jsonPath("$.days[13].partial").value(true))
                .andExpect(jsonPath("$.days[12].partial").value(false));
    }

    @Test
    void aDaysValueOutsideOneToFourteenIsRefused() throws Exception {
        for (String bad : List.of("0", "15", "x", "-1", "1.5", "", "99999", "1;2")) {
            mvc.perform(get("/api/v2/event-trigger/pilot-measurement").param("days", bad))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_DAYS"));
        }
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=14")).andExpect(status().isOk());
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=1")).andExpect(status().isOk());
    }

    @Test
    void anUnreadableStoreIsA503NeverAnEmptyTable() throws Exception {
        store.unreadable = true;
        mvc.perform(get("/api/v2/event-trigger/pilot-measurement"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value("COUNTERS_UNREADABLE"))
                .andExpect(jsonPath("$.days").doesNotExist());
    }

    @Test
    void theAiviewPersonaSeesTokensAndNoRawSourceIdOrAddress() throws Exception {
        LocalDate d = TODAY.minusDays(1);
        completeDay(store, d);
        store.count(d, 1, RAW_SOURCE, "ACCEPTED", 2);
        store.count(d, 1, "", "UNKNOWN_SOURCE", 4);
        String masked = mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=2")
                        .requestAttr(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE))
                .andExpect(status().isOk())
                .andExpect(header().string(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER, "true"))
                .andReturn().getResponse().getContentAsString();
        assertThat(masked).doesNotContain(RAW_SOURCE).contains("EVSRC-");
        assertThat(IPV4.matcher(masked).find()).as("no address in the answer").isFalse();
        // the operator sees the id as stored, and the same answer carries no address either
        String operator = mvc.perform(get("/api/v2/event-trigger/pilot-measurement?days=2")).andReturn().getResponse().getContentAsString();
        assertThat(operator).contains(RAW_SOURCE);
        assertThat(IPV4.matcher(operator).find()).isFalse();
    }

    @Test
    void theRouteIsReadOnly() throws Exception {
        mvc.perform(post("/api/v2/event-trigger/pilot-measurement")).andExpect(status().isMethodNotAllowed());
    }
}
