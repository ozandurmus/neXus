package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Session;

/** Which published sessions form one result, and when: the 90 s quiet time and the 600 s longest wait. */
class PolicyPublishTrialGroupTest {
    private static final Instant T0 = Instant.parse("2026-12-28T07:30:00Z");

    private static Session session(String uid, int publishedAt, int lastSeenAt) {
        return new Session(uid, T0.plusSeconds(publishedAt), T0.plusSeconds(lastSeenAt), false);
    }

    private static List<String> group(int now, Session... pending) {
        return PolicyPublishTrialRunner
                .quietGroup(List.of(pending), T0.plusSeconds(now), Duration.ofSeconds(90), Duration.ofSeconds(600))
                .stream().map(Session::sessionUid).toList();
    }

    @Test
    void nothingIsJudgedBeforeTheQuietTime() {
        assertThat(group(89, session("s-1", 0, 0))).isEmpty();
        assertThat(group(90, session("s-1", 0, 0))).containsExactly("s-1");
        // A late change of the session moves the quiet time.
        assertThat(group(100, session("s-1", 0, 50))).isEmpty();
    }

    @Test
    void publishesCloseTogetherFormOneResultAndALaterOneItsOwn() {
        Session first = session("s-1", 0, 0), second = session("s-2", 60, 60), third = session("s-3", 140, 140),
                later = session("s-4", 600, 600);
        assertThat(group(1000, first, second, third, later)).containsExactly("s-1", "s-2", "s-3");
        assertThat(group(1000, later)).containsExactly("s-4");
        // The group waits as a whole while its newest member is young.
        assertThat(group(200, first, second, third)).isEmpty();
        assertThat(group(1000)).isEmpty();
    }

    @Test
    void steadyEditingStillGivesAResultAfterTheLongestWait() {
        // A publish every 60 s: no quiet time ever passes.
        Session[] steady = java.util.stream.IntStream.range(0, 10).mapToObj(i -> session("s-" + i, i * 60, i * 60))
                .toArray(Session[]::new);
        assertThat(group(569, java.util.Arrays.copyOf(steady, 10))).isEmpty();
        // The group closes 510 s after its first publish, so its newest member had the quiet time when it is judged.
        assertThat(group(570, steady)).containsExactly("s-0", "s-1", "s-2", "s-3", "s-4", "s-5", "s-6", "s-7", "s-8");
        // Messages that keep arriving do not hold it beyond the longest wait.
        assertThat(group(599, session("s-1", 0, 590))).isEmpty();
        assertThat(group(600, session("s-1", 0, 590))).containsExactly("s-1");
    }
}
