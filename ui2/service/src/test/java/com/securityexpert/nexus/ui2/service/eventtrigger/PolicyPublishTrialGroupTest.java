package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository.Session;

/** Which published sessions form one result, and when: the 90 s quiet time. */
class PolicyPublishTrialGroupTest {
    private static final Instant T0 = Instant.parse("2026-12-28T07:30:00Z");

    private static Session session(String uid, int publishedAt, int lastSeenAt) {
        return new Session(uid, T0.plusSeconds(publishedAt), T0.plusSeconds(lastSeenAt), false);
    }

    private static List<String> group(int now, Session... pending) {
        return PolicyPublishTrialRunner.quietGroup(List.of(pending), T0.plusSeconds(now)).stream().map(Session::sessionUid).toList();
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
}
