package com.securityexpert.nexus.ui2.service.apiaccount;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Holder;

/**
 * The limits of one account (contract section 5): requests a minute, whole device lists a minute, requests at the same time.
 * The numbers come with each request from the account's row, so a change counts from the next request. Reaching one only refuses
 * the request; nothing here can change an account or a key. In memory of the one replica.
 */
final class AccountLimits {

    private static final Duration MINUTE = Duration.ofMinutes(1);

    /** {@code refusal} null: the request may go on, and {@link #leave} must follow. */
    record Decision(String refusal, long retryAfterSeconds) {
        private static final Decision ENTERED = new Decision(null, 0);
    }

    private static final class Window {
        private Instant start = Instant.MIN;
        private int count;

        /** Seconds until the minute ends when {@code most} is reached, else 0. */
        private long wait(int most, Instant now) {
            if (!now.isBefore(start.plus(MINUTE))) {
                start = now;
                count = 0;
            }
            return count < most ? 0 : Math.max(1, Duration.between(now, start.plus(MINUTE)).plusMillis(999).toSeconds());
        }
    }

    private static final class State {
        private final Window requests = new Window();
        private final Window deviceLists = new Window();
        private int running;
    }

    private final Map<String, State> byAccount = new ConcurrentHashMap<>();

    Decision enter(Holder account, boolean wholeDeviceList, Instant now) {
        State state = byAccount.computeIfAbsent(account.accountId(), id -> new State());
        synchronized (state) {
            long wait = state.requests.wait(account.requestsPerMinute(), now);
            if (wait > 0) return new Decision("RATE_LIMITED", wait);
            wait = wholeDeviceList ? state.deviceLists.wait(account.deviceListsPerMinute(), now) : 0;
            if (wait > 0) return new Decision("DEVICE_LISTS_LIMITED", wait);
            if (state.running >= account.parallelRequests()) return new Decision("PARALLEL_LIMITED", 1);
            state.requests.count++;
            if (wholeDeviceList) state.deviceLists.count++;
            state.running++;
            return Decision.ENTERED;
        }
    }

    void leave(String accountId) {
        State state = byAccount.get(accountId);
        synchronized (state) {
            state.running--;
        }
    }
}
