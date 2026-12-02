package com.securityexpert.nexus.ui2.testsupport;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * One place that turns a fixed test time bound into a bound that survives CPU contention (ship failure class 12,
 * 2026-12-02: a 2 s {@code assertTimeout} flipped by 1.3 s on a loaded pretest host).
 *
 * <p>Every duration a test passes to {@code assertTimeout}, {@code assertTimeoutPreemptively} or {@code Awaitility}-style
 * waits goes through {@link #scaled(Duration)}; every {@code @Timeout} is written as {@link ScaledTimeout}. The factor
 * is {@code -Dui2.test.timeScale=N} (Gradle: {@code -Pui2.test.timeScale=N} or the environment variable
 * {@code UI2_TEST_TIME_SCALE}), default 1. The bound stays a bound: a hang still fails, a slow host no longer does.
 *
 * <p>This source directory is compiled into the test source set of every Java module (ui2/build.gradle.kts), so it has
 * no dependency on any production module.
 */
public final class TestTimeouts {
    public static final String PROPERTY = "ui2.test.timeScale";
    public static final String ENVIRONMENT = "UI2_TEST_TIME_SCALE";

    private TestTimeouts() {
    }

    /** The configured factor; a malformed or non-positive value fails loudly instead of silently disabling the bound. */
    public static double scale() {
        String raw = System.getProperty(PROPERTY);
        if (raw == null || raw.isBlank()) {
            raw = System.getenv(ENVIRONMENT);
        }
        if (raw == null || raw.isBlank()) {
            return 1.0;
        }
        return parse(raw);
    }

    static double parse(String raw) {
        double factor;
        try {
            factor = Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalStateException(PROPERTY + " must be a positive number, got '" + raw + "'", e);
        }
        if (!(factor > 0.0) || Double.isInfinite(factor)) {
            throw new IllegalStateException(PROPERTY + " must be a positive finite number, got '" + raw + "'");
        }
        return factor;
    }

    public static Duration scaled(Duration duration) {
        return scaled(duration, scale());
    }

    static Duration scaled(Duration duration, double factor) {
        if (duration.isNegative()) {
            throw new IllegalArgumentException("a test time bound cannot be negative: " + duration);
        }
        // Nanosecond arithmetic in double is exact enough for test bounds (well under 2^53 ns = 104 days).
        return Duration.ofNanos(Math.round(duration.toNanos() * factor));
    }

    public static Duration scaledMillis(long millis) {
        return scaled(Duration.ofMillis(millis));
    }

    public static Duration scaledSeconds(long seconds) {
        return scaled(Duration.ofSeconds(seconds));
    }

    public static long scaled(long amount, TimeUnit unit) {
        return scaled(Duration.of(amount, unit.toChronoUnit())).toNanos() / unit.toNanos(1);
    }
}
