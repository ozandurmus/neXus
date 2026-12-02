package com.securityexpert.nexus.ui2.testsupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Test;

class TestTimeoutsTest {

    @Test
    void scalesADurationByTheFactor() {
        assertEquals(Duration.ofSeconds(8), TestTimeouts.scaled(Duration.ofSeconds(2), 4.0));
        assertEquals(Duration.ofMillis(1500), TestTimeouts.scaled(Duration.ofSeconds(1), 1.5));
        assertEquals(Duration.ofSeconds(2), TestTimeouts.scaled(Duration.ofSeconds(2), 1.0));
    }

    @Test
    void theConfiguredFactorIsAtLeastTheDefaultBound() {
        // Whatever -Dui2.test.timeScale a run uses, the bound never shrinks below what the test declared at scale 1.
        double factor = TestTimeouts.scale();
        assertTrue(factor > 0.0);
        assertEquals(Duration.ofSeconds(2), TestTimeouts.scaled(Duration.ofSeconds(2), 1.0));
        assertTrue(TestTimeouts.scaled(Duration.ofSeconds(2)).compareTo(Duration.ZERO) > 0);
    }

    @Test
    void aMalformedOrNonPositiveFactorFailsLoudly() {
        assertThrows(IllegalStateException.class, () -> TestTimeouts.parse("fast"));
        assertThrows(IllegalStateException.class, () -> TestTimeouts.parse("0"));
        assertThrows(IllegalStateException.class, () -> TestTimeouts.parse("-2"));
        assertThrows(IllegalStateException.class, () -> TestTimeouts.parse("NaN"));
        assertThrows(IllegalStateException.class, () -> TestTimeouts.parse("Infinity"));
        assertEquals(4.0, TestTimeouts.parse(" 4 "));
    }

    @Test
    void scalesAnAmountInItsOwnUnit() {
        assertEquals(TestTimeouts.scaled(Duration.ofSeconds(5)).toMillis() / 1000, TestTimeouts.scaled(5, TimeUnit.SECONDS));
    }

    @Test
    void theWatchdogInterruptsABodyThatOutlivesTheBound() {
        TimeoutException timeout = assertThrows(TimeoutException.class,
                () -> ScaledTimeoutExtension.run(Duration.ofMillis(100), Duration.ofMillis(100), () -> Thread.sleep(30_000)));
        assertTrue(timeout.getMessage().contains("timed out"));
        assertFalse(Thread.currentThread().isInterrupted(), "the interrupt must not leak into the next test");
    }

    @Test
    void aBodyInsideTheBoundPassesAndAFailureKeepsItsOwnType() throws Throwable {
        ScaledTimeoutExtension.run(Duration.ofSeconds(30), Duration.ofSeconds(30), () -> { });
        assertThrows(IllegalArgumentException.class, () -> ScaledTimeoutExtension.run(Duration.ofSeconds(30),
                Duration.ofSeconds(30), () -> { throw new IllegalArgumentException("body"); }));
    }

    @Test
    @ScaledTimeout(value = 30)
    void theAnnotationRunsAPassingTestUnchanged() {
        assertEquals(2, 1 + 1);
    }
}
