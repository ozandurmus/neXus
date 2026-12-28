package com.securityexpert.nexus.ui2.worker;

import static org.junit.jupiter.api.Assertions.*;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

/** A stopping policy worker stops the running read only when it did not finish inside the drain window. */
class PolicyDrainWaitTest {
    @Test void aReadThatFinishesInsideTheWindowIsNeverStopped() throws InterruptedException {
        var claims = Executors.newSingleThreadExecutor();
        claims.submit(() -> {});
        claims.shutdown();
        var stopped = new AtomicBoolean();
        Ui2WorkerMain.awaitPolicyRead(claims, 10, 10, () -> stopped.set(true));
        assertFalse(stopped.get());
        assertTrue(claims.isTerminated());
    }

    @Test void aReadStillRunningAfterTheWindowIsToldToStopAndWaitedFor() throws InterruptedException {
        var claims = Executors.newSingleThreadExecutor();
        var stop = new CountDownLatch(1);
        claims.submit(() -> {
            try { stop.await(); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        });
        claims.shutdown();
        try {
            Ui2WorkerMain.awaitPolicyRead(claims, 0, 10, stop::countDown);
            assertTrue(claims.awaitTermination(0, TimeUnit.SECONDS));
        } finally { claims.shutdownNow(); }
    }
}
