package com.securityexpert.nexus.ui2.testsupport;

import java.lang.reflect.Method;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.InvocationInterceptor;
import org.junit.jupiter.api.extension.ReflectiveInvocationContext;
import org.junit.platform.commons.support.AnnotationSupport;

/** Enforces {@link ScaledTimeout}: interrupts the test thread once the scaled bound has passed. */
public final class ScaledTimeoutExtension implements InvocationInterceptor {
    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(task -> {
        Thread thread = new Thread(task, "scaled-timeout-watchdog");
        thread.setDaemon(true);
        return thread;
    });

    @Override
    public void interceptTestMethod(Invocation<Void> invocation, ReflectiveInvocationContext<Method> invocationContext,
                                    ExtensionContext extensionContext) throws Throwable {
        guard(invocation, extensionContext);
    }

    @Override
    public void interceptTestTemplateMethod(Invocation<Void> invocation,
                                            ReflectiveInvocationContext<Method> invocationContext,
                                            ExtensionContext extensionContext) throws Throwable {
        guard(invocation, extensionContext);
    }

    private static void guard(Invocation<Void> invocation, ExtensionContext context) throws Throwable {
        Optional<ScaledTimeout> annotation = context.getTestMethod()
                .flatMap(method -> AnnotationSupport.findAnnotation(method, ScaledTimeout.class));
        Class<?> owner = context.getTestClass().orElse(null);
        while (annotation.isEmpty() && owner != null) {
            annotation = AnnotationSupport.findAnnotation(owner, ScaledTimeout.class);
            owner = owner.getEnclosingClass();
        }
        if (annotation.isEmpty()) {
            invocation.proceed();
            return;
        }
        Duration declared = Duration.of(annotation.get().value(), annotation.get().unit().toChronoUnit());
        run(TestTimeouts.scaled(declared), declared, invocation::proceed);
    }

    interface Body {
        void run() throws Throwable;
    }

    /** Runs {@code body} on the calling thread; interrupts it after {@code limit} and then fails with a TimeoutException. */
    static void run(Duration limit, Duration declared, Body body) throws Throwable {
        Thread testThread = Thread.currentThread();
        AtomicBoolean expired = new AtomicBoolean();
        ScheduledFuture<?> alarm = WATCHDOG.schedule(() -> {
            expired.set(true);
            testThread.interrupt();
        }, limit.toNanos(), TimeUnit.NANOSECONDS);
        Throwable failure = null;
        try {
            body.run();
        } catch (Throwable t) {
            failure = t;
        } finally {
            alarm.cancel(false);
            // The alarm can race with completion: only a fired alarm counts, and it clears its own interrupt.
            if (expired.get()) {
                Thread.interrupted();
            }
        }
        if (expired.get()) {
            TimeoutException timeout = new TimeoutException("test timed out after " + limit.toMillis() + " ms (declared "
                    + declared.toMillis() + " ms x " + TestTimeouts.scale() + " from " + TestTimeouts.PROPERTY + ")");
            if (failure != null) {
                timeout.addSuppressed(failure);
            }
            throw timeout;
        }
        if (failure != null) {
            throw failure;
        }
    }
}
