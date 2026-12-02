package com.securityexpert.nexus.ui2.testsupport;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * Drop-in for {@code @Timeout} whose duration is multiplied by {@link TestTimeouts#scale()} ({@code ui2.test.timeScale}).
 * Same semantics as {@code @Timeout}'s same-thread mode: the test method runs on its own thread and is interrupted when
 * the (scaled) bound passes; the failure is a {@link java.util.concurrent.TimeoutException}. On a method or a class.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
@ExtendWith(ScaledTimeoutExtension.class)
public @interface ScaledTimeout {
    long value();

    TimeUnit unit() default TimeUnit.SECONDS;
}
