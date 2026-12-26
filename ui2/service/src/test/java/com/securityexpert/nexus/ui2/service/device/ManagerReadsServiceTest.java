package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.mockito.Mockito.mock;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import jakarta.servlet.http.HttpServletRequest;

import org.jooq.DSLContext;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.ManagerReadPauseRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobCancellationRepository;

/** V458: pause, resume, the cancel choice and the reason rule; the database guard itself is an integration test. */
class ManagerReadsServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-26T02:00:00Z");

    private static final TransactionBoundary NO_DATABASE = new TransactionBoundary() {
        @Override
        public <T> T inTransaction(Function<DSLContext, T> work) {
            throw new AssertionError("not reached by this test");
        }
    };

    private static final class Pauses extends ManagerReadPauseRepository {
        private final Map<String, Manager> managers = new LinkedHashMap<>();

        Pauses() {
            super(NO_DATABASE);
            running("m1");
            running("m2");
        }

        private void running(String id) {
            managers.put(id, new Manager(id, "check_point", "FW-TANGO-04", null, null, null));
        }

        void pausedSince(String id, Instant at) {
            managers.put(id, new Manager(id, "check_point", "FW-TANGO-04", at, "actor", "maintenance"));
        }

        @Override
        public List<Manager> managers() {
            return List.copyOf(managers.values());
        }

        @Override
        public boolean pause(String deviceId, String reason, String actor) {
            if (managers.get(deviceId).paused()) return false;
            managers.put(deviceId, new Manager(deviceId, "check_point", "FW-TANGO-04", NOW, actor, reason));
            return true;
        }

        @Override
        public boolean resume(String deviceId, String actor) {
            if (!managers.get(deviceId).paused()) return false;
            running(deviceId);
            return true;
        }

        @Override
        public List<String> openJobIds(String deviceId) {
            return List.of(deviceId + "-job-1", deviceId + "-job-2");
        }
    }

    private static final class Cancellations extends JobCancellationRepository {
        private final List<String> requested = new ArrayList<>();

        Cancellations() {
            super(NO_DATABASE);
        }

        @Override
        public Optional<String> request(String jobId, String actor) {
            requested.add(jobId);
            return Optional.of("CANCELLED");
        }
    }

    private final Pauses pauses = new Pauses();
    private final Cancellations cancellations = new Cancellations();
    private final ManagerReadsService service = new ManagerReadsService(pauses, cancellations,
            Clock.fixed(NOW, ZoneOffset.UTC));

    private static ManagerReadsService.Change.Done done(ManagerReadsService.Change change) {
        return assertInstanceOf(ManagerReadsService.Change.Done.class, change);
    }

    @Test
    void pausingOneManagerCancelsOnlyItsOpenJobs() {
        var result = done(service.pause("m1", "policy clone", true, "actor"));

        assertEquals(new ManagerReadsService.Change.Done(1, 0, 2), result);
        assertEquals(List.of("m1-job-1", "m1-job-2"), cancellations.requested);
    }

    @Test
    void keepingRunningJobsCancelsNothing() {
        done(service.pause("m1", "policy clone", false, "actor"));

        assertEquals(List.of(), cancellations.requested);
    }

    @Test
    void pausingAllCountsTheOnesAlreadyPausedAndResumingAllStartsThemAgain() {
        pauses.pausedSince("m2", NOW.minusSeconds(60));

        assertEquals(new ManagerReadsService.Change.Done(1, 1, 0), done(service.pause(null, "stop everything", false, "actor")));
        assertEquals(new ManagerReadsService.Change.Done(2, 0, 0), done(service.resume(null, "actor")));
        assertEquals(List.of(), service.state().get("paused"));
    }

    @Test
    void aShortOrLongReasonAndAnUnknownDeviceChangeNothing() {
        assertInstanceOf(ManagerReadsService.Change.InvalidReason.class, service.pause("m1", " abc ", true, "actor"));
        assertInstanceOf(ManagerReadsService.Change.InvalidReason.class, service.pause("m1", "x".repeat(501), true, "actor"));
        assertInstanceOf(ManagerReadsService.Change.NotAManager.class, service.pause("gateway-1", "policy clone", true, "actor"));
        assertInstanceOf(ManagerReadsService.Change.NotAManager.class, service.resume("gateway-1", "actor"));
        assertEquals(List.of(), cancellations.requested);
        assertEquals(List.of(), service.state().get("paused"));
    }

    @Test
    void theReminderTurnsOnAfterTwentyFourHours() {
        pauses.pausedSince("m1", NOW.minusSeconds(86_400));
        pauses.pausedSince("m2", NOW.minusSeconds(86_399));

        List<?> paused = (List<?>) service.state().get("paused");

        assertEquals(true, ((Map<?, ?>) paused.get(0)).get("reminder"));
        assertEquals(false, ((Map<?, ?>) paused.get(1)).get("reminder"));
        assertEquals(2, service.state().get("managers_total"));
    }

    @Test
    void theControllerNeverReadsAnEmptyBodyAsEveryManagerAndCancelsByDefault() {
        ManagerReadsController controller = new ManagerReadsController(service);
        HttpServletRequest request = mock(HttpServletRequest.class);

        for (ManagerReadsController.Request ambiguous : List.of(
                new ManagerReadsController.Request(null, null, "policy clone", null),
                new ManagerReadsController.Request("m1", true, "policy clone", null))) {
            assertEquals(400, controller.pause(ambiguous, request).getStatusCode().value());
            assertEquals(400, controller.resume(ambiguous, request).getStatusCode().value());
        }
        assertEquals(404, controller.pause(new ManagerReadsController.Request("gateway-1", null, "policy clone", null),
                request).getStatusCode().value());
        assertEquals(400, controller.pause(new ManagerReadsController.Request("m1", null, "no", null), request)
                .getStatusCode().value());

        var paused = controller.pause(new ManagerReadsController.Request("m1", null, "policy clone", null), request);

        assertEquals(Map.of("paused", 1, "already_paused", 0, "cancelled_jobs", 2), paused.getBody());
    }
}
