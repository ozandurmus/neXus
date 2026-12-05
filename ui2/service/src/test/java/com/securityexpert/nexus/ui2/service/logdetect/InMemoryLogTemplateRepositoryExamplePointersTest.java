package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateExamplePointer;

/**
 * The in-memory double of {@code templateExamplePointers}: the same fixture and the same expected values, literally, as
 * {@code LogTemplateExamplePointersRepositoryTest} on PostgreSQL, so the SQL and the double cannot drift apart.
 */
class InMemoryLogTemplateRepositoryExamplePointersTest {
    private static final String SRC = "cp_messages";
    private static final String V = "cat-1";
    private static final String T1 = "t" + "1".repeat(31);
    private static final String T2 = "t" + "2".repeat(31);
    private static final LocalDate D10 = LocalDate.of(2026, 11, 10);
    private static final LocalDate D11 = LocalDate.of(2026, 11, 11);
    private static final LocalDate D12 = LocalDate.of(2026, 11, 12);
    private static final LocalDate D13 = LocalDate.of(2026, 11, 13);

    private final InMemoryLogTemplateRepository repo = new InMemoryLogTemplateRepository(new InMemoryLogDetectionRepository());

    private void count(String template, String device, LocalDate day, int hour, List<Pointer> pointers) {
        repo.counts.add(new CountRow("cnt-" + template + device + day + hour, "chunk-" + device + "-" + day, V, device, SRC, template, false,
                day.atTime(hour, 0), 0.3, null, 2, day.atTime(hour, 5), day.atTime(hour, 10), pointers));
    }

    private static List<Pointer> p(String chunk, long offset) {
        return List.of(new Pointer(chunk, offset, 40), new Pointer(chunk, offset + 100, 41));
    }

    private static TemplateExamplePointer ex(String device, LocalDate day, String chunk, long offset) {
        return new TemplateExamplePointer(device, SRC, day, new Pointer(chunk, offset, 40));
    }

    private static List<String> devices(List<TemplateExamplePointer> rows) {
        return rows.stream().map(TemplateExamplePointer::deviceId).toList();
    }

    @Test
    void theNewestPointerPerDeviceInTheWindowCappedAndOrdered() {
        count(T1, "dev-1", D10, 3, p("old-1", 1));
        count(T1, "dev-1", D11, 3, p("new-1", 2));
        count(T1, "dev-2", D11, 5, p("two", 3));
        count(T1, "dev-6", D11, 5, p("six", 4));
        count(T1, "dev-3", D12, 6, p("three", 5));
        count(T1, "dev-4", D13, 2, p("late", 6));
        count(T1, "dev-5", D12, 7, List.of());
        count(T2, "dev-7", D12, 7, p("other-template", 7));

        assertEquals(List.of(ex("dev-3", D12, "three", 5), ex("dev-2", D11, "two", 3), ex("dev-6", D11, "six", 4),
                ex("dev-1", D11, "new-1", 2)), repo.templateExamplePointers(V, SRC, T1, D10, D13, 10));
        assertEquals(List.of("dev-3", "dev-2"), devices(repo.templateExamplePointers(V, SRC, T1, D10, D13, 2)));
        assertEquals(List.of("dev-2", "dev-6", "dev-1"), devices(repo.templateExamplePointers(V, SRC, T1, D10, D12, 10)));
        assertEquals(List.of("dev-3", "dev-2", "dev-6", "dev-1"), devices(repo.templateExamplePointers(V, SRC, T1, D11, D13, 10)));
        assertEquals(List.of("dev-4", "dev-3"), devices(repo.templateExamplePointers(V, SRC, T1, D12, D13.plusDays(1), 10)));
        assertEquals(List.of(), repo.templateExamplePointers(V, SRC, T1, D10, D13, 0));
        assertEquals(List.of(), repo.templateExamplePointers(V, "pan_system", T1, D10, D13, 10));
        assertEquals(List.of(), repo.templateExamplePointers("cat-2", SRC, T1, D10, D13, 10));
        assertEquals(List.of(ex("dev-7", D12, "other-template", 7)), repo.templateExamplePointers(V, SRC, T2, D10, D13, 10));
    }
}
