package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.InMemoryTopologyRepository;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.MapMiddleSource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

/** The Network map is prepared once per stored snapshot, off the storing thread, and a failure stops nothing. */
class TopologyMapPreparationTest {

    private final TopologyService topology = new TopologyService(mock(DeviceRepository.class),
            mock(DeviceInventoryRepository.class), new InMemoryTopologyRepository(), Clock.systemUTC());
    private final MapMiddleSource middle = mock(MapMiddleSource.class);
    private final PrivacyMaskingResponseBodyAdvice masking = mock(PrivacyMaskingResponseBodyAdvice.class);
    private final List<Runnable> queued = new ArrayList<>();

    private void wire() {
        when(middle.middle(any(), eq(true))).thenReturn(Optional.empty());
        new TopologyMapPreparation(topology, middle, masking, queued::add);
    }

    @Test
    void aStoredSnapshotIsPreparedOnceAndOnlyOnTheExecutor() {
        wire();

        topology.rebuild("synthetic-actor");
        topology.rebuild("synthetic-actor"); // stored before the first preparation ran: it joins that one

        verifyNoInteractions(middle, masking);
        assertEquals(1, queued.size());
        queued.remove(0).run();
        verify(middle, times(1)).middle(topology.current().orElseThrow(), true);
        verify(masking, times(1)).prepare(any());
        assertTrue(queued.isEmpty());
    }

    @Test
    void aFailureIsContainedAndTheNextSnapshotIsPreparedAgain() {
        wire();
        doThrow(new IllegalStateException("synthetic")).when(masking).prepare(any());

        topology.rebuild("synthetic-actor");
        assertDoesNotThrow(() -> queued.remove(0).run());
        topology.rebuild("synthetic-actor");

        assertEquals(1, queued.size());
    }

    @Test
    void aListenerThatCannotStartDoesNotFailTheRebuild() {
        topology.attachSnapshotListener(stored -> {
            throw new IllegalStateException("synthetic");
        });

        assertDoesNotThrow(() -> topology.rebuild("synthetic-actor"));
        assertTrue(topology.current().isPresent());
    }
}
