package com.securityexpert.nexus.ui2.service.policy;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.MapMiddleSource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyView;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

/**
 * Prepares the Network map when a topology snapshot is stored (the startup rebuild included), so that the first reader
 * after a restart does not pay for it: the middle devices (held by their source until the snapshot or the path records
 * change) and the pseudonyms of the masked map. It runs on its own thread, holds no copy of the graph or of the answer,
 * and reads stored data only. A failure is logged by class name and the next read builds as before.
 */
@Component
public final class TopologyMapPreparation {

    private static final System.Logger LOG = System.getLogger(TopologyMapPreparation.class.getName());

    private final TopologyService topology;
    private final MapMiddleSource middle;
    private final PrivacyMaskingResponseBodyAdvice masking;
    private final Executor executor;
    private final AtomicBoolean queued = new AtomicBoolean();

    @Autowired
    public TopologyMapPreparation(TopologyService topology, MapMiddleSource middle,
            PrivacyMaskingResponseBodyAdvice masking) {
        this(topology, middle, masking, Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "topology-map-preparation");
            thread.setDaemon(true);
            return thread;
        }));
    }

    TopologyMapPreparation(TopologyService topology, MapMiddleSource middle, PrivacyMaskingResponseBodyAdvice masking,
            Executor executor) {
        this.topology = Objects.requireNonNull(topology, "topology");
        this.middle = Objects.requireNonNull(middle, "middle");
        this.masking = Objects.requireNonNull(masking, "masking");
        this.executor = Objects.requireNonNull(executor, "executor");
        topology.attachSnapshotListener(stored -> schedule());
    }

    /** At most one preparation waits; it reads the graph held when it starts, so it is never for an older snapshot. */
    private void schedule() {
        if (queued.compareAndSet(false, true)) {
            executor.execute(this::prepare);
        }
    }

    private void prepare() {
        queued.set(false);
        try {
            var held = topology.current();
            if (held.isPresent()) {
                masking.prepare(TopologyView.map(Optional.of(held.get()), middle, true));
            }
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "[TOPOLOGY_MAP_PREPARATION] failed: {0}", e.getClass().getSimpleName());
        }
    }
}
