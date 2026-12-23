package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore;

/** A store for tests: keeps the rows in memory, records every audited call and can be made to fail. */
final class InMemoryEventIntakeReceiverStore implements EventIntakeReceiverStore {
    static final Instant AT = Instant.parse("2026-12-05T10:00:00Z");

    final List<SourceRow> sources = new ArrayList<>();
    final List<String> calls = new ArrayList<>();
    ListenerRow listener;
    RuntimeException readFailure;
    RuntimeException writeFailure;

    @Override
    public Optional<ListenerRow> readListener() {
        if (readFailure != null) throw readFailure;
        return Optional.ofNullable(listener);
    }

    @Override
    public ListenerRow writeListener(String actor, String transport, Integer port, String reason) {
        if (writeFailure != null) throw writeFailure;
        calls.add(String.join("|", LISTENER_SET_ACTION, actor, String.valueOf(transport), String.valueOf(port), reason));
        listener = new ListenerRow(transport, port, reason, actor, AT);
        return listener;
    }

    @Override
    public List<SourceRow> readSources() {
        if (readFailure != null) throw readFailure;
        return sources.stream().sorted(Comparator.comparing(SourceRow::sourceId)).toList();
    }

    @Override
    public SourceRow addSource(String actor, String sourceId, String vendor, String address, String domainLabel, String reason) {
        if (writeFailure != null) throw writeFailure;
        calls.add(String.join("|", SOURCE_ADD_ACTION, actor, sourceId, reason));
        for (SourceRow row : sources) {
            if (row.sourceId().equals(sourceId)) throw new DuplicateSourceException(DuplicateSourceException.Kind.SOURCE_ID);
            if (row.sourceAddress().equals(address)) throw new DuplicateSourceException(DuplicateSourceException.Kind.SOURCE_ADDRESS);
        }
        SourceRow row = new SourceRow(sourceId, vendor, address, domainLabel, actor, AT);
        sources.add(row);
        return row;
    }

    @Override
    public boolean removeSource(String actor, String sourceId, String reason) {
        if (writeFailure != null) throw writeFailure;
        calls.add(String.join("|", SOURCE_REMOVE_ACTION, actor, sourceId, reason));
        return sources.removeIf(row -> row.sourceId().equals(sourceId));
    }
}
