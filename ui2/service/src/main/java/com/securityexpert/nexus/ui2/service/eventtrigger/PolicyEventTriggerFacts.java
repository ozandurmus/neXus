package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverService.StoredSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.Binding;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.DomainOption;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.ManagerOption;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.TriggerFacts;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.TriggeredRead;

/**
 * The policy side of the event-trigger status: which manager each source is bound to, why its last change started no read and
 * the newest read it did start. Read-only; an unreadable store throws, which the status service shows as not known.
 */
public final class PolicyEventTriggerFacts {

    private final PolicyEventTriggerRepository repository;
    private final Function<String, String> managerName;

    /** @param managerName the display name of a management server by its device id */
    public PolicyEventTriggerFacts(PolicyEventTriggerRepository repository, Function<String, String> managerName) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.managerName = Objects.requireNonNull(managerName, "managerName");
    }

    /** One entry per enrolled source. */
    public Map<String, TriggerFacts> facts(List<StoredSource> sources) {
        var views = repository.submitViews();
        List<ManagerOption> managers = managers();
        Map<String, TriggerFacts> out = new LinkedHashMap<>();
        for (StoredSource source : sources) {
            var view = views.get(source.sourceId());
            out.put(source.sourceId(), new TriggerFacts(binding(source, managers),
                    view == null ? null : view.reason(),
                    view == null || view.jobId() == null ? null
                            : new TriggeredRead(view.jobId(), view.jobState(), view.jobSubmittedAt())));
        }
        return out;
    }

    /** The managers a source may be bound to, with their stored domains. */
    public List<ManagerOption> managers() {
        return repository.managers().stream()
                .map(m -> new ManagerOption(m.deviceId(), managerName.apply(m.deviceId()),
                        m.domains().stream().map(d -> new DomainOption(d.domainRef(), d.name())).toList()))
                .toList();
    }

    /** A bound manager or domain that is no longer listed keeps its reference and has no name. */
    private static Binding binding(StoredSource source, List<ManagerOption> managers) {
        if (source.managerDeviceId() == null) return null;
        ManagerOption manager = managers.stream().filter(m -> m.managerDeviceId().equals(source.managerDeviceId()))
                .findFirst().orElse(null);
        String domainName = manager == null || source.managerDomainRef() == null ? null : manager.domains().stream()
                .filter(d -> d.domainRef().equals(source.managerDomainRef())).map(DomainOption::name).findFirst().orElse(null);
        return new Binding(source.managerDeviceId(), manager == null ? null : manager.name(), source.managerDomainRef(), domainName);
    }
}
