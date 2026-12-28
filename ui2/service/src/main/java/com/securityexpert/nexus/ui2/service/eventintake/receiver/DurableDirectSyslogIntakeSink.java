package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import java.util.Objects;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.ChangeRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.EventRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.Stored;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.SessionFields;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Checkpoint;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;

/**
 * The durable {@link IntakeSink}: every event the receiver accepts is stored once in {@code policy_change_event}
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2, controls 6 and 7), and a successful policy
 * install moves the debounce scope of its enrolled source ({@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} Q6).
 * Both happen in one store transaction, so the evidence survives a restart and "recorded once" holds across days.
 *
 * <p>The kill switch is read from {@code event_trigger_settings} through the same {@link EventTriggerKillSwitch} evaluation the
 * status view and the submission checkpoints use: a switch that is OFF, missing or unreadable records the event as
 * {@code NOT_TRIGGERED_KILL_SWITCH} and never marks a scope dirty. Nothing here submits a job, starts a collection or touches
 * a device.</p>
 *
 * <p>A publish is an event row of class {@code POLICY_PUBLISHED} that joins its session; a change frame is stored with its
 * session only ({@code PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md}). Neither ever touches a scope, whatever the
 * switches say.</p>
 *
 * <p>A store failure is thrown as it came: the receiver counts it as {@code RECORD_FAILED} and logs the exception class only.
 * The sink itself never logs and never holds an address, a label or a line.</p>
 */
public final class DurableDirectSyslogIntakeSink implements IntakeSink {

    private static final KillSwitchState CLOSED = new KillSwitchState(false, false, false);

    private final EventIntakeEventStore store;
    private final Supplier<SettingsSnapshot> killSwitchSettings;

    public DurableDirectSyslogIntakeSink(EventIntakeEventStore store, Supplier<SettingsSnapshot> killSwitchSettings) {
        this.store = Objects.requireNonNull(store, "store");
        this.killSwitchSettings = Objects.requireNonNull(killSwitchSettings, "killSwitchSettings");
    }

    @Override
    public RecordResult record(DirectSyslogIntakeRecord intakeRecord) {
        Objects.requireNonNull(intakeRecord, "intakeRecord");
        SessionFields session = intakeRecord.session();
        if (intakeRecord.eventClass() == EventClass.POLICY_CHANGE) {
            Stored change = store.recordChange(new ChangeRecord(
                    intakeRecord.sourceId(),
                    session.sessionUid(),
                    session.objectUid(),
                    session.operation().name(),
                    session.objectType().name(),
                    intakeRecord.eventTime(),
                    intakeRecord.dedupeKey(),
                    intakeRecord.receivedAt()));
            return change.duplicate() ? RecordResult.DUPLICATE : RecordResult.RECORDED;
        }
        KillSwitchState killSwitch = killSwitchFor(intakeRecord);
        Stored stored = store.record(new EventRecord(
                intakeRecord.sourceId(),
                intakeRecord.vendor().name(),
                intakeRecord.eventClass().name(),
                intakeRecord.eventOutcome().name(),
                intakeRecord.dedupeKey(),
                intakeRecord.receivedAt(),
                session == null ? null : session.sessionUid()), killSwitch);
        return stored.duplicate() ? RecordResult.DUPLICATE : RecordResult.RECORDED;
    }

    /**
     * Open only when the global, the vendor and the source switch are all explicitly ON; anything else is closed. A source
     * whose vendor has no trigger ({@link SourceVendor#mayMoveTriggerScope}) is always closed: its event is recorded only.
     */
    private KillSwitchState killSwitchFor(DirectSyslogIntakeRecord intakeRecord) {
        if (!intakeRecord.vendor().mayMoveTriggerScope()) {
            return CLOSED;
        }
        EventTriggerKillSwitch.Decision decision = EventTriggerKillSwitch.evaluate(
                killSwitchSettings, Checkpoint.NEW_SUBMISSION, intakeRecord.vendor().name(), intakeRecord.sourceId());
        return decision.isPermitted() ? KillSwitchState.ALL_OPEN : CLOSED;
    }
}
