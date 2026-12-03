package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitchSummarizer.Summary;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class EventTriggerKillSwitchSummarizerTest {

    @Test
    void nullSnapshotIsFailClosedUnknownAndNotEnabled() {
        Summary summary = EventTriggerKillSwitchSummarizer.summarize(null);
        assertThat(summary.failClosedUnknown()).isTrue();
        assertThat(summary.globalEnabled()).isFalse();
        assertThat(summary.haltedVendors()).isEmpty();
        assertThat(summary.haltedSources()).isEmpty();
    }

    @Test
    void snapshotWithAnUnreadableMapIsFailClosedUnknown() {
        assertThat(EventTriggerKillSwitchSummarizer.summarize(new SettingsSnapshot(true, null, Map.of()))
                .failClosedUnknown()).isTrue();
        assertThat(EventTriggerKillSwitchSummarizer.summarize(new SettingsSnapshot(true, Map.of(), null))
                .failClosedUnknown()).isTrue();
        assertThat(EventTriggerKillSwitchSummarizer.summarize(new SettingsSnapshot(true, null, null))
                .globalEnabled()).isFalse();
    }

    @Test
    void readableSnapshotListsEverythingThatIsNotExplicitlyEnabled() {
        Map<String, Boolean> vendors = new LinkedHashMap<>();
        vendors.put("checkpoint", true);
        vendors.put("paloalto", false);
        vendors.put("fortinet", null);
        Map<String, Boolean> sources = new LinkedHashMap<>();
        sources.put("src-b", false);
        sources.put("src-a", false);
        sources.put("src-c", true);

        Summary summary = EventTriggerKillSwitchSummarizer.summarize(new SettingsSnapshot(true, vendors, sources));

        assertThat(summary.failClosedUnknown()).isFalse();
        assertThat(summary.globalEnabled()).isTrue();
        assertThat(summary.haltedVendors()).containsExactly("fortinet", "paloalto");
        assertThat(summary.haltedSources()).containsExactly("src-a", "src-b");
        assertThat(summary.haltedVendorsMore()).isZero();
        assertThat(summary.haltedSourcesMore()).isZero();
    }

    @Test
    void globalOffIsReportedAsGlobalOffNotUnknown() {
        Summary summary = EventTriggerKillSwitchSummarizer.summarize(new SettingsSnapshot(false, Map.of(), Map.of()));
        assertThat(summary.failClosedUnknown()).isFalse();
        assertThat(summary.globalEnabled()).isFalse();
    }

    @Test
    void haltedListsAreCappedAndTheRestIsACount() {
        Map<String, Boolean> sources = new HashMap<>();
        for (int i = 0; i < 27; i++) {
            sources.put(String.format("src-%02d", i), false);
        }
        Summary summary = EventTriggerKillSwitchSummarizer.summarize(new SettingsSnapshot(true, Map.of(), sources));
        assertThat(summary.haltedSources()).hasSize(EventTriggerKillSwitchSummarizer.MAX_LISTED);
        assertThat(summary.haltedSources().get(0)).isEqualTo("src-00");
        assertThat(summary.haltedSourcesMore()).isEqualTo(7);
    }

    @Test
    void sourceLabelFunctionIsAppliedToHaltedSources() {
        Summary summary = EventTriggerKillSwitchSummarizer.summarize(
                new SettingsSnapshot(true, Map.of(), Map.of("raw-id", false)), id -> "TOKEN-" + id.length());
        assertThat(summary.haltedSources()).containsExactly("TOKEN-6");
    }
}
