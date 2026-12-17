package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * PO decision 2026-12-17 ({@code docs/design/PO_DECISION_RECORD_2026_12_17_PSEUDONYM_CAPACITY.md}):
 * <ul>
 *   <li>B: a hostname inside free text never claims a registry name; it keeps the name of an entity the product holds,
 *       or gets a keyed {@code UNKNOWN-HOST-} token;</li>
 *   <li>A: after the 315 word names of a prefix, a keyed overflow name ({@code FW-} + 16 hex) so a new real entity never
 *       fails; names already handed out stay the same.</li>
 * </ul>
 * Every value here is synthetic.
 */
class PseudonymCapacityTest {

    private static final byte[] KEY = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
    private static final Pattern WORD_NAME = Pattern.compile("^(?:FW|CLS|DOM|MD)-[A-Z]+-0[1-9]$");
    private static final Pattern UNKNOWN_HOST = Pattern.compile("^UNKNOWN-HOST-[0-9a-f]{6}$");

    /** Counts every claim and remembers each candidate list; reads go to the same in-memory registry. */
    private static final class CountingRegistry implements PseudonymRegistry {
        private final PseudonymRegistry inner = PseudonymRegistry.inMemory();
        final List<List<String>> offered = new ArrayList<>();

        @Override
        public String claim(String kind, String rawKey, List<String> candidates) {
            offered.add(List.copyOf(candidates));
            return inner.claim(kind, rawKey, candidates);
        }

        @Override
        public Optional<String> peek(String kind, String rawKey) {
            return inner.peek(kind, rawKey);
        }
    }

    private CountingRegistry registry;
    private TopologyNamePseudonymizer names;

    @BeforeEach
    void setUp() {
        registry = new CountingRegistry();
        names = new TopologyNamePseudonymizer(KEY);
        names.setRegistry(registry);
    }

    private static Pattern overflow(String prefix) {
        return Pattern.compile("^" + prefix + "-[0-9a-f]{16}$");
    }

    private void assertCapacityBeyondWordNames(String prefix, Function<String, String> mask, String rawStem) {
        int total = TopologyNamePseudonymizer.WORD_NAME_CAPACITY + 3;
        List<String> masked = new ArrayList<>();
        for (int i = 0; i < total; i++) {
            masked.add(mask.apply(rawStem + i));
        }
        assertThat(new HashSet<>(masked)).hasSize(total);
        List<String> words = masked.subList(0, TopologyNamePseudonymizer.WORD_NAME_CAPACITY);
        assertThat(words).allMatch(n -> WORD_NAME.matcher(n).matches() && n.startsWith(prefix + "-"));
        assertThat(masked.subList(TopologyNamePseudonymizer.WORD_NAME_CAPACITY, total))
                .allMatch(n -> overflow(prefix).matcher(n).matches());
        // Stable: the same raw value gives the same name again, word or overflow.
        for (int i = 0; i < total; i++) {
            assertThat(mask.apply(rawStem + i)).isEqualTo(masked.get(i));
        }
        // No name carries any part of its raw value.
        assertThat(masked).noneMatch(n -> n.toLowerCase().contains(rawStem.toLowerCase()));
    }

    @Test
    void the316thDeviceGetsAKeyedOverflowNameInsteadOfFailing() {
        assertCapacityBeyondWordNames("FW", raw -> names.maskDeviceName(raw, null), "fw-synth-cap-");
    }

    @Test
    void clustersDomainsAndManagedDevicesHaveTheSameOverflow() {
        assertCapacityBeyondWordNames("CLS", names::maskClusterName, "cls-synth-cap-");
        assertCapacityBeyondWordNames("DOM", names::maskDomainName, "dom-synth-cap-");
        assertCapacityBeyondWordNames("MD", names::maskManagedDeviceName, "md-synth-cap-");
    }

    @Test
    void aClusterMemberOfAnOverflowClusterKeepsTheMemberShape() {
        for (int i = 0; i < TopologyNamePseudonymizer.WORD_NAME_CAPACITY; i++) {
            names.maskClusterName("cls-synth-fill-" + i);
        }
        String cluster = names.maskClusterName("cls-synth-late");
        assertThat(cluster).matches("^CLS-[0-9a-f]{16}$");
        assertThat(names.maskDeviceName("fw-synth-late-1", "cls-synth-late"))
                .isEqualTo("FW-" + cluster.substring(4) + "-M1");
    }

    @Test
    void wordNamesComeFirstSoNamesAlreadyHandedOutStayTheSame() {
        // Golden values for this synthetic key: the computed first word candidate, as before the overflow existed.
        assertThat(names.maskDeviceName("fw-synth-golden.example.test", null)).isEqualTo("FW-DARIUS-05");
        assertThat(names.maskClusterName("cls-synth-golden")).isEqualTo("CLS-KILO-09");
        assertThat(names.maskDomainName("dom-synth-golden")).isEqualTo("DOM-APOLLO-01");
        for (List<String> list : registry.offered) {
            assertThat(list).hasSize(TopologyNamePseudonymizer.WORD_NAME_CAPACITY + 1);
            assertThat(list.subList(0, TopologyNamePseudonymizer.WORD_NAME_CAPACITY))
                    .allMatch(n -> WORD_NAME.matcher(n).matches());
            assertThat(new HashSet<>(list)).hasSize(list.size());
        }
    }

    @Test
    void aRawKeyThatAlreadyHoldsAWordNameKeepsItWhenTheSpaceIsFull() {
        String early = names.maskDeviceName("fw-synth-early", null);
        for (int i = 0; i < TopologyNamePseudonymizer.WORD_NAME_CAPACITY + 2; i++) {
            names.maskDeviceName("fw-synth-fill-" + i, null);
        }
        TopologyNamePseudonymizer restarted = new TopologyNamePseudonymizer(KEY);
        restarted.setRegistry(registry);
        assertThat(restarted.maskDeviceName("fw-synth-early", null)).isEqualTo(early).matches(WORD_NAME);
    }

    @Test
    void anFqdnInFreeTextNeverClaimsARegistryName() {
        GenericBodyMasker masker = new GenericBodyMasker(names, new ObjectMapper());
        String text = "probe to edge-a.lab.example.test then core-7.dc.example.test";

        String masked = masker.maskHostnames(text);

        assertThat(registry.offered).isEmpty();
        assertThat(masked).doesNotContain("edge-a", "core-7", "example.test");
        String[] words = masked.split(" ");
        assertThat(words[2]).matches(UNKNOWN_HOST);
        assertThat(words[4]).matches(UNKNOWN_HOST);
        assertThat(words[2]).isNotEqualTo(words[4]);
        assertThat(masker.maskHostnames(text)).isEqualTo(masked);
        assertThat(masker.maskHostnames("probe to EDGE-A.LAB.EXAMPLE.TEST")).isEqualTo("probe to " + words[2]);
        assertThat(registry.offered).isEmpty();
    }

    @Test
    void aFullWordNameSpaceDoesNotStopFreeTextMasking() {
        for (int i = 0; i < TopologyNamePseudonymizer.WORD_NAME_CAPACITY; i++) {
            names.maskDeviceName("fw-synth-fill-" + i, null);
        }
        int claims = registry.offered.size();
        String masked = new GenericBodyMasker(names, new ObjectMapper()).maskHostnames("see late-9.example.test");
        assertThat(masked).matches("see UNKNOWN-HOST-[0-9a-f]{6}");
        assertThat(registry.offered).hasSize(claims);
    }

    @Test
    void aRegisteredDeviceInFreeTextKeepsItsDeviceName() {
        String device = names.maskDeviceName("fw-synth-known.example.test", null);
        int claims = registry.offered.size();
        GenericBodyMasker masker = new GenericBodyMasker(names, new ObjectMapper());

        assertThat(masker.maskHostnames("from fw-synth-known.example.test")).isEqualTo("from " + device);
        // Case-insensitive like the device name itself, through the registry read (no claim).
        assertThat(masker.maskHostnames("from FW-SYNTH-KNOWN.EXAMPLE.TEST")).isEqualTo("from " + device);
        assertThat(registry.offered).hasSize(claims);
    }

    @Test
    void aNameAlreadyHandedOutToAFreeTextTokenStaysTheSame() {
        // Before 2026-12-17 a free-text FQDN claimed an FW- name; that row stays, and the token keeps reading it.
        String earlier = names.maskDeviceName("legacy-host.lab.example.test", null);
        TopologyNamePseudonymizer restarted = new TopologyNamePseudonymizer(KEY);
        restarted.setRegistry(registry);
        int claims = registry.offered.size();

        String masked = new GenericBodyMasker(restarted, new ObjectMapper()).maskHostnames("via legacy-host.lab.example.test");

        assertThat(masked).isEqualTo("via " + earlier);
        assertThat(registry.offered).hasSize(claims);
    }

    @Test
    void registeredClustersAndDomainsInFreeTextKeepTheirNames() {
        String cluster = names.maskClusterName("cls-synth.example.test");
        String domain = names.maskDomainName("dom-synth.example.test");
        TopologyNamePseudonymizer restarted = new TopologyNamePseudonymizer(KEY);
        restarted.setRegistry(registry);
        GenericBodyMasker masker = new GenericBodyMasker(restarted, new ObjectMapper());
        assertThat(masker.maskHostnames("a cls-synth.example.test b dom-synth.example.test"))
                .isEqualTo("a " + cluster + " b " + domain);
    }

    @Test
    void aRegistryThatCannotBeReadStillMasksTheToken() {
        TopologyNamePseudonymizer isolated = new TopologyNamePseudonymizer(KEY);
        isolated.setRegistry(new PseudonymRegistry() {
            @Override
            public String claim(String kind, String rawKey, List<String> candidates) {
                throw new IllegalStateException("synthetic");
            }

            @Override
            public Optional<String> peek(String kind, String rawKey) {
                throw new IllegalStateException("synthetic");
            }
        });
        assertThat(isolated.maskFreeTextHost("edge-b.lab.example.test")).matches(UNKNOWN_HOST);
    }

    @Test
    void overflowNamesAreNotRewrittenInsideFreeText() {
        Set<String> overflowNames = new HashSet<>();
        for (int i = 0; i < TopologyNamePseudonymizer.WORD_NAME_CAPACITY + 1; i++) {
            String n = names.maskDeviceName("fw-synth-text-" + i, null);
            if (overflow("FW").matcher(n).matches()) {
                overflowNames.add(n);
            }
        }
        assertThat(overflowNames).hasSize(1);
        String name = overflowNames.iterator().next();
        assertThat(names.maskText("moved to " + name)).isEqualTo("moved to " + name);
    }
}
