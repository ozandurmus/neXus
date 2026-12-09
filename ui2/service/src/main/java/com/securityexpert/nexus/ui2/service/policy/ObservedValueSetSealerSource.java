package com.securityexpert.nexus.ui2.service.policy;

import java.nio.file.Path;
import java.util.Optional;

import org.springframework.stereotype.Component;

import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;
import com.securityexpert.nexus.ui2.platform.SecretFile;

/**
 * Where the ledger gets its observed-value-set sealer (amendment D15): the artefact cipher built from the key file the service
 * already mounts for reports and scripts ({@code UI2_ARTEFACT_STORE_KEY_FILE}; no new variable and no new secret). Without that
 * key (a local run, a pod with no store) there is no sealer: the ledger then stores no value set at all, never a plain one.
 *
 * <p>A key that cannot be read or decoded is the same answer as no key; the failure text is never logged (it could name a path
 * or echo key material). A found sealer is kept; a missing one is looked for again at the next call.
 */
@Component
public class ObservedValueSetSealerSource {
    private static final System.Logger LOG = System.getLogger(ObservedValueSetSealerSource.class.getName());
    private volatile ObservedValueSetSealer sealer;

    /** The production source: the sealer is built from the mounted key file on first use. */
    public ObservedValueSetSealerSource() {}

    private ObservedValueSetSealerSource(ObservedValueSetSealer fixed) { this.sealer = fixed; }

    /** A source that always answers {@code fixed}: for a test that holds its own cipher. */
    public static ObservedValueSetSealerSource fixed(ObservedValueSetSealer fixed) {
        return new ObservedValueSetSealerSource(java.util.Objects.requireNonNull(fixed, "fixed"));
    }

    public Optional<ObservedValueSetSealer> sealer() {
        ObservedValueSetSealer held = sealer;
        if (held != null) return Optional.of(held);
        String keyFile = OverwatchEnv.getOrDefault("UI2_ARTEFACT_STORE_KEY_FILE", "");
        if (keyFile.isBlank()) return Optional.empty();
        try {
            held = new ObservedValueSetSealer(ArtefactStoreCipher.fromBase64Key(SecretFile.readRequired(Path.of(keyFile), "artefact_store_key")));
            sealer = held;
            return Optional.of(held);
        } catch (RuntimeException unreadable) {
            LOG.log(System.Logger.Level.WARNING, "[ROU_LEDGER] the artefact key could not be used (" + unreadable.getClass().getSimpleName()
                + "); observed value sets are not stored");
            return Optional.empty();
        }
    }
}
