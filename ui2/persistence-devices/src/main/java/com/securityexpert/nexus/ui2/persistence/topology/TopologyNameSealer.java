package com.securityexpert.nexus.ui2.persistence.topology;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.Objects;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Turns a name or object id of a topology source into what may be stored: a keyed hash for joins and, where the contract names a
 * kind, a pseudonym label (contract section 6). The input is used exactly as given (identifiers are opaque: no trimming or case
 * folding) and is not kept. The same key and input always give the same output.
 */
public final class TopologyNameSealer {

    /** What the input names. {@code prefix} null: a join key only, no label. */
    public enum Namespace {
        TENANT("TEN"), VRF("VRF"), BRIDGE_DOMAIN("BD"), EPG("EPG"), EXTERNAL_EPG("EXT"), L3OUT("L3O"), CONTRACT("CTR"),
        GRAPH("SGR"), REDIRECT_POLICY("PBR"), VIRTUAL_SERVER("VS"), SERVICE_GROUP("POOL"), SERVICE("POOL"),
        REAL_SERVER(null), SUBJECT(null), FILTER(null), GRAPH_NODE(null), DEVICE_SELECTION(null), LOGICAL_DEVICE(null),
        CONTRACT_NAME(null), GRAPH_NAME(null), NODE_NAME(null), APPLICATION_PROFILE(null),
        VLAN(null), TRAFFIC_GROUP(null), SNAT_POOL(null), SNAT_TRANSLATION(null);

        private final String prefix;

        Namespace(String prefix) {
            this.prefix = prefix;
        }
    }

    /** A join key. Never returned to a view. */
    public record Key(String hex) {
        public Key {
            if (hex == null || !hex.matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("a topology key is a keyed hash, not a name");
            }
        }
    }

    /** {@code label} is null for a namespace without a pseudonym kind. */
    public record Sealed(Key key, String label) {
    }

    private final SecretKeySpec secret;

    public TopologyNameSealer(byte[] secretKey) {
        if (secretKey == null || secretKey.length < 16) {
            throw new IllegalArgumentException("the pseudonym key must be at least 16 bytes");
        }
        this.secret = new SecretKeySpec(secretKey.clone(), "HmacSHA256");
    }

    public Sealed seal(Namespace namespace, String identity) {
        Objects.requireNonNull(namespace, "namespace");
        if (identity == null || identity.isEmpty()) {
            throw new IllegalArgumentException("nothing to seal");
        }
        Key key = new Key(hmac("topology-key:" + namespace + ":" + identity));
        String label = namespace.prefix == null ? null
                : namespace.prefix + "-" + hmac("topology-label:" + namespace + ":" + identity).substring(0, 12);
        return new Sealed(key, label);
    }

    private String hmac(String input) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(secret);
            return HexFormat.of().formatHex(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is unavailable", e);
        }
    }
}
