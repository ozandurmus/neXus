package com.securityexpert.nexus.ui2.persistence.ipam;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The bank's IPAM network list (V425, PO 2026-12-23): one row per network view and IPv4 block, the attributes the IPAM
 * reports, what a person assigned, and the mapping from attribute values to labels. A row is an operator classification,
 * never evidence and never an identity or authorization input. A block missing from a later import is marked, never deleted.
 * {@code toString} of the records prints no address, comment or attribute.
 */
public interface IpamNetworkRepository {

    String IMPORT_ACTION = "ipam_network_import";
    String ASSIGN_ACTION = "ipam_network_assign";
    String DERIVE_ACTION = "ipam_network_derive";
    String MAPPING_ACTION = "ipam_label_mapping_write";

    String SOURCE_CSV = "CSV";
    /** A later read through the IPAM API fills the same rows. */
    String SOURCE_API = "API";

    /** The filter token for "no value". */
    String EMPTY = "~empty";
    String ANY = "any";

    String ACTIVE = "ACTIVE";
    String DISABLED = "DISABLED";
    String MISSING = "MISSING";

    /** The three values a person may assign. */
    enum Field {
        ZONE("zone"), ROLE("role"), ENVIRONMENT("environment");

        private final String column;

        Field(String column) {
            this.column = column;
        }

        public String column() {
            return column;
        }
    }

    /** What the IPAM says beside the block; every value may be absent. */
    record Attributes(String zone, String role, String environment, String ipType, String lbRole, String company,
            String location, String node, String applicationOrigin, String dependencyStatus) {
        @Override
        public String toString() {
            return "Attributes[redacted]";
        }
    }

    /** One accepted row of an import. {@code block} is canonical CIDR ({@code 192.0.2.0/24}). */
    record ImportRow(String view, String block, boolean disabled, String vlan, String comment, Attributes attributes) {
        @Override
        public String toString() {
            return "ImportRow[redacted]";
        }
    }

    /** A block seen in the file (accepted or refused): it is not marked missing. */
    record BlockKey(String view, String block) {
        @Override
        public String toString() {
            return "BlockKey[redacted]";
        }
    }

    /** What a person assigned to one field; {@code value} null with a {@code by} means it was removed again. */
    record Assigned(String value, String by, Instant at) {
        public static final Assigned NONE = new Assigned(null, null, null);
    }

    record Network(String id, String source, ImportRow row, Assigned zone, Assigned role, Assigned environment,
            String effectiveZone, String effectiveRole, String effectiveEnvironment, String conflict, Instant importedAt,
            Instant missingSince) {
        public String state() {
            return missingSince != null ? MISSING : row.disabled() ? DISABLED : ACTIVE;
        }

        public String effective(Field field) {
            return switch (field) {
                case ZONE -> effectiveZone;
                case ROLE -> effectiveRole;
                case ENVIRONMENT -> effectiveEnvironment;
            };
        }

        @Override
        public String toString() {
            return "Network[" + id + "]";
        }
    }

    /**
     * A list filter; a null part does not filter. {@code block}, {@code vlan} and {@code description} match text inside
     * the value, the others match it exactly; {@link #EMPTY} matches no value. {@code suggestedLabel} is a label id or
     * {@link #ANY}: networks with an undecided suggestion. {@code ids} restricts to those rows.
     */
    record Filter(String block, String vlan, String description, String zone, String role, String environment, String state,
            boolean conflictOnly, String suggestedLabel, List<String> ids) {
        public static final Filter ALL = new Filter(null, null, null, null, null, null, null, false, null, null);

        public static Filter ofIds(List<String> ids) {
            return new Filter(null, null, null, null, null, null, null, false, null, List.copyOf(ids));
        }

        @Override
        public String toString() {
            return "Filter[redacted]";
        }
    }

    record Page(int total, List<Network> rows) {
    }

    /** How many networks carry each value; the key null is "no value". */
    record Facets(int total, Map<String, Integer> zones, Map<String, Integer> roles, Map<String, Integer> environments,
            Map<String, Integer> states, int conflicts, Instant lastImportAt) {
    }

    /** {@code labelId} null: the value suggests nothing. */
    record Mapping(Field attribute, String value, String labelId) {
    }

    /** Every row, for an import's comparison and for the derived values. */
    List<Network> all();

    Page page(Filter filter, int offset, int limit);

    Facets facets();

    /**
     * A short word that changes whenever an import or a person's assignment changes the list, so a reader that keeps a
     * derived view knows when to build it again. Null: this store cannot say, and the view is built on every read.
     */
    default String revision() {
        return null;
    }

    List<String> ids(Filter filter);

    /**
     * Adds and updates the rows of one import in one transaction and marks what the file no longer holds: a row of a view
     * in {@code rows} whose block is neither in {@code rows} nor in {@code alsoSeen}. A row that comes back is unmarked.
     * A person's assigned values are not touched.
     */
    void apply(String actor, String source, Instant at, List<ImportRow> rows, Set<BlockKey> alsoSeen);

    /**
     * Sets ({@code value} non-null) or removes a person's value on every row the filter matches, in one transaction, only
     * when the match still holds {@code expected} rows. Returns the number of rows matched; nothing is written when it
     * differs from {@code expected}.
     */
    int assign(String actor, Filter filter, Field field, String value, int expected, Instant at);

    /** Stores the comment conflicts; a null value clears one. */
    void storeConflicts(String actor, Map<String, String> conflictById);

    List<Mapping> mapping();

    /** Adds or changes mapping entries (matched by attribute and value, any case). */
    void saveMapping(String actor, List<Mapping> entries);
}
