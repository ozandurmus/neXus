package com.securityexpert.nexus.ui2.persistence.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.*;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import org.jooq.*;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.*;
import org.junit.jupiter.api.Test;

/**
 * Seeded round-trip and corruption oracle for {@link PolicyChunkStore}: stored text is read back exactly or not at all.
 * The paging model below is written independently of the store (code points packed into pages of {@code PAGE} chars).
 * {@code OBSERVED_} tests pin behaviour the controlling text does not decide.
 */
class PolicyChunkStoreOracleTest {
    private static final long[] SEEDS = {20261129L, 6029L};
    private static final int PAGE = 131_072;
    private static final int MAX = PolicyChunkStore.MAX_BYTES;
    private static final String[] KEY = {"generation", "source_id", "domain_ref", "object_type", "kind"};
    private static final ObjectMapper JSON = new ObjectMapper();

    private static final class Row {
        String[] key; int ordinal; byte[] payload; int plainBytes;
        Row(String[] key, int ordinal, byte[] payload, int plainBytes) {
            this.key = key; this.ordinal = ordinal; this.payload = payload; this.plainBytes = plainBytes;
        }
    }

    private final List<Row> rows = new ArrayList<>();
    private int statements, inserts, failInsertAt = -1;
    private final TransactionBoundary tx = new TransactionBoundary() {
        @Override public <T> T inTransaction(java.util.function.Function<DSLContext, T> work) {
            return work.apply(DSL.using(new MockConnection(PolicyChunkStoreOracleTest.this::execute), SQLDialect.POSTGRES));
        }
    };
    private final PolicyChunkStore store = new PolicyChunkStore(tx);

    private MockResult[] execute(MockExecuteContext context) throws SQLException {
        String sql = context.sql();
        Object[] args = context.bindings();
        statements++;
        if (sql.startsWith("insert into cp_policy_json_chunk")) {
            if (inserts++ == failInsertAt) throw new SQLException("synthetic database failure");
            String[] key = new String[KEY.length];
            for (int i = 0; i < KEY.length; i++) key[i] = (String) args[i];
            rows.add(new Row(key, (Integer) args[5], (byte[]) args[6], (Integer) args[7]));
        } else if (sql.startsWith("select payload")) {
            // Filter by exactly the columns the statement names, so a dropped key column finds the wrong rows.
            var columns = Pattern.compile("(\\w+) = \\?").matcher(sql);
            List<Row> found = new ArrayList<>(rows);
            for (int i = 0; columns.find(); i++) {
                String column = columns.group(1);
                Object wanted = args[i];
                found.removeIf(row -> !(column.equals("ordinal") ? (Object) row.ordinal
                    : row.key[Arrays.asList(KEY).indexOf(column)]).equals(wanted));
            }
            var create = DSL.using(SQLDialect.POSTGRES);
            Field<?>[] fields = {DSL.field("payload", byte[].class), DSL.field("plain_bytes", Integer.class)};
            var result = create.newResult(fields);
            for (Row row : found) {
                var record = create.newRecord(fields);
                record.set(DSL.field("payload", byte[].class), row.payload);
                record.set(DSL.field("plain_bytes", Integer.class), row.plainBytes);
                result.add(record);
            }
            return new MockResult[]{new MockResult(result.size(), result)};
        }
        return new MockResult[]{new MockResult(1, null)};
    }

    private PolicyChunkStore.Manifest write(String value) {
        return store.write("source-1", "domain-1", "hosts", "INVENTORY", value, "synthetic-actor");
    }
    private String read(PolicyChunkStore.Manifest manifest) {
        return store.read("source-1", "domain-1", "hosts", "INVENTORY", manifest);
    }
    private Reader reader(PolicyChunkStore.Manifest manifest) {
        return store.reader("source-1", "domain-1", "hosts", "INVENTORY", manifest);
    }

    // ---- generators and independent model

    private static final String[] UNITS = {"a", "Z", "0", " ", "\n", "é", "ç", "€", "中", "😀", "𝔘", "{\"k\":\"}\"}", "[\\\"]"};

    /** {@code straddle}: a surrogate pair sits across every page boundary. */
    private static String text(Random random, int length, boolean straddle) {
        var out = new StringBuilder(length);
        int start = 0;
        while (out.length() < length) {
            int room = length - out.length();
            if (straddle && out.length() == start + PAGE - 1 && room >= 2) {
                start = out.length();
                out.append("😀");
                continue;
            }
            if (straddle && out.length() < start + PAGE - 1) room = Math.min(room, start + PAGE - 1 - out.length());
            String unit = UNITS[random.nextInt(random.nextInt(4) == 0 ? UNITS.length : 5)];
            out.append(unit.length() <= room ? unit : "x");
        }
        return out.toString();
    }

    private static List<String> model(String value) {
        var pages = new ArrayList<String>();
        var page = new StringBuilder();
        for (int i = 0; i < value.length();) {
            int point = value.codePointAt(i);
            if (page.length() + Character.charCount(point) > PAGE) { pages.add(page.toString()); page.setLength(0); }
            page.appendCodePoint(point);
            i += Character.charCount(point);
        }
        if (page.length() > 0) pages.add(page.toString());
        return pages;
    }

    private static byte[] gunzip(byte[] payload) {
        try (var in = new GZIPInputStream(new ByteArrayInputStream(payload))) { return in.readAllBytes(); }
        catch (IOException invalid) { throw new AssertionError(invalid); }
    }
    private static byte[] gzip(byte[] plain) {
        try {
            var bytes = new ByteArrayOutputStream();
            try (var out = new GZIPOutputStream(bytes)) { out.write(plain); }
            return bytes.toByteArray();
        } catch (IOException invalid) { throw new AssertionError(invalid); }
    }

    private void assertStoredAsModel(String value, PolicyChunkStore.Manifest manifest, String at) {
        var pages = model(value);
        assertEquals(pages.size(), manifest.count(), at + " count");
        assertEquals(pages.size(), rows.size(), at + " stored rows");
        for (int i = 0; i < rows.size(); i++) {
            Row row = rows.get(i);
            assertEquals(i, row.ordinal, at + " ordinal");
            assertTrue(row.payload.length <= MAX, at + " compressed bound");
            assertTrue(row.plainBytes <= MAX, at + " plain bound");
            byte[] plain = gunzip(row.payload);
            assertEquals(row.plainBytes, plain.length, at + " plain_bytes");
            assertTrue(Arrays.equals(pages.get(i).getBytes(StandardCharsets.UTF_8), plain), at + " page " + i);
        }
    }

    private static String drain(Reader reader, int size, StringBuilder out) throws IOException {
        char[] buffer = new char[size];
        for (int n; (n = reader.read(buffer, 0, size)) >= 0;) out.append(buffer, 0, n);
        return out.toString();
    }

    // ---- round trip

    @Test void roundTripReturnsTheIdenticalText() throws IOException {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            var lengths = new ArrayList<Integer>(List.of(0, 1, PAGE - 1, PAGE, PAGE + 1, 2 * PAGE, 2 * PAGE + 1));
            for (int i = 0; i < 4; i++) lengths.add(600_000 + random.nextInt(300_001));
            for (int i = 0; i < 70; i++) lengths.add(PAGE + 2 + random.nextInt(PAGE));
            while (lengths.size() < 220) lengths.add(random.nextInt(3000));
            int multiPage = 0, straddled = 0;
            for (int step = 0; step < lengths.size(); step++) {
                String at = "seed " + seed + " step " + step;
                String value = text(random, lengths.get(step), step < 11 ? step % 2 == 0 || step > 6 : random.nextBoolean());
                rows.clear();
                var manifest = write(value);
                assertStoredAsModel(value, manifest, at);
                assertTrue(value.equals(read(manifest)), at + " read differs");
                var pages = model(value);
                if (pages.size() >= 2) multiPage++;
                for (int i = 0; i + 1 < pages.size(); i++) if (pages.get(i).length() == PAGE - 1) { straddled++; break; }
                int[] sizes = {1, 7, 4096, PAGE, Math.max(1, value.length())};
                int size = sizes[step < sizes.length * 2 ? step % sizes.length : random.nextInt(sizes.length)];
                if (size < 4096 && value.length() > 3 * PAGE) size = 4096;
                try (var reader = reader(manifest)) {
                    assertEquals(0, reader.read(new char[1], 0, 0), at + " zero length");
                    assertTrue(value.equals(drain(reader, size, new StringBuilder())), at + " reader size " + size);
                }
            }
            assertTrue(multiPage >= 60, "seed " + seed + " multi-page " + multiPage);
            assertTrue(straddled >= 20, "seed " + seed + " straddled " + straddled);
        }
    }

    @Test void everyPageBoundaryStraddledByASurrogatePairSurvives() {
        for (long seed : SEEDS) {
            String value = text(new Random(seed), 6 * PAGE, true);
            rows.clear();
            var manifest = write(value);
            var pages = model(value);
            for (int i = 0; i + 1 < pages.size() - 1; i++) assertEquals(PAGE - 1, pages.get(i).length(), "seed " + seed);
            assertStoredAsModel(value, manifest, "seed " + seed);
            assertTrue(value.equals(read(manifest)), "seed " + seed + " straddle read differs");
        }
    }

    @Test void highEntropyTextStaysUnderTheChunkBound() {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            var value = new StringBuilder();
            for (int i = 0; i < 700_000; i++) value.append((char) (33 + random.nextInt(94)));
            rows.clear();
            var manifest = write(value.toString());
            assertStoredAsModel(value.toString(), manifest, "seed " + seed);
            assertTrue(value.toString().equals(read(manifest)), "seed " + seed);
        }
    }

    @Test void aClosedReaderRefusesToRead() throws IOException {
        var reader = reader(write("synthetic"));
        reader.close();
        var failure = assertThrows(IOException.class, () -> reader.read(new char[4], 0, 4));
        assertEquals("POLICY_CHUNK_READER_CLOSED", failure.getMessage());
    }

    @Test void unpairedSurrogatesAreRefusedBeforeAnyStatementRatherThanStoredAsQuestionMarks() {
        for (String value : new String[]{"a\ud800b", "a\udc00b", "ab\ud800", "\udc00\ud800", "x".repeat(PAGE - 1) + "\ud800y"}) {
            var failure = assertThrows(IllegalStateException.class, () -> write(value));
            assertEquals("POLICY_CHUNK_INVALID", failure.getMessage());
        }
        assertEquals(0, statements);
    }

    // ---- corruption

    /** A damaged generation: the read either rejects, or (inert damage) returns exactly the original. Never anything else. */
    private boolean rejected(PolicyChunkStore.Manifest manifest, String original, String at) {
        var delivered = new StringBuilder();
        RuntimeException failure = null;
        try (var reader = reader(manifest)) { drain(reader, 4096, delivered); }
        catch (IOException | IllegalStateException | PolicyDatabaseFailure invalid) {
            failure = invalid instanceof RuntimeException runtime ? runtime : new IllegalStateException(invalid);
        }
        if (failure == null) {
            assertTrue(original.equals(delivered.toString()), at + " returned altered or shorter text");
            assertEquals(original, read(manifest), at);
            return false;
        }
        assertTrue(original.startsWith(delivered.toString()) && delivered.length() < original.length(), at + " streamed text");
        assertThrows(RuntimeException.class, () -> read(manifest), at + " whole read");
        return true;
    }

    private List<Row> snapshot() {
        return rows.stream().map(r -> new Row(r.key, r.ordinal, r.payload.clone(), r.plainBytes)).toList();
    }

    @Test void aDeletedChunkIsMissingAndNeverAShorterText() throws IOException {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            String value = text(random, 4 * PAGE + 17, random.nextBoolean());
            rows.clear();
            var manifest = write(value);
            var intact = snapshot();
            for (int ordinal = 0; ordinal < manifest.count(); ordinal++) {
                String at = "seed " + seed + " delete ordinal " + ordinal;
                rows.clear(); rows.addAll(intact); rows.remove(ordinal);
                var failure = assertThrows(IllegalStateException.class, () -> read(manifest), at);
                assertEquals("POLICY_CHUNK_MISSING", failure.getMessage(), at);
                try (var reader = reader(manifest)) {
                    var delivered = new StringBuilder();
                    assertThrows(IllegalStateException.class, () -> drain(reader, 4096, delivered), at);
                    assertThrows(IOException.class, () -> reader.read(new char[8], 0, 8), at + " read after failure");
                }
            }
        }
    }

    @Test void aWrongPlainBytesValueFailsTheRead() {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            String value = text(random, 3 * PAGE + 5, random.nextBoolean());
            rows.clear();
            var manifest = write(value);
            for (Row row : rows) {
                int right = row.plainBytes;
                for (int wrong : new int[]{right - 1, right + 1, -1, Integer.MIN_VALUE, 0, MAX + 1, Integer.MAX_VALUE}) {
                    row.plainBytes = wrong;
                    String at = "seed " + seed + " ordinal " + row.ordinal + " plain_bytes " + wrong;
                    assertTrue(rejected(manifest, value, at), at + " was accepted");
                }
                row.plainBytes = right;
            }
        }
    }

    @Test void aDamagedPayloadNeverReturnsAlteredText() {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            int cases = 0;
            for (int generation = 0; generation < 6; generation++) {
                String value = text(random, 2 * PAGE + 1 + random.nextInt(2 * PAGE), random.nextBoolean());
                rows.clear();
                var manifest = write(value);
                for (int step = 0; step < 14; step++) {
                    Row row = rows.get(random.nextInt(rows.size()));
                    byte[] intact = row.payload;
                    Row other = rows.get((rows.indexOf(row) + 1) % rows.size());
                    boolean mustReject = true;
                    int kind = step % 7;
                    if (kind == 0) { // one byte; header bytes and unused deflate bits can be inert
                        row.payload = intact.clone(); row.payload[random.nextInt(intact.length)] ^= (byte) (1 + random.nextInt(255));
                        mustReject = false;
                    } else if (kind == 1) row.payload = Arrays.copyOf(intact, random.nextInt(intact.length));
                    else if (kind == 2) { // appended bytes
                        row.payload = Arrays.copyOf(intact, intact.length + 1 + random.nextInt(64));
                        for (int i = intact.length; i < row.payload.length; i++) row.payload[i] = (byte) random.nextInt(256);
                        mustReject = false;
                    } else if (kind == 3) { // a second gzip member
                        byte[] extra = gzip("tail".getBytes(StandardCharsets.UTF_8));
                        row.payload = Arrays.copyOf(intact, intact.length + extra.length);
                        System.arraycopy(extra, 0, row.payload, intact.length, extra.length);
                    } else if (kind == 4) {
                        row.payload = other.payload;
                        mustReject = other.plainBytes != row.plainBytes;
                    } else if (kind == 5) row.payload = gunzip(intact);
                    else { row.payload = new byte[random.nextInt(200)]; random.nextBytes(row.payload); }
                    String at = "seed " + seed + " generation " + generation + " step " + step + " kind " + kind;
                    if (kind == 4 && !mustReject) { row.payload = intact; continue; }
                    boolean refused = rejected(manifest, value, at);
                    if (mustReject) assertTrue(refused, at + " was accepted");
                    if (refused) cases++;
                    row.payload = intact;
                }
                assertTrue(value.equals(read(manifest)), "seed " + seed + " restored");
            }
            assertTrue(cases >= 40, "seed " + seed + " rejected cases " + cases);
        }
    }

    @Test void OBSERVED_bytesAfterTheGzipMemberAndIgnoredHeaderBytesReturnTheExactText() {
        String value = "synthetic";
        var manifest = write(value);
        byte[] intact = rows.get(0).payload;
        rows.get(0).payload = Arrays.copyOf(intact, intact.length + 3);
        assertEquals(value, read(manifest));
        rows.get(0).payload = intact.clone();
        rows.get(0).payload[4] ^= 1; // MTIME
        assertEquals(value, read(manifest));
    }

    @Test void OBSERVED_swappedPayloadsOfEqualPlainLengthAreNotDetected() {
        String value = "a".repeat(PAGE) + "b".repeat(PAGE);
        var manifest = write(value);
        byte[] first = rows.get(0).payload;
        rows.get(0).payload = rows.get(1).payload;
        rows.get(1).payload = first;
        assertEquals("b".repeat(PAGE) + "a".repeat(PAGE), read(manifest));
    }

    @Test void OBSERVED_theManifestIsTheAuthorityForTheNumberOfPages() {
        for (long seed : SEEDS) {
            String value = text(new Random(seed), 3 * PAGE + 9, false);
            rows.clear();
            var manifest = write(value);
            var pages = model(value);
            for (int count = 0; count < manifest.count(); count++)
                assertEquals(String.join("", pages.subList(0, count)),
                    read(new PolicyChunkStore.Manifest(manifest.generation(), count)), "seed " + seed + " count " + count);
            var failure = assertThrows(IllegalStateException.class,
                () -> read(new PolicyChunkStore.Manifest(manifest.generation(), manifest.count() + 1)));
            assertEquals("POLICY_CHUNK_MISSING", failure.getMessage());
        }
    }

    @Test void aChunkOfAnotherSourceDomainTypeOrKindIsNotRead() {
        var manifest = write("synthetic");
        String[][] others = {{"source-2", "domain-1", "hosts", "INVENTORY"}, {"source-1", "domain-2", "hosts", "INVENTORY"},
            {"source-1", "domain-1", "networks", "INVENTORY"}, {"source-1", "domain-1", "hosts", "DOMAIN"}};
        for (String[] key : others) {
            var failure = assertThrows(IllegalStateException.class, () -> store.read(key[0], key[1], key[2], key[3], manifest));
            assertEquals("POLICY_CHUNK_MISSING", failure.getMessage(), Arrays.toString(key));
        }
        var failure = assertThrows(IllegalStateException.class,
            () -> read(new PolicyChunkStore.Manifest(UUID.randomUUID().toString(), 1)));
        assertEquals("POLICY_CHUNK_MISSING", failure.getMessage());
    }

    // ---- bounds and failed writes

    @Test void everyStringParameterIsBoundedInUtf8BytesBeforeAnyStatement() {
        String[] over = {"a".repeat(MAX + 1), "é".repeat(MAX / 2 + 1), "中".repeat(MAX / 3 + 1)};
        String[] exact = {"a".repeat(MAX), "é".repeat(MAX / 2)};
        for (int position = 0; position < 5; position++) {
            for (String value : over) {
                String[] p = {"source-1", "domain-1", "hosts", "INVENTORY", "synthetic-actor"};
                p[position] = value;
                statements = 0;
                var failure = assertThrows(PolicyDatabaseFailure.class, () -> store.write(p[0], p[1], p[2], p[3], "{}", p[4]));
                assertEquals("POLICY_DB_STATEMENT_PARAMETER_TOO_LARGE", failure.getMessage(), "position " + position);
                assertEquals(0, statements, "position " + position);
            }
            for (String value : exact) {
                String[] p = {"source-1", "domain-1", "hosts", "INVENTORY", "synthetic-actor"};
                p[position] = value;
                rows.clear();
                assertEquals(1, store.write(p[0], p[1], p[2], p[3], "{}", p[4]).count(), "position " + position);
            }
        }
    }

    @Test void aFailedChunkInsertStopsTheWriteAndLeavesNoReadableGeneration() {
        String value = text(new Random(SEEDS[0]), 5 * PAGE, false);
        int pages = model(value).size();
        for (int failing = 0; failing < pages; failing++) {
            rows.clear(); inserts = 0; statements = 0; failInsertAt = failing;
            var failure = assertThrows(PolicyDatabaseFailure.class, () -> write(value), "page " + failing);
            assertEquals("POLICY_DB_WRITE_FAILED", failure.getMessage());
            assertEquals(failing + 1, inserts, "later pages attempted");
            assertEquals(3 * (failing + 1), statements, "two SET LOCAL and one insert per page");
            assertEquals(failing, rows.size());
            if (failing > 0) {
                String generation = rows.get(0).key[0];
                var missing = assertThrows(IllegalStateException.class,
                    () -> read(new PolicyChunkStore.Manifest(generation, pages)));
                assertEquals("POLICY_CHUNK_MISSING", missing.getMessage());
            }
        }
    }

    // ---- parsers

    private static JsonNode element(Random random, int depth) {
        String[] strings = {"a", "}{", "][", "\"", "\\", "😀é€", "\"objects\":[", ""};
        int kind = random.nextInt(depth > 2 ? 3 : 5);
        if (kind == 0) return JSON.getNodeFactory().textNode(strings[random.nextInt(strings.length)]);
        if (kind == 1) return JSON.getNodeFactory().numberNode(random.nextInt());
        if (kind == 2) return random.nextBoolean() ? JSON.getNodeFactory().booleanNode(true) : JSON.getNodeFactory().nullNode();
        if (kind == 3) {
            var array = JSON.createArrayNode();
            for (int i = random.nextInt(4); i > 0; i--) array.add(element(random, depth + 1));
            return array;
        }
        var object = JSON.createObjectNode();
        for (int i = random.nextInt(4); i > 0; i--) object.set(strings[random.nextInt(strings.length)], element(random, depth + 1));
        return object;
    }

    private static void assertInvalid(java.util.function.Consumer<String> parser, String code, String document, String at) {
        var failure = assertThrows(IllegalStateException.class, () -> parser.accept(document), at + " accepted");
        assertEquals(code, failure.getMessage(), at);
    }
    private static void inventoryInvalid(String document, String at) {
        assertInvalid(PolicyChunkStore::inventoryMetadata, "POLICY_INVENTORY_INVALID", document, at);
    }
    private static void snapshotsInvalid(String document, String at) {
        assertInvalid(PolicyChunkStore::validateSnapshots, "POLICY_DOMAIN_SNAPSHOTS_INVALID", document, at);
    }

    @Test void inventoryMetadataKeepsEveryOtherFieldAndEmptiesObjects() throws IOException {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            for (int step = 0; step < 40; step++) {
                var fields = new ArrayList<String>();
                for (int i = random.nextInt(5); i > 0; i--) fields.add("field" + i);
                fields.add("objects");
                Collections.shuffle(fields, random);
                var expected = JSON.createObjectNode();
                var parts = new ArrayList<String>();
                for (String field : fields) {
                    JsonNode value;
                    if (field.equals("objects")) {
                        var objects = JSON.createArrayNode();
                        for (int i = step % 10 == 0 ? 2000 : random.nextInt(30); i > 0; i--) objects.add(element(random, 0));
                        value = objects;
                        expected.putArray("objects");
                    } else {
                        value = element(random, 0);
                        expected.set(field, value);
                    }
                    parts.add("\"" + field + "\":" + JSON.writeValueAsString(value));
                }
                String result = PolicyChunkStore.inventoryMetadata("{" + String.join(",", parts) + "}");
                assertEquals(expected, JSON.readTree(result), "seed " + seed + " step " + step);
            }
        }
    }

    @Test void everyTruncationAndShapeErrorOfAnInventoryIsRefused() throws IOException {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            var objects = JSON.createArrayNode();
            for (int i = 0; i < 4; i++) objects.add(element(random, 0));
            String document = "{\"status\":\"RESOLVED\",\"note\":\"}]😀\",\"objects\":" + JSON.writeValueAsString(objects)
                + ",\"total\":" + objects.size() + "}";
            PolicyChunkStore.inventoryMetadata(document);
            int rejected = 0;
            for (int offset = 0; offset < document.length(); offset++, rejected++)
                inventoryInvalid(document.substring(0, offset), "seed " + seed + " offset " + offset);
            assertTrue(rejected >= 30, "seed " + seed);
            for (String tail : new String[]{"{}", " {}", " 1", " x", "]", "}", ",", "\"a\""})
                inventoryInvalid(document + tail, "seed " + seed + " tail " + tail);
        }
        for (String bad : new String[]{"[]", "1", "\"x\"", "null", "", "{\"objects\":{}}", "{\"objects\":1}",
            "{\"objects\":null}", "{\"objects\":\"[]\"}", "{\"objects\":[],\"objects\":[]}",
            "{\"objects\":[],\"a\":1,\"objects\":[{\"uid\":\"opaque-001\"}]}"})
            inventoryInvalid(bad, bad);
    }

    @Test void snapshotsMustBeExactlyOneArray() throws IOException {
        for (long seed : SEEDS) {
            var random = new Random(seed);
            for (int step = 0; step < 40; step++) {
                var array = JSON.createArrayNode();
                for (int i = random.nextInt(step % 10 == 0 ? 2000 : 20); i > 0; i--) array.add(element(random, 0));
                PolicyChunkStore.validateSnapshots(JSON.writeValueAsString(array));
            }
            var array = JSON.createArrayNode().add("}]😀");
            for (int i = 0; i < 6; i++) array.add(element(random, 0));
            String document = JSON.writeValueAsString(array);
            int rejected = 0;
            for (int offset = 0; offset < document.length(); offset++, rejected++)
                snapshotsInvalid(document.substring(0, offset), "seed " + seed + " offset " + offset);
            assertTrue(rejected >= 30, "seed " + seed + " offsets " + rejected);
            for (String tail : new String[]{"[]", " []", " 1", " x", "]", ",", "{}"})
                snapshotsInvalid(document + tail, "seed " + seed + " tail " + tail);
        }
        for (String bad : new String[]{"{}", "1", "\"x\"", "null", ""}) snapshotsInvalid(bad, bad);
    }

    @Test void OBSERVED_parserBehaviourTheTextDoesNotDecide() throws IOException {
        assertEquals(JSON.readTree("{\"a\":2,\"objects\":[]}"),
            JSON.readTree(PolicyChunkStore.inventoryMetadata("{\"a\":1,\"a\":2,\"objects\":[]}")), "duplicate key: last wins");
        assertEquals(JSON.readTree("{\"a\":1,\"objects\":[]}"),
            JSON.readTree(PolicyChunkStore.inventoryMetadata("{\"a\":1}")), "no objects key: an empty one is added");
        String deep = "[".repeat(900) + "]".repeat(900);
        PolicyChunkStore.validateSnapshots(deep);
        PolicyChunkStore.inventoryMetadata("{\"objects\":" + deep + "}");
        String tooDeep = "[".repeat(5000) + "]".repeat(5000);
        snapshotsInvalid(tooDeep, "nesting 5000");
        inventoryInvalid("{\"objects\":" + tooDeep + "}", "nesting 5000");
        for (String token : new String[]{"NaN", "Infinity", "-Infinity"}) {
            snapshotsInvalid("[" + token + "]", token);
            inventoryInvalid("{\"a\":" + token + ",\"objects\":[]}", token);
            inventoryInvalid("{\"objects\":[" + token + "]}", token);
        }
    }
}
