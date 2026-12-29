package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Seeded oracle for {@link HmacKeyProvider#readKeyFile}. The model is the documented contract only: the file is base64
 * text or raw bytes, at least 32 bytes; named but missing, unreadable or short is refused. Surrounding whitespace of
 * base64 text is not part of the text. Input classes the contract does not decide are checked for the universal
 * properties here and pinned one by one in the {@code OBSERVED_} tests, which record behaviour and approve nothing.
 *
 * <p>Changing which bytes an accepted file yields re-keys every pseudonym of an installation; a failing
 * {@code OBSERVED_} test is therefore a Product Owner question, not a pin to update.
 */
class HmacKeyFileOracleTest {

    private static final int MINIMUM = 32;
    private static final int ROUNDS = 60;

    @TempDir
    Path dir;

    private int files;

    private enum Form {
        // decided by the contract
        RAW, RAW_BOUNDARY, BASE64, BASE64_NEWLINE, BASE64_CRLF, BASE64_PADDED_WITH_BLANKS, EMPTY, BLANK, MISSING,
        // not decided: universal properties only
        BASE64_UNPADDED, BASE64_URL_SAFE, BASE64_SPLIT, HEX_32, HEX_64, PASSPHRASE, ALPHABET_BYTES, BASE64_BOM
    }

    private enum Refusal { SHORT_RAW, SHORT_BASE64, EMPTY, MISSING }

    /** {@code content == null} means no file; {@code expected == null} with {@code decided} means refused. */
    private record Case(Form form, byte[] content, byte[] material, boolean decided, byte[] expected, String marker) {
    }

    @ParameterizedTest
    @ValueSource(longs = {20261129L, 9341L})
    void seededKeyFilesAreReadStablyOrRefusedWithoutRevealingThem(long seed) throws Exception {
        Random random = new Random(seed);
        List<String> names = names(random);
        List<String> addresses = addresses(random);
        Map<Form, Integer> accepted = new EnumMap<>(Form.class);
        Map<Refusal, Integer> refusals = new EnumMap<>(Refusal.class);
        Set<String> shortMessages = new HashSet<>();
        Set<String> unreadableMessages = new HashSet<>();
        List<String> previousPseudonyms = null;
        byte[] previousKey = null;
        int acceptedCount = 0;
        int refusedCount = 0;
        int markedRefusals = 0;
        int comparedPairs = 0;
        int differingNames = 0;
        int comparedNames = 0;

        for (int round = 0; round < ROUNDS; round++) {
            for (Form form : Form.values()) {
                Case c = generate(form, random);
                String where = "seed " + seed + " round " + round + " form " + form;
                Path file = dir.resolve("key-" + files++);
                if (c.content() != null) {
                    Files.write(file, c.content());
                }
                long before = entries();

                byte[] key = null;
                IllegalStateException refusal = null;
                try {
                    key = HmacKeyProvider.readKeyFile(file);
                } catch (IllegalStateException e) {
                    refusal = e;
                }

                if (c.decided()) {
                    if (c.expected() == null) {
                        assertThat(refusal).as("must be refused: " + where).isNotNull();
                    } else {
                        assertThat(refusal).as("must be accepted: " + where).isNull();
                        assertThat(key).as("key bytes: " + where).isEqualTo(c.expected());
                    }
                }

                if (refusal != null) {
                    refusedCount++;
                    assertNothingRevealed(refusal, c, where);
                    assertThatThrownBy(() -> HmacKeyProvider.readKeyFile(file))
                            .as("refused again, never replaced: " + where).isInstanceOf(IllegalStateException.class)
                            .hasMessage(refusal.getMessage());
                    assertThat(entries()).as("nothing created: " + where).isEqualTo(before);
                    assertThat(Files.exists(file)).as("file presence unchanged: " + where).isEqualTo(c.content() != null);
                    if (c.content() != null) {
                        assertThat(Files.readAllBytes(file)).as("file unchanged: " + where).isEqualTo(c.content());
                        shortMessages.add(refusal.getMessage());
                    } else {
                        unreadableMessages.add(refusal.getMessage());
                    }
                    if (c.marker() != null && text(c.content()).contains(c.marker())) {
                        markedRefusals++;
                    }
                    if (c.decided()) {
                        refusals.merge(kind(form), 1, Integer::sum);
                    }
                    continue;
                }

                acceptedCount++;
                accepted.merge(form, 1, Integer::sum);
                assertThat(key.length).as("length: " + where).isGreaterThanOrEqualTo(MINIMUM);
                byte[] again = HmacKeyProvider.readKeyFile(file);
                assertThat(again).as("same bytes on every read: " + where).isEqualTo(key);
                assertThat(entries()).as("nothing created: " + where).isEqualTo(before);

                List<String> pseudonyms = pseudonyms(key, names);
                assertThat(pseudonyms(again, names)).as("stable names: " + where).isEqualTo(pseudonyms);
                assertThat(masked(again, addresses)).as("stable addresses: " + where).isEqualTo(masked(key, addresses));
                assertGetterCopies(key, where);

                if (previousKey != null && !Arrays.equals(previousKey, key)) {
                    comparedPairs++;
                    for (int i = 0; i < names.size(); i++) {
                        comparedNames++;
                        if (!pseudonyms.get(i).equals(previousPseudonyms.get(i))) {
                            differingNames++;
                        }
                    }
                }
                previousKey = key;
                previousPseudonyms = pseudonyms;
            }
        }

        assertThat(shortMessages).as("one refusal text whatever the content, seed " + seed).hasSize(1);
        assertThat(unreadableMessages).as("one refusal text for a missing file, seed " + seed).hasSize(1);
        assertThat(comparedPairs).as("seed " + seed).isGreaterThanOrEqualTo(60);
        assertThat(differingNames * 10).as("different keys, different pseudonyms, seed " + seed)
                .isGreaterThanOrEqualTo(comparedNames * 9);
        assertThat(files).as("seed " + seed).isGreaterThanOrEqualTo(300);
        assertThat(acceptedCount).as("seed " + seed).isGreaterThanOrEqualTo(60);
        assertThat(refusedCount).as("seed " + seed).isGreaterThanOrEqualTo(60);
        for (Form form : List.of(Form.RAW, Form.BASE64, Form.BASE64_NEWLINE)) {
            assertThat(accepted.getOrDefault(form, 0)).as("accepted " + form + ", seed " + seed).isGreaterThanOrEqualTo(20);
        }
        for (Refusal kind : Refusal.values()) {
            assertThat(refusals.getOrDefault(kind, 0)).as("refused " + kind + ", seed " + seed).isGreaterThanOrEqualTo(10);
        }
        assertThat(markedRefusals).as("seed " + seed).isGreaterThanOrEqualTo(5);
    }

    @Test
    void anUnreadableNamedPathIsRefused() throws Exception {
        Path directory = Files.createDirectory(dir.resolve("a-directory"));
        assertThatThrownBy(() -> HmacKeyProvider.readKeyFile(directory))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("unreadable");

        Path locked = dir.resolve("locked");
        Files.write(locked, bytes(new Random(20261129L), 48));
        if (!locked.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return;
        }
        Set<PosixFilePermission> original = Files.getPosixFilePermissions(locked);
        Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
        try {
            // A privileged test user reads any mode; the case then does not exist on this platform.
            if (!Files.isReadable(locked)) {
                assertThatThrownBy(() -> HmacKeyProvider.readKeyFile(locked))
                        .isInstanceOf(IllegalStateException.class).hasMessageContaining("unreadable");
            }
        } finally {
            Files.setPosixFilePermissions(locked, original);
        }
    }

    @Test
    void theProviderCopiesItsKeyOnTheWayInAndOut() {
        byte[] material = bytes(new Random(9341L), 48);
        byte[] original = material.clone();
        HmacKeyProvider provider = new HmacKeyProvider(material);
        material[0] ^= 1;
        assertThat(provider.getSecretKey()).isEqualTo(original);
    }

    // ---- readings the contract does not decide (PO questions) ----

    /** Hex of 32 characters is also base64 text: 24 bytes come out, so it is refused. */
    @Test
    void OBSERVED_hexOf32CharactersIsReadAsBase64AndRefused() throws Exception {
        String hex = HexFormat.of().formatHex(bytes(new Random(20261129L), 16));
        assertThat(hex).hasSize(32);
        assertRefused(ascii(hex));
    }

    /** Hex of 64 characters yields 48 base64-decoded bytes: neither the 32 bytes of the hex nor the 64 of the text. */
    @Test
    void OBSERVED_hexOf64CharactersIsReadAsBase64() throws Exception {
        String hex = HexFormat.of().formatHex(bytes(new Random(20261129L), 32));
        byte[] key = read(ascii(hex));
        assertThat(key).hasSize(48).isEqualTo(Base64.getDecoder().decode(hex));
        assertThat(pseudonyms(key, List.of("EXAMPLE-A", "EXAMPLE-B", "EXAMPLE-C")))
                .isNotEqualTo(pseudonyms(ascii(hex), List.of("EXAMPLE-A", "EXAMPLE-B", "EXAMPLE-C")));
    }

    /** A letters-and-digits passphrase is decoded, refused or taken as typed, depending only on its length. */
    @Test
    void OBSERVED_alphanumericPassphraseDependsOnItsLength() throws Exception {
        Random random = new Random(9341L);
        assertRefused(ascii(passphrase(random, 40)));
        String odd = passphrase(random, 41);
        assertThat(read(ascii(odd))).isEqualTo(ascii(odd));
        String longer = passphrase(random, 48);
        assertThat(read(ascii(longer))).hasSize(36).isEqualTo(Base64.getDecoder().decode(longer));
        String spaced = passphrase(random, 20) + " " + passphrase(random, 20);
        assertThat(read(ascii(spaced))).isEqualTo(ascii(spaced));
    }

    /** Bytes that are all base64 characters but were meant as raw bytes are decoded when the length allows it. */
    @Test
    void OBSERVED_rawBytesThatAreAllBase64CharactersAreDecoded() throws Exception {
        String chars = passphrase(new Random(20261129L), 62) + "+/";
        assertThat(read(ascii(chars))).hasSize(48);
    }

    @Test
    void OBSERVED_base64WithoutItsPaddingIsStillDecoded() throws Exception {
        byte[] material = bytes(new Random(20261129L), 32);
        String unpadded = Base64.getEncoder().withoutPadding().encodeToString(material);
        assertThat(unpadded).doesNotContain("=");
        assertThat(read(ascii(unpadded))).isEqualTo(material);
    }

    /** URL-safe text is not decoded: the characters themselves are the key, even when they encode under 32 bytes. */
    @Test
    void OBSERVED_urlSafeAlphabetIsTakenAsRawText() throws Exception {
        byte[] material = new byte[24];
        Arrays.fill(material, (byte) 0xfb);
        String urlSafe = Base64.getUrlEncoder().encodeToString(material);
        assertThat(urlSafe).hasSize(32).containsAnyOf("-", "_");
        assertThat(read(ascii(urlSafe))).isEqualTo(ascii(urlSafe));
    }

    @Test
    void OBSERVED_base64WithInternalLineBreaksOrBlanksIsTakenAsRawText() throws Exception {
        String text = Base64.getEncoder().encodeToString(bytes(new Random(20261129L), 48));
        for (String gap : List.of("\n", "\r\n", " ", "\t")) {
            byte[] content = ascii(text.substring(0, 32) + gap + text.substring(32) + "\n");
            assertThat(read(content)).isEqualTo(content);
        }
        // Text that encodes fewer than 32 bytes passes once a line break makes it raw.
        String shortText = Base64.getEncoder().encodeToString(bytes(new Random(9341L), 24));
        byte[] split = ascii(shortText.substring(0, 16) + "\n" + shortText.substring(16));
        assertThat(read(split)).isEqualTo(split);
    }

    @Test
    void OBSERVED_aByteOrderMarkMakesTheWholeFileTheKey() throws Exception {
        String text = Base64.getEncoder().encodeToString(bytes(new Random(20261129L), 32));
        byte[] content = withBom(ascii(text));
        assertThat(read(content)).isEqualTo(content);
        // The same mark lets base64 of a 24-byte key pass.
        byte[] shortContent = withBom(ascii(Base64.getEncoder().encodeToString(bytes(new Random(9341L), 24))));
        assertThat(read(shortContent)).isEqualTo(shortContent);
    }

    @Test
    void OBSERVED_base64OfUnder32BytesIsRefusedAlthoughTheTextIsLonger() throws Exception {
        for (int length : new int[] {24, 31}) {
            String text = Base64.getEncoder().encodeToString(bytes(new Random(length), length));
            assertThat(text.length()).isGreaterThanOrEqualTo(MINIMUM);
            assertRefused(ascii(text));
        }
    }

    /** Whitespace is stripped for the base64 test only; a binary key keeps it, and it counts towards the 32 bytes. */
    @Test
    void OBSERVED_trailingWhitespaceOfARawKeyIsPartOfTheKey() throws Exception {
        byte[] binary = new byte[31];
        Arrays.fill(binary, (byte) 0x90);
        byte[] withNewline = Arrays.copyOf(binary, 32);
        withNewline[31] = '\n';
        assertRefused(binary);
        assertThat(read(withNewline)).isEqualTo(withNewline);
    }

    /** A file of 32 or more blanks holds no secret and is accepted as a raw key. */
    @Test
    void OBSERVED_aBlankFileOf32BytesIsAcceptedAsAKey() throws Exception {
        for (String blank : List.of(" ", "\n", "\t")) {
            byte[] content = ascii(blank.repeat(32));
            assertThat(read(content)).isEqualTo(content);
        }
    }

    // ---- model and helpers ----

    private Case generate(Form form, Random random) {
        String marker = HexFormat.of().formatHex(bytes(random, 4));
        switch (form) {
            case RAW:
            case RAW_BOUNDARY: {
                int length = form == Form.RAW ? random.nextInt(81) : MINIMUM - 1 + random.nextInt(3);
                byte[] raw = bytes(random, length);
                if (length > 0) {
                    raw[0] |= (byte) 0x80; // not text: cannot be read as base64
                }
                if (length > marker.length()) {
                    System.arraycopy(ascii(marker), 0, raw, 1, marker.length());
                }
                return new Case(form, raw, raw, true, length >= MINIMUM ? raw : null, marker);
            }
            case EMPTY:
                return new Case(form, new byte[0], new byte[0], true, null, null);
            case BLANK: {
                StringBuilder blank = new StringBuilder();
                int length = 1 + random.nextInt(MINIMUM - 1);
                for (int i = 0; i < length; i++) {
                    blank.append(" \t\r\n".charAt(random.nextInt(4)));
                }
                return new Case(form, ascii(blank.toString()), new byte[0], true, null, null);
            }
            case MISSING:
                return new Case(form, null, new byte[0], true, null, null);
            default:
                break;
        }
        byte[] material = bytes(random, 16 + random.nextInt(49));
        System.arraycopy(ascii(marker), 0, material, 0, marker.length());
        byte[] expected = material.length >= MINIMUM ? material : null;
        String text = Base64.getEncoder().encodeToString(material);
        switch (form) {
            case BASE64:
                return new Case(form, ascii(text), material, true, expected, marker);
            case BASE64_NEWLINE:
                return new Case(form, ascii(text + "\n"), material, true, expected, marker);
            case BASE64_CRLF:
                return new Case(form, ascii(text + "\r\n"), material, true, expected, marker);
            case BASE64_PADDED_WITH_BLANKS: {
                String blanks = random.nextBoolean() ? " " : "\t ";
                return new Case(form, ascii(blanks + text + blanks), material, true, expected, marker);
            }
            case BASE64_UNPADDED:
                return undecided(form, ascii(text.replace("=", "")), material, marker);
            case BASE64_URL_SAFE:
                return undecided(form, ascii(Base64.getUrlEncoder().encodeToString(material)), material, marker);
            case BASE64_SPLIT: {
                int at = 1 + random.nextInt(text.length() - 1);
                return undecided(form, ascii(text.substring(0, at) + "\n" + text.substring(at)), material, marker);
            }
            case HEX_32:
                return undecided(form, ascii(marker + HexFormat.of().formatHex(bytes(random, 12))), material, marker);
            case HEX_64:
                return undecided(form, ascii(marker + HexFormat.of().formatHex(bytes(random, 28))), material, marker);
            case PASSPHRASE:
                return undecided(form, ascii(marker + passphrase(random, 24 + random.nextInt(17))), material, marker);
            case ALPHABET_BYTES:
                return undecided(form, ascii(marker + passphrase(random, random.nextInt(73)) + "+/"), material, marker);
            case BASE64_BOM:
                return undecided(form, withBom(ascii(text)), material, marker);
            default:
                throw new AssertionError(form);
        }
    }

    private static Case undecided(Form form, byte[] content, byte[] material, String marker) {
        return new Case(form, content, material, false, null, marker);
    }

    private static Refusal kind(Form form) {
        return switch (form) {
            case RAW, RAW_BOUNDARY -> Refusal.SHORT_RAW;
            case EMPTY, BLANK -> Refusal.EMPTY;
            case MISSING -> Refusal.MISSING;
            default -> Refusal.SHORT_BASE64;
        };
    }

    private static void assertNothingRevealed(Throwable refusal, Case c, String where) {
        StringBuilder shown = new StringBuilder();
        for (Throwable t = refusal; t != null; t = t.getCause()) {
            shown.append(t).append('\n').append(t.getLocalizedMessage()).append('\n');
            for (Throwable suppressed : t.getSuppressed()) {
                shown.append(suppressed).append('\n');
            }
        }
        List<String> needles = new ArrayList<>();
        if (c.marker() != null) {
            needles.add(c.marker());
        }
        for (byte[] secret : new byte[][] {c.content(), c.material()}) {
            if (secret != null && secret.length >= 6) {
                needles.add(text(secret).strip());
                needles.add(new String(secret, StandardCharsets.UTF_8).strip());
                needles.add(Base64.getEncoder().encodeToString(secret));
                needles.add(HexFormat.of().formatHex(secret));
                needles.add(Arrays.toString(secret));
            }
        }
        // Booleans only: a failure message must not print the key material either.
        for (String needle : needles) {
            if (needle.length() >= 6) {
                assertThat(shown.indexOf(needle) >= 0).as("refusal reveals file content: " + where).isFalse();
            }
        }
    }

    private static void assertGetterCopies(byte[] key, String where) {
        HmacKeyProvider provider = new HmacKeyProvider(key);
        byte[] handedOut = provider.getSecretKey();
        handedOut[0] ^= 1;
        assertThat(provider.getSecretKey()).as("getter returns a copy: " + where).isEqualTo(key);
        TopologyNamePseudonymizer fromProvider = new TopologyNamePseudonymizer(provider);
        assertThat(fromProvider.maskClusterName("EXAMPLE-CLUSTER"))
                .as("provider behaviour unchanged: " + where)
                .isEqualTo(new TopologyNamePseudonymizer(key).maskClusterName("EXAMPLE-CLUSTER"));
    }

    private static List<String> pseudonyms(byte[] key, List<String> names) {
        TopologyNamePseudonymizer pseudonymizer = new TopologyNamePseudonymizer(key);
        return names.stream().map(pseudonymizer::maskClusterName).toList();
    }

    private static List<String> masked(byte[] key, List<String> addresses) {
        SubnetPreservingIpMasker masker = new SubnetPreservingIpMasker(key);
        return addresses.stream().map(masker::mask).toList();
    }

    private static List<String> names(Random random) {
        return Stream.generate(() -> "EXAMPLE-CLUSTER-" + HexFormat.of().formatHex(bytes(random, 4)))
                .distinct().limit(30).toList();
    }

    private static List<String> addresses(Random random) {
        String[] documentation = {"192.0.2.", "198.51.100.", "203.0.113."};
        return Stream.generate(() -> documentation[random.nextInt(3)] + (1 + random.nextInt(254)))
                .distinct().limit(30).toList();
    }

    private long entries() throws IOException {
        try (Stream<Path> listing = Files.list(dir)) {
            return listing.count();
        }
    }

    private byte[] read(byte[] content) throws IOException {
        Path file = dir.resolve("observed-" + files++);
        Files.write(file, content);
        return HmacKeyProvider.readKeyFile(file);
    }

    private void assertRefused(byte[] content) {
        assertThatThrownBy(() -> read(content))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("fewer than 32 bytes");
    }

    private static String passphrase(Random random, int length) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        StringBuilder out = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            out.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return out.toString();
    }

    private static byte[] withBom(byte[] content) {
        byte[] out = new byte[content.length + 3];
        out[0] = (byte) 0xef;
        out[1] = (byte) 0xbb;
        out[2] = (byte) 0xbf;
        System.arraycopy(content, 0, out, 3, content.length);
        return out;
    }

    private static byte[] bytes(Random random, int length) {
        byte[] out = new byte[length];
        random.nextBytes(out);
        return out;
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /** One byte, one char: finds an ASCII marker in binary content. */
    private static String text(byte[] content) {
        return new String(content, StandardCharsets.ISO_8859_1);
    }
}
