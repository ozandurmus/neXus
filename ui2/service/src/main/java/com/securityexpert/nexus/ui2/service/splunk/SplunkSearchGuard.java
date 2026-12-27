package com.securityexpert.nexus.ui2.service.splunk;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads a search before it is sent and lets only commands of a closed list through, in the search and in every subsearch
 * (PO 2026-12-27: Splunk's REST interface runs commands that write, delete or send without asking). Whatever cannot be read
 * in exactly one way is refused. Comments are cut out, so what was read is what is sent.
 *
 * <p>The output of a subsearch outside {@code append}, {@code join} and {@code appendpipe} becomes text of the outer search.
 * Whether Splunk reads a pipe in that text as a command is not proven, so the ways a search can write raw text there are
 * refused. A field that is already named {@code search} or {@code query} in the data cannot be seen from here.</p>
 */
public final class SplunkSearchGuard {

    public static final int MAX_LENGTH = 20_000;

    static final Set<String> COMMANDS = Set.of("search", "where", "regex", "rex", "eval", "fields", "table", "rename",
            "stats", "eventstats", "streamstats", "timechart", "chart", "bin", "bucket", "dedup", "sort", "head", "tail",
            "reverse", "top", "rare", "fillnull", "filldown", "makemv", "mvexpand", "mvcombine", "spath", "convert", "tstats",
            "transaction", "iplocation", "untable", "xyseries", "transpose", "addtotals", "append", "appendpipe", "join",
            "format", "return", "metadata", "fieldsummary", "eventcount", "inputlookup", "lookup");

    /** Their subsearch is a search of its own: its rows are merged, its text is not written into the outer search. */
    private static final Set<String> OWN_PIPELINE = Set.of("append", "join", "appendpipe");

    /** Column names taken from values, so a column "search" could be made out of data. */
    private static final Set<String> NAMES_FROM_VALUES = Set.of("transpose", "xyseries", "untable");

    private static final Pattern SAVED_SEARCH = Pattern.compile("(?i)(?<![A-Za-z0-9_])saved(search|splunk)\\s*=");
    private static final Pattern RAW_GROUP = Pattern.compile("(?i)\\?P?<(search|query)>");
    private static final Pattern WORD_BREAK = Pattern.compile("[\\s=,()]+");

    /** A search this class has read and let through; {@code text} is what is sent. */
    public static final class Checked {
        private final String text;

        private Checked(String text) {
            this.text = text;
        }

        public String text() {
            return text;
        }

        @Override public String toString() {
            return "Checked[redacted]";
        }
    }

    /** Why the search is not sent, in words for the person who wrote it. */
    public static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;

        private Refused(String message) {
            super(message);
        }
    }

    /** One pipeline: the search itself, or the inside of one pair of brackets. */
    private static final class Pipeline {
        final boolean commandFirst;
        final boolean writesText;
        int segment;
        /** The segment's text outside double quotes; a quoted string stands there as {@code ""}. */
        final StringBuilder words = new StringBuilder();
        final List<String> quoted = new ArrayList<>();
        boolean subsearch;

        Pipeline(boolean commandFirst, boolean writesText) {
            this.commandFirst = commandFirst;
            this.writesText = writesText;
        }

        boolean commandPosition() {
            return segment > 0 || commandFirst;
        }

        String command() {
            return commandPosition() ? firstWord(words) : "search";
        }

        void next() {
            segment++;
            words.setLength(0);
            quoted.clear();
            subsearch = false;
        }
    }

    private SplunkSearchGuard() {
    }

    public static Checked check(String input) throws Refused {
        if (input == null || input.isBlank()) throw new Refused("Enter a search.");
        if (input.length() > MAX_LENGTH) throw new Refused("The search is longer than 20,000 characters.");
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t') {
                throw new Refused("The search holds a control character.");
            }
        }
        StringBuilder sent = new StringBuilder(input.length());
        Deque<Pipeline> open = new ArrayDeque<>();
        open.push(new Pipeline(false, false));
        int i = 0;
        while (i < input.length()) {
            char c = input.charAt(i);
            Pipeline now = open.peek();
            if (input.startsWith("```", i)) {
                int end = input.indexOf("```", i + 3);
                if (end < 0) throw new Refused("A comment (```) is not closed.");
                sent.append(' ');
                now.words.append(' ');
                i = end + 3;
                continue;
            }
            if (c == '`') throw macro(input, i);
            if (c == '"') {
                int end = closingQuote(input, i);
                sent.append(input, i, end + 1);
                now.words.append("\"\"");
                now.quoted.add(input.substring(i + 1, end));
                i = end + 1;
                continue;
            }
            if (c == '\'') {
                int end = input.indexOf('\'', i + 1);
                if (end >= 0) {
                    String inside = input.substring(i + 1, end);
                    if (inside.chars().anyMatch(x -> x == '|' || x == '[' || x == ']' || x == '"' || x == '`' || x == '\\')) {
                        throw new Refused("A pipe, bracket, quote, back quote or backslash between single quotes cannot be "
                                + "read safely. Put the value in double quotes.");
                    }
                    sent.append(input, i, end + 1);
                    now.words.append(input, i, end + 1);
                    i = end + 1;
                    continue;
                }
            }
            if (c == '\\' && i + 1 < input.length() && "\"'|[]`\\".indexOf(input.charAt(i + 1)) >= 0) {
                throw new Refused("A backslash before a quote, pipe, bracket or backslash outside double quotes cannot be "
                        + "read safely. Put the value in double quotes.");
            }
            sent.append(c);
            i++;
            if (c == '|') {
                boolean leading = now.segment == 0 && now.words.toString().isBlank() && !now.subsearch;
                if (!leading) finish(now);
                now.next();
            } else if (c == '[') {
                if (now.commandPosition() && now.words.toString().isBlank()) {
                    throw new Refused("A subsearch cannot stand where a command is expected.");
                }
                String parent = now.command();
                now.subsearch = true;
                open.push(new Pipeline(parent.equals("appendpipe"), now.writesText || !OWN_PIPELINE.contains(parent)));
            } else if (c == ']') {
                if (open.size() == 1) throw new Refused("A closing bracket has no opening bracket.");
                finish(now);
                open.pop();
                open.peek().words.append(' ');
            } else {
                now.words.append(c);
            }
        }
        if (open.size() > 1) throw new Refused("A bracket is not closed.");
        finish(open.peek());
        String text = sent.toString().trim();
        if (!text.startsWith("|") && !firstWord(text).equals("search")) text = "search " + text;
        return new Checked(text);
    }

    private static void finish(Pipeline pipeline) throws Refused {
        String words = pipeline.words.toString();
        if (words.isBlank() && !pipeline.subsearch) {
            throw new Refused("There is an empty command (a pipe or bracket with nothing to run).");
        }
        String command = pipeline.command();
        if (pipeline.commandPosition() && !COMMANDS.contains(command)) {
            throw new Refused("The command '" + shortened(rawFirstWord(words)) + "' is not allowed: only read commands run here.");
        }
        boolean saved = SAVED_SEARCH.matcher(words).find()
                || pipeline.quoted.stream().anyMatch(q -> q.equalsIgnoreCase("savedsearch") || q.equalsIgnoreCase("savedsplunk"));
        if (saved) throw new Refused("A saved search (savedsearch= or savedsplunk=) is not allowed.");
        if (pipeline.writesText) refuseRawText(pipeline, command, words);
    }

    /** In a subsearch whose output becomes text of the outer search. */
    private static void refuseRawText(Pipeline pipeline, String command, String words) throws Refused {
        String[] parts = WORD_BREAK.split(words.trim());
        boolean named = false;
        for (int i = 0; i < parts.length; i++) {
            // The word "search" that names the command itself is not a field.
            if (i == 0 && parts[i].equalsIgnoreCase("search")) continue;
            named |= rawName(parts[i].replace("'", ""));
        }
        named |= pipeline.quoted.stream().anyMatch(q -> rawName(q) || RAW_GROUP.matcher(q).find());
        boolean raw = words.indexOf('$') >= 0 || words.indexOf('{') >= 0
                || pipeline.quoted.stream().anyMatch(q -> command.equals("return") && q.indexOf('$') >= 0)
                || command.equals("format") && parts.length > 1
                || command.equals("rename") && (words.indexOf('*') >= 0
                        || pipeline.quoted.stream().anyMatch(q -> q.indexOf('*') >= 0))
                || NAMES_FROM_VALUES.contains(command);
        if (named || raw) {
            throw new Refused("This subsearch could write raw text into the search (return $field, format with arguments, a "
                    + "field named search or query, or a column named from values). That is not allowed.");
        }
    }

    private static boolean rawName(String word) {
        return word.equalsIgnoreCase("search") || word.equalsIgnoreCase("query");
    }

    /** The index of the quote that closes the one at {@code from}; a backslash takes the next character with it. */
    private static int closingQuote(String text, int from) throws Refused {
        for (int i = from + 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\') i++;
            else if (c == '"') return i;
        }
        throw new Refused("A double quote is not closed.");
    }

    private static Refused macro(String text, int from) {
        int end = text.indexOf('`', from + 1);
        String name = end < 0 ? "" : " '" + shortened(text.substring(from + 1, end).trim()) + "'";
        return new Refused("The macro" + name + " in back quotes is not allowed: what it runs cannot be read here.");
    }

    private static String rawFirstWord(CharSequence text) {
        String trimmed = text.toString().trim();
        int end = 0;
        while (end < trimmed.length() && " \t\r\n".indexOf(trimmed.charAt(end)) < 0) end++;
        return trimmed.substring(0, end);
    }

    /** Lower case; a word that is not plain ASCII letters stays as it is and matches no command. */
    private static String firstWord(CharSequence text) {
        String word = rawFirstWord(text);
        return word.matches("[A-Za-z]+") ? word.toLowerCase(Locale.ROOT) : word;
    }

    private static String shortened(String word) {
        return word.length() <= 40 ? word : word.substring(0, 40) + "...";
    }
}
