package burp.utils;

import java.util.regex.Pattern;

public class PatternMatcher {

    private static final Pattern UUID_RE =
        Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern HEX_HASH_RE =
        Pattern.compile("(?<![\\w-])[0-9a-f]{32,}(?=[.?#]|$)",
            Pattern.CASE_INSENSITIVE);

    /**
     * Whole numeric segment, optionally with file extensions ("/orders/42", "/orders/42.json",
     * "/files/2024.tar.gz"), followed by the end, '/', or a query, fragment or matrix part.
     * Not a number that starts a slug: "/5.23-information-security" stays as it is.
     */
    private static final Pattern NUMERIC_RE =
        Pattern.compile("(?<=/|^)\\d+(?=/|$|(?:\\.[A-Za-z][A-Za-z0-9]{0,7})+(?:[/?#;]|$))");

    public String normalize(String path) {
        if (path == null || path.isEmpty()) return "/";

        String[] parts = path.split("\\?", 2);
        String normalized = parts[0];

        normalized = UUID_RE.matcher(normalized).replaceAll("{uuid}");
        normalized = HEX_HASH_RE.matcher(normalized).replaceAll("{hash}");
        normalized = NUMERIC_RE.matcher(normalized).replaceAll("{id}");

        return normalized;
    }
}
