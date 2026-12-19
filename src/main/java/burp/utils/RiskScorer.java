package burp.utils;

import burp.models.Endpoint;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class RiskScorer {

    private static final List<String> HIGH_RISK_KEYWORDS =
        List.of("admin", "config", "secret", "backup", "debug", "internal",
                "manage", "console", "dashboard", "actuator");

    private static final List<String> MEDIUM_RISK_KEYWORDS =
        List.of("api", "graphql", "upload", "export", "import", "token",
                "auth", "login", "password", "user", "account");

    /**
     * Words that start or end with a keyword but name something else. Keyword matching is by
     * word prefix or suffix ("phpmyadmin", "adminer", "oauth", "authenticate", "userinfo"),
     * and these are the false friends seen on real sites.
     */
    private static final Set<String> FALSE_FRIENDS = Set.of(
        "managed", "management", "manages", "author", "authors", "authored",
        "important", "importance", "secretary", "secretariat",
        "debugowanie", "configurator");

    private static final List<String> LOW_RISK_EXTENSIONS =
        List.of(".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif",
                ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".map",
                ".mp3", ".wav", ".ogg", ".m4a", ".aac", ".flac", ".opus",
                ".mp4", ".webm", ".mov", ".avi", ".mkv", ".m4v");

    public int score(Endpoint endpoint) {
        String path = endpoint.path.toLowerCase(Locale.ROOT).split("[?#]", 2)[0];
        int score = 10;

        for (String ext : LOW_RISK_EXTENSIONS) {
            if (path.endsWith(ext)) return 5;
        }

        Set<String> words = words(endpoint.path);
        for (String kw : HIGH_RISK_KEYWORDS) {
            if (hasKeyword(words, kw)) score += 50;
        }
        for (String kw : MEDIUM_RISK_KEYWORDS) {
            if (hasKeyword(words, kw)) score += 15;
        }

        switch (endpoint.method.toUpperCase(Locale.ROOT)) {
            case "DELETE": score += 25; break;
            case "PUT":    score += 20; break;
            case "PATCH":  score += 15; break;
            case "POST":   score += 10; break;
        }

        return Math.min(score, 100);
    }

    private static boolean hasKeyword(Set<String> words, String kw) {
        for (String w : words) {
            if ((w.startsWith(kw) || w.endsWith(kw)) && !FALSE_FRIENDS.contains(w)) return true;
        }
        return false;
    }

    /**
     * Words of the path: segments split on '_', '-', '.' and camelCase. Matching the start or
     * end of a word instead of any substring keeps "a05-security-misconfiguration" from
     * counting as "config", while "/v1/reset-admin-user-password" still counts as admin,
     * user and password.
     */
    static Set<String> words(String path) {
        Set<String> out = new HashSet<>();
        String p = path.split("[?#]", 2)[0];
        for (String segment : p.split("/")) {
            if (segment.isEmpty()) continue;
            String spaced = segment.replaceAll("([a-z0-9])([A-Z])", "$1 $2");
            for (String w : spaced.split("[^A-Za-z0-9]+")) {
                if (!w.isEmpty()) out.add(w.toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }
}
