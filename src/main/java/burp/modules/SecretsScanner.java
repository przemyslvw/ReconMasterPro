package burp.modules;

import burp.models.Secret;
import burp.models.SecretPattern;
import burp.utils.EntropyCalculator;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SecretsScanner extends AbstractReconHandler {

    // ── Wzorce regex — kolejność: od najpoważniejszych ────────────────
    private static final List<SecretPattern> PATTERNS = List.of(

        // Klucze prywatne — CRITICAL
        new SecretPattern("RSA Private Key",
            "-----BEGIN RSA PRIVATE KEY-----",
            "CRITICAL", 0),
        new SecretPattern("EC Private Key",
            "-----BEGIN EC PRIVATE KEY-----",
            "CRITICAL", 0),
        new SecretPattern("Private Key (generic)",
            "-----BEGIN PRIVATE KEY-----",
            "CRITICAL", 0),
        new SecretPattern("OpenSSH Private Key",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "CRITICAL", 0),

        // AWS — CRITICAL
        new SecretPattern("AWS Access Key ID",
            "(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])",
            "CRITICAL", 1),
        new SecretPattern("AWS Secret Access Key",
            "(?i)aws[_\\-\\s.]*secret[_\\-\\s.]*(?:access[_\\-\\s.]*)?key[\"'\\s]*[=:][\"'\\s]*([a-zA-Z0-9+/]{40})",
            "CRITICAL", 1),

        // Stripe live — CRITICAL
        new SecretPattern("Stripe Live Key",
            "(sk_live_[a-zA-Z0-9]{24,})",
            "CRITICAL", 1),

        // GitHub — HIGH
        new SecretPattern("GitHub Personal Access Token",
            "(ghp_[a-zA-Z0-9]{36})",
            "HIGH", 1),
        new SecretPattern("GitHub OAuth Token",
            "(gho_[a-zA-Z0-9]{36})",
            "HIGH", 1),
        new SecretPattern("GitHub App Token",
            "(ghs_[a-zA-Z0-9]{36})",
            "HIGH", 1),
        new SecretPattern("GitHub Fine-grained Token",
            "(github_pat_[a-zA-Z0-9_]{82})",
            "HIGH", 1),

        // Google — HIGH
        new SecretPattern("Google API Key",
            "(AIza[0-9A-Za-z\\-_]{35})",
            "HIGH", 1),
        new SecretPattern("Google OAuth Client Secret",
            "(GOCSPX-[a-zA-Z0-9_\\-]{28})",
            "HIGH", 1),

        // Slack — HIGH
        new SecretPattern("Slack Token",
            "(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,})",
            "HIGH", 1),
        new SecretPattern("Slack Webhook",
            "(https://hooks\\.slack\\.com/services/T[a-zA-Z0-9]{8}/B[a-zA-Z0-9]{8,10}/[a-zA-Z0-9]{24})",
            "HIGH", 1),

        // Stripe test — MEDIUM (niżej niż live)
        new SecretPattern("Stripe Test Key",
            "(sk_test_[a-zA-Z0-9]{24,})",
            "MEDIUM", 1),
        new SecretPattern("Stripe Publishable Key",
            "(pk_live_[a-zA-Z0-9]{24,})",
            "MEDIUM", 1),

        // JWT — MEDIUM
        new SecretPattern("JWT",
            "(eyJ[a-zA-Z0-9+/=_\\-]{8,}\\.[a-zA-Z0-9+/=_\\-]{8,}\\.[a-zA-Z0-9+/=_\\-]{8,})",
            "MEDIUM", 1),

        // Credentiale w URL — MEDIUM
        new SecretPattern("Credentials in URL",
            "(https?://[^:@\\s]+:[^@\\s]{4,}@[^\\s\"'<>]+)",
            "MEDIUM", 1),

        // Connection strings — MEDIUM
        new SecretPattern("MongoDB Connection String",
            "(mongodb(?:\\+srv)?://[^:]+:[^@]{4,}@[^\\s\"'<>]+)",
            "MEDIUM", 1),
        new SecretPattern("PostgreSQL Connection String",
            "(postgres(?:ql)?://[^:]+:[^@]{4,}@[^\\s\"'<>]+)",
            "MEDIUM", 1),

        // Generic Bearer — LOW (wysokie FP, ostatni)
        new SecretPattern("Bearer Token",
            "(?i)Authorization:\\s*Bearer\\s+([a-zA-Z0-9+/=_\\-\\.]{30,})",
            "LOW", 1)
    );

    // Wzorzec entropijny: słowo kluczowe + wartość w cudzysłowie/po =/:
    private static final Pattern ENTROPY_CONTEXT_RE = Pattern.compile(
        "(?i)(?:api[_\\-]?key|secret[_\\-]?key|access[_\\-]?token|auth[_\\-]?token|" +
        "private[_\\-]?key|api[_\\-]?secret|client[_\\-]?secret|webhook[_\\-]?secret)" +
        "[\"'\\s]*[=:][\"'\\s]*([\"']?)([a-zA-Z0-9+/=_\\-\\.]{20,128})\\1"
    );

    private volatile double entropyThreshold = 4.0;
    private static final int CONTEXT_RADIUS = 60;

    public void setEntropyThreshold(double threshold) {
        this.entropyThreshold = threshold;
    }

    // deduplikacja: host|type|redacted_value
    private final Set<String> seen = ConcurrentHashMap.newKeySet();

    private final Consumer<Secret> onSecretFound;

    public SecretsScanner(Consumer<Secret> onSecretFound) {
        super("Secrets");
        this.onSecretFound = onSecretFound;
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        if (isFromAuditableSource(responseReceived.toolSource())) {
            submitPassive(responseReceived.body().length(), () -> {
                try {
                    HttpRequest request = responseReceived.initiatingRequest();
                    if (request == null) return;

                    String host = request.httpService().host();
                    // The query string can itself carry tokens; the URL goes to reports and AI.
                    String url = GraphQLExtractor.withoutQuery(request.url());

                    String body = responseReceived.bodyToString();
                    if (body == null || body.isBlank()) return;

                    String contentType = getContentType(responseReceived.headers());
                    if (!isTextualContent(contentType)) return;

                    java.util.function.Supplier<HttpRequestResponse> reqResp = lazyTempCopy(request, responseReceived);
                    List<Secret> found = scan(host, url, body, null);
                    found.forEach(s -> {
                        // Full value in the key: redacted forms of different secrets can be equal.
                        String key = s.host + "|" + s.type + "|" + s.fullValue;
                        if (seen.add(key)) {
                            s.originalRequestResponse = reqResp.get();
                            onSecretFound.accept(s);
                        }
                    });

                } catch (Exception e) {
                    logError("error: " + e.getMessage());
                }
            });
        }
        return ResponseReceivedAction.continueWith(responseReceived);
    }

    public List<Secret> scan(String host, String url, String body) {
        return scan(host, url, body, null);
    }

    public List<Secret> scan(String host, String url, String body, HttpRequestResponse originalRequestResponse) {
        List<Secret> results = new ArrayList<>();

        // 1. Regex patterns
        for (SecretPattern sp : PATTERNS) {
            Matcher m = sp.pattern.matcher(body);
            while (m.find()) {
                String value;
                int valueStart;
                int valueEnd;
                try {
                    int g = sp.captureGroup;
                    value = g == 0 ? m.group() : m.group(g);
                    valueStart = g == 0 ? m.start() : m.start(g);
                    valueEnd = g == 0 ? m.end() : m.end(g);
                } catch (IndexOutOfBoundsException e) {
                    value = m.group();
                    valueStart = m.start();
                    valueEnd = m.end();
                }
                if (value == null || value.isEmpty() || valueStart < 0) continue;
                if (isFiltered(value)) continue;

                // A PEM header is followed by the key itself: never put that material in context.
                String context = sp.name.endsWith("Private Key")
                    ? m.group() + " [key material redacted]"
                    : extractContext(body, m.start(), m.end(), valueStart, valueEnd);
                double entropy = EntropyCalculator.calculate(value);

                Secret secret = new Secret(sp.name, sp.severity, value,
                    context, host, url, "regex", originalRequestResponse);
                secret.entropy = entropy;
                results.add(secret);
            }
        }

        // 2. Entropy + kontekst
        Matcher em = ENTROPY_CONTEXT_RE.matcher(body);
        while (em.find()) {
            String value = em.group(2);
            if (value == null || value.isEmpty()) continue;
            if (isFiltered(value)) continue;

            double entropy = EntropyCalculator.calculate(value);
            if (entropy < entropyThreshold) continue;

            // sprawdź, czy to nie zostało już złapane przez regex
            boolean alreadyCaught = results.stream()
                .anyMatch(s -> s.fullValue.equals(value));
            if (alreadyCaught) continue;

            String context = extractContext(body, em.start(), em.end(), em.start(2), em.end(2));
            Secret secret = new Secret("High-Entropy Secret", "MEDIUM", value,
                context, host, url, "entropy", originalRequestResponse);
            secret.entropy = entropy;
            results.add(secret);
        }

        redactOtherSecretsInContexts(results);
        return results;
    }

    /**
     * A context window can also contain a different secret found nearby (e.g. a key id
     * next to its secret key). Replace every other full value in each context too.
     */
    private static void redactOtherSecretsInContexts(List<Secret> results) {
        if (results.size() < 2) return;
        for (Secret s : results) {
            for (Secret other : results) {
                if (other == s || other.fullValue == null || other.fullValue.isEmpty()) continue;
                if (s.context.contains(other.fullValue)) {
                    s.context = s.context.replace(other.fullValue, other.value);
                }
            }
        }
    }

    // ── Filtry false-positive ─────────────────────────────────────────

    private static final List<String> PLACEHOLDER_SUBSTRINGS = List.of(
        "example", "your_", "your-", "<your", "placeholder", "dummy",
        "sample", "test", "fake", "changeme", "replace", "insert",
        "xxxxxxxx", "00000000", "11111111", "aaaaaaaaa"
    );

    private boolean isFiltered(String value) {
        if (value.length() < 8) return true;

        String lower = value.toLowerCase();

        // Nie filtruj znanych formatów sekretów (nawet jeśli zawierają słowa kluczowe)
        if (lower.startsWith("sk_live_") || lower.startsWith("sk_test_") ||
            lower.startsWith("pk_live_") || lower.startsWith("pk_test_")) {
            return false;
        }

        for (String p : PLACEHOLDER_SUBSTRINGS) {
            if (lower.contains(p)) return true;
        }

        // monotypowe ciągi: "aaaa", "1111"
        if (value.chars().distinct().count() <= 2) return true;

        // CSS hex kolor: #RRGGBB lub #RGB
        if (value.matches("#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?")) return true;

        return false;
    }

    /**
     * Context window around a match with the secret itself replaced by its redacted form.
     * The context is shown in reports, CSV/JSON/HTML exports and sent to AI providers,
     * so it must never carry the full value (only {@link Secret#fullValue} does, locally).
     */
    private String extractContext(String body, int start, int end, int valueStart, int valueEnd) {
        int from = Math.max(0, start - CONTEXT_RADIUS);
        int to   = Math.min(body.length(), end + CONTEXT_RADIUS);
        String value = body.substring(valueStart, valueEnd);
        String redacted = Secret.redact(value);
        // Every occurrence in the window (the same secret is often repeated nearby), plus
        // fragments of an occurrence cut by the window edges.
        String window = body.substring(from, to).replace(value, redacted);
        window = redactEdgeFragments(window, value, redacted);
        String raw = window.replaceAll("\\s+", " ").trim();
        if (from > 0)           raw = "..." + raw;
        if (to < body.length()) raw = raw + "...";
        return raw;
    }

    /** Window starts with a suffix or ends with a prefix (>= 4 chars) of the secret: redact it. */
    static String redactEdgeFragments(String window, String value, String redacted) {
        for (int len = Math.min(value.length() - 1, window.length()); len >= 4; len--) {
            if (window.endsWith(value.substring(0, len))) {
                window = window.substring(0, window.length() - len) + redacted;
                break;
            }
        }
        for (int len = Math.min(value.length() - 1, window.length()); len >= 4; len--) {
            if (window.startsWith(value.substring(value.length() - len))) {
                window = redacted + window.substring(len);
                break;
            }
        }
        return window;
    }

    public static boolean isTextualContent(String contentType) {
        return contentType.contains("text") ||
               contentType.contains("javascript") ||
               contentType.contains("json") ||
               contentType.contains("xml") ||
               contentType.isEmpty(); // nieznany — skanuj dla bezpieczeństwa
    }
}
