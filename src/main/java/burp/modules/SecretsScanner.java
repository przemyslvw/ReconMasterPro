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

    /** "user:password" of a URL: userinfo characters (no "/", "?", "#", "@", quotes, brackets), password at least 4 long. */
    private static final String USERINFO =
        "[^\\s:@/?#\"'`<>{}\\[\\]\\\\]+:[^\\s@/?#\"'`<>{}\\[\\]\\\\]{4,}";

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
        new SecretPattern("DSA Private Key",
            "-----BEGIN DSA PRIVATE KEY-----",
            "CRITICAL", 0),
        new SecretPattern("PGP Private Key",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "CRITICAL", 0),
        // Passphrase-protected, still sensitive (offline cracking) - and its material must
        // not show up in a neighbouring secret's context.
        new SecretPattern("Encrypted Private Key",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "HIGH", 0),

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

        // Credentiale w URL — MEDIUM. User and password are userinfo (RFC 3986): no '/', '?', '#',
        // '@', quotes, backticks or brackets (sub-delimiters such as ',' and ';' are allowed).
        // Without that the match ran from one URL in JSON-LD to the next "@id"/"@type" key
        // (https://schema.org","@type).
        new SecretPattern("Credentials in URL",
            "(https?://" + SecretsScanner.USERINFO + "@[^\\s\"'<>]+)",
            "MEDIUM", 1),

        // Connection strings — MEDIUM
        new SecretPattern("MongoDB Connection String",
            "(mongodb(?:\\+srv)?://" + SecretsScanner.USERINFO + "@[^\\s\"'<>]+)",
            "MEDIUM", 1),
        new SecretPattern("PostgreSQL Connection String",
            "(postgres(?:ql)?://" + SecretsScanner.USERINFO + "@[^\\s\"'<>]+)",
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

    /**
     * PEM body: base64, whitespace and header characters. Also escaped line breaks and slashes
     * ({@code \\n}, {@code \\r}, {@code \\t}, {@code \\/}), because keys inside JSON or JS
     * strings (e.g. a service-account "private_key") carry their line breaks escaped.
     */
    private static final Pattern PEM_BODY = Pattern.compile("(?:(?!-----)(?:[A-Za-z0-9+/=\\s:,._-]|\\\\[nrt/]))+");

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
        List<int[]> spans = new ArrayList<>();          // match span of each result, for its context
        List<Boolean> privateKey = new ArrayList<>();
        List<String> sensitive = new ArrayList<>();      // every value to keep out of any context

        // 1. Regex patterns
        for (SecretPattern sp : PATTERNS) {
            Matcher m = sp.pattern.matcher(body);
            while (m.find()) {
                String value;
                try {
                    int g = sp.captureGroup;
                    value = g == 0 ? m.group() : m.group(g);
                } catch (IndexOutOfBoundsException e) {
                    value = m.group();
                }
                if (value == null || value.isEmpty()) continue;
                if (isFiltered(value)) continue;

                boolean isKey = sp.name.contains("Private Key");
                if (isKey) {
                    // The header is the "value"; the key material after it is what must not leak.
                    // PEM body: base64 plus header lines (Proc-Type, DEK-Info), up to the END
                    // marker or the first character that cannot belong to a PEM block.
                    Matcher block = PEM_BODY.matcher(body).region(m.end(), Math.min(body.length(), m.end() + 16384));
                    String material = block.lookingAt() ? block.group() : "";
                    if (!material.isBlank()) sensitive.add(material);
                } else {
                    sensitive.add(value);
                }

                Secret secret = new Secret(sp.name, sp.severity, value,
                    "", host, url, "regex", originalRequestResponse);
                secret.entropy = EntropyCalculator.calculate(value);
                results.add(secret);
                spans.add(new int[]{m.start(), m.end()});
                privateKey.add(isKey);
            }
        }

        // 2. Entropy + kontekst
        Matcher em = ENTROPY_CONTEXT_RE.matcher(body);
        while (em.find()) {
            String value = em.group(2);
            if (value == null || value.isEmpty()) continue;
            if (isFiltered(value)) continue;

            if (isCodeExpression(value)) continue;

            double entropy = EntropyCalculator.calculate(value);
            if (entropy < entropyThreshold) continue;

            // sprawdź, czy to nie zostało już złapane przez regex
            boolean alreadyCaught = results.stream()
                .anyMatch(s -> s.fullValue.equals(value));
            if (alreadyCaught) continue;

            sensitive.add(value);
            Secret secret = new Secret("High-Entropy Secret", "MEDIUM", value,
                "", host, url, "entropy", originalRequestResponse);
            secret.entropy = entropy;
            results.add(secret);
            spans.add(new int[]{em.start(), em.end()});
            privateKey.add(false);
        }

        // Contexts last, once every secret in the body is known: a window must not show
        // any of them, nor a fragment of one cut by the window edge.
        sensitive.sort((a, b) -> Integer.compare(b.length(), a.length()));
        for (int k = 0; k < results.size(); k++) {
            Secret s = results.get(k);
            int[] span = spans.get(k);
            s.context = privateKey.get(k)
                ? body.substring(span[0], span[1]) + " [key material redacted]"
                : extractContext(body, span[0], span[1], sensitive);
        }
        return results;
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

    private static final Pattern CODE_EXPRESSION =
        Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]{0,63}(?:\\.[A-Za-z_$][A-Za-z0-9_$]{0,63})+");

    /**
     * Member access in code, not a value: {@code apiKey: this.webWidgetAPIKey} in a bundle
     * (Chatwoot dashboard). A JWT also has dots, but starts with "eyJ" and is left alone.
     */
    static boolean isCodeExpression(String value) {
        if (value.startsWith("eyJ") || !CODE_EXPRESSION.matcher(value).matches()) return false;
        String first = value.substring(0, value.indexOf('.'));
        if (Set.of("this", "self", "window", "process", "globalThis", "document", "config", "options",
                "props", "state", "env", "settings").contains(first)) {
            return true;
        }
        // Every part a camelCase or snake_case word, digits only at its end: "e.channel.apiKey",
        // "store.getters.token". Tokens with dots mix digits in ("ya29.a0AfH6SM...").
        for (String part : value.split("\\.")) {
            if (!part.matches("[a-z_$]+(?:[A-Z][a-z_$]+|[A-Z]+(?![a-z]))*[0-9]*")) return false;
        }
        return true;
    }

    /**
     * Context window around a match with every known secret in it replaced by its redacted
     * form. The context is shown in reports, exports and sent to AI providers, so it must
     * never carry a full value (only {@link Secret#fullValue} does, locally).
     */
    private String extractContext(String body, int start, int end, List<String> sensitive) {
        int from = Math.max(0, start - CONTEXT_RADIUS);
        int to   = Math.min(body.length(), end + CONTEXT_RADIUS);
        String window = body.substring(from, to);
        for (String v : sensitive) {
            window = window.replace(v, redactedForm(v));
        }
        for (String v : sensitive) {
            window = redactEdgeFragments(window, v, redactedForm(v));
        }
        String raw = window.replaceAll("\\s+", " ").trim();
        if (from > 0)           raw = "..." + raw;
        if (to < body.length()) raw = raw + "...";
        return raw;
    }

    /** Key material (multi-line or long) shows nothing; a token shows its usual redacted form. */
    private static String redactedForm(String v) {
        // Key material also when its line breaks are escaped (PEM inside a JSON or JS string).
        boolean keyMaterial = v.contains("\n") || v.contains("\\n") || v.length() > 200;
        return keyMaterial ? "[key material redacted]" : Secret.redact(v.strip());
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
