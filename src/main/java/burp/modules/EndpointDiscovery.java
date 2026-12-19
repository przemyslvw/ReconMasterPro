package burp.modules;

import burp.models.Endpoint;
import burp.utils.PatternMatcher;
import burp.utils.RiskScorer;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class EndpointDiscovery extends AbstractReconHandler {

    /** Keys of endpoints actually requested (real method and status). */
    private final Set<String> seenObserved = ConcurrentHashMap.newKeySet();
    /** Keys of every endpoint reported, observed or only linked. */
    private final Set<String> seenAny = ConcurrentHashMap.newKeySet();
    private final PatternMatcher patternMatcher = new PatternMatcher();
    private final RiskScorer riskScorer = new RiskScorer();

    private final Consumer<Endpoint> onEndpointFound;

    private static final Pattern URL_RE = Pattern.compile(
        "(?:href|src|action|url|endpoint|path)[\"'\\s]*[:=][\"'\\s]*([\"'/][^\"'\\s<>{}]+)",
        Pattern.CASE_INSENSITIVE
    );

    private static final Pattern FULL_URL_RE = Pattern.compile(
        "https?://[^\"'\\s<>]+"
    );

    private static final Pattern JSON_URL_RE = Pattern.compile(
        "\"(?:url|href|link|endpoint|path|uri)\"\\s*:\\s*\"(/[^\"]+)\"",
        Pattern.CASE_INSENSITIVE
    );

    public EndpointDiscovery(Consumer<Endpoint> onEndpointFound) {
        super("Discovery");
        this.onEndpointFound = onEndpointFound;
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        if (isFromAuditableSource(responseReceived.toolSource())) {
            submitPassive(responseReceived.body().length(), () -> processResponse(responseReceived));
        }
        return ResponseReceivedAction.continueWith(responseReceived);
    }

    private void processResponse(HttpResponseReceived responseReceived) {
        try {
            HttpRequest request = responseReceived.initiatingRequest();
            if (request == null) return;

            String host = request.httpService().host();
            String method = request.method();
            int statusCode = responseReceived.statusCode();

            String contentType = getContentType(responseReceived.headers());

            String body = responseReceived.bodyToString();
            Set<String> extractedPaths = new HashSet<>();

            // ── 1. Ekstrakcja pełnych URLi ───────────────────────────────
            Matcher fullMatcher = FULL_URL_RE.matcher(body);
            while (fullMatcher.find()) {
                try {
                    URL u = new URL(fullMatcher.group());
                    if (u.getHost().equalsIgnoreCase(host)) {
                        // "https://host" without a path is the root, not an empty path.
                        String path = u.getPath();
                        extractedPaths.add(path.isEmpty() ? "/" : path);
                    }
                } catch (MalformedURLException ignored) {}
            }

            // ── 2. Ekstrakcja ścieżek relatywnych / absolutnych ───────────
            Matcher relMatcher = URL_RE.matcher(body);
            while (relMatcher.find()) {
                String candidate = relMatcher.group(1).trim().replaceAll("[\"']", "");
                if (candidate.startsWith("/")) {
                    // path only: query, fragment (#access_token=) and matrix params (;jsessionid=)
                    extractedPaths.add(candidate.split("[?#;]", 2)[0]);
                }
            }

            if (contentType.contains("json")) {
                extractJsonPaths(body, extractedPaths);
            }

            // The request itself is the only endpoint whose method and status we know.
            String requestPath = request.pathWithoutQuery();
            if (requestPath == null || requestPath.isEmpty()) requestPath = "/";
            String observedKey = method + "|" + host + "|" + requestPath;
            if (seenObserved.add(observedKey)) {
                seenAny.add(observedKey);
                report(new Endpoint(host, method, requestPath, statusCode,
                    persist(request, responseReceived)));
            }

            // Paths linked from the body were never requested: GET, unknown status, and no
            // message attached (the page that linked them is not their request/response).
            for (String p : extractedPaths) {
                String linkKey = "GET|" + host + "|" + p;
                if (seenObserved.contains(linkKey) || !seenAny.add(linkKey)) continue;
                report(new Endpoint(host, "GET", p, Endpoint.STATUS_UNKNOWN));
            }

        } catch (Exception e) {
            logError("error: " + e.getMessage());
        }
    }

    private void report(Endpoint ep) {
        ep.patternGroup = patternMatcher.normalize(ep.path);
        ep.riskScore = riskScorer.score(ep);
        onEndpointFound.accept(ep);
    }

    private void extractJsonPaths(String json, Set<String> out) {
        Matcher m = JSON_URL_RE.matcher(json);
        while (m.find()) {
            out.add(m.group(1).split("[?#;]", 2)[0]);   // path only: query/fragment/matrix values can be tokens
        }
    }
}
