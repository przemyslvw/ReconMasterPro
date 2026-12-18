package burp.modules;

import burp.ReconMasterPro;
import burp.models.CorsFinding;
import burp.utils.CorsAnalyzer;
import burp.utils.CorsPoCGenerator;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

public class CorsHunter extends AbstractReconHandler {

    public static final List<String> PROBE_ORIGINS = List.of(
        "https://evil.attacker.com",
        "null",
        "https://evil.%s",
        "https://%s.evil.attacker.com"
    );

    private final Consumer<CorsFinding> onFinding;
    private final Set<String> passiveSeen = ConcurrentHashMap.newKeySet();
    private final Set<String> probedUrls = Collections.newSetFromMap(new ConcurrentHashMap<>());

    public CorsHunter(Consumer<CorsFinding> onFinding) {
        super("CORS", 2);
        this.onFinding = onFinding;
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        if (isFromAuditableSource(responseReceived.toolSource())) {
            submitPassive(responseReceived.body().length(), () -> {
                try {
                    HttpRequest request = responseReceived.initiatingRequest();
                    if (request == null) return;

                    Map<String, String> headers = headerMap(responseReceived.headers());

                    if (!headers.containsKey("access-control-allow-origin")) return;

                    String host   = request.httpService().host();
                    String url    = request.url();
                    String method = request.method();

                    Optional<CorsFinding> finding =
                        CorsAnalyzer.analyze(host, url, method, headers, null);

                    // Same misconfiguration on the same resource: report once, before any copy is made.
                    finding.filter(f -> passiveSeen.add(f.type + "|" + GraphQLExtractor.withoutQuery(f.url))).ifPresent(f -> {
                        f.originalRequestResponse = persist(request, responseReceived);
                        f.pocHtml = CorsPoCGenerator.generate(f);
                        onFinding.accept(f);
                    });

                } catch (Exception e) {
                    logError("Passive analysis error: " + e.getMessage());
                }
            });
        }
        return ResponseReceivedAction.continueWith(responseReceived);
    }

    /** Forgets probed URLs so a cleared panel can be repopulated by probing again. */
    public void reset() {
        probedUrls.clear();
        passiveSeen.clear();
    }

    public void probe(String host, String url, String method) {
        String key = method + "|" + url;
        if (!probedUrls.add(key)) return;

        submitUserAction(() -> {
            try {
                // httpRequestFromUrl keeps the query string and uses "/" for an empty path.
                HttpRequest base = HttpRequest.httpRequestFromUrl(url).withMethod(method);

                for (String originTemplate : PROBE_ORIGINS) {
                    String origin = originTemplate.contains("%s")
                        ? String.format(originTemplate, host)
                        : originTemplate;

                    HttpRequest request = base
                        .withHeader("Origin", origin)
                        .withHeader("Accept", "*/*");

                    HttpRequestResponse reqResp = ReconMasterPro.api.http().sendRequest(request);
                    if (reqResp == null || reqResp.response() == null) continue;

                    Map<String, String> responseHeaders = headerMap(reqResp.response().headers());

                    Optional<CorsFinding> finding =
                        CorsAnalyzer.analyze(host, url, method, responseHeaders, origin);

                    finding.ifPresent(f -> {
                        f.originalRequestResponse = toTempFile(reqResp);
                        f.pocHtml = CorsPoCGenerator.generate(f);
                        onFinding.accept(f);
                    });
                }

            } catch (Exception e) {
                logError("Probe error for " + url + ": " + e.getMessage());
            }
        });
    }

    /**
     * Lower-cased header name to value. Montoya's headers() holds only headers (no status
     * line), so every entry counts - the first header is often Access-Control-Allow-Origin.
     */
    public static Map<String, String> headerMap(List<HttpHeader> headers) {
        Map<String, String> map = new LinkedHashMap<>();
        for (HttpHeader h : headers) {
            map.putIfAbsent(h.name().trim().toLowerCase(java.util.Locale.ROOT), h.value().trim());
        }
        return map;
    }
}
