package burp.modules;

import burp.models.*;
import burp.utils.CveDatabase;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class TechStackFingerprinter extends AbstractReconHandler {

    private List<TechSignature> signatures = new ArrayList<>();
    private final CveDatabase cveDb;
    private final Consumer<Technology> onTechFound;

    // host|techName -> whether the reported entry already carries a version. A versionless
    // entry is reported again once a version shows up, so its CVEs can be assessed.
    private final Map<String, Boolean> reported = new ConcurrentHashMap<>();

    public TechStackFingerprinter(Consumer<Technology> onTechFound, CveDatabase cveDb) {
        super("TechFP");
        this.onTechFound = onTechFound;
        this.cveDb = cveDb;
    }

    public void loadSignatures() {
        try (InputStream is = getClass().getResourceAsStream("/tech-signatures.json")) {
            if (is == null) {
                log("tech-signatures.json not found");
                return;
            }
            Type listType = new TypeToken<List<TechSignature>>() {}.getType();
            signatures = new Gson().fromJson(new InputStreamReader(is), listType);
            signatures.forEach(TechSignature::compilePatterns);
            log("Tech signatures loaded: " + signatures.size());
        } catch (Exception e) {
            log("Failed to load signatures: " + e.getMessage());
        }
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        if (isFromAuditableSource(responseReceived.toolSource())) {
            submitPassive(responseReceived.body().length(), () -> {
                try {
                    HttpRequest request = responseReceived.initiatingRequest();
                    if (request == null) return;

                    String host = request.httpService().host();

                    // Redirects, 204/304 and HEAD responses have no body but still reveal
                    // Server/X-Powered-By headers and session cookies.
                    String body = responseReceived.bodyToString();
                    if (body == null) body = "";

                    List<String> headers = responseReceived.headers().stream().map(h -> h.toString()).toList();
                    List<String> cookies = extractCookieNames(headers);

                    List<Technology> found = detect(host, headers, body, cookies);
                    java.util.function.Supplier<HttpRequestResponse> reqResp = lazyTempCopy(request, responseReceived);
                    found.forEach(tech -> {
                        tech.originalRequestResponse = reqResp.get();
                        onTechFound.accept(tech);
                    });

                } catch (Exception e) {
                    logError("Error: " + e.getMessage());
                }
            });
        }
        return ResponseReceivedAction.continueWith(responseReceived);
    }

    /**
     * Detection with session de-duplication, for the panel: each technology once per host,
     * again only when a version first appears.
     */
    public List<Technology> detect(String host, List<String> headers,
                            String body, List<String> cookieNames) {
        List<Technology> result = new ArrayList<>();
        for (Technology tech : detectAll(host, headers, body, cookieNames)) {
            String key = tech.host + "|" + tech.name;
            boolean hasVersion = tech.version != null && !tech.version.isBlank();
            Boolean previous = reported.putIfAbsent(key, hasVersion);
            boolean isNew = previous == null;
            boolean versionUpgrade = !isNew && !previous && hasVersion
                && reported.replace(key, false, true);
            if (isNew || versionUpgrade) result.add(tech);
        }
        return result;
    }

    /**
     * Stateless detection of every technology in one message (used by the Burp Scanner
     * check, which must not consume the panel's de-duplication state). CVEs are attached
     * only for a known version: matching every CVE of a product against an unknown
     * version produced false CRITICAL findings.
     */
    public List<Technology> detectAll(String host, List<String> headers,
                            String body, List<String> cookieNames) {
        Map<String, Technology> found = new LinkedHashMap<>();

        for (TechSignature sig : signatures) {
            String version = null;

            // 1. nagłówki HTTP
            for (Pattern p : sig.compiledHeaderPatterns) {
                for (String header : headers) {
                    Matcher m = p.matcher(header);
                    if (m.find()) {
                        if (version == null && m.groupCount() >= 1) {
                            try { version = m.group(1); } catch (Exception ignored) {}
                        }
                        final String v = version;
                        found.merge(sig.name,
                            build(sig, host, v, "header"),
                            (existing, neu) -> merge(existing, neu, v));
                    }
                }
            }

            // 2. body (HTML + JS + JSON)
            for (Pattern p : sig.compiledBodyPatterns) {
                Matcher m = p.matcher(body);
                if (m.find()) {
                    if (version == null && m.groupCount() >= 1) {
                        try { version = m.group(1); } catch (Exception ignored) {}
                    }
                    final String v = version;
                    found.merge(sig.name,
                        build(sig, host, v, "body"),
                        (existing, neu) -> merge(existing, neu, v));
                }
            }

            // 3. ciasteczka
            for (Pattern p : sig.compiledCookiePatterns) {
                for (String cookie : cookieNames) {
                    if (p.matcher(cookie).find()) {
                        final String v = version;
                        found.merge(sig.name,
                            build(sig, host, v, "cookie"),
                            (existing, neu) -> merge(existing, neu, v));
                        break;
                    }
                }
            }
        }

        List<Technology> result = new ArrayList<>();
        for (Technology tech : found.values()) {
            boolean hasVersion = tech.version != null && !tech.version.isBlank();
            tech.cves = hasVersion ? cveDb.query(tech.name, tech.version) : new ArrayList<>();
            result.add(tech);
        }
        return result;
    }

    private Technology build(TechSignature sig, String host, String version, String detectedBy) {
        Technology t = new Technology(sig.name, sig.category, host);
        t.version = version;
        t.detectedBy = detectedBy;
        t.confidence = 50;
        return t;
    }

    private Technology merge(Technology existing, Technology neu, String version) {
        existing.confidence = Math.min(100, existing.confidence + 25);
        if (existing.version == null && version != null) existing.version = version;
        return existing;
    }

    public static List<String> extractCookieNames(List<String> headers) {
        List<String> names = new ArrayList<>();
        for (String header : headers) {
            if (header.toLowerCase().startsWith("set-cookie:")) {
                String value = header.substring("set-cookie:".length()).trim();
                String name = value.split("=")[0].trim();
                names.add(name);
            }
        }
        return names;
    }
}
