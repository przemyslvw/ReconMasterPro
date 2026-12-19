package burp.utils;

import burp.models.CorsFinding;

import java.util.Map;
import java.util.Optional;

public class CorsAnalyzer {

    public static Optional<CorsFinding> analyze(String host, String url, String method,
                                                 Map<String, String> responseHeaders,
                                                 String testedOrigin) {
        String acao = getHeader(responseHeaders, "access-control-allow-origin");
        if (acao == null) return Optional.empty();

        String acac = getHeader(responseHeaders, "access-control-allow-credentials");
        boolean hasCredentials = "true".equalsIgnoreCase(acac);

        CorsFinding.IssueType type = classify(acao, hasCredentials, testedOrigin, host);
        if (type == null) return Optional.empty();
        // "*" without credentials on a font, script, stylesheet or image is how CDNs and asset
        // hosts are meant to be configured, and the response carries no user data. Seen
        // passively it is noise (fonts.gstatic.com, cdnjs, a site's own /audio/ding.mp3).
        if (type == CorsFinding.IssueType.WILDCARD_ORIGIN && testedOrigin == null
                && isStaticAsset(url, getHeader(responseHeaders, "content-type"))) {
            return Optional.empty();
        }

        CorsFinding finding = new CorsFinding(type, host, url, method);
        finding.testedOrigin = testedOrigin;
        finding.responseAcao = acao;
        finding.responseAcac = acac;
        finding.activeProbe = testedOrigin != null;
        return Optional.of(finding);
    }

    private static CorsFinding.IssueType classify(String acao, boolean hasCredentials,
                                                   String testedOrigin, String host) {
        if (testedOrigin != null && acao.equalsIgnoreCase(testedOrigin)) {
            // A reflected "null" is exploitable only from an opaque origin (sandboxed iframe),
            // which needs the null-origin PoC, not a plain cross-site fetch.
            if ("null".equalsIgnoreCase(testedOrigin)) {
                return hasCredentials
                    ? CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS
                    : CorsFinding.IssueType.NULL_ORIGIN;
            }
            // Trusting real subdomains is a weaker class: the attacker first needs code
            // execution on a subdomain. (A suffix match such as https://<host>.evil.com
            // stays REFLECTED - the attacker can register that domain.)
            if (isSubdomainOf(originHost(testedOrigin), host)) {
                return hasCredentials
                    ? CorsFinding.IssueType.TRUSTED_SUBDOMAIN_CREDENTIALS
                    : CorsFinding.IssueType.TRUSTED_SUBDOMAIN;
            }
            return hasCredentials
                ? CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS
                : CorsFinding.IssueType.REFLECTED_ORIGIN;
        }

        if ("null".equalsIgnoreCase(acao)) {
            return hasCredentials
                ? CorsFinding.IssueType.NULL_ORIGIN_CREDENTIALS
                : CorsFinding.IssueType.NULL_ORIGIN;
        }

        if ("*".equals(acao)) {
            return hasCredentials
                ? CorsFinding.IssueType.CREDENTIALED_WILDCARD
                : CorsFinding.IssueType.WILDCARD_ORIGIN;
        }

        return null;
    }

    private static final java.util.regex.Pattern STATIC_PATH = java.util.regex.Pattern.compile(
        "\\.(?:js|mjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|mp3|wav|ogg|mp4|webm|map)$",
        java.util.regex.Pattern.CASE_INSENSITIVE);

    /**
     * Static asset by content type; by the path's extension only when the type is missing or
     * generic. A specific type wins: "/api/locations.map" served as JSON is data, not a source map.
     */
    static boolean isStaticAsset(String url, String contentType) {
        String ct = contentType == null ? "" : contentType.toLowerCase(java.util.Locale.ROOT).split(";", 2)[0].trim();
        if (ct.startsWith("font/") || ct.startsWith("image/") || ct.startsWith("audio/")
                || ct.startsWith("video/") || ct.equals("text/css")
                || ct.contains("javascript") || ct.startsWith("application/font")) {
            return true;
        }
        boolean generic = ct.isEmpty() || ct.equals("application/octet-stream")
            || ct.equals("binary/octet-stream") || ct.equals("text/plain");
        if (!generic || url == null) return false;
        String path = url.split("[?#]", 2)[0];
        return STATIC_PATH.matcher(path).find();
    }

    private static String originHost(String origin) {
        try {
            String h = java.net.URI.create(origin.trim()).getHost();
            return h == null ? "" : h.toLowerCase(java.util.Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static boolean isSubdomainOf(String candidate, String host) {
        if (candidate.isEmpty() || host == null || host.isEmpty()) return false;
        return candidate.endsWith("." + host.toLowerCase(java.util.Locale.ROOT));
    }

    private static String getHeader(Map<String, String> headers, String nameLower) {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey().toLowerCase().equals(nameLower)) {
                return entry.getValue();
            }
        }
        return null;
    }
}
