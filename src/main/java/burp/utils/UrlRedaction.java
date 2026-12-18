package burp.utils;

import burp.models.CloudAsset;
import burp.models.CorsFinding;
import burp.models.GraphQLEndpoint;

/**
 * Query strings often carry credentials (presigned storage URLs, access tokens). Exports,
 * Scanner issues and AI prompts get the URL with every parameter value replaced by
 * "***"; the panels keep the original URL, which "Check access" and the editors need.
 */
public final class UrlRedaction {

    private UrlRedaction() {}

    /** "https://h/p?a=1&b=2#f" -> "https://h/p?a=***&b=***". Fragment dropped. */
    public static String redactQuery(String url) {
        if (url == null) return null;
        int hash = url.indexOf('#');
        String noFragment = hash >= 0 ? url.substring(0, hash) : url;
        int q = noFragment.indexOf('?');
        if (q < 0) return noFragment;
        StringBuilder out = new StringBuilder(noFragment.substring(0, q + 1));
        String[] params = noFragment.substring(q + 1).split("&", -1);
        for (int i = 0; i < params.length; i++) {
            if (i > 0) out.append('&');
            String p = params[i];
            int eq = p.indexOf('=');
            out.append(eq >= 0 ? p.substring(0, eq) + "=***" : p.isEmpty() ? "" : "***");
        }
        return out.toString();
    }

    public static CloudAsset forReport(CloudAsset a) {
        CloudAsset c = new CloudAsset(a.provider, a.bucketOrAccount, redactQuery(a.url),
            redactQuery(a.sourceUrl), a.sourceType);
        c.accessStatus = a.accessStatus;
        c.accessStatusCode = a.accessStatusCode;
        c.discoveredAt = a.discoveredAt;
        return c;
    }

    public static CorsFinding forReport(CorsFinding f) {
        CorsFinding c = new CorsFinding(f.type, f.host, redactQuery(f.url), f.method);
        c.severity = f.severity;
        c.testedOrigin = f.testedOrigin;
        c.responseAcao = f.responseAcao;
        c.responseAcac = f.responseAcac;
        // Rebuilt for the redacted URL; the working PoC stays available in the CORS panel.
        c.pocHtml = CorsPoCGenerator.generate(c);
        c.detectedAt = f.detectedAt;
        c.activeProbe = f.activeProbe;
        return c;
    }

    public static GraphQLEndpoint forReport(GraphQLEndpoint g) {
        GraphQLEndpoint c = new GraphQLEndpoint(g.host, redactQuery(g.url), g.detectionMethod);
        c.introspectionEnabled = g.introspectionEnabled;
        c.schemaLoaded = g.schemaLoaded;
        c.discoveredAt = g.discoveredAt;
        return c;
    }
}
