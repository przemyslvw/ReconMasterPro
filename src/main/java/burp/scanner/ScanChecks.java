package burp.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.models.CloudAsset;
import burp.models.Secret;
import burp.models.Technology;
import burp.modules.AbstractReconHandler;
import burp.modules.CorsHunter;
import burp.modules.GraphQLExtractor;
import burp.modules.SecretsScanner;
import burp.modules.TechStackFingerprinter;
import burp.utils.CloudAssetDetector;
import burp.utils.CorsAnalyzer;
import burp.utils.GraphQLDetector;
import burp.utils.SettingsManager;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Optional Burp Scanner integration, registered only on Burp Suite Professional.
 * The extension's own HTTP handlers and panels keep working on every edition; on Pro the
 * same detection logic additionally reports AuditIssues into Burp's issue list.
 */
public final class ScanChecks {

    private ScanChecks() {}

    /** Registers the checks when running on Professional. Returns true if registered. */
    public static boolean registerIfProfessional(MontoyaApi api, SettingsManager settings,
                                                 SecretsScanner secrets, TechStackFingerprinter tech) {
        try {
            if (api.burpSuite().version().edition() != BurpSuiteEdition.PROFESSIONAL) return false;
            api.scanner().registerPassiveScanCheck(new Passive(secrets, tech), ScanCheckType.PER_REQUEST);
            api.scanner().registerActiveScanCheck(new Active(settings), ScanCheckType.PER_REQUEST);
            api.logging().logToOutput("ReconMaster: Burp Scanner checks registered (Professional).");
            return true;
        } catch (Throwable t) {   // Community, older Burp or a stubbed API
            api.logging().logToOutput("ReconMaster: Burp Scanner integration not available (" + t + ").");
            return false;
        }
    }

    /** One detected issue before conversion to Burp's AuditIssue. */
    record Found(IssueSpec spec, String location, HttpRequestResponse evidence) {}

    static AuditResult toResult(List<Found> found) {
        List<AuditIssue> issues = new ArrayList<>();
        for (Found f : found) issues.add(toIssue(f.spec(), f.location(), f.evidence()));
        return AuditResult.auditResult(issues);
    }

    static AuditIssue toIssue(IssueSpec spec, String baseUrl, HttpRequestResponse evidence) {
        AuditIssueSeverity severity = AuditIssueSeverity.valueOf(spec.severity().name());
        return AuditIssue.auditIssue(
            spec.name(), spec.detail(), spec.remediation(), baseUrl,
            severity, AuditIssueConfidence.valueOf(spec.confidence().name()),
            spec.background(), null, severity, evidence);
    }

    /**
     * Issue location for a finding tied to one resource: the URL without query and fragment,
     * so /api?id=1 and /api?id=2 consolidate into one issue.
     */
    static String resourceUrl(String url) {
        return GraphQLExtractor.withoutQuery(url);
    }

    /**
     * Issue location for a finding that belongs to the whole host (server/framework version,
     * cloud storage referenced by the site): scheme://host[:port]/, so a header present on
     * every response raises one issue instead of one per crawled URL.
     */
    static String hostRootUrl(boolean secure, String host, int port) {
        boolean defaultPort = (secure && port == 443) || (!secure && port == 80) || port <= 0;
        return (secure ? "https://" : "http://") + host + (defaultPort ? "" : ":" + port) + "/";
    }

    /**
     * Duplicate only when name, location and detail match. The detail names the specific
     * secret (redacted), bucket or CVE list, so a second secret of the same type on a page
     * or a second bucket on a host is kept as its own issue.
     */
    static ConsolidationAction consolidate(AuditIssue existing, AuditIssue incoming) {
        return existing.name().equals(incoming.name())
                && existing.baseUrl().equals(incoming.baseUrl())
                && java.util.Objects.equals(existing.detail(), incoming.detail())
            ? ConsolidationAction.KEEP_EXISTING
            : ConsolidationAction.KEEP_BOTH;
    }

    private static String contentType(List<HttpHeader> headers) {
        for (HttpHeader h : headers) {
            if ("content-type".equalsIgnoreCase(h.name())) return h.value().toLowerCase(java.util.Locale.ROOT);
        }
        return "";
    }

    /** Passive: analyses the message only, never sends traffic (BApp criterion 7). */
    static final class Passive implements PassiveScanCheck {
        private final SecretsScanner secrets;
        private final TechStackFingerprinter tech;

        Passive(SecretsScanner secrets, TechStackFingerprinter tech) {
            this.secrets = secrets;
            this.tech = tech;
        }

        @Override
        public String checkName() {
            return "ReconMaster passive recon (CORS, secrets, components, cloud storage)";
        }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            return toResult(findPassive(rr));
        }

        /** Pure detection (no Burp factories), unit-tested with stubs. */
        List<Found> findPassive(HttpRequestResponse rr) {
            List<Found> issues = new ArrayList<>();
            if (rr == null || rr.response() == null) return issues;

            HttpRequest request = rr.request();
            String host = rr.httpService().host();
            String url = request.url();
            String resource = resourceUrl(url);
            String hostRoot = hostRootUrl(rr.httpService().secure(), host, rr.httpService().port());
            List<HttpHeader> headers = rr.response().headers();

            Map<String, String> headerMap = CorsHunter.headerMap(headers);
            CorsAnalyzer.analyze(host, url, request.method(), headerMap, null)
                .ifPresent(f -> issues.add(new Found(IssueSpec.cors(f), resource, rr)));

            if (rr.response().body().length() > AbstractReconHandler.MAX_BODY_BYTES) {
                return issues;
            }
            // Binary bodies (images, archives) are not run through text regexes; header- and
            // cookie-based technology detection still applies to them.
            boolean textual = SecretsScanner.isTextualContent(contentType(headers));
            String body = textual ? rr.response().bodyToString() : "";

            if (textual) {
                for (Secret s : secrets.scan(host, url, body, null)) {
                    issues.add(new Found(IssueSpec.secret(s), resource, rr));
                }
            }

            List<String> rawHeaders = headers.stream().map(HttpHeader::toString).toList();
            for (Technology t : tech.detectAll(host, rawHeaders, body,
                    TechStackFingerprinter.extractCookieNames(rawHeaders))) {
                if (!t.cves.isEmpty()) issues.add(new Found(IssueSpec.vulnerableComponent(t), hostRoot, rr));
            }

            List<CloudAsset> assets = new ArrayList<>();
            for (HttpHeader h : headers) {   // storage is often referenced only in CSP/Link/Location
                String n = h.name().toLowerCase(java.util.Locale.ROOT);
                if (n.startsWith("content-security-policy") || n.equals("link") || n.equals("location")) {
                    assets.addAll(CloudAssetDetector.scan(h.value(), url, "header-" + n));
                }
            }
            if (textual) assets.addAll(CloudAssetDetector.scan(body, url, "body"));
            java.util.Set<String> seenAssets = new java.util.HashSet<>();
            for (CloudAsset a : assets) {
                if (seenAssets.add(a.deduplicationKey())) issues.add(new Found(IssueSpec.cloudAsset(a), hostRoot, rr));
            }
            return issues;
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue incoming) {
            return consolidate(existing, incoming);
        }
    }

    /**
     * Active: CORS origin probes and GraphQL introspection, once per request. Runs only when
     * the user enabled "Active checks in Burp Scanner" in the extension settings.
     */
    static final class Active implements ActiveScanCheck {
        private final SettingsManager settings;

        Active(SettingsManager settings) {
            this.settings = settings;
        }

        @Override
        public String checkName() {
            return "ReconMaster active checks (CORS origin probes, GraphQL introspection)";
        }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint insertionPoint, Http http) {
            return toResult(findActive(base, http));
        }

        /** Detection with probes sent through {@code http}; unit-tested with a stub. */
        List<Found> findActive(HttpRequestResponse base, Http http) {
            List<Found> issues = new ArrayList<>();
            if (!settings.isActiveScanEnabled() || base == null) return issues;

            HttpRequest request = base.request();
            String host = base.httpService().host();
            String url = request.url();

            // One issue per CORS type per request; wildcard types do not depend on the Origin
            // header and are already reported by the passive check.
            java.util.Set<burp.models.CorsFinding.IssueType> seenTypes =
                java.util.EnumSet.noneOf(burp.models.CorsFinding.IssueType.class);
            for (String template : CorsHunter.PROBE_ORIGINS) {
                String origin = template.contains("%s") ? String.format(template, host) : template;
                HttpRequestResponse rr = http.sendRequest(request.withHeader("Origin", origin));
                if (rr == null || rr.response() == null) continue;
                CorsAnalyzer.analyze(host, url, request.method(),
                        CorsHunter.headerMap(rr.response().headers()), origin)
                    .filter(f -> IssueSpec.originDependent(f.type) || f.type.name().startsWith("NULL"))
                    .filter(f -> seenTypes.add(f.type))
                    .ifPresent(f -> issues.add(new Found(IssueSpec.cors(f), resourceUrl(url), rr)));
            }

            String signal = GraphQLDetector.requestSignal(request.path(),
                contentType(request.headers()), request.bodyToString());
            if (signal != null) {
                // Copy of the scanned request keeps cookies/auth, but drop Accept-Encoding:
                // Montoya does not decompress, and a gzip body would hide "__schema".
                HttpRequest introspection = request
                    .withMethod("POST")
                    .withPath(request.pathWithoutQuery())
                    .withRemovedHeader("Accept-Encoding")
                    .withHeader("Accept", "application/json")
                    .withHeader("Content-Type", "application/json")
                    .withBody(GraphQLExtractor.INTROSPECTION_QUERY);
                HttpRequestResponse rr = http.sendRequest(introspection);
                if (rr != null && rr.response() != null
                        && GraphQLDetector.isIntrospectionResponse(rr.response().bodyToString())) {
                    String endpoint = GraphQLExtractor.withoutQuery(url);
                    issues.add(new Found(IssueSpec.graphqlIntrospection(endpoint), endpoint, rr));
                }
            }
            return issues;
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue incoming) {
            return consolidate(existing, incoming);
        }
    }
}
