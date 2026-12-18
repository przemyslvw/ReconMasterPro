package burp.scanner;

import burp.models.CloudAsset;
import burp.models.CorsFinding;
import burp.models.CveEntry;
import burp.models.Secret;
import burp.models.Technology;

/**
 * Burp-independent description of a Scanner issue. Building it is plain Java so the
 * mapping from findings is unit-testable; {@link ScanChecks} turns it into an AuditIssue.
 * All values from traffic are HTML-escaped: Burp renders issue detail as HTML.
 */
public record IssueSpec(String name, String detail, String remediation, String background,
                        Severity severity, Confidence confidence) {

    public enum Severity { HIGH, MEDIUM, LOW, INFORMATION }
    public enum Confidence { CERTAIN, FIRM, TENTATIVE }

    static final String PREFIX = "[ReconMaster] ";

    public static IssueSpec cors(CorsFinding f) {
        String detail = "The response sets <b>Access-Control-Allow-Origin: " + esc(f.responseAcao) + "</b>" +
            (f.responseAcac != null ? " and <b>Access-Control-Allow-Credentials: " + esc(f.responseAcac) + "</b>" : "") +
            // The probe origin matters only for origin-dependent types; leaving it out of the
            // others lets passive and active findings of the same misconfiguration consolidate.
            (f.testedOrigin != null && originDependent(f.type)
                ? " for the request Origin <b>" + esc(f.testedOrigin) + "</b>" : "") +
            ".<br>Classification: " + esc(String.valueOf(f.type)) + ".";
        return new IssueSpec(
            PREFIX + "CORS misconfiguration (" + f.type + ")",
            detail,
            "Allow only an explicit list of trusted origins. Never reflect the Origin header or trust "
                + "<code>null</code>, and do not combine credentials with broad origin trust.",
            "A permissive CORS policy lets another website read responses from this application "
                + "in the victim's browser, including authenticated data when credentials are allowed.",
            severityOf(f.severity),
            f.activeProbe ? Confidence.CERTAIN : Confidence.FIRM);
    }

    public static IssueSpec secret(Secret s) {
        // Only the redacted value. No surrounding context: it changes between responses
        // (nonces, timestamps) and would turn one secret into many issues; the evidence
        // request/response shows it anyway.
        String detail = "A value matching <b>" + esc(s.type) + "</b> was found in the response: <code>"
            + esc(s.value) + "</code> (detected by " + esc(s.detectedBy) + ").";
        return new IssueSpec(
            PREFIX + "Exposed secret: " + s.type,
            detail,
            "Remove the secret from client-facing content and rotate it.",
            "Credentials and tokens delivered to clients can be used by anyone who sees the response.",
            severityOf(s.severity),
            "entropy".equals(s.detectedBy) ? Confidence.TENTATIVE : Confidence.FIRM);
    }

    /** Only for a technology with a known version and at least one matching CVE. */
    public static IssueSpec vulnerableComponent(Technology t) {
        StringBuilder detail = new StringBuilder("Detected <b>" + esc(t.name) + " " + esc(t.version)
            + "</b> (" + esc(t.detectedBy) + "). Known vulnerabilities for this version:<ul>");
        String worst = "LOW";
        for (CveEntry c : t.cves) {
            detail.append("<li><b>").append(esc(c.cve_id)).append("</b> (CVSS ").append(c.cvss).append(", ")
                  .append(esc(c.severity)).append("): ").append(esc(c.description)).append("</li>");
            worst = worse(worst, c.severity);
        }
        detail.append("</ul>Version detection is passive; confirm it before reporting.");
        return new IssueSpec(
            PREFIX + "Vulnerable component: " + t.name,
            detail.toString(),
            "Upgrade " + esc(t.name) + " to a version that fixes the listed CVEs.",
            "Outdated components with public vulnerabilities are a common entry point.",
            severityOf(worst),
            Confidence.TENTATIVE);
    }

    public static IssueSpec cloudAsset(CloudAsset a) {
        return new IssueSpec(
            PREFIX + "Cloud storage reference: " + a.provider.displayName,
            // Provider and bucket only: object URLs and the place it was referenced vary, and
            // the issue should consolidate to one per bucket (the evidence shows the details).
            "The site references <b>" + esc(a.provider.displayName) + "</b> storage <code>"
                + esc(a.bucketOrAccount) + "</code>.",
            "Check that the bucket or account does not allow anonymous listing or writing.",
            "Referenced cloud storage is part of the attack surface and is often misconfigured.",
            Severity.INFORMATION,
            Confidence.CERTAIN);
    }

    public static IssueSpec graphqlIntrospection(String url) {
        return new IssueSpec(
            PREFIX + "GraphQL introspection enabled",
            "The GraphQL endpoint <code>" + esc(url) + "</code> answered a full introspection query.",
            "Disable introspection in production or restrict it to authenticated administrators.",
            "Introspection discloses the whole schema, including hidden queries and mutations.",
            Severity.LOW,
            Confidence.CERTAIN);
    }

    static boolean originDependent(CorsFinding.IssueType t) {
        return switch (t) {
            case REFLECTED_ORIGIN, REFLECTED_ORIGIN_CREDENTIALS,
                 TRUSTED_SUBDOMAIN, TRUSTED_SUBDOMAIN_CREDENTIALS -> true;
            default -> false;
        };
    }

    static Severity severityOf(String s) {
        if (s == null) return Severity.INFORMATION;
        return switch (s.toUpperCase(java.util.Locale.ROOT)) {
            case "CRITICAL", "HIGH" -> Severity.HIGH;   // Burp has no "critical"
            case "MEDIUM" -> Severity.MEDIUM;
            case "LOW" -> Severity.LOW;
            default -> Severity.INFORMATION;
        };
    }

    private static String worse(String a, String b) {
        return rank(b) > rank(a) ? b : a;
    }

    private static int rank(String s) {
        if (s == null) return 0;
        return switch (s.toUpperCase(java.util.Locale.ROOT)) {
            case "CRITICAL" -> 4; case "HIGH" -> 3; case "MEDIUM" -> 2; case "LOW" -> 1; default -> 0;
        };
    }

    static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
