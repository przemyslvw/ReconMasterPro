package burp.scanner;

import burp.models.*;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Mapping of findings to Burp Scanner issues (the AuditIssue factory itself needs Burp). */
class IssueSpecTest {

    @Test
    void criticalMapsToHighBecauseBurpHasNoCritical() {
        CorsFinding f = new CorsFinding(CorsFinding.IssueType.REFLECTED_ORIGIN_CREDENTIALS, "a.example", "https://a.example/x", "GET");
        f.responseAcao = "https://evil.attacker.com";
        f.responseAcac = "true";
        f.testedOrigin = "https://evil.attacker.com";
        f.activeProbe = true;
        IssueSpec s = IssueSpec.cors(f);
        assertEquals(IssueSpec.Severity.HIGH, s.severity());
        assertEquals(IssueSpec.Confidence.CERTAIN, s.confidence());
        assertTrue(s.name().startsWith("[ReconMaster] CORS"));
    }

    @Test
    void secretIssueNeverContainsFullValue() {
        Secret sec = new Secret("AWS Access Key", "HIGH", "AKIAIOSFODNN7HFXJMYQ",
            "key = " + Secret.redact("AKIAIOSFODNN7HFXJMYQ"), "a.example", "/app.js", "regex");
        IssueSpec s = IssueSpec.secret(sec);
        assertFalse(s.detail().contains("AKIAIOSFODNN7HFXJMYQ"), s.detail());
        assertTrue(s.detail().contains(sec.value));
    }

    @Test
    void trafficValuesAreHtmlEscaped() {
        CorsFinding f = new CorsFinding(CorsFinding.IssueType.WILDCARD_ORIGIN, "a.example", "https://a.example/", "GET");
        f.responseAcao = "<img src=x onerror=alert(1)>";
        assertFalse(IssueSpec.cors(f).detail().contains("<img"));
    }

    @Test
    void vulnerableComponentTakesWorstCveSeverity() {
        Technology t = new Technology("jQuery", "JavaScript Library", "a.example");
        t.version = "1.12.4";
        t.detectedBy = "body";
        CveEntry low = new CveEntry(); low.cve_id = "CVE-1"; low.severity = "LOW"; low.description = "x";
        CveEntry crit = new CveEntry(); crit.cve_id = "CVE-2"; crit.severity = "CRITICAL"; crit.description = "y";
        t.cves.add(low);
        t.cves.add(crit);
        IssueSpec s = IssueSpec.vulnerableComponent(t);
        assertEquals(IssueSpec.Severity.HIGH, s.severity());
        assertEquals(IssueSpec.Confidence.TENTATIVE, s.confidence());
        assertTrue(s.detail().contains("CVE-2"));
    }

    @Test
    void passiveAndActiveWildcardFindingsHaveSameDetail() {
        CorsFinding passive = new CorsFinding(CorsFinding.IssueType.WILDCARD_ORIGIN, "a", "https://a/x", "GET");
        passive.responseAcao = "*";
        CorsFinding active = new CorsFinding(CorsFinding.IssueType.WILDCARD_ORIGIN, "a", "https://a/x", "GET");
        active.responseAcao = "*";
        active.testedOrigin = "https://evil.attacker.com";
        assertEquals(IssueSpec.cors(passive).detail(), IssueSpec.cors(active).detail());
    }

    @Test
    void secretDetailDoesNotDependOnVolatileContext() {
        Secret a = new Secret("AWS", "HIGH", "AKIAIOSFODNN7HFXJMYQ", "csrf=111", "h", "/u", "regex");
        Secret b = new Secret("AWS", "HIGH", "AKIAIOSFODNN7HFXJMYQ", "csrf=222", "h", "/u", "regex");
        assertEquals(IssueSpec.secret(a).detail(), IssueSpec.secret(b).detail());
    }

    @Test
    void cloudIssueDetailIsPerBucketNotPerObject() {
        CloudAsset one = new CloudAsset(CloudProvider.S3, "assets", "https://assets.s3.amazonaws.com/a.png?X-Amz-Signature=1", "https://h/", "body");
        CloudAsset two = new CloudAsset(CloudProvider.S3, "assets", "https://assets.s3.amazonaws.com/b.css", "https://h/x", "header-csp");
        assertEquals(IssueSpec.cloudAsset(one).detail(), IssueSpec.cloudAsset(two).detail());
    }
}
