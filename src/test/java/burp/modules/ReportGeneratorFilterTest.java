package burp.modules;

import burp.models.*;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Regression: a report for one target must not contain findings of other hosts. */
class ReportGeneratorFilterTest {

    private final ReportGenerator generator = new ReportGenerator(
        () -> List.of(
            new Endpoint("client-a.pl", "GET", "/a", 200),
            new Endpoint("api.client-a.pl", "GET", "/api", 200),
            new Endpoint("client-b.com", "GET", "/b", 200),
            new Endpoint("xclient-a.pl", "GET", "/x", 200)),
        () -> List.of(
            new Technology("nginx", "Web Server", "client-a.pl"),
            new Technology("IIS", "Web Server", "client-b.com")),
        () -> List.of(
            new Secret("AWS", "HIGH", "AKIAIOSFODNN7HFXJMYQ", "ctx", "client-b.com", "/s", "regex")),
        () -> List.of(
            new CorsFinding(CorsFinding.IssueType.REFLECTED_ORIGIN, "client-b.com", "https://client-b.com/c", "GET")),
        () -> List.of(
            new CloudAsset(CloudProvider.S3, "a-bucket", "https://a-bucket.s3.amazonaws.com", "https://client-a.pl:8443/page", "body"),
            new CloudAsset(CloudProvider.S3, "b-bucket", "https://b-bucket.s3.amazonaws.com", "https://client-b.com/page", "body")),
        () -> List.of(
            new GraphQLEndpoint("client-b.com", "https://client-b.com/graphql", "path"))
    );

    @Test
    void targetFilterKeepsOnlyTargetAndSubdomains() {
        ReportData d = generator.snapshot("Client-A.pl");

        assertEquals("client-a.pl", d.targetHost);
        assertEquals(2, d.endpoints.size());
        assertTrue(d.endpoints.stream().noneMatch(e -> e.host.contains("client-b") || e.host.startsWith("xclient")));
        assertEquals(1, d.technologies.size());
        assertTrue(d.secrets.isEmpty());
        assertTrue(d.corsFindings.isEmpty());
        assertEquals(1, d.cloudAssets.size());
        assertEquals("a-bucket", d.cloudAssets.get(0).bucketOrAccount);
        assertTrue(d.graphqlEndpoints.isEmpty());
    }

    @Test
    void targetGivenAsUrlIsNormalised() {
        ReportData d = generator.snapshot("https://client-b.com/login?x=1");
        assertEquals("client-b.com", d.targetHost);
        assertEquals(1, d.secrets.size());
        assertEquals(1, d.graphqlEndpoints.size());
    }

    @Test
    void blankTargetExportsAllHostsAndSaysSo() {
        ReportData d = generator.snapshot("  ");
        assertEquals(ReportGenerator.ALL_HOSTS_LABEL, d.targetHost);
        assertEquals(4, d.endpoints.size());
    }

    @Test
    void normalizeHostHandlesPortsUserinfoAndTrailingDot() {
        assertEquals("a.pl", ReportGenerator.normalizeHost("https://user@A.pl.:8443/x"));
        assertEquals("::1", ReportGenerator.normalizeHost("http://[::1]:8080/"));
        assertFalse(ReportGenerator.matchesTarget("evil-a.pl", "a.pl"));
    }

    @Test
    void bareIpv6AndPortedHostsNormalise() {
        assertEquals("::1", ReportGenerator.normalizeHost("::1"));
        assertEquals("2001:db8::1", ReportGenerator.normalizeHost("2001:db8::1"));
        assertEquals("localhost", ReportGenerator.normalizeHost("localhost:8080"));
    }

    @Test
    void unparseableTargetIsRejectedInsteadOfExportingAllHosts() {
        for (String bad : new String[]{"https://", ":8080", ".", "[]"}) {
            assertThrows(IllegalArgumentException.class, () -> generator.snapshot(bad), bad);
        }
    }
}
