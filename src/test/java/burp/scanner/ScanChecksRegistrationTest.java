package burp.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Scanner checks: registered on Professional only; distinct findings are not merged. */
class ScanChecksRegistrationTest {

    @SuppressWarnings("unchecked")
    private static <T> T stub(Class<T> type, java.util.function.Function<String, Object> answer) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
            (p, m, a) -> answer.apply(m.getName()));
    }

    private static MontoyaApi api(BurpSuiteEdition edition, AtomicInteger registrations) {
        Object version = stub(burp.api.montoya.core.Version.class, n -> "edition".equals(n) ? edition : null);
        Object suite = stub(burp.api.montoya.burpsuite.BurpSuite.class, n -> "version".equals(n) ? version : null);
        Object scanner = stub(burp.api.montoya.scanner.Scanner.class, n -> {
            if (n.startsWith("register")) registrations.incrementAndGet();
            return null;
        });
        Object logging = stub(burp.api.montoya.logging.Logging.class, n -> null);
        return stub(MontoyaApi.class, n -> switch (n) {
            case "burpSuite" -> suite;
            case "scanner" -> scanner;
            case "logging" -> logging;
            default -> null;
        });
    }

    @Test
    void registersOnlyOnProfessional() {
        AtomicInteger pro = new AtomicInteger();
        assertTrue(ScanChecks.registerIfProfessional(api(BurpSuiteEdition.PROFESSIONAL, pro), null, null, null));
        assertEquals(2, pro.get());

        AtomicInteger community = new AtomicInteger();
        assertFalse(ScanChecks.registerIfProfessional(api(BurpSuiteEdition.COMMUNITY_EDITION, community), null, null, null));
        assertEquals(0, community.get());
    }

    private static AuditIssue issue(String name, String url, String detail) {
        return stub(AuditIssue.class, n -> switch (n) {
            case "name" -> name;
            case "baseUrl" -> url;
            case "detail" -> detail;
            default -> null;
        });
    }

    @Test
    void secondSecretOfSameTypeIsKept() {
        assertEquals(ConsolidationAction.KEEP_BOTH, ScanChecks.consolidate(
            issue("[ReconMaster] Exposed secret: AWS", "https://a/x", "AKIAI..."),
            issue("[ReconMaster] Exposed secret: AWS", "https://a/x", "AKIAJ...")));
        assertEquals(ConsolidationAction.KEEP_EXISTING, ScanChecks.consolidate(
            issue("n", "https://a/x", "same"), issue("n", "https://a/x", "same")));
    }
}
