package burp.scanner;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Regression: issue locations must consolidate (no issue per query value or per crawled URL). */
class ScanChecksLocationTest {

    @Test
    void resourceUrlDropsQueryAndFragment() {
        assertEquals("https://a.example/search", ScanChecks.resourceUrl("https://a.example/search?q=a"));
        assertEquals(ScanChecks.resourceUrl("https://a.example/search?q=a"),
                     ScanChecks.resourceUrl("https://a.example/search?q=b#x"));
    }

    @Test
    void hostRootOmitsDefaultPorts() {
        assertEquals("https://a.example/", ScanChecks.hostRootUrl(true, "a.example", 443));
        assertEquals("http://a.example/", ScanChecks.hostRootUrl(false, "a.example", 80));
        assertEquals("https://a.example:8443/", ScanChecks.hostRootUrl(true, "a.example", 8443));
    }
}
