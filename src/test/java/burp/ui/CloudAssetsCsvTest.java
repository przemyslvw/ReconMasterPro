package burp.ui;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Cloud panel CSV export: quotes escaped (RFC 4180); URL redaction is UrlRedaction's job. */
class CloudAssetsCsvTest {
    @Test
    void quotesAreDoubledAndFieldIsQuoted() {
        assertEquals("\"a\"\"b\"", CloudAssetsPanel.csv("a\"b"));
        assertEquals("\"\"", CloudAssetsPanel.csv(null));
    }

    @Test
    void presignedUrlCredentialsAreRedacted() {
        String u = burp.utils.UrlRedaction.redactQuery("https://b.s3.amazonaws.com/f?AWSAccessKeyId=AKIAIOSFODNN7HFXJMYQ&Signature=zz");
        assertFalse(u.contains("AKIA") || u.contains("zz"), u);
    }
}
