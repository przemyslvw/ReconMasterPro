package burp;

import burp.api.montoya.EnhancedCapability;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Burp AI use must be declared so Burp offers the per-extension "Use AI" switch. */
class ReconMasterProCapabilitiesTest {
    @Test
    void declaresAiFeatures() {
        assertTrue(new ReconMasterPro().enhancedCapabilities().contains(EnhancedCapability.AI_FEATURES));
    }
}
