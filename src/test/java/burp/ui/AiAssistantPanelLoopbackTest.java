package burp.ui;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Only a loopback Ollama URL may skip the data-transfer confirmation. */
class AiAssistantPanelLoopbackTest {

    @Test
    void loopbackUrlsSkipConfirmation() {
        assertTrue(AiAssistantPanel.isLoopback("http://localhost:11434/v1"));
        assertTrue(AiAssistantPanel.isLoopback("http://127.0.0.1:11434/v1"));
        assertTrue(AiAssistantPanel.isLoopback("http://[::1]:11434/v1"));
    }

    @Test
    void remoteOrLookalikeUrlsRequireConfirmation() {
        assertFalse(AiAssistantPanel.isLoopback("http://gpu-box.lan:11434/v1"));
        assertFalse(AiAssistantPanel.isLoopback("http://localhost.attacker.com/v1"));
        assertFalse(AiAssistantPanel.isLoopback("not a url"));
        assertFalse(AiAssistantPanel.isLoopback("http://10.0.0.5:11434"));
    }

    @Test
    void namesThatOnlyStartWith127AreNotLoopback() {
        assertFalse(AiAssistantPanel.isLoopback("http://127.attacker.com:11434/v1"));
        assertFalse(AiAssistantPanel.isLoopback("http://127.0.0.1.nip.io/v1"));
        assertTrue(AiAssistantPanel.isLoopback("http://127.1.2.3:11434/v1"));
    }

    @Test
    void consentDependsOnMaskingState() {
        String on = AiAssistantPanel.consentKey(burp.utils.AiProvider.GOOGLE, "g", true, true);
        assertNotEquals(on, AiAssistantPanel.consentKey(burp.utils.AiProvider.GOOGLE, "g", false, true));
        assertNotEquals(on, AiAssistantPanel.consentKey(burp.utils.AiProvider.GOOGLE, "g", true, false));
        assertNotEquals(on, AiAssistantPanel.consentKey(burp.utils.AiProvider.DEEPSEEK, "g", true, true));
    }

    @Test
    void unavailableBurpAiIsReportedBeforeAnyConsent() {
        assertNotNull(AiAssistantPanel.providerUnavailableReason(burp.utils.AiProvider.BURP_AI, false));
        assertNull(AiAssistantPanel.providerUnavailableReason(burp.utils.AiProvider.BURP_AI, true));
        assertNull(AiAssistantPanel.providerUnavailableReason(burp.utils.AiProvider.GOOGLE, false));
    }
}
