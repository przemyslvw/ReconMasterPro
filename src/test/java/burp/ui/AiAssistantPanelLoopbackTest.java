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
}
