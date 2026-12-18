package burp.ui;

import burp.ui.utils.ReadOnlyTextView;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Outside Burp the detail view falls back to a read-only text area. */
class ReadOnlyTextViewTest {

    @Test
    void fallbackWithoutBurpKeepsTextAndComponent() {
        ReadOnlyTextView view = new ReadOnlyTextView(null, "initial");
        assertNotNull(view.component());
        assertEquals("initial", view.getText());
        view.setText("CVE-2024-0001\nline 2");
        assertEquals("CVE-2024-0001\nline 2", view.getText());
        view.setText(null);
        assertEquals("", view.getText());
    }
}
