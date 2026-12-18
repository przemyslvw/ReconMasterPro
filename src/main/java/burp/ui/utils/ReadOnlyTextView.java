package burp.ui.utils;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;

/**
 * Read-only detail view for finding metadata. Inside Burp it is Burp's own raw editor
 * (theme, line numbers, built-in search); outside Burp (unit tests) a plain text area.
 */
public final class ReadOnlyTextView {

    private final RawEditor editor;
    private final JTextArea fallback;
    private final Component component;

    public ReadOnlyTextView(MontoyaApi api, String initialText) {
        RawEditor created = null;
        if (api != null) {
            try {
                created = api.userInterface().createRawEditor(EditorOptions.READ_ONLY, EditorOptions.WRAP_LINES);
                created.setContents(bytes(initialText));   // probes ByteArray support too
                if (created.uiComponent() == null) created = null;
            } catch (RuntimeException | LinkageError e) {
                created = null;
            }
        }
        this.editor = created;
        if (editor != null) {
            this.fallback = null;
            this.component = editor.uiComponent();
        } else {
            this.fallback = new JTextArea(initialText == null ? "" : initialText);
            fallback.setEditable(false);
            fallback.setLineWrap(true);
            fallback.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            this.component = new JScrollPane(fallback);
        }
    }

    public Component component() {
        return component;
    }

    /** Replaces the content and scrolls to the top. Call on the EDT. */
    public void setText(String text) {
        if (editor != null) {
            editor.setContents(bytes(text));
            editor.setCaretPosition(0);
        } else {
            fallback.setText(text == null ? "" : text);
            fallback.setCaretPosition(0);
        }
    }

    public String getText() {
        if (editor != null) {
            return new String(editor.getContents().getBytes(), StandardCharsets.UTF_8);
        }
        return fallback.getText();
    }

    private static ByteArray bytes(String text) {
        return ByteArray.byteArray((text == null ? "" : text).getBytes(StandardCharsets.UTF_8));
    }
}
