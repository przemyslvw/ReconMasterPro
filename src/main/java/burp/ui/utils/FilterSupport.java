package burp.ui.utils;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Shared behaviour of the table search fields. */
public final class FilterSupport {

    /** Delay after the last keystroke before the filter is applied. */
    static final int DEBOUNCE_MS = 150;

    private FilterSupport() {}

    /**
     * Runs {@code apply} on the EDT once typing pauses for {@value #DEBOUNCE_MS} ms, instead
     * of compiling a regex and re-filtering the table on every keystroke.
     */
    public static void onTextChanged(JTextField field, Runnable apply) {
        Timer timer = new Timer(DEBOUNCE_MS, e -> apply.run());
        timer.setRepeats(false);
        field.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e)  { timer.restart(); }
            @Override public void removeUpdate(DocumentEvent e)  { timer.restart(); }
            @Override public void changedUpdate(DocumentEvent e) { /* attribute changes only */ }
        });
    }

    /**
     * Case-insensitive row filter. Text that is not a valid regex (e.g. "[" or "a(b")
     * is matched literally instead of throwing PatternSyntaxException on the EDT.
     */
    public static <M, I> RowFilter<M, I> caseInsensitive(String text, int... columns) {
        return RowFilter.regexFilter(toRegex(text), columns);
    }

    static String toRegex(String text) {
        String regex = "(?i)" + text;
        try {
            Pattern.compile(regex);
            return regex;
        } catch (PatternSyntaxException e) {
            return "(?i)" + Pattern.quote(text);
        }
    }
}
