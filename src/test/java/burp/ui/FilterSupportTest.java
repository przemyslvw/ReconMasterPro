package burp.ui;

import burp.ui.utils.FilterSupport;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;

import static org.junit.jupiter.api.Assertions.*;

/** Regression: invalid regex in a search field threw PatternSyntaxException on the EDT. */
class FilterSupportTest {

    @Test
    void invalidRegexIsMatchedLiterally() {
        DefaultTableModel model = new DefaultTableModel(new Object[][]{{"a[b"}, {"ab"}}, new Object[]{"c"});
        TableRowSorter<DefaultTableModel> sorter = new TableRowSorter<>(model);
        assertDoesNotThrow(() -> sorter.setRowFilter(FilterSupport.caseInsensitive("a[", 0)));
        assertEquals(1, sorter.getViewRowCount());
    }

    @Test
    void validRegexStillWorksCaseInsensitively() {
        DefaultTableModel model = new DefaultTableModel(new Object[][]{{"Admin"}, {"user"}}, new Object[]{"c"});
        TableRowSorter<DefaultTableModel> sorter = new TableRowSorter<>(model);
        sorter.setRowFilter(FilterSupport.caseInsensitive("^adm", 0));
        assertEquals(1, sorter.getViewRowCount());
    }

    @Test
    void filterRunsOnceAfterTypingPauses() throws Exception {
        java.util.concurrent.atomic.AtomicInteger runs = new java.util.concurrent.atomic.AtomicInteger();
        JTextField field = new JTextField();
        SwingUtilities.invokeAndWait(() -> {
            FilterSupport.onTextChanged(field, runs::incrementAndGet);
            for (char c : "admin".toCharArray()) field.setText(field.getText() + c);
        });
        Thread.sleep(600);
        SwingUtilities.invokeAndWait(() -> {});
        assertEquals(1, runs.get());
    }
}
