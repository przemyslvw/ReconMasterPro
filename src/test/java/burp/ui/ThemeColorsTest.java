package burp.ui;

import burp.ui.utils.ThemeColors;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;

import static org.junit.jupiter.api.Assertions.*;

/** Row colours must stay readable in Burp's dark theme (light text on light pastel was not). */
class ThemeColorsTest {

    private static double luminance(Color c) {
        double[] v = {c.getRed() / 255.0, c.getGreen() / 255.0, c.getBlue() / 255.0};
        for (int i = 0; i < 3; i++) v[i] = v[i] <= 0.03928 ? v[i] / 12.92 : Math.pow((v[i] + 0.055) / 1.055, 2.4);
        return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
    }

    private static double contrast(Color a, Color b) {
        double x = luminance(a), y = luminance(b);
        return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
    }

    @Test
    void severityRowsMeetWcagAaContrastInDarkAndLightTables() {
        for (Color tableBg : new Color[]{new Color(0x2B, 0x2B, 0x2B), Color.WHITE}) {
            JTable table = new JTable();
            table.setBackground(tableBg);
            table.setForeground(tableBg.equals(Color.WHITE) ? Color.BLACK : new Color(0xCC, 0xCC, 0xCC));
            for (String level : new String[]{"CRITICAL", "HIGH", "MEDIUM", "LOW", null}) {
                Component cell = new DefaultTableCellRenderer();
                ThemeColors.paintSeverity(cell, table, level);
                double ratio = contrast(cell.getForeground(), cell.getBackground());
                assertTrue(ratio >= 4.5, level + " on " + tableBg + ": contrast " + ratio);
            }
        }
    }
}
