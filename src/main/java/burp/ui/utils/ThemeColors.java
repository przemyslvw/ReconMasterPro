package burp.ui.utils;

import javax.swing.*;
import java.awt.Color;

public class ThemeColors {

    public static Color background() {
        Color c = UIManager.getColor("TextPane.background");
        if (c == null) c = UIManager.getColor("Panel.background");
        return c != null ? c : Color.WHITE;
    }

    public static Color foreground() {
        Color c = UIManager.getColor("TextPane.foreground");
        if (c == null) c = UIManager.getColor("Label.foreground");
        return c != null ? c : Color.BLACK;
    }

    public static boolean isDark() {
        Color bg = background();
        return (bg.getRed() + bg.getGreen() + bg.getBlue()) / 3 < 128;
    }

    /**
     * Paints a table cell for a severity level ("CRITICAL", "HIGH", "MEDIUM", "LOW"; anything
     * else = no highlight). Background and text colour are chosen together: Burp's dark theme
     * has light text, so the light pastel backgrounds used before made rows unreadable.
     */
    public static void paintSeverity(java.awt.Component c, JTable table, String level) {
        boolean dark = isDark(table.getBackground());
        Color bg = severityBackground(level, dark);
        if (bg == null) {
            c.setBackground(table.getBackground());
            c.setForeground(table.getForeground());
        } else {
            c.setBackground(bg);
            c.setForeground(dark ? new Color(0xEE, 0xEE, 0xEE) : new Color(0x1A, 0x1A, 0x1A));
        }
    }

    static Color severityBackground(String level, boolean dark) {
        if (level == null) return null;
        switch (level) {
            case "CRITICAL": return dark ? new Color(0x6B, 0x26, 0x26) : new Color(0xFF, 0xA8, 0xA8);
            case "HIGH":     return dark ? new Color(0x6B, 0x3D, 0x1E) : new Color(0xFF, 0xCC, 0x99);
            case "MEDIUM":   return dark ? new Color(0x5C, 0x52, 0x1C) : new Color(0xFF, 0xEE, 0xAA);
            case "LOW":      return dark ? new Color(0x26, 0x4D, 0x2E) : new Color(0xD5, 0xEB, 0xD5);
            default:         return null;
        }
    }

    static boolean isDark(Color bg) {
        return bg != null && (bg.getRed() + bg.getGreen() + bg.getBlue()) / 3 < 128;
    }

    /** Readable link colour for HTML shown in Swing (default blue is unreadable on dark). */
    public static String linkColorHex() {
        return isDark() ? "#6cb6ff" : "#0645ad";
    }

    /** A foreground colour lifted for dark backgrounds (for coloured text on the default background). */
    public static Color readable(Color c) {
        if (!isDark()) return c;
        float[] hsb = Color.RGBtoHSB(c.getRed(), c.getGreen(), c.getBlue(), null);
        return Color.getHSBColor(hsb[0], Math.min(hsb[1], 0.55f), Math.max(hsb[2], 0.85f));
    }

    public static String toHex(Color c) {
        return String.format("#%02x%02x%02x", c.getRed(), c.getGreen(), c.getBlue());
    }
}
