// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

import javax.swing.Painter;
import javax.swing.UIDefaults;
import javax.swing.UIManager;
import java.awt.AWTEvent;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.event.WindowEvent;
import java.awt.geom.Path2D;

/** The one and only theme. Java's own Nimbus look is used on every system, because the native looks cannot be dark. */
final class Dark {
	static final Color LINE = new Color(0x3A3D42), TEXT = new Color(0xE6E7E9), FAINT = new Color(0x8D929A);
	private static final Color FIELD = new Color(0x2E3136), BUTTON = new Color(0x3A3E45), HOVER = new Color(0x4A4F58), PRESSED = new Color(0x2F5D8C),
		EDGE = new Color(0x50555E), FOCUS = new Color(0x64A8F0), PANEL = new Color(0x26282C), MENU = new Color(0x2B2D31);

	private Dark() {}

	interface Dwm extends Library {
		int DwmSetWindowAttribute(Pointer window, int attribute, IntByReference value, int size);
	}

	interface User32 extends Library {
		boolean SetWindowPos(Pointer window, Pointer after, int x, int y, int width, int height, int flags);
	}

	static void install() {
		Object[] colors = {
			"control", 0x26282C, "info", 0x33363B, "nimbusBase", 0x24466B, "nimbusBlueGrey", 0x41454C, "nimbusBorder", 0x4A4E55,
			"nimbusLightBackground", 0x1A1B1E, "nimbusSelectionBackground", 0x2F5D8C, "nimbusSelection", 0x2F5D8C, "nimbusSelectedText", 0xFFFFFF,
			"nimbusDisabledText", 0x858A92, "nimbusFocus", 0x64A8F0, "nimbusOrange", 0x4A90D9, "nimbusInfoBlue", 0x64A8F0,
			"text", 0xE6E7E9, "controlText", 0xE6E7E9, "infoText", 0xE6E7E9, "menuText", 0xE6E7E9, "textForeground", 0xE6E7E9,
		};
		for (int i = 0; i < colors.length; i += 2) UIManager.put(colors[i], new Color((Integer) colors[i + 1]));
		try { UIManager.setLookAndFeel("javax.swing.plaf.nimbus.NimbusLookAndFeel"); }
		catch (Exception e) { throw new IllegalStateException(e); } // part of every Java
		flatten(UIManager.getLookAndFeelDefaults());
		UIManager.put("Table.alternateRowColor", new Color(0x212327));
		if (Main.WINDOWS) {
			UIManager.getLookAndFeelDefaults().put("defaultFont", new Font("Segoe UI", Font.PLAIN, 12));
			Toolkit.getDefaultToolkit().addAWTEventListener(e -> {
				if (e.getID() == WindowEvent.WINDOW_OPENED) darkenTitleBar(((WindowEvent) e).getWindow());
			}, AWTEvent.WINDOW_EVENT_MASK);
		}
	}

	/** Nimbus derives glossy, much lighter shades from the colors above, so its painters are replaced by flat ones. */
	private static void flatten(UIDefaults defaults) {
		for (Object key : defaults.keySet().toArray()) {
			String k = String.valueOf(key);
			boolean hover = k.contains("MouseOver"), pressed = k.contains("Pressed") || k.contains("Selected"), focused = k.contains("Focused");
			Painter<Object> painter = null;
			if (k.endsWith("textForeground") && !k.contains("Disabled")) {
				if (k.startsWith("Button[") || k.startsWith("ComboBox") || k.startsWith("MenuItem") || k.startsWith("TableHeader")) defaults.put(key, TEXT);
			}
			else if (k.endsWith("backgroundPainter")) {
				Color edge = focused ? FOCUS : EDGE;
				if (k.startsWith("Button[") || k.startsWith("ToggleButton[")) painter = box(pressed ? PRESSED : hover ? HOVER : k.contains("Disabled") ? PANEL : BUTTON, edge, 2);
				else if (k.startsWith("ComboBox[")) painter = box(hover ? BUTTON : FIELD, edge, 2);
				else if (k.startsWith("ComboBox:\"ComboBox.arrowButton\"")) painter = (g, c, w, h) -> { };
				else if (k.startsWith("TableHeader:")) painter = header(hover || pressed ? BUTTON : FIELD);
				else if (k.startsWith("PopupMenu[")) painter = box(MENU, EDGE, 0);
				else if (k.startsWith("ProgressBar[")) painter = fill(FIELD);
				else if (k.startsWith("ScrollBar:ScrollBarTrack")) painter = fill(PANEL);
				else if (k.startsWith("ScrollBar:ScrollBarThumb")) painter = box(hover || pressed ? EDGE : HOVER, PANEL, 2);
			}
			else if (k.endsWith("foregroundPainter")) {
				if (k.startsWith("ProgressBar[")) painter = fill(FOCUS);
				else if (k.startsWith("ComboBox:\"ComboBox.arrowButton\"")) painter = triangle(65, 28, 65, 72, 35, 50); // points left, Nimbus turns it down
			}
			else if (k.endsWith("cendingSortIconPainter")) painter = k.contains("descending") ? triangle(0, 10, 100, 10, 50, 90) : triangle(0, 90, 100, 90, 50, 10);
			if (painter != null) defaults.put(key, painter);
		}
		defaults.put("MenuItem.foreground", TEXT);
	}

	private static Painter<Object> fill(Color color) {
		return (g, c, w, h) -> {
			g.setColor(color);
			g.fillRect(0, 0, w, h);
		};
	}

	private static Painter<Object> header(Color color) {
		return (g, c, w, h) -> {
			g.setColor(color);
			g.fillRect(0, 0, w, h);
			g.setColor(EDGE);
			g.fillRect(w - 1, 3, 1, h - 6);
			g.fillRect(0, h - 1, w, 1);
		};
	}

	private static Painter<Object> box(Color color, Color edge, int inset) {
		return (g, c, w, h) -> {
			g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
			int round = inset == 0 ? 0 : 6;
			g.setColor(edge);
			g.fillRoundRect(inset, inset, w - 2 * inset, h - 2 * inset, round, round);
			g.setColor(color);
			g.fillRoundRect(inset + 1, inset + 1, w - 2 * inset - 2, h - 2 * inset - 2, round, round);
		};
	}

	private static Painter<Object> triangle(int... percent) {
		return (g, c, w, h) -> {
			g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
			g.setColor(TEXT);
			Path2D path = new Path2D.Float();
			path.moveTo(percent[0] * w / 100f, percent[1] * h / 100f);
			path.lineTo(percent[2] * w / 100f, percent[3] * h / 100f);
			path.lineTo(percent[4] * w / 100f, percent[5] * h / 100f);
			path.closePath();
			g.fill(path);
		};
	}

	/** Windows draws the title bar itself and has to be asked. An old Windows that cannot do it keeps a light one. */
	private static void darkenTitleBar(Window window) {
		try {
			Pointer handle = Native.getWindowPointer(window);
			Dwm dwm = Native.load("dwmapi", Dwm.class);
			// the number of the "immersive dark mode" attribute was 19 in Windows 10 before version 2004
			if (dwm.DwmSetWindowAttribute(handle, 20, new IntByReference(1), 4) != 0)
				dwm.DwmSetWindowAttribute(handle, 19, new IntByReference(1), 4);
			// no move, no resize, no reorder, no activation: only redraw the frame
			Native.load("user32", User32.class).SetWindowPos(handle, null, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020);
		}
		catch (RuntimeException | LinkageError ignored) { /* only looks */ }
	}
}
