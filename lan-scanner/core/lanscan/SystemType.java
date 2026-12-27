// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The system a device probably runs, with its logo, or the kind of device where that says more. The four logos come from Simple Icons 11.0.0 (public domain, CC0);
 * they are trademarks of their owners. The other pictures are drawn for this program.
 */
public enum SystemType {
	WINDOWS("Windows", "M0 0L11.38 0L11.38 11.37L0 11.37ZM12.62 0L24 0L24 11.37L12.62 11.37ZM0 12.62L11.38 12.62L11.38 24L0 24ZM12.62 12.62L24 12.62L24 24L12.62 24"),
	APPLE("Apple (macOS, iOS or similar)", "M12.15 6.9C11.2 6.9 9.74 5.82 8.19 5.86C6.15 5.88 4.28 7.04 3.23 8.87C1.11 12.54 2.68 17.97 4.75 20.96C5.76 22.41 6.96 24.05 8.54 24C10.06 23.93 10.63"
			+ " 23.01 12.48 23.01C14.31 23.01 14.83 24 16.44 23.96C18.07 23.93 19.11 22.48 20.11 21.01C21.27 19.32 21.75 17.69 21.77 17.6C21.74 17.58 18.59 16.38 18."
			+ "55 12.74C18.53 9.7 21.04 8.25 21.15 8.18C19.72 6.09 17.53 5.86 16.76 5.81C14.76 5.65 13.09 6.9 12.15 6.9ZM15.53 3.83C16.37 2.82 16.93 1.4 16.77 0C15.5"
			+ "7 0.05 14.11 0.81 13.24 1.82C12.46 2.71 11.79 4.16 11.97 5.53C13.31 5.64 14.68 4.84 15.53 3.83"),
	ANDROID("Android", "M18.44 5.56C17.76 6.73 17.09 7.89 16.41 9.06C16.38 9.04 16.34 9.03 16.3 9.01C14.48 8.32 12.82 8.21 11.88 8.23C10.03 8.25 8.53 8.69 7.62 9.05C7.54 8.9 "
			+ "5.87 6.03 5.6 5.56C5.56 5.49 5.51 5.43 5.46 5.37C5.13 5.01 4.55 4.88 4.08 5.17C3.6 5.45 3.37 6.1 3.69 6.67C5.64 10.04 3.59 6.45 5.64 10.03C5.66 10.06 "
			+ "5.14 10.29 4.25 11.04C2.9 12.18 0.45 14.77 0 18.99L24 18.99C23.88 17.88 23.63 16.89 23.25 15.92C22.51 14.01 21.41 12.63 20.51 11.74C19.87 11.1 19.15 1"
			+ "0.53 18.38 10.05C19.04 8.93 19.69 7.79 20.35 6.67C20.56 6.3 20.54 5.87 20.34 5.55C20.16 5.24 19.84 5.04 19.49 5.01C18.97 4.96 18.55 5.33 18.44 5.56ZM1"
			+ "8.4 14.02C18.79 14.61 18.72 15.35 18.24 15.67C17.76 15.99 17.06 15.77 16.66 15.18C16.27 14.58 16.34 13.85 16.82 13.53C17.29 13.21 18 13.42 18.4 14.02Z"
			+ "M7.21 13.53C7.69 13.85 7.76 14.59 7.36 15.18C6.97 15.77 6.26 15.99 5.78 15.67C5.3 15.35 5.23 14.61 5.62 14.02C6.02 13.42 6.73 13.21 7.21 13.53Z"),
	LINUX("Linux or similar", "M12.5 0C12.35 0 12.19 0.01 12.02 0.02C7.8 0.35 8.92 4.83 8.85 6.32C8.78 7.41 8.55 8.27 7.8 9.34C6.92 10.39 5.68 12.09 5.09 13.86C4.81 14.69 4.68 15.54"
			+ " 4.8 16.35C4.76 16.39 4.72 16.43 4.69 16.48C4.43 16.75 4.24 17.08 4.03 17.32C3.83 17.52 3.54 17.59 3.23 17.72C2.92 17.86 2.57 17.99 2.37 18.4C2.28 18."
			+ "59 2.23 18.8 2.23 19C2.23 19.2 2.26 19.4 2.29 19.54C2.35 19.94 2.41 20.27 2.33 20.51C2.08 21.19 2.05 21.66 2.22 21.99C2.4 22.33 2.76 22.46 3.16 22.6C3"
			+ ".97 22.8 5.07 22.73 5.94 23.2C6.86 23.66 7.8 23.87 8.55 23.67C9.08 23.55 9.52 23.2 9.76 22.72C10.35 22.72 10.99 22.45 12.02 22.39C12.72 22.33 13.6 22."
			+ "65 14.6 22.59C14.62 22.72 14.66 22.78 14.71 22.92L14.72 22.92C15.11 23.7 15.83 24.05 16.6 23.99C17.37 23.93 18.19 23.46 18.86 22.69C19.49 21.92 20.54 "
			+ "21.6 21.23 21.18C21.58 20.98 21.86 20.71 21.88 20.33C21.91 19.93 21.68 19.52 21.17 18.95L21.17 18.86L21.17 18.85C21 18.65 20.92 18.32 20.83 17.93C20.7"
			+ "4 17.53 20.65 17.14 20.34 16.88L20.33 16.88C20.27 16.83 20.21 16.82 20.15 16.75C20.09 16.71 20.02 16.69 19.96 16.68C20.39 15.41 20.22 14.13 19.78 12.9"
			+ "9C19.25 11.58 18.32 10.35 17.61 9.51C16.81 8.5 16.03 7.55 16.05 6.14C16.07 3.99 16.28 0.01 12.5 0ZM13.03 3.4L13.05 3.4C13.26 3.4 13.44 3.47 13.63 3.6C"
			+ "13.82 3.74 13.96 3.93 14.07 4.14C14.17 4.4 14.23 4.59 14.23 4.86C14.23 4.84 14.24 4.82 14.24 4.8L14.24 4.91C14.24 4.9 14.24 4.89 14.24 4.88L14.23 4.86"
			+ "C14.23 5.1 14.18 5.34 14.08 5.57C14.04 5.69 13.96 5.81 13.87 5.9C13.84 5.88 13.81 5.87 13.78 5.86C13.68 5.81 13.58 5.8 13.5 5.73C13.43 5.7 13.35 5.68 "
			+ "13.28 5.66C13.33 5.6 13.42 5.53 13.46 5.46C13.51 5.33 13.54 5.2 13.55 5.06L13.55 5.04C13.55 4.9 13.53 4.77 13.49 4.64C13.44 4.51 13.39 4.44 13.3 4.31C"
			+ "13.22 4.24 13.14 4.18 13.04 4.18L13.02 4.18C12.93 4.18 12.85 4.21 12.76 4.31C12.66 4.4 12.59 4.51 12.55 4.64C12.5 4.77 12.47 4.9 12.46 5.04L12.46 5.06"
			+ "C12.47 5.15 12.47 5.24 12.48 5.33C12.29 5.26 12.05 5.19 11.88 5.13C11.87 5.06 11.86 4.99 11.86 4.93L11.86 4.91C11.85 4.64 11.9 4.38 12.01 4.14C12.09 3"
			+ ".92 12.24 3.73 12.44 3.6C12.61 3.47 12.82 3.4 13.03 3.4ZM10.07 3.46L10.11 3.46C10.25 3.46 10.38 3.51 10.51 3.6C10.65 3.73 10.77 3.89 10.85 4.06C10.94 "
			+ "4.26 10.99 4.46 11 4.73L11 4.73C11.01 4.87 11.01 4.93 11 5L11 5.08C10.97 5.09 10.95 5.1 10.92 5.1C10.77 5.16 10.64 5.24 10.52 5.3C10.54 5.21 10.54 5.1"
			+ "3 10.53 5.04L10.53 5.02C10.52 4.89 10.49 4.82 10.45 4.69C10.41 4.59 10.36 4.5 10.28 4.42C10.23 4.38 10.16 4.35 10.1 4.36L10.08 4.36C10 4.36 9.95 4.4 9"
			+ ".89 4.49C9.83 4.57 9.78 4.66 9.77 4.76C9.74 4.87 9.74 4.98 9.75 5.09L9.75 5.11C9.76 5.24 9.78 5.31 9.83 5.44C9.87 5.57 9.92 5.64 9.99 5.71C10 5.72 10."
			+ "01 5.73 10.03 5.73C9.96 5.79 9.91 5.8 9.85 5.87C9.81 5.9 9.77 5.92 9.72 5.94C9.62 5.81 9.52 5.68 9.44 5.53C9.35 5.32 9.3 5.1 9.29 4.87C9.27 4.64 9.3 4"
			+ ".41 9.37 4.2C9.43 4 9.52 3.82 9.65 3.66C9.78 3.53 9.91 3.46 10.07 3.46ZM11.44 5.17C11.77 5.17 12.17 5.24 12.66 5.57C12.95 5.77 13.18 5.84 13.71 6.04L1"
			+ "3.71 6.04C13.97 6.17 14.12 6.3 14.19 6.44L14.19 6.3C14.26 6.45 14.27 6.62 14.21 6.77C14.08 7.08 13.69 7.42 13.14 7.62L13.14 7.62C12.87 7.75 12.64 7.95"
			+ " 12.37 8.08C12.09 8.22 11.78 8.38 11.36 8.35C11.2 8.36 11.05 8.34 10.91 8.28C10.8 8.22 10.69 8.16 10.59 8.09C10.39 7.95 10.22 7.75 9.97 7.62L9.97 7.62"
			+ "L9.97 7.62C9.57 7.37 9.35 7.1 9.28 6.91C9.21 6.64 9.28 6.44 9.48 6.31C9.7 6.17 9.86 6.03 9.96 5.97C10.06 5.9 10.1 5.87 10.13 5.84L10.14 5.84L10.14 5.8"
			+ "4C10.31 5.63 10.57 5.37 10.98 5.23C11.11 5.2 11.27 5.17 11.44 5.17ZM14.24 7.31C14.6 8.73 15.44 10.79 15.98 11.79C16.26 12.32 16.83 13.44 17.08 14.81C1"
			+ "7.23 14.8 17.41 14.83 17.59 14.87C18.24 13.2 17.05 11.41 16.5 10.91C16.28 10.71 16.27 10.57 16.38 10.57C16.97 11.11 17.74 12.14 18.03 13.33C18.16 13.8"
			+ "6 18.19 14.43 18.05 15C18.11 15.03 18.18 15.06 18.25 15.07C19.28 15.6 19.66 16 19.48 16.6L19.48 16.56C19.42 16.56 19.36 16.56 19.3 16.56L19.29 16.56C1"
			+ "9.44 16.09 19.1 15.73 18.22 15.34C17.31 14.94 16.57 15 16.45 15.8C16.44 15.84 16.44 15.87 16.43 15.94C16.36 15.96 16.29 15.99 16.22 16C15.79 16.27 15."
			+ "56 16.67 15.43 17.19C15.3 17.72 15.26 18.34 15.23 19.06L15.23 19.06C15.21 19.39 15.06 19.9 14.91 20.41C13.41 21.48 11.33 21.95 9.56 20.74C9.45 20.55 9"
			+ ".31 20.37 9.16 20.21C9.08 20.09 8.99 19.97 8.88 19.88C9.06 19.88 9.22 19.85 9.35 19.81C9.49 19.74 9.6 19.62 9.66 19.48C9.77 19.21 9.66 18.78 9.32 18.3"
			+ "1C8.97 17.85 8.38 17.32 7.53 16.79C6.9 16.39 6.54 15.92 6.38 15.4C6.21 14.86 6.23 14.31 6.36 13.75C6.61 12.68 7.24 11.64 7.64 10.99C7.74 10.92 7.67 11"
			+ ".12 7.23 11.96C6.83 12.71 6.09 14.46 7.11 15.82C7.14 14.83 7.36 13.85 7.75 12.94C8.32 11.66 9.5 9.44 9.59 7.67C9.64 7.71 9.81 7.81 9.88 7.87C10.1 8.01"
			+ " 10.26 8.21 10.47 8.34C10.68 8.54 10.95 8.67 11.34 8.67C11.38 8.68 11.42 8.68 11.45 8.68C11.87 8.68 12.18 8.55 12.45 8.41C12.74 8.28 12.97 8.08 13.19 "
			+ "8.01L13.2 8.01C13.66 7.88 14.03 7.61 14.24 7.31ZM16.43 16.27C16.46 16.87 16.77 17.52 17.31 17.65C17.9 17.78 18.74 17.31 19.1 16.88L19.31 16.87C19.63 1"
			+ "6.86 19.89 16.88 20.16 17.14L20.16 17.14C20.37 17.34 20.46 17.67 20.55 18.02C20.64 18.42 20.71 18.8 20.96 19.08C21.45 19.61 21.61 19.99 21.6 20.22L21."
			+ "6 20.22L21.6 20.24L21.6 20.22C21.58 20.49 21.41 20.62 21.1 20.82C20.47 21.22 19.35 21.53 18.64 22.39C18.02 23.13 17.27 23.53 16.6 23.58C15.94 23.63 15"
			+ ".37 23.38 15.03 22.68L15.03 22.68C14.82 22.28 14.91 21.65 15.08 20.99C15.26 20.32 15.51 19.64 15.54 19.09C15.58 18.38 15.62 17.76 15.74 17.28C15.86 16"
			+ ".81 16.05 16.48 16.38 16.29L16.43 16.27ZM5.61 16.32L5.62 16.32C5.67 16.32 5.73 16.32 5.78 16.33C6.15 16.39 6.48 16.67 6.8 17.08L7.71 18.75L7.71 18.75C"
			+ "7.96 19.29 8.47 19.82 8.9 20.39C9.34 20.99 9.67 21.52 9.63 21.96L9.63 21.96C9.58 22.71 9.15 23.11 8.51 23.26C7.86 23.39 6.99 23.26 6.11 22.8C5.14 22.2"
			+ "6 3.99 22.33 3.26 22.19C2.89 22.13 2.65 21.99 2.53 21.79C2.42 21.59 2.42 21.19 2.66 20.56L2.66 20.56L2.66 20.56C2.77 20.22 2.69 19.8 2.63 19.44C2.58 1"
			+ "9.04 2.55 18.73 2.67 18.5C2.83 18.16 3.07 18.1 3.36 17.96C3.66 17.83 4 17.76 4.28 17.5L4.28 17.5L4.28 17.49C4.54 17.23 4.73 16.89 4.95 16.66C5.14 16.4"
			+ "5 5.33 16.32 5.61 16.32ZM12.77 7.24C12.34 7.45 11.83 7.78 11.28 7.78C10.74 7.78 10.31 7.51 10 7.31C9.85 7.18 9.72 7.05 9.63 6.98C9.47 6.84 9.49 6.65 9"
			+ ".56 6.65C9.66 6.66 9.68 6.78 9.75 6.85C9.85 6.91 9.97 7.05 10.11 7.18C10.41 7.38 10.79 7.65 11.28 7.65C11.77 7.65 12.33 7.38 12.68 7.18C12.87 7.04 13."
			+ "12 6.85 13.33 6.71C13.48 6.58 13.48 6.45 13.61 6.45C13.73 6.46 13.64 6.58 13.46 6.78C13.24 6.95 13.01 7.1 12.77 7.25ZM11.69 5.66L11.69 5.64C11.68 5.62"
			+ " 11.7 5.6 11.72 5.59C11.79 5.55 11.9 5.56 11.98 5.59C12.04 5.59 12.14 5.66 12.13 5.73C12.12 5.78 12.04 5.79 11.99 5.79C11.94 5.79 11.9 5.75 11.85 5.73"
			+ "C11.8 5.71 11.71 5.72 11.69 5.66ZM11.14 5.66C11.12 5.72 11.02 5.71 10.97 5.73C10.92 5.75 10.89 5.8 10.83 5.8C10.78 5.8 10.7 5.78 10.7 5.73C10.69 5.66 "
			+ "10.78 5.59 10.85 5.59C10.93 5.56 11.03 5.55 11.1 5.59C11.12 5.6 11.14 5.62 11.13 5.64L11.13 5.66L11.14 5.66Z"),
	NETWORK("Network equipment or small device",
		"M2 13L22 13L22 21L2 21ZM5 16L5 18L7 18L7 16ZM9 16L9 18L11 18L11 16ZM15 16L15 18L19 18L19 16ZM5 4L7 4L7 12L5 12ZM17 4L19 4L19 12L17 12Z"),
	PRINTER("Printer",
		"M6 2L18 2L18 7L6 7ZM2 8L22 8L22 18L19 18L19 14L5 14L5 18L2 18ZM17 10L19.5 10L19.5 12L17 12ZM7 15.5L17 15.5L17 22L7 22Z"),
	CAMERA("Camera or video recorder", "M2 6L16 6L16 18L2 18ZM17.5 10.5L22 7L22 17L17.5 13.5Z"),
	MEDIA("TV, speaker or media player", "M2 4L22 4L22 17L2 17ZM4 6L20 6L20 15L4 15ZM8 19L16 19L16 21L8 21Z"),
	SMART_HOME("Smart home device",
		"M12 2L23 11L20 11L20 21L4 21L4 11L1 11ZM12 11C13.66 11 15 12.34 15 14C15 15.66 13.66 17 12 17C10.34 17 9 15.66 9 14C9 12.34 10.34 11 12 11Z"),
	PHONE("Phone, tablet or laptop", "M6 1L18 1L18 23L6 23ZM8 4L16 4L16 18L8 18ZM11 19.5L13 19.5L13 21.5L11 21.5Z"),
	UNKNOWN("Unknown system",
		"M12 1C5.92 1 1 5.92 1 12C1 18.08 5.92 23 12 23C18.08 23 23 18.08 23 12C23 5.92 18.08 1 12 1Z"
			+ "M12 3C16.97 3 21 7.03 21 12C21 16.97 16.97 21 12 21C7.03 21 3 16.97 3 12C3 7.03 7.03 3 12 3Z"
			+ "M11 16L13 16L13 18L11 18Z"
			+ "M8 9.5C8 7.3 9.8 6 12 6C14.2 6 16 7.4 16 9.5C16 11.9 13 12.2 13 14.5L11 14.5C11 11.3 14 11.2 14 9.5C14 8.5 13.1 7.9 12 7.9C10.9 7.9 10 8.5 10 9.5Z");

	/** Receives the outline of a logo in a 24 x 24 square, to be filled with the even-odd rule. */
	public interface Outline {
		void move(float x, float y);
		void line(float x, float y);
		void curve(float x1, float y1, float x2, float y2, float x, float y);
		void close();
	}

	public final String label;
	private final String path;

	SystemType(String label, String path) {
		this.label = label;
		this.path = path;
	}

	public void draw(Outline out) {
		for (int i = 0; i < path.length(); ) {
			char command = path.charAt(i++);
			int end = i;
			while (end < path.length() && !Character.isLetter(path.charAt(end))) end++;
			String[] n = path.substring(i, end).split(" ");
			i = end;
			switch (command) {
				case 'M': out.move(f(n[0]), f(n[1])); break;
				case 'L': out.line(f(n[0]), f(n[1])); break;
				case 'C': out.curve(f(n[0]), f(n[1]), f(n[2]), f(n[3]), f(n[4]), f(n[5])); break;
				default: out.close();
			}
		}
	}

	private static float f(String s) {
		return Float.parseFloat(s);
	}

	/** A system and what makes us think so. */
	public static final class Guess {
		public final SystemType type;
		private final String reason;

		Guess(SystemType type, String reason) {
			this.type = type;
			this.reason = reason;
		}

		/** Explains the logo. */
		public String text() {
			return reason == null ? type.label : type.label + (type == UNKNOWN ? " (" : " (a guess: ") + reason + ")";
		}
	}

	/** This computer or phone itself, where there is nothing to guess. */
	static SystemType own() {
		String os = System.getProperty("os.name", ""), runtime = System.getProperty("java.vendor", "");
		return runtime.contains("Android") ? ANDROID : os.startsWith("Windows") ? WINDOWS : os.startsWith("Linux") ? LINUX : UNKNOWN;
	}

	/** Everything known about a device that may tell its system. Texts may be null. */
	static final class Clues {
		/** The maker without any guessing. */
		String maker;
		String name;
		/** How the device and its servers introduce themselves. */
		String texts;
		/** Kinds of services announced over mDNS and UPnP, see {@link Announcements#kinds}. */
		java.util.Set<String> kinds = java.util.Collections.emptySet();
		int ttl;
		/** All open ports, including the ones that are not shown. */
		List<Integer> ports = java.util.Collections.emptyList();
		boolean netBios, randomAddress;
	}

	private static final Pattern
		WINDOWS_TEXT = words("for_windows|microsoft-windows|windows nt|microsoft-iis|microsoft-httpapi"),
		LINUX_TEXT = words("linux|ubuntu|debian|raspbian|dropbear|synology|qnap|proxmox|truenas"),
		NETWORK_TEXT = words("router|routeros|mikrotik|openwrt|luci|dd-wrt|pfsense|opnsense|unifi|edgeos|asuswrt|fritz!?box|modem|access point|internetgatewaydevice|wlanaccesspointdevice"),
		PRINTER_TEXT = words("printer|laserjet|officejet|deskjet|hp http server|epson_linux|debut|lexmark|kyocera"),
		CAMERA_TEXT = words("ip ?camera|network camera|webcam|nvr|dvr|hikvision|dahua|reolink|amcrest"),
		MEDIA_TEXT = words("mediarenderer|roku|sonos|chromecast|bravia|webos|tizen"),
		PRINTER_MAKER = words("brother industries|seiko epson|canon inc|lexmark|xerox|kyocera|ricoh|konica minolta|zebra technologies|oki electric|pantum"),
		CAMERA_MAKER = words("hikvision|dahua|axis communications|reolink|amcrest|wyze|arlo|vivotek|hanwha|foscam|ezviz|lorex|uniview"),
		MEDIA_MAKER = words("sonos|roku|vizio|bose|denon|d&m holdings|amazon technologies|google|nintendo|sony interactive|harman|tcl|hisense"),
		SMART_MAKER = words("espressif|tuya|signify|philips lighting|ring llc|nest labs|ecobee|irobot|roborock|shelly|allterco|chamberlain|lutron|belkin|lifx|resideo|itead|wiz|govee|switchbot|meross|august home|smartthings"),
		NETWORK_MAKER = words("cisco|ubiquiti|tp-link|netgear|eero|arris|commscope|vantiva|technicolor|sagemcom|routerboard|mikrotik|aruba|ruckus|juniper|zyxel|d-link|avm|linksys|fortinet|sonicwall|actiontec|draytek|peplink|meraki|ubee|hitron|calix|extreme networks|plume"),
		ANDROID_MAKER = words("oneplus|motorola mobility|vivo mobile|xiaomi communications|oppo mobile|fairphone"),
		LINUX_MAKER = words("raspberry pi|synology|qnap"),
		PC_MAKER = words("intel|dell|lenovo|asustek|giga-byte|micro-star|asrock|hp inc|hewlett packard(?! enterprise)|azurewave|liteon|microsoft|acer|razer|framework");

	private static Pattern words(String alternatives) {
		return Pattern.compile("(?<![a-z0-9])(" + alternatives + ")(?![a-z0-9])", Pattern.CASE_INSENSITIVE);
	}

	/** @return the word that was found, or null */
	private static String find(Pattern words, String text) {
		if (text == null) return null;
		Matcher m = words.matcher(text);
		return m.find() ? m.group(1) : null;
	}

	/**
	 * Combines the clues, the most telling first. What a device says about itself counts more than its ping reply,
	 * and that counts more than who made it.
	 */
	static Guess guess(Clues c) {
		String n = c.name == null ? "" : c.name.toLowerCase(Locale.ROOT), word;
		List<Integer> ports = c.ports;
		String madeBy = "made by " + c.maker;

		if (c.kinds.contains("apple")) return new Guess(APPLE, "it announces Apple services");
		if (ports.contains(Defaults.APPLE_PORT)) return new Guess(APPLE, "it has a port open that only iPhones and iPads use");
		if (c.kinds.contains("android")) return new Guess(ANDROID, "it announces Android services");
		if ((word = find(WINDOWS_TEXT, c.texts)) != null) return new Guess(WINDOWS, "it says \"" + word + "\"");

		// kinds of devices that say more than the system inside them
		if (ports.contains(9100)) return new Guess(PRINTER, "its printer port is open");
		if (find(PRINTER_MAKER, c.maker) != null) return new Guess(PRINTER, madeBy);
		if ((word = find(PRINTER_TEXT, c.texts)) != null) return new Guess(PRINTER, "it says \"" + word + "\"");
		if (c.kinds.contains("printer") && (ports.contains(631) || ports.contains(515)) && !ports.contains(22)) return new Guess(PRINTER, "it offers printing");
		if (find(CAMERA_MAKER, c.maker) != null) return new Guess(CAMERA, madeBy);
		if (find(SMART_MAKER, c.maker) != null) return new Guess(SMART_HOME, madeBy);
		if (find(MEDIA_MAKER, c.maker) != null) return new Guess(MEDIA, madeBy);
		if (find(LINUX_MAKER, c.maker) != null) return new Guess(LINUX, madeBy);
		if (ports.contains(135)) return new Guess(WINDOWS, "a port that Windows uses is open");
		// Windows can run on a Mac, so its TTL counts more than the maker
		if (c.ttl > 64 && c.ttl <= 128) return new Guess(WINDOWS, "TTL " + c.ttl);
		if (c.maker != null && c.maker.toLowerCase(Locale.ROOT).startsWith("apple")) return new Guess(APPLE, madeBy);

		if ((word = find(CAMERA_TEXT, c.texts)) != null) return new Guess(CAMERA, "it says \"" + word + "\"");
		if (ports.contains(554)) return new Guess(CAMERA, "its video port is open");
		if ((word = find(NETWORK_TEXT, c.texts)) != null) return new Guess(NETWORK, "it says \"" + word + "\"");
		if (ports.contains(9999) || ports.contains(6668)) return new Guess(SMART_HOME, "a port of smart plugs is open");
		if (c.kinds.contains("smart home")) return new Guess(SMART_HOME, "it announces smart home services");
		if (c.kinds.contains("media") || ports.contains(8009)) return new Guess(MEDIA, "it can be cast to");
		if ((word = find(MEDIA_TEXT, c.texts)) != null) return new Guess(MEDIA, "it says \"" + word + "\"");

		if (n.contains("iphone") || n.contains("ipad") || n.contains("macbook")) return new Guess(APPLE, "its name");
		if (n.contains("android") || n.startsWith("galaxy-") || n.startsWith("pixel-")) return new Guess(ANDROID, "its name");
		if (find(ANDROID_MAKER, c.maker) != null) return new Guess(ANDROID, madeBy);
		if (find(NETWORK_MAKER, c.maker) != null) return new Guess(NETWORK, madeBy);
		if (c.ttl > 128) return new Guess(NETWORK, "TTL " + c.ttl);
		if ((word = find(LINUX_TEXT, c.texts)) != null) return new Guess(LINUX, "it says \"" + word + "\"");
		if (c.kinds.contains("linux")) return new Guess(LINUX, "it announces a Linux service");

		if (c.ttl < 0) {
			// Windows ignores pings by default, but not these
			if (ports.contains(3389)) return new Guess(WINDOWS, "Remote Desktop is open and it ignores pings");
			if (ports.contains(445)) return new Guess(WINDOWS, "file sharing is open and it ignores pings");
			if (c.netBios) return new Guess(WINDOWS, "it has a Windows network name and ignores pings");
			if (find(PC_MAKER, c.maker) != null) return new Guess(WINDOWS, madeBy + ", and it ignores pings");
		}
		if (c.randomAddress && c.maker == null && ports.isEmpty() && !c.netBios) return new Guess(PHONE, "it hides its real hardware address");
		if (ports.contains(22)) return new Guess(LINUX, "SSH is open");
		if (c.ttl >= 0) return new Guess(LINUX, "TTL " + c.ttl + ", as most devices with Linux inside");
		return new Guess(UNKNOWN, "it ignores pings and gives no other clue");
	}
}
