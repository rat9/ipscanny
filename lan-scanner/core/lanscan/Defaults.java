// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

/**
 * Everything Angry IP Scanner asks for in Preferences, fixed to values that suit a local network.
 * There is deliberately no settings screen.
 */
public final class Defaults {
	private Defaults() {}

	/** Larger networks are cut down to the block of this size around this device (/22 = 1022 addresses). */
	public static final int LARGEST_PREFIX = 22;

	/** A silent address only costs waiting time, so a whole /24 is probed at once. */
	public static final int THREADS = 256;
	/** Phones get fewer threads. */
	public static final int PHONE_THREADS = 100;

	public static final int PING_TIMEOUT_MS = 1000;
	/** Ping colours: green below the first value, yellow up to the second, red above. Devices on a cable take 1 to 10 ms. */
	public static final int SLOW_MS = 20, VERY_SLOW_MS = 100;
	/** Phones save power and can be slow to answer once, so a slow ping is repeated and the fastest one counts. */
	public static final int PING_TRIES = 3;

	public static final int PORT_TIMEOUT_MS = 1000;
	public static final int NAME_TIMEOUT_MS = 1500;
	/** Reverse DNS has no timeout of its own, so give up waiting after this long. */
	public static final int DNS_TIMEOUT_MS = 4000;

	/** Always checked, also on addresses that seem dead. */
	public static final int[] PORTS = {21, 22, 23, 80, 443, 445, 554, 3389, 5900, 8080, 8443, 9100};
	/** Only iPhones and iPads have this one open. It is not shown, but it gives their maker away. */
	static final int APPLE_PORT = 62078;
	/** Checked on found devices only and not shown either, but they tell what kind of device it is: Windows, printers, cast targets, smart plugs. */
	private static final int[] CLUE_PORTS = {APPLE_PORT, 135, 515, 631, 6668, 8009, 9999};
	/** At most this many addresses have their ports checked at once: each needs one connection per port. */
	public static final int DEAD_HOST_THREADS = 128;

	public static int[] allPorts() {
		int[] all = java.util.Arrays.copyOf(PORTS, PORTS.length + 1);
		all[PORTS.length] = APPLE_PORT;
		return all;
	}

	static int[] portsAndClues() {
		int[] all = java.util.Arrays.copyOf(PORTS, PORTS.length + CLUE_PORTS.length);
		System.arraycopy(CLUE_PORTS, 0, all, PORTS.length, CLUE_PORTS.length);
		return all;
	}

	static boolean isShown(int port) {
		for (int p : PORTS) if (p == port) return true;
		return false;
	}

	static String serviceName(int port) {
		switch (port) {
			case 21: return "FTP";
			case 22: return "SSH";
			case 23: return "Telnet";
			case 80: case 443: case 8080: case 8443: return "Web";
			case 445: return "File sharing";
			case 554: return "Camera";
			case 3389: return "Remote Desktop";
			case 5900: return "VNC";
			case 9100: return "Printer";
			default: return String.valueOf(port);
		}
	}
}
