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
	public static final int PORT_TIMEOUT_MS = 1000;
	public static final int NAME_TIMEOUT_MS = 1500;
	/** Reverse DNS has no timeout of its own, so give up waiting after this long. */
	public static final int DNS_TIMEOUT_MS = 4000;

	public static final int[] PORTS = {22, 80, 443, 445, 3389, 8080, 9100};

	static String serviceName(int port) {
		switch (port) {
			case 22: return "SSH";
			case 80: case 443: case 8080: return "Web";
			case 445: return "File sharing";
			case 3389: return "Remote Desktop";
			case 9100: return "Printer";
			default: return String.valueOf(port);
		}
	}
}
