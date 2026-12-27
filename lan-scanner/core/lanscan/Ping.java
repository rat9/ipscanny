// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

/** Result of an ordinary (ICMP) ping. */
public final class Ping {
	public static final Ping NONE = new Ping(-1, -1);

	/** Round trip in milliseconds, or -1 when there was no reply. */
	public final int ms;
	/** "Time to live" of the reply, or -1. Within a local network it is the value the device started with. */
	public final int ttl;

	public Ping(int ms, int ttl) {
		this.ms = ms;
		this.ttl = ttl;
	}

	public boolean answered() {
		return ms >= 0;
	}
}
