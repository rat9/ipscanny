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

	public interface Once { Ping ping() throws InterruptedException; }

	/** Pings again while the answer is slow, and returns the fastest one. */
	public static Ping best(Once once) throws InterruptedException {
		Ping best = once.ping();
		for (int i = 1; i < Defaults.PING_TRIES && best.ms >= Defaults.SLOW_MS; i++) {
			Ping next = once.ping();
			if (next.answered() && next.ms < best.ms) best = next;
		}
		return best;
	}

	/** For the colour of the icon. */
	public enum Speed {
		FAST(0x2E9E44, "Fast"), SLOW(0xF2B600, "Slow"), VERY_SLOW(0xD93025, "Very slow"), NO_ANSWER(0x9AA0A6, "Found, but does not answer pings");

		public final int rgb;
		public final String label;

		Speed(int rgb, String label) {
			this.rgb = rgb;
			this.label = label;
		}
	}

	public Speed speed() {
		return !answered() ? Speed.NO_ANSWER : ms < Defaults.SLOW_MS ? Speed.FAST : ms <= Defaults.VERY_SLOW_MS ? Speed.SLOW : Speed.VERY_SLOW;
	}

	public boolean answered() {
		return ms >= 0;
	}
}
