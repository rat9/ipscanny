// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.util.List;

/** Finds which addresses are in use. Each platform has its own most reliable way. */
public interface Discovery {
	interface Sink {
		/** @param mac as learned over ARP, or null if the platform does not reveal it */
		void found(int ip, String mac, Ping ping);
		/** Called once for every address when its fate is known. */
		void finished(int ip);
	}

	/** Blocks until all targets are checked. Must return promptly when the thread is interrupted. */
	void discover(Lan lan, List<Integer> targets, Sink sink) throws Exception;
}
