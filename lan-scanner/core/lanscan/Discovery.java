// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.util.List;

/** Finds which addresses are in use. Each platform has its own most reliable way. */
public interface Discovery {
	interface Sink {
		/** @param mac may be null if the platform does not reveal it; pingMs is -1 if unknown */
		void found(int ip, String mac, int pingMs);
		/** Called once for every address when its fate is known. */
		void finished(int ip);
	}

	/** Blocks until all targets are checked. Must return promptly when the thread is interrupted. */
	void discover(Lan lan, List<Integer> targets, Sink sink) throws Exception;
}
