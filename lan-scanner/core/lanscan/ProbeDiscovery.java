// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Finds devices by ping and by connecting to common ports. Used on Android, which does not let apps
 * see hardware addresses, and on Linux adapters where the neighbour table is not available.
 */
public final class ProbeDiscovery implements Discovery {
	/** 62078 is answered by iPhones and iPads, which often ignore everything else. */
	private static final int[] PORTS = {80, 443, 445, 22, 62078};

	private final int threads;

	public ProbeDiscovery(int threads) {
		this.threads = threads;
	}

	@Override public void discover(Lan lan, List<Integer> targets, Sink sink) throws Exception {
		ExecutorService pool = Executors.newFixedThreadPool(Math.min(threads, Math.max(1, targets.size())));
		try {
			List<Future<?>> jobs = new ArrayList<>();
			for (int ip : targets) {
				jobs.add(pool.submit(() -> {
					// the second try catches phones that were asleep during the first one
					for (int attempt = 0; attempt < 2; attempt++) {
						int ms = PingCommand.ping(ip);
						if (ms >= 0 || TcpProbe.run(ip, PORTS, Defaults.PING_TIMEOUT_MS / 2, true).answered) {
							sink.found(ip, null, ms);
							break;
						}
					}
					sink.finished(ip);
					return null;
				}));
			}
			for (Future<?> job : jobs) job.get();
		}
		finally {
			pool.shutdownNow();
		}
	}
}
