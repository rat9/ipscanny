// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Finds devices by ping and by connecting to common ports. Used where Linux or Android
 * does not show the neighbour table; hardware addresses stay unknown then.
 */
public final class ProbeDiscovery implements Discovery {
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
						Ping ping = PingCommand.ping(ip);
						if (ping.answered() || PortProbe.run(ip, Defaults.allPorts(), Defaults.PING_TIMEOUT_MS / 2, true).answered()) {
							sink.found(ip, null, ping);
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
