// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Makes the kernel do the ARP work, so no root is needed: sends one tiny packet to every address
 * and then reads from the neighbour table who answered. For Linux and Android.
 */
public final class KernelArpDiscovery implements Discovery {
	/** The kernel keeps about 1000 neighbours by default, so larger networks go in pieces. */
	private static final int BATCH = 256;
	/** The kernel asks 3 times, 1 second apart, before it gives up on an address. */
	private static final int SILENT_MS = 3500;
	/** An old entry is first trusted for 5 seconds and only then checked. */
	private static final int STALE_MS = 9500;

	public static final class Neighbour {
		/** Null if the address did not answer. */
		public String mac;
		/** REACHABLE: answered just now. FAILED: no answer. Anything else: not sure yet. */
		public String state;
	}

	public interface NeighbourTable {
		/** @return null if the system does not let us read the table */
		Map<Integer, Neighbour> read(Lan lan) throws InterruptedException;
	}

	private final int threads;
	private final NeighbourTable neighbours;

	/** @param threads how many addresses to check at once if the neighbour table is not available */
	public KernelArpDiscovery(int threads, NeighbourTable neighbours) {
		this.threads = threads;
		this.neighbours = neighbours;
	}

	@Override public void discover(Lan lan, List<Integer> targets, Sink sink) throws Exception {
		if (neighbours.read(lan) == null) {
			new ProbeDiscovery(threads).discover(lan, targets, sink);
			return;
		}
		ExecutorService pingers = Executors.newFixedThreadPool(Math.min(threads, Defaults.DEAD_HOST_THREADS));
		try {
			for (int i = 0; i < targets.size(); i += BATCH)
				batch(lan, targets.subList(i, Math.min(i + BATCH, targets.size())), sink, pingers);
		}
		finally {
			pingers.shutdownNow();
		}
	}

	private void batch(Lan lan, List<Integer> targets, Sink sink, ExecutorService pingers) throws Exception {
		nudge(lan, targets);
		long start = System.nanoTime();
		Set<Integer> open = new HashSet<>(targets);
		Set<Integer> pinged = new HashSet<>();
		Set<Integer> reported = java.util.concurrent.ConcurrentHashMap.newKeySet();
		List<Future<?>> jobs = new ArrayList<>();

		while (!open.isEmpty()) {
			Thread.sleep(200);
			long waited = (System.nanoTime() - start) / 1_000_000L;
			Map<Integer, Neighbour> table = neighbours.read(lan);
			if (table == null) throw new IOException("Cannot read the neighbour table");
			for (Integer ip : new ArrayList<>(open)) {
				Neighbour n = table.get(ip);
				boolean known = n != null && n.mac != null && !"FAILED".equals(n.state);
				// other states mean "it was there some time ago"
				boolean confirmed = known && "REACHABLE".equals(n.state);
				boolean certain = false;
				if (known && pinged.add(ip)) {
					String mac = n.mac;
					certain = confirmed;
					boolean report = certain;
					jobs.add(pingers.submit(() -> {
						Ping ping = PingCommand.ping(ip);
						if (!ping.answered() && report) ping = PingCommand.ping(ip); // a sleeping phone can miss the first one
						if ((ping.answered() || report) && reported.add(ip)) sink.found(ip, mac, ping);
						return null;
					}));
				}
				else if (confirmed && !reported.contains(ip) && waited > 1500 && reported.add(ip)) {
					sink.found(ip, n.mac, Ping.NONE);
				}
				if (certain || reported.contains(ip)) {
					open.remove(ip);
					sink.finished(ip);
				}
				else if (waited > (known ? STALE_MS : SILENT_MS) || n != null && "FAILED".equals(n.state)) {
					open.remove(ip);
					jobs.add(pingers.submit(() -> {
						checkDead(lan, ip, sink, reported);
						sink.finished(ip);
						return null;
					}));
				}
			}
		}
		for (Future<?> job : jobs) job.get();
	}

	/** Tries the ports of an address that seems dead. It stays out of the list unless something answers. */
	private void checkDead(Lan lan, int ip, Sink sink, Set<Integer> reported) throws Exception {
		if (!PortProbe.run(ip, Defaults.allPorts(), Defaults.PORT_TIMEOUT_MS, true).answered() || !reported.add(ip)) return;
		Map<Integer, Neighbour> table = neighbours.read(lan);
		Neighbour n = table == null ? null : table.get(ip);
		sink.found(ip, n == null ? null : n.mac, PingCommand.ping(ip));
	}

	private void nudge(Lan lan, List<Integer> targets) throws Exception {
		try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(Lan.toAddress(lan.self), 0))) {
			for (int ip : targets) {
				InetAddress address = Lan.toAddress(ip);
				try { socket.send(new DatagramPacket(new byte[0], 0, address, 9)); } // port 9 is "discard"
				catch (IOException ignored) { /* reports an earlier address that did not answer */ }
				Thread.sleep(1);
			}
		}
	}
}
