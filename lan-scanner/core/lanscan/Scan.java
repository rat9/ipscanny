// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** One scan of one local network. Callbacks arrive on background threads. */
public final class Scan {
	public interface Listener {
		/** A device was found, or more was learned about one that was reported before. */
		void onHost(Host host);
		void onProgress(int done, int total);
		/** Always the last call. @param error null if the scan ran normally */
		void onEnd(boolean stopped, Exception error);
	}

	private final Lan lan;
	private final Discovery discovery;
	private final Listener listener;
	private final ExecutorService details, dns;
	private volatile boolean stopped, ended;
	private Thread main;

	public Scan(Lan lan, Discovery discovery, Listener listener) {
		this.lan = lan;
		this.discovery = discovery;
		this.listener = listener;
		ThreadFactory daemon = r -> {
			Thread t = new Thread(r, "lan-details");
			t.setDaemon(true);
			return t;
		};
		this.details = Executors.newFixedThreadPool(128, daemon);
		// separate, so that a router with broken DNS cannot hold up everything else
		this.dns = Executors.newFixedThreadPool(64, daemon);
	}

	public synchronized Scan start() {
		main = new Thread(this::run, "lan-scan");
		main.setDaemon(true);
		main.start();
		return this;
	}

	public synchronized void stop() {
		stopped = true;
		if (main != null) main.interrupt();
		details.shutdownNow();
		dns.shutdownNow();
	}

	private void run() {
		Exception error = null;
		try {
			List<Integer> targets = lan.targets();
			AtomicInteger done = new AtomicInteger();
			listener.onProgress(0, targets.size());
			inspect(lan.self, ownMac(), 0, true);
			discovery.discover(lan, targets, new Discovery.Sink() {
				@Override public void found(int ip, String mac, int pingMs) {
					if (!stopped) inspect(ip, mac, pingMs, false);
				}
				@Override public void finished(int ip) {
					int n = done.incrementAndGet();
					if (!stopped) listener.onProgress(n, targets.size());
				}
			});
			details.shutdown();
			dns.shutdown();
			details.awaitTermination(30, TimeUnit.SECONDS);
			dns.awaitTermination(Defaults.DNS_TIMEOUT_MS, TimeUnit.MILLISECONDS);
		}
		catch (InterruptedException e) {
			// stopped by the user
		}
		catch (Exception e) {
			error = e;
		}
		ended = true;
		details.shutdownNow();
		dns.shutdownNow();
		listener.onEnd(stopped, stopped ? null : error);
	}

	private String ownMac() {
		try { return lan.nic == null ? null : Vendors.formatMac(lan.nic.getHardwareAddress()); }
		catch (Exception e) { return null; }
	}

	/** Shows the device at once, then fills in its details as they arrive. */
	private void inspect(int ip, String mac, int pingMs, boolean self) {
		Building b = new Building(ip, mac, pingMs, self);
		b.publish();
		try {
			dns.execute(() -> b.dns(quietly(() -> Names.dns(ip))));
			details.execute(() -> b.mdns(quietly(() -> Names.mdns(lan, ip))));
			details.execute(() -> b.netBios(quietly(() -> Names.netBios(ip))));
			details.execute(() -> b.ports(quietly(() -> TcpProbe.run(ip, Defaults.PORTS, Defaults.PORT_TIMEOUT_MS, false).open)));
		}
		catch (java.util.concurrent.RejectedExecutionException e) {
			// the scan was stopped meanwhile
		}
	}

	private interface Lookup<T> { T get() throws Exception; }

	private static <T> T quietly(Lookup<T> lookup) {
		try { return lookup.get(); }
		catch (Exception e) { return null; }
	}

	private final class Building {
		final int ip, pingMs;
		final boolean self;
		String mac, dns, mdns, netBios;
		List<Integer> ports = Collections.emptyList();

		Building(int ip, String mac, int pingMs, boolean self) {
			this.ip = ip;
			this.mac = mac;
			this.pingMs = pingMs;
			this.self = self;
		}

		synchronized void dns(String name) { if (name != null) { dns = Names.clean(name); publish(); } }
		synchronized void mdns(String name) { if (name != null) { mdns = name; publish(); } }
		synchronized void netBios(Names.NetBios n) {
			if (n == null) return;
			netBios = n.name;
			if (mac == null) mac = n.mac;
			publish();
		}
		synchronized void ports(List<Integer> open) { if (open != null && !open.isEmpty()) { ports = new ArrayList<>(open); publish(); } }

		synchronized void publish() {
			if (stopped || ended) return;
			String name = dns != null ? dns : mdns != null ? mdns : netBios;
			listener.onHost(new Host(ip, name, mac, Vendors.find(mac), pingMs, ports, self));
		}
	}
}
