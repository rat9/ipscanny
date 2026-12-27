// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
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
	private final Map<Integer, Building> found = new ConcurrentHashMap<>();
	private volatile Announcements announcements;
	private volatile boolean stopped, ended;
	private Thread main;
	private String ownName, ownMaker;
	private final java.util.Set<Integer> dnsServers = new java.util.LinkedHashSet<>();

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
		this.dns = Executors.newFixedThreadPool(128, daemon);
	}

	/** What the system knows about this device; null where unknown. */
	public Scan self(String name, String maker) {
		ownName = name;
		ownMaker = maker;
		return this;
	}

	/** Adds servers to ask for names. Public ones are left out: they cannot know the names on this network. */
	public Scan dnsServers(Iterable<InetAddress> servers) {
		for (InetAddress a : servers)
			if (a instanceof Inet4Address && (a.isLoopbackAddress() || Lan.isPrivate(Lan.toInt(a)))) dnsServers.add(Lan.toInt(a));
		return this;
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
			dnsServers.add((lan.self & Lan.mask(lan.prefix)) + 1); // usually the router, which knows names even if another DNS is set
			announcements = announcements();
			inspect(lan.self, ownMac(), new Ping(0, -1), true);
			boolean connected = lan.isConnected();
			discovery.discover(lan, targets, new Discovery.Sink() {
				@Override public void found(int ip, String mac, Ping ping) {
					if (!stopped) inspect(ip, mac, ping, false);
				}
				@Override public void finished(int ip) {
					int n = done.incrementAndGet();
					if (!stopped) listener.onProgress(n, targets.size());
				}
			});
			connected &= lan.isConnected();
			details.shutdown();
			dns.shutdown();
			// normally over in a moment; the limit is for devices that answer extremely slowly
			details.awaitTermination(12 + found.size() / 32, TimeUnit.SECONDS);
			// the system can take seconds to find no name, so do not wait for it when every device has one already
			long deadline = System.nanoTime() + Defaults.DNS_TIMEOUT_MS * 1_000_000L;
			while (found.values().stream().anyMatch(b -> b.name() == null) && System.nanoTime() < deadline
				&& !dns.awaitTermination(50, TimeUnit.MILLISECONDS)) { }
			Map<String, List<Building>> sameMac = new java.util.HashMap<>();
			for (Building b : found.values()) if (b.mac != null) sameMac.computeIfAbsent(b.mac, k -> new ArrayList<>()).add(b);
			for (Building b : found.values()) b.complete(sameMac.getOrDefault(b.mac, Collections.emptyList()));
			if (!connected) error = new IOException("the network connection was lost, so devices may be missing");
		}
		catch (InterruptedException e) {
			// stopped by the user
		}
		catch (Exception e) {
			error = e;
		}
		ended = true;
		if (announcements != null) announcements.close();
		details.shutdownNow();
		dns.shutdownNow();
		listener.onEnd(stopped, stopped ? null : error);
	}

	private Announcements announcements() {
		try {
			return new Announcements(lan, ip -> {
				Building b = found.get(ip);
				if (b != null) b.publish();
			});
		}
		catch (IOException e) {
			return null; // without multicast, only the hardware addresses tell the maker
		}
	}

	private String ownMac() {
		try { return lan.nic == null ? null : Lan.formatMac(lan.nic.getHardwareAddress()); }
		catch (Exception e) { return null; }
	}

	/** Shows the device at once, then fills in its details as they arrive. */
	private void inspect(int ip, String mac, Ping ping, boolean self) {
		Building b = new Building(ip, mac, ping, self);
		found.put(ip, b);
		b.publish();
		try {
			details.execute(b::lookUpOnline);
			dns.execute(() -> b.dns(quietly(() -> Names.dns(ip, dnsServers))));
			details.execute(() -> b.multicast(quietly(() -> Names.multicast(lan, ip))));
			details.execute(() -> b.netBios(quietly(() -> Names.netBios(ip))));
			details.execute(() -> {
				b.ports(quietly(() -> PortProbe.run(ip, Defaults.portsAndClues(), Defaults.PORT_TIMEOUT_MS, false)));
				b.readBanners();
			});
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
		final int ip;
		final Ping ping;
		final boolean self;
		String mac, dns, multicast, netBios, online;
		String banners = "";
		boolean complete, portsAnswered, onlineFailed;
		String doubt;
		List<Integer> ports = Collections.emptyList(), allPorts = Collections.emptyList();

		Building(int ip, String mac, Ping ping, boolean self) {
			this.ip = ip;
			this.mac = mac;
			this.ping = ping;
			this.self = self;
		}

		synchronized void dns(String name) { if (name != null) { dns = Names.clean(name); publish(); } }
		synchronized void multicast(String name) { if (name != null) { multicast = name; publish(); } }
		synchronized void netBios(Names.NetBios n) {
			if (n == null) return;
			netBios = n.name;
			if (mac == null && n.mac != null) {
				mac = n.mac;
				try { details.execute(this::lookUpOnline); }
				catch (java.util.concurrent.RejectedExecutionException e) { /* the scan is ending */ }
			}
			publish();
		}
		synchronized void ports(PortProbe probe) {
			if (probe == null) return;
			allPorts = probe.open;
			portsAnswered = probe.answered();
			ports = new ArrayList<>(probe.open);
			ports.removeIf(p -> !Defaults.isShown(p));
			publish();
		}

		void readBanners() {
			String text = Banners.read(ip, allPorts);
			if (text.isEmpty()) return;
			synchronized (this) { banners = text; }
			publish();
		}

		/** Runs in the background; the device is already on the screen. */
		void lookUpOnline() {
			String address = mac;
			if (address == null || Makers.find(address) != null) return;
			String answer = null;
			boolean failed = false;
			for (int attempt = 0; attempt < 2; attempt++) {
				try { answer = Makers.findOnline(address); failed = false; break; }
				catch (Exception e) { failed = true; }
			}
			synchronized (this) {
				online = answer;
				onlineFailed = failed;
			}
			publish();
		}

		/** The address itself replied to something, and not only a router on its behalf. A name from DNS proves nothing: it may be old. */
		private boolean replied() {
			Announcements a = announcements;
			return self || ping.answered() || portsAnswered || netBios != null || multicast != null
				|| a != null && (a.maker(ip) != null || a.hostName(ip) != null || a.friendlyName(ip) != null || !a.kinds(ip).isEmpty() || !a.texts(ip).isEmpty());
		}

		/**
		 * Everything has been tried.
		 * @param sameMac all devices with this hardware address. A device can have several addresses, and those behind
		 *                a Wi-Fi extender can share one, so sharing alone is no reason for doubt.
		 */
		synchronized void complete(List<Building> sameMac) {
			complete = true;
			if (!replied()) {
				Building other = null; // preferably one that surely exists
				for (Building b : sameMac)
					if (b != this && (other == null || b.replied() && !other.replied() || b.replied() == other.replied() && Integer.compareUnsigned(b.ip, other.ip) < 0)) other = b;
				if (other != null) doubt = "Maybe not a real device: it answers nothing itself and shares its hardware address with " + Lan.format(other.ip);
			}
			publish();
		}

		private String knownMaker() {
			String maker = Makers.find(mac);
			if (maker == null && announcements != null) maker = announcements.maker(ip);
			if (maker == null) maker = online;
			return maker == null && self ? ownMaker : maker;
		}

		/** The most reliable source wins; a guess is marked as one. */
		private String maker(String name) {
			String maker = knownMaker();
			if (maker != null) return maker;
			String guess = allPorts.contains(Defaults.APPLE_PORT) ? "Apple" : Makers.guessFromName(name);
			if (guess != null) return guess + " (likely)";
			if (!complete) return "Looking up\u2026";
			if (mac == null) return "Unknown (no hardware address)";
			return Makers.isRandom(mac) ? "Hidden (random address)" : onlineFailed ? "Unknown (online lookup failed)" : "Unknown (not registered)";
		}

		private synchronized String name() {
			Announcements a = announcements;
			String[] byReliability = {self ? ownName : null, dns, multicast, a == null ? null : a.hostName(ip), netBios, a == null ? null : a.friendlyName(ip)};
			for (String name : byReliability) if (name != null && !name.isEmpty()) return name;
			return null;
		}

		private SystemType.Guess system(String name) {
			if (self) return new SystemType.Guess(SystemType.own(), null);
			if (doubt != null) return new SystemType.Guess(SystemType.UNKNOWN, "maybe not a real device"); // the maker is that of the other device
			Announcements a = announcements;
			SystemType.Clues clues = new SystemType.Clues();
			clues.maker = knownMaker();
			clues.name = name;
			clues.texts = a == null ? banners : banners + a.texts(ip);
			if (a != null) clues.kinds = a.kinds(ip);
			clues.ttl = ping.ttl;
			clues.ports = allPorts;
			clues.netBios = netBios != null;
			clues.randomAddress = mac != null && Makers.isRandom(mac);
			return SystemType.guess(clues);
		}

		synchronized void publish() {
			if (stopped || ended) return;
			String name = name();
			listener.onHost(new Host(ip, name, mac, maker(name), ping, system(name), ports, self, doubt));
		}
	}
}
