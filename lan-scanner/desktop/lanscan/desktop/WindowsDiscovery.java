// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import lanscan.Defaults;
import lanscan.Discovery;
import lanscan.Lan;
import lanscan.Ping;
import lanscan.PortProbe;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;

/**
 * Finds devices with ARP, which every IPv4 device on the same network has to answer,
 * even if its firewall drops pings. Needs no administrator rights.
 */
final class WindowsDiscovery implements Discovery {
	interface IpHlpApi extends Library {
		int SendARP(int destIp, int srcIp, Pointer mac, IntByReference macLength);
		int GetIpNetTable(Pointer table, IntByReference size, boolean sorted);
		int GetNetworkParams(Pointer info, IntByReference size);
		int ResolveIpNetEntry2(Pointer row, Pointer sourceAddress);
		Pointer IcmpCreateFile();
		boolean IcmpCloseHandle(Pointer handle);
		int IcmpSendEcho(Pointer handle, int destIp, Pointer data, short dataSize, Pointer options, Pointer reply, int replySize, int timeout);
	}

	private static final int ERROR_BAD_NET_NAME = 67;
	/** One address takes about 5 seconds: 3 for ARP, then the ports. */
	private static final long STUCK_AFTER_S = 10;

	private final Semaphore deadHosts = new Semaphore(Defaults.DEAD_HOST_THREADS);
	/** Usually few devices need a ping at the same time, but some routers answer ARP for every address. */
	private final Semaphore pings = new Semaphore(128);
	private volatile long lastFinished;
	private final IpHlpApi api = Native.load("iphlpapi", IpHlpApi.class);

	@Override public void discover(Lan lan, List<Integer> targets, Sink sink) throws Exception {
		ExecutorService pool = Executors.newFixedThreadPool(Math.min(Defaults.THREADS, Math.max(1, targets.size())), r -> {
			Thread t = new Thread(r, "lan-arp");
			t.setDaemon(true); // a native call cannot be interrupted, and must not keep the program running
			return t;
		});
		try {
			List<Future<?>> jobs = new ArrayList<>();
			lastFinished = System.nanoTime();
			for (int ip : targets) {
				jobs.add(pool.submit(() -> {
					try { check(lan, ip, sink); }
					finally { lastFinished = System.nanoTime(); }
					sink.finished(ip);
					return null;
				}));
			}
			// Every step has its own time limit, but a native call that hangs must not hang the whole scan.
			// As long as other addresses get finished, it only is a busy network.
			while (!jobs.stream().allMatch(Future::isDone) && System.nanoTime() - lastFinished < STUCK_AFTER_S * 1_000_000_000L) Thread.sleep(50);
			jobs.removeIf(job -> !job.isDone()); // leave out those addresses; the finished ones still count
			Discovery.finish(jobs);
		}
		finally {
			pool.shutdownNow();
		}
	}

	private void check(Lan lan, int ip, Sink sink) throws Exception {
		Memory mac = new Memory(8);
		int error = arp(lan, ip, mac);
		if (Thread.currentThread().isInterrupted()) return;
		if (error == 0) {
			Ping ping = ping(ip);
			if (!ping.answered()) ping = ping(ip); // a sleeping phone or a busy Wi-Fi can miss the first one
			// SendARP may answer from Windows' memory. A device that ignores pings has to prove it is still there.
			if (ping.answered() || !isGone(lan, ip)) sink.found(ip, Lan.formatMac(mac.getByteArray(0, 6)), ping);
			return;
		}
		// Either the address seems dead, or ARP does not work here. Its ports are tried too, which also wakes up
		// some sleeping devices.
		Ping ping = error == ERROR_BAD_NET_NAME ? Ping.NONE : ping(ip);
		if (!ping.answered()) {
			deadHosts.acquire();
			try {
				if (!PortProbe.run(ip, Defaults.allPorts(), Defaults.PORT_TIMEOUT_MS, true).answered()) return;
			}
			finally {
				deadHosts.release();
			}
			ping = ping(ip);
		}
		sink.found(ip, macOfLiveDevice(lan, ip), ping);
	}

	/** @return 0 if the device answered, otherwise a Windows error code */
	private int arp(Lan lan, int ip, Memory mac) {
		mac.clear();
		IntByReference length = new IntByReference(6);
		// naming our own address makes Windows use this adapter, also when several could reach the target
		int error = api.SendARP(networkOrder(ip), networkOrder(lan.self), mac, length);
		return error == 0 && length.getValue() != 6 ? -1 : error;
	}

	/** The device is there, so its hardware address can be found; a busy network may only need another try. */
	private String macOfLiveDevice(Lan lan, int ip) throws InterruptedException {
		Memory mac = new Memory(8);
		for (int attempt = 0; attempt < 4; attempt++) {
			if (attempt > 0) Thread.sleep(300);
			if (arp(lan, ip, mac) == 0) return Lan.formatMac(mac.getByteArray(0, 6));
			String noted = macFromTable(ip);
			if (noted != null) return noted;
		}
		return null;
	}

	/** Second way to the hardware address: Windows notes it down when it talks to a device, e.g. to ping it. */
	private synchronized String macFromTable(int ip) {
		IntByReference size = new IntByReference(0);
		api.GetIpNetTable(null, size, false); // only tells the size
		Memory table = new Memory(size.getValue() + 64 * 24 + 4); // room for a few entries that appear meanwhile
		size.setValue((int) table.size());
		if (api.GetIpNetTable(table, size, false) != 0) return null;
		for (int i = 0, at = 4; i < table.getInt(0); i++, at += 24) {
			// MIB_IPNETROW: adapter, address length, 8 address bytes, IP address, type (2 = no longer valid)
			if (table.getInt(at + 16) == networkOrder(ip) && table.getInt(at + 4) == 6 && table.getInt(at + 20) != 2)
				return Lan.formatMac(table.getByteArray(at + 8, 6));
		}
		return null;
	}

	/** Makes Windows forget the address and ask again. Only a clear "nobody answered" counts as gone. */
	private boolean isGone(Lan lan, int ip) {
		try {
			Memory row = new Memory(88); // MIB_IPNET_ROW2
			row.clear();
			row.setShort(0, (short) 2); // AF_INET
			row.setInt(4, networkOrder(ip));
			row.setInt(28, lan.nic.getIndex());
			return api.ResolveIpNetEntry2(row, null) == ERROR_BAD_NET_NAME;
		}
		catch (UnsatisfiedLinkError e) {
			return false;
		}
	}

	private Ping ping(int ip) throws InterruptedException {
		pings.acquire();
		try { return Ping.best(() -> pingOnce(ip)); }
		finally { pings.release(); }
	}

	private Ping pingOnce(int ip) {
		Pointer handle = api.IcmpCreateFile();
		if (handle == null || Pointer.nativeValue(handle) == -1L) return Ping.NONE;
		try {
			Memory data = new Memory(32);
			data.clear();
			Memory reply = new Memory(256);
			reply.clear();
			int replies = api.IcmpSendEcho(handle, networkOrder(ip), data, (short) 32, null, reply, 256, Defaults.PING_TIMEOUT_MS);
			// ICMP_ECHO_REPLY on 64-bit Windows: address, status, round trip time, sizes, data pointer, TTL
			boolean ok = replies > 0 && reply.getInt(4) == 0 && reply.getInt(0) == networkOrder(ip);
			return ok ? new Ping(reply.getInt(8), reply.getByte(24) & 0xFF) : Ping.NONE;
		}
		finally {
			api.IcmpCloseHandle(handle);
		}
	}

	private static int networkOrder(int ip) {
		return Integer.reverseBytes(ip); // Windows runs on little-endian machines only
	}
}
