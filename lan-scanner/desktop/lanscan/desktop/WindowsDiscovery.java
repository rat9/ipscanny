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
import lanscan.TcpProbe;
import lanscan.Vendors;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Finds devices with ARP, which every IPv4 device on the same network has to answer,
 * even if its firewall drops pings. Needs no administrator rights.
 */
final class WindowsDiscovery implements Discovery {
	interface IpHlpApi extends Library {
		int SendARP(int destIp, int srcIp, Pointer mac, IntByReference macLength);
		int ResolveIpNetEntry2(Pointer row, Pointer sourceAddress);
		Pointer IcmpCreateFile();
		boolean IcmpCloseHandle(Pointer handle);
		int IcmpSendEcho(Pointer handle, int destIp, Pointer data, short dataSize, Pointer options, Pointer reply, int replySize, int timeout);
	}

	private static final int ERROR_BAD_NET_NAME = 67;

	private final IpHlpApi api = Native.load("iphlpapi", IpHlpApi.class);

	@Override public void discover(Lan lan, List<Integer> targets, Sink sink) throws Exception {
		ExecutorService pool = Executors.newFixedThreadPool(Math.min(Defaults.THREADS, Math.max(1, targets.size())), r -> {
			Thread t = new Thread(r, "lan-arp");
			t.setDaemon(true); // a native call cannot be interrupted, and must not keep the program running
			return t;
		});
		try {
			List<Future<?>> jobs = new ArrayList<>();
			for (int ip : targets) {
				jobs.add(pool.submit(() -> {
					check(lan, ip, sink);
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

	private void check(Lan lan, int ip, Sink sink) throws IOException {
		Memory mac = new Memory(8);
		mac.clear();
		IntByReference length = new IntByReference(6);
		// naming our own address makes Windows use this adapter, also when several could reach the target
		int error = api.SendARP(networkOrder(ip), networkOrder(lan.self), mac, length);
		if (error == ERROR_BAD_NET_NAME || Thread.currentThread().isInterrupted()) return;
		int ms = ping(ip);
		if (error != 0 || length.getValue() != 6) {
			// ARP itself does not work on this adapter, which says nothing about the device
			if (ms >= 0 || TcpProbe.run(ip, Defaults.PORTS, Defaults.PORT_TIMEOUT_MS, true).answered) sink.found(ip, null, ms);
			return;
		}
		// SendARP may answer from Windows' memory. A device that ignores pings has to prove it is still there.
		if (ms < 0 && isGone(lan, ip)) return;
		sink.found(ip, Vendors.formatMac(mac.getByteArray(0, 6)), ms);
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

	private int ping(int ip) {
		Pointer handle = api.IcmpCreateFile();
		if (handle == null || Pointer.nativeValue(handle) == -1L) return -1;
		try {
			Memory data = new Memory(32);
			data.clear();
			Memory reply = new Memory(256);
			reply.clear();
			int replies = api.IcmpSendEcho(handle, networkOrder(ip), data, (short) 32, null, reply, 256, Defaults.PING_TIMEOUT_MS);
			// ICMP_ECHO_REPLY: address, status, round trip time
			boolean ok = replies > 0 && reply.getInt(4) == 0 && reply.getInt(0) == networkOrder(ip);
			return ok ? reply.getInt(8) : -1;
		}
		finally {
			api.IcmpCloseHandle(handle);
		}
	}

	private static int networkOrder(int ip) {
		return Integer.reverseBytes(ip); // Windows runs on little-endian machines only
	}
}
