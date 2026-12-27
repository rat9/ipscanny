// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.DatagramSocket;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** A private IPv4 network that this device is directly attached to. Nothing else can be scanned. */
public final class Lan {
	public final NetworkInterface nic;
	public final String label;
	public final int self;
	/** Real prefix length of the network. */
	public final int prefix;
	/** Prefix length that is scanned; longer than {@link #prefix} when the network is very large. */
	public final int scanPrefix;

	public Lan(NetworkInterface nic, String label, int self, int prefix) {
		if (!isPrivate(self)) throw new IllegalArgumentException(format(self) + " is not a private address");
		if (prefix < 1 || prefix > 30) throw new IllegalArgumentException("Unsupported prefix /" + prefix);
		this.nic = nic;
		this.label = label;
		this.self = self;
		this.prefix = prefix;
		this.scanPrefix = Math.max(prefix, Defaults.LARGEST_PREFIX);
	}

	public boolean isCut() {
		return scanPrefix != prefix;
	}

	/** @return whether this device still has its address on this network */
	boolean isConnected() {
		try {
			NetworkInterface now = NetworkInterface.getByInetAddress(toAddress(self));
			return now != null && now.isUp();
		}
		catch (SocketException e) {
			return false;
		}
	}

	/** Scanned range, e.g. "192.168.1.0/24". */
	public String range() {
		return format(self & mask(scanPrefix)) + "/" + scanPrefix;
	}

	@Override public String toString() {
		return range() + "  (" + label + ")";
	}

	@Override public boolean equals(Object o) {
		return o instanceof Lan && ((Lan) o).self == self && ((Lan) o).prefix == prefix && ((Lan) o).label.equals(label);
	}

	@Override public int hashCode() {
		return self * 31 + prefix;
	}

	/** All usable addresses except our own, without the network and broadcast addresses. */
	public List<Integer> targets() {
		int first = self & mask(scanPrefix), last = first | ~mask(scanPrefix);
		int network = self & mask(prefix), broadcast = network | ~mask(prefix);
		List<Integer> result = new ArrayList<>();
		for (int ip = first; ; ip++) {
			if (ip != network && ip != broadcast && ip != self) result.add(ip);
			if (ip == last) break;
		}
		return result;
	}

	static int mask(int prefix) {
		return -1 << (32 - prefix);
	}

	/** RFC 1918 private ranges, plus 169.254/16 that devices give themselves when there is no DHCP server. */
	public static boolean isPrivate(int ip) {
		return (ip & 0xFF000000) == 0x0A000000 || (ip & 0xFFF00000) == 0xAC100000
			|| (ip & 0xFFFF0000) == 0xC0A80000 || (ip & 0xFFFF0000) == 0xA9FE0000;
	}

	public static String format(int ip) {
		return (ip >>> 24) + "." + (ip >> 16 & 0xFF) + "." + (ip >> 8 & 0xFF) + "." + (ip & 0xFF);
	}

	/** @return e.g. "3C:5A:B4:01:02:03", or null if there is no real address */
	public static String formatMac(byte[] mac) {
		if (mac == null || mac.length != 6) return null;
		StringBuilder s = new StringBuilder();
		int any = 0;
		for (byte b : mac) {
			any |= b;
			if (s.length() > 0) s.append(':');
			s.append(String.format(Locale.ROOT, "%02X", b & 0xFF));
		}
		// Android gives apps the second one instead of the phone's own address
		return any == 0 || s.toString().equals("02:00:00:00:00:00") ? null : s.toString();
	}

	public static int toInt(InetAddress address) {
		byte[] b = address.getAddress();
		return (b[0] & 0xFF) << 24 | (b[1] & 0xFF) << 16 | (b[2] & 0xFF) << 8 | (b[3] & 0xFF);
	}

	public static InetAddress toAddress(int ip) {
		try {
			return InetAddress.getByAddress(new byte[] {(byte) (ip >>> 24), (byte) (ip >> 16), (byte) (ip >> 8), (byte) ip});
		}
		catch (UnknownHostException e) {
			throw new IllegalStateException(e);
		}
	}

	/** @return attached private networks, the most likely one first */
	public static List<Lan> list() throws SocketException {
		int preferred = defaultRouteAddress();
		List<Lan> first = new ArrayList<>(), normal = new ArrayList<>(), virtual = new ArrayList<>();
		for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
			try { if (!nic.isUp() || nic.isLoopback() || nic.isPointToPoint()) continue; }
			catch (SocketException e) { continue; } // it was unplugged just now
			for (InterfaceAddress a : nic.getInterfaceAddresses()) {
				if (!(a.getAddress() instanceof Inet4Address)) continue;
				int ip = toInt(a.getAddress()), prefix = a.getNetworkPrefixLength();
				if (!isPrivate(ip) || prefix < 1 || prefix > 30) continue;
				Lan lan = new Lan(nic, nic.getDisplayName(), ip, prefix);
				if (ip == preferred) first.add(lan);
				else if (looksVirtual(nic)) virtual.add(lan);
				else normal.add(lan);
			}
		}
		first.addAll(normal);
		first.addAll(virtual);
		return first;
	}

	private static boolean looksVirtual(NetworkInterface nic) {
		String n = (nic.getName() + " " + nic.getDisplayName()).toLowerCase(Locale.ROOT);
		for (String s : new String[] {"virtual", "vmware", "vbox", "hyper-v", "vethernet", "docker", "br-", "veth", "virbr", "wsl"})
			if (n.contains(s)) return true;
		return false;
	}

	/** Connecting a UDP socket sends nothing; it only makes the system pick the adapter it would use. */
	private static int defaultRouteAddress() {
		try (DatagramSocket socket = new DatagramSocket()) {
			socket.connect(new InetSocketAddress(toAddress(0x08080808), 53));
			InetAddress local = socket.getLocalAddress();
			return local instanceof Inet4Address ? toInt(local) : 0;
		}
		catch (Exception e) {
			return 0;
		}
	}
}
