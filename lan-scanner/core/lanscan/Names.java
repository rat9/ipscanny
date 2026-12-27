// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Three ways to learn a device's name: the router's DNS, mDNS (Apple, Linux, IoT) and NetBIOS (Windows, NAS). */
final class Names {
	private Names() {}

	static final class NetBios {
		String name, mac;
	}

	static String dns(int ip) {
		InetAddress address = Lan.toAddress(ip);
		String name = address.getCanonicalHostName();
		return name.equals(address.getHostAddress()) ? null : name;
	}

	/** Asks "what is the name of this address?" both on the multicast group and at the device itself. */
	static String mdns(Lan lan, int ip) throws IOException {
		String question = (ip & 0xFF) + "." + (ip >> 8 & 0xFF) + "." + (ip >> 16 & 0xFF) + "." + (ip >>> 24) + ".in-addr.arpa";
		int id = ip & 0xFFFF;
		byte[] query = dnsQuery(id, question);
		InetAddress device = Lan.toAddress(ip);
		try (MulticastSocket socket = new MulticastSocket()) {
			if (lan.nic != null) socket.setNetworkInterface(lan.nic);
			socket.setTimeToLive(1);
			try { socket.send(new DatagramPacket(query, query.length, InetAddress.getByName("224.0.0.251"), 5353)); }
			catch (IOException ignored) { /* multicast may be off; the direct question can still work */ }
			socket.send(new DatagramPacket(query, query.length, device, 5353));
			byte[] reply = receive(socket, device, Defaults.NAME_TIMEOUT_MS);
			return reply == null ? null : parsePtr(reply, id);
		}
	}

	static byte[] dnsQuery(int id, String name) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		byte[] header = {(byte) (id >> 8), (byte) id, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0};
		out.write(header, 0, header.length);
		for (String part : name.split("\\.")) {
			byte[] b = part.getBytes(StandardCharsets.UTF_8);
			out.write(b.length);
			out.write(b, 0, b.length);
		}
		byte[] tail = {0, 0, 12, 0, 1};
		out.write(tail, 0, tail.length);
		return out.toByteArray();
	}

	/** @return the first PTR answer, or null if the packet is something else or is malformed */
	static String parsePtr(byte[] p, int id) {
		try {
			if (u16(p, 0) != id && u16(p, 0) != 0) return null;
			if ((p[2] & 0x80) == 0) return null;
			int pos = 12;
			for (int i = 0, n = u16(p, 4); i < n; i++) pos = skipName(p, pos) + 4;
			for (int i = 0, n = u16(p, 6); i < n; i++) {
				pos = skipName(p, pos);
				int type = u16(p, pos), length = u16(p, pos + 8);
				pos += 10;
				if (type == 12) {
					String name = readName(p, pos);
					return name.isEmpty() ? null : name;
				}
				pos += length;
			}
			return null;
		}
		catch (IndexOutOfBoundsException e) {
			return null;
		}
	}

	private static int u16(byte[] p, int i) {
		return (p[i] & 0xFF) << 8 | (p[i + 1] & 0xFF);
	}

	private static int skipName(byte[] p, int pos) {
		while (true) {
			int len = p[pos] & 0xFF;
			if (len == 0) return pos + 1;
			if (len >= 0xC0) return pos + 2;
			pos += len + 1;
		}
	}

	private static String readName(byte[] p, int pos) {
		StringBuilder s = new StringBuilder();
		// a packet can point at itself, so limit the number of steps
		for (int steps = 0; steps < 128; steps++) {
			int len = p[pos] & 0xFF;
			if (len == 0) break;
			if (len >= 0xC0) {
				pos = u16(p, pos) & 0x3FFF;
				continue;
			}
			if (pos + 1 + len > p.length) throw new IndexOutOfBoundsException();
			if (s.length() > 0) s.append('.');
			s.append(new String(p, pos + 1, len, StandardCharsets.UTF_8));
			pos += len + 1;
		}
		return clean(s.toString());
	}

	private static final byte[] NETBIOS_QUERY = netBiosQuery();

	private static byte[] netBiosQuery() {
		byte[] q = new byte[50];
		q[0] = (byte) 0xA2; q[1] = 0x48; q[5] = 1; q[12] = 0x20; q[13] = 'C'; q[14] = 'K';
		Arrays.fill(q, 15, 45, (byte) 'A');
		q[47] = 0x21; q[49] = 1;
		return q;
	}

	static NetBios netBios(int ip) throws IOException {
		InetAddress device = Lan.toAddress(ip);
		try (DatagramSocket socket = new DatagramSocket()) {
			socket.send(new DatagramPacket(NETBIOS_QUERY, NETBIOS_QUERY.length, device, 137));
			byte[] reply = receive(socket, device, Defaults.NAME_TIMEOUT_MS);
			return reply == null ? null : parseNetBios(reply);
		}
	}

	static NetBios parseNetBios(byte[] p) {
		if (p.length < 57 || p[47] != 0x21) return null;
		int count = p[56] & 0xFF, end = 57 + 18 * count;
		if (count == 0 || p.length < end) return null;
		NetBios result = new NetBios();
		for (int i = 0; i < count && result.name == null; i++) {
			int at = 57 + 18 * i;
			boolean group = (p[at + 16] & 0x80) != 0;
			if (p[at + 15] == 0 && !group) result.name = clean(new String(p, at, 15, StandardCharsets.ISO_8859_1));
		}
		if (p.length >= end + 6) result.mac = Vendors.formatMac(Arrays.copyOfRange(p, end, end + 6));
		return result;
	}

	/** Names come from other devices, so control characters must not reach the screen or an exported file. */
	static String clean(String name) {
		String s = name.replaceAll("\\p{Cntrl}", "").trim();
		return s.length() > 255 ? s.substring(0, 255) : s;
	}

	/** Waits for a packet from the given device and ignores packets from others. */
	private static byte[] receive(DatagramSocket socket, InetAddress from, int timeoutMs) throws IOException {
		long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
		DatagramPacket packet = new DatagramPacket(new byte[2048], 2048);
		while (true) {
			long left = (deadline - System.nanoTime()) / 1_000_000L;
			if (left <= 0) return null;
			socket.setSoTimeout((int) left);
			try { socket.receive(packet); }
			catch (SocketTimeoutException e) { return null; }
			if (from.equals(packet.getAddress())) return Arrays.copyOf(packet.getData(), packet.getLength());
			packet.setLength(2048);
		}
	}
}
