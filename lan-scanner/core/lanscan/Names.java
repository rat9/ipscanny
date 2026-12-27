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

/** Ways to learn a device's name: the local DNS, mDNS (Apple, Linux, IoT), LLMNR (Windows) and NetBIOS (Windows, NAS). */
final class Names {
	private Names() {}

	static final class NetBios {
		String name, mac;
	}

	/**
	 * @param servers local DNS servers. They are asked directly, because the system's own lookup hides a name
	 *                unless the reverse is also set up correctly, which it often is not on home routers.
	 */
	static String dns(int ip, java.util.Collection<Integer> servers) {
		int id = ip & 0xFFFF;
		byte[] query = dnsQuery(id, reverse(ip), true);
		java.util.Set<InetAddress> waitingFor = new java.util.HashSet<>();
		try (DatagramSocket socket = new DatagramSocket()) {
			for (int server : servers) {
				InetAddress address = Lan.toAddress(server);
				try { socket.send(new DatagramPacket(query, query.length, address, 53)); }
				catch (IOException e) { continue; }
				waitingFor.add(address);
			}
			long deadline = System.nanoTime() + Defaults.NAME_TIMEOUT_MS * 1_000_000L;
			DatagramPacket reply;
			while (!waitingFor.isEmpty() && (reply = receive(socket, waitingFor, deadline)) != null) {
				byte[] data = Arrays.copyOf(reply.getData(), reply.getLength());
				String name = parsePtr(data, id);
				if (name != null) return name;
				waitingFor.remove(reply.getAddress());
			}
		}
		catch (IOException ignored) { /* the system may still know */ }
		InetAddress address = Lan.toAddress(ip);
		String name = address.getCanonicalHostName();
		return name.equals(address.getHostAddress()) ? null : name;
	}

	private static String reverse(int ip) {
		return (ip & 0xFF) + "." + (ip >> 8 & 0xFF) + "." + (ip >> 16 & 0xFF) + "." + (ip >>> 24) + ".in-addr.arpa";
	}

	/** Asks "what is the name of this address?" over mDNS and LLMNR, on their groups and at the device itself. */
	static String multicast(Lan lan, int ip) throws IOException {
		int id = ip & 0xFFFF;
		byte[] query = dnsQuery(id, reverse(ip), false);
		InetAddress device = Lan.toAddress(ip);
		try (MulticastSocket socket = new MulticastSocket()) {
			if (lan.nic != null) socket.setNetworkInterface(lan.nic);
			socket.setTimeToLive(1);
			try {
				socket.send(new DatagramPacket(query, query.length, InetAddress.getByName("224.0.0.251"), 5353));
				socket.send(new DatagramPacket(query, query.length, InetAddress.getByName("224.0.0.252"), 5355));
			}
			catch (IOException ignored) { /* multicast may be off; the direct question can still work */ }
			socket.send(new DatagramPacket(query, query.length, device, 5353));
			long deadline = System.nanoTime() + Defaults.NAME_TIMEOUT_MS * 1_000_000L;
			DatagramPacket reply;
			// it may first say over one protocol that it has no name, and then tell it over the other
			while ((reply = receive(socket, java.util.Collections.singleton(device), deadline)) != null) {
				String name = parsePtr(Arrays.copyOf(reply.getData(), reply.getLength()), id);
				if (name != null) return name;
			}
			return null;
		}
	}

	static byte[] dnsQuery(int id, String name, boolean recursive) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		byte[] header = {(byte) (id >> 8), (byte) id, (byte) (recursive ? 1 : 0), 0, 0, 1, 0, 0, 0, 0, 0, 0};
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
		if (p.length < 12 || u16(p, 0) != id && u16(p, 0) != 0) return null;
		for (Record r : records(p))
			if (r.type == 12) return r.target.isEmpty() ? null : r.target;
		return null;
	}

	/** One entry of a DNS answer. */
	static final class Record {
		String name, target;
		int type, address;
		private final java.util.Map<String, String> texts = new java.util.HashMap<>();

		/** @return the value of "key=value" in a TXT record, or null if absent or empty */
		String text(String key) {
			String value = texts.get(key.toLowerCase(java.util.Locale.ROOT));
			return value == null || value.isEmpty() ? null : value;
		}
	}

	/** Reads all records of a DNS answer, as far as the packet is well-formed. */
	static java.util.List<Record> records(byte[] p) {
		java.util.List<Record> result = new java.util.ArrayList<>();
		try {
			if ((p[2] & 0x80) == 0) return result;
			int pos = 12;
			for (int i = 0, n = u16(p, 4); i < n; i++) pos = skipName(p, pos) + 4;
			for (int i = 0, n = u16(p, 6) + u16(p, 8) + u16(p, 10); i < n; i++) {
				Record r = new Record();
				r.name = readName(p, pos);
				pos = skipName(p, pos);
				r.type = u16(p, pos);
				int length = u16(p, pos + 8);
				pos += 10;
				if (r.type == 12) r.target = readName(p, pos);
				if (r.type == 33) r.target = readName(p, pos + 6);
				if (r.type == 1 && length == 4) r.address = u16(p, pos) << 16 | u16(p, pos + 2);
				if (r.type == 16) {
					for (int at = pos; at < pos + length; at += (p[at] & 0xFF) + 1) {
						String text = new String(p, at + 1, p[at] & 0xFF, StandardCharsets.UTF_8);
						int equals = text.indexOf('=');
						if (equals > 0) r.texts.put(text.substring(0, equals).toLowerCase(java.util.Locale.ROOT), clean(text.substring(equals + 1)));
					}
				}
				result.add(r);
				pos += length;
			}
		}
		catch (IndexOutOfBoundsException e) {
			// keep what was readable
		}
		return result;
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
			DatagramPacket reply = receive(socket, java.util.Collections.singleton(device), System.nanoTime() + Defaults.NAME_TIMEOUT_MS * 1_000_000L);
			return reply == null ? null : parseNetBios(Arrays.copyOf(reply.getData(), reply.getLength()));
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
		if (p.length >= end + 6) result.mac = Lan.formatMac(Arrays.copyOfRange(p, end, end + 6));
		return result;
	}

	/** Control characters, line separators, and the marks that turn the direction of text around: "gpj.exe" would read "exe.jpg". */
	private static final java.util.regex.Pattern HARMFUL =
		java.util.regex.Pattern.compile("[\\p{Cc}\\u061C\\u200E\\u200F\\u2028-\\u202E\\u2066-\\u2069\\uFEFF]");

	/** Names come from other devices, so nothing that could mislead must reach the screen or an exported file. */
	static String clean(String name) {
		String s = HARMFUL.matcher(name).replaceAll("").trim();
		return s.length() > 255 ? s.substring(0, 255) : s;
	}

	/** Waits for a packet from one of the given devices and ignores packets from others. @return null when the time is up */
	private static DatagramPacket receive(DatagramSocket socket, java.util.Set<InetAddress> from, long deadline) throws IOException {
		while (true) {
			long left = (deadline - System.nanoTime()) / 1_000_000L;
			if (left <= 0) return null;
			socket.setSoTimeout((int) left);
			DatagramPacket packet = new DatagramPacket(new byte[2048], 2048);
			try { socket.receive(packet); }
			catch (SocketTimeoutException e) { return null; }
			if (from.contains(packet.getAddress())) return packet;
		}
	}
}
