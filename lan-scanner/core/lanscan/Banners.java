// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads how a device's SSH and web servers introduce themselves, which often names the system. Never logs in. */
final class Banners {
	private static final int MAX_SIZE = 16384;
	private static final Pattern WEB = Pattern.compile("(?is)^(?:server|www-authenticate):[ \\t]*([^\\r\\n]{1,200})|<title[^>]*>(.{1,200}?)</title>", Pattern.MULTILINE);

	private Banners() {}

	/** @return the texts, one per line; empty if there are none */
	static String read(int ip, List<Integer> open) {
		StringBuilder all = new StringBuilder();
		if (open.contains(22)) all.append(ask(ip, 22, null)).append('\n');
		for (int port : new int[] {80, 8080}) {
			if (!open.contains(port)) continue;
			Matcher m = WEB.matcher(ask(ip, port, "GET / HTTP/1.0\r\nHost: " + Lan.format(ip) + "\r\nUser-Agent: LAN-Scanner\r\n\r\n"));
			while (m.find()) all.append(m.group(1) != null ? m.group(1) : m.group(2)).append('\n');
		}
		return all.toString();
	}

	private static String ask(int ip, int port, String request) {
		byte[] buffer = new byte[MAX_SIZE];
		int size = 0;
		try (Socket socket = new Socket()) {
			socket.connect(new InetSocketAddress(Lan.toAddress(ip), port), Defaults.PORT_TIMEOUT_MS);
			socket.setSoTimeout(Defaults.NAME_TIMEOUT_MS);
			if (request != null) socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
			InputStream in = socket.getInputStream();
			long deadline = System.nanoTime() + 2 * Defaults.NAME_TIMEOUT_MS * 1_000_000L;
			int n;
			while (size < MAX_SIZE && System.nanoTime() < deadline && (n = in.read(buffer, size, MAX_SIZE - size)) > 0) {
				size += n;
				if (request == null) break; // SSH says one line and then waits for us
			}
		}
		catch (IOException e) {
			// what arrived until then still counts
		}
		return new String(buffer, 0, size, StandardCharsets.UTF_8);
	}
}
