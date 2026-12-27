// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Finds out who made a device, from its hardware address or, failing that, from what gives it away. */
final class Makers {
	private static final String ONLINE = "https://api.maclookup.app/v2/macs/";
	private static final int ONLINE_TIMEOUT_MS = 5000;
	private static final int MAX_NAME = 80;

	private static Map<String, String> list;
	/** Answers of this session; an empty text means the service does not know it either. */
	private static final Map<String, String> onlineAnswers = new ConcurrentHashMap<>();

	private Makers() {}

	/** @return the registered maker, or null if the built-in list does not have it */
	static String find(String mac) {
		if (mac == null || isRandom(mac)) return null;
		String digits = mac.replace(":", "");
		Map<String, String> makers = load();
		// small makers share the first 6 digits, so the longest match is the right one
		for (int length : new int[] {9, 7, 6}) {
			String maker = makers.get(digits.substring(0, length));
			if (maker != null) return maker;
		}
		return null;
	}

	/** Phones and laptops make up an address for privacy. Those have this bit set and belong to no maker. */
	static boolean isRandom(String mac) {
		return (Integer.parseInt(mac.substring(0, 2), 16) & 2) != 0;
	}

	/**
	 * Asks a public service about an address that is newer than the built-in list.
	 * Sends only the maker's part of the address, never the part that identifies the device.
	 */
	static String findOnline(String mac) throws IOException {
		if (mac == null || isRandom(mac)) return null;
		String prefix = mac.replace(":", "").substring(0, 6);
		String answer = onlineAnswers.get(prefix);
		if (answer == null) {
			answer = parseOnline(get(new URL(ONLINE + prefix), ONLINE_TIMEOUT_MS));
			onlineAnswers.put(prefix, answer);
		}
		return answer.isEmpty() ? null : answer;
	}

	static String parseOnline(String json) throws IOException {
		if (!json.contains("\"success\":true")) throw new IOException("Unexpected answer");
		String company = between(json, "\"company\":\"", "\"");
		if (company == null || company.startsWith("*") || company.startsWith("IEEE Registration")) return "";
		return shorten(company.replace("\\u0026", "&").replace("\\", ""));
	}

	/** Reads a small text file over HTTP. */
	static String get(URL url, int timeoutMs) throws IOException {
		HttpURLConnection connection = (HttpURLConnection) url.openConnection();
		try {
			connection.setConnectTimeout(timeoutMs);
			connection.setReadTimeout(timeoutMs);
			connection.setInstanceFollowRedirects(false);
			connection.setRequestProperty("User-Agent", "LAN-Scanner");
			if (connection.getResponseCode() != 200) throw new IOException("HTTP " + connection.getResponseCode());
			long deadline = System.nanoTime() + 2 * timeoutMs * 1_000_000L; // the timeouts above start anew with every byte
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			byte[] buffer = new byte[4096];
			try (InputStream in = connection.getInputStream()) {
				int n;
				while (out.size() < 65536 && System.nanoTime() < deadline && (n = in.read(buffer)) > 0) out.write(buffer, 0, n);
			}
			return new String(out.toByteArray(), StandardCharsets.UTF_8);
		}
		finally {
			connection.disconnect();
		}
	}

	static String between(String text, String start, String end) {
		int from = text.indexOf(start);
		if (from < 0) return null;
		int to = text.indexOf(end, from + start.length());
		return to < 0 ? null : text.substring(from + start.length(), to);
	}

	static String shorten(String maker) {
		String s = Names.clean(maker);
		return s.length() > MAX_NAME ? s.substring(0, MAX_NAME) : s;
	}

	/** Only a hint: people can rename their devices. */
	static String guessFromName(String name) {
		if (name == null) return null;
		String n = name.toLowerCase(Locale.ROOT);
		String[][] hints = {
			{"iphone", "Apple"}, {"ipad", "Apple"}, {"macbook", "Apple"}, {"imac", "Apple"}, {"apple-watch", "Apple"}, {"applewatch", "Apple"},
			{"galaxy", "Samsung"}, {"samsung", "Samsung"}, {"pixel", "Google"}, {"oneplus", "OnePlus"}, {"xiaomi", "Xiaomi"},
			{"redmi", "Xiaomi"}, {"huawei", "Huawei"}, {"motorola", "Motorola"}, {"surface", "Microsoft"}, {"thinkpad", "Lenovo"},
		};
		for (String[] hint : hints) if (n.contains(hint[0])) return hint[1];
		return null;
	}

	private static synchronized Map<String, String> load() {
		if (list != null) return list;
		Map<String, String> map = new HashMap<>(90000);
		try (InputStream in = Makers.class.getResourceAsStream("/makers.txt")) {
			if (in == null) throw new IOException("makers.txt is missing");
			BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
			String line;
			while ((line = reader.readLine()) != null) {
				int tab = line.indexOf('\t');
				if (tab > 0) map.put(line.substring(0, tab), line.substring(tab + 1));
			}
		}
		catch (IOException e) {
			throw new IllegalStateException(e); // a broken build, not something to hide
		}
		return list = map;
	}
}
