// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/** Looks up the maker of a network adapter by the first half of its hardware address. */
public final class Vendors {
	private static Map<String, String> vendors;

	private Vendors() {}

	public static String find(String mac) {
		if (mac == null || mac.length() < 8) return null;
		// phones and laptops use made-up addresses for privacy; those have this bit set and no maker
		if ((Integer.parseInt(mac.substring(0, 2), 16) & 2) != 0) return "Private (random address)";
		return load().get(mac.substring(0, 2) + mac.substring(3, 5) + mac.substring(6, 8));
	}

	private static synchronized Map<String, String> load() {
		if (vendors != null) return vendors;
		Map<String, String> map = new HashMap<>(60000);
		try (InputStream in = Vendors.class.getResourceAsStream("/mac-vendors.txt")) {
			if (in != null) {
				BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
				String line;
				while ((line = reader.readLine()) != null)
					if (line.length() > 6) map.put(line.substring(0, 6), line.substring(6));
			}
		}
		catch (IOException ignored) {
			// the maker column simply stays empty
		}
		return vendors = map;
	}

	public static String formatMac(byte[] mac) {
		if (mac == null || mac.length != 6) return null;
		StringBuilder s = new StringBuilder();
		int any = 0;
		for (byte b : mac) {
			any |= b;
			if (s.length() > 0) s.append(':');
			s.append(String.format(java.util.Locale.ROOT, "%02X", b & 0xFF));
		}
		return any == 0 ? null : s.toString();
	}
}
