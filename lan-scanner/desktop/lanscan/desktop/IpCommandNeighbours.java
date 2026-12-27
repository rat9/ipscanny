// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import lanscan.KernelArpDiscovery.Neighbour;
import lanscan.KernelArpDiscovery.NeighbourTable;
import lanscan.Lan;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/** Reads the neighbour table of Linux with the "ip" command, which every distribution has. */
final class IpCommandNeighbours implements NeighbourTable {
	@Override public Map<Integer, Neighbour> read(Lan lan) throws InterruptedException {
		Map<Integer, Neighbour> result = new HashMap<>();
		try {
			Process process = new ProcessBuilder("ip", "-4", "neigh", "show", "dev", lan.nic.getName())
				.redirectErrorStream(true).start();
			try (BufferedReader in = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
				String line;
				while ((line = in.readLine()) != null) {
					// 192.168.1.1 lladdr aa:bb:cc:dd:ee:ff REACHABLE
					String[] words = line.trim().split("\\s+");
					if (!words[0].matches("[0-9.]+")) return null; // an error message, e.g. "Permission denied"
					Neighbour n = new Neighbour();
					n.state = words[words.length - 1];
					for (int i = 1; i < words.length - 1; i++)
						if (words[i].equals("lladdr")) n.mac = words[i + 1].toUpperCase(Locale.ROOT);
					result.put(Lan.toInt(InetAddress.getByName(words[0])), n);
				}
			}
			return process.waitFor() == 0 ? result : null;
		}
		catch (IOException e) {
			return null;
		}
	}
}
