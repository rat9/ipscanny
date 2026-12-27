// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** What Windows and Linux know about this computer. */
final class SystemInfo {
	private SystemInfo() {}

	static String hostName() {
		String name = System.getenv("COMPUTERNAME");
		if (name != null && !name.isEmpty()) return name;
		try { return Files.readString(Path.of("/proc/sys/kernel/hostname")).trim(); }
		catch (IOException e) { return null; }
	}

	static List<InetAddress> dnsServers() {
		List<InetAddress> result = new ArrayList<>();
		try {
			for (String s : Main.WINDOWS ? windowsDnsServers() : linuxDnsServers())
				if (s.matches("[0-9.]+")) result.add(InetAddress.getByName(s));
		}
		catch (IOException | UnsatisfiedLinkError ignored) {
			// names then come from the other sources
		}
		return result;
	}

	private static List<String> linuxDnsServers() throws IOException {
		List<String> result = new ArrayList<>();
		for (String line : Files.readAllLines(Path.of("/etc/resolv.conf"))) {
			String[] words = line.trim().split("\\s+");
			if (words.length > 1 && words[0].equals("nameserver")) result.add(words[1]);
		}
		return result;
	}

	private static List<String> windowsDnsServers() {
		List<String> result = new ArrayList<>();
		WindowsDiscovery.IpHlpApi api = Native.load("iphlpapi", WindowsDiscovery.IpHlpApi.class);
		IntByReference size = new IntByReference(0);
		api.GetNetworkParams(null, size); // only tells the size
		if (size.getValue() <= 0) return result;
		Memory info = new Memory(size.getValue());
		if (api.GetNetworkParams(info, size) != 0) return result;
		// FIXED_INFO: host name[132], domain[132], pointer, then a linked list of IP_ADDR_STRING {next, address[16], ...}
		Pointer entry = info.share(264 + Native.POINTER_SIZE);
		for (int i = 0; entry != null && i < 16; i++) {
			result.add(entry.getString(Native.POINTER_SIZE));
			entry = entry.getPointer(0);
		}
		return result;
	}
}
