// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** One device found on the network. Instances are immutable; an update is a new Host with the same address. */
public final class Host {
	public final int ip;
	public final String name;
	public final String mac;
	public final String vendor;
	/** Round trip in milliseconds, or -1 when the device did not answer a ping. */
	public final int pingMs;
	public final List<Integer> ports;
	public final boolean self;

	public Host(int ip, String name, String mac, String vendor, int pingMs, List<Integer> ports, boolean self) {
		this.ip = ip;
		this.name = name;
		this.mac = mac;
		this.vendor = vendor;
		this.pingMs = pingMs;
		this.ports = Collections.unmodifiableList(new ArrayList<>(ports));
		this.self = self;
	}

	public String address() {
		return Lan.format(ip);
	}

	/** Open services in plain words, e.g. "Web, SSH". */
	public String services() {
		List<String> names = new ArrayList<>();
		for (int port : ports) {
			String s = Defaults.serviceName(port);
			if (!names.contains(s)) names.add(s);
		}
		return String.join(", ", names);
	}

	/** @return address of the device's web page, or null if it has none */
	public String webUrl() {
		if (ports.contains(80)) return "http://" + address() + "/";
		if (ports.contains(443)) return "https://" + address() + "/";
		if (ports.contains(8080)) return "http://" + address() + ":8080/";
		return null;
	}

	public String pingText() {
		return pingMs < 0 ? "" : pingMs == 0 ? "<1 ms" : pingMs + " ms";
	}
}
