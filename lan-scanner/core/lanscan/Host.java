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
	/** Never empty: says why when the maker cannot be known. */
	public final String maker;
	public final Ping ping;
	/** The ways in which the device answered, e.g. "ARP, Ping, TCP". */
	public final String answers;
	public final List<Integer> ports;
	public final boolean self;

	public Host(int ip, String name, String mac, String maker, Ping ping, String answers, List<Integer> ports, boolean self) {
		this.ip = ip;
		this.name = name;
		this.mac = mac;
		this.maker = maker;
		this.ping = ping;
		this.answers = answers;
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
		if (ports.contains(8443)) return "https://" + address() + ":8443/";
		return null;
	}

	/** Explains the colour of the icon. */
	public String pingText() {
		if (self) return "This device";
		return ping.speed().label + (!ping.answered() ? "" : ping.ms == 0 ? ": less than 1 ms" : ": " + ping.ms + " ms");
	}

	public String ttlText() {
		return ping.ttl < 0 ? "" : String.valueOf(ping.ttl);
	}

	/** What the TTL usually means. It can be changed, so this is no more than a hint. */
	public String ttlHint() {
		switch (ping.ttl) {
			case 64: return "64 is usual for Linux, Android and Apple devices";
			case 128: return "128 is usual for Windows";
			case 255: return "255 is usual for network equipment and small devices";
			default: return null;
		}
	}
}
