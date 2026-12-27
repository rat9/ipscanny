// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import lanscan.Host;
import lanscan.SystemType;

import java.util.Collection;

final class Csv {
	private Csv() {}

	static String write(Collection<Host> hosts) {
		StringBuilder s = new StringBuilder("IP address,Name,Maker,Hardware address,Ping (ms),TTL,Likely system,Open ports,Note\r\n");
		for (Host h : hosts) {
			StringBuilder ports = new StringBuilder();
			for (int p : h.ports) ports.append(ports.length() == 0 ? "" : " ").append(p);
			row(s, h.address(), h.name, h.maker, h.mac, h.ping.answered() && !h.self ? String.valueOf(h.ping.ms) : "", h.ttlText(), h.system.type == SystemType.UNKNOWN ? "" : h.system.type.label, ports.toString(), h.doubt);
		}
		return s.toString();
	}

	private static void row(StringBuilder s, String... cells) {
		for (int i = 0; i < cells.length; i++) {
			String c = cells[i] == null ? "" : cells[i];
			// a device chooses its own name, so do not let a spreadsheet run it as a formula
			if (!c.isEmpty() && "=+-@".indexOf(c.charAt(0)) >= 0) c = "'" + c;
			if (c.contains(",") || c.contains("\"")) c = '"' + c.replace("\"", "\"\"") + '"';
			s.append(i == 0 ? "" : ",").append(c);
		}
		s.append("\r\n");
	}
}
