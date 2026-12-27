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

	/** A device chooses its own name, so do not let a spreadsheet run it as a formula. */
	static String harmless(String cell) {
		if (cell == null) return "";
		return !cell.isEmpty() && "=+-@".indexOf(cell.charAt(0)) >= 0 ? "'" + cell : cell;
	}

	private static void row(StringBuilder s, String... cells) {
		for (int i = 0; i < cells.length; i++) {
			String c = harmless(cells[i]);
			if (c.contains(",") || c.contains("\"")) c = '"' + c.replace("\"", "\"\"") + '"';
			s.append(i == 0 ? "" : ",").append(c);
		}
		s.append("\r\n");
	}
}
