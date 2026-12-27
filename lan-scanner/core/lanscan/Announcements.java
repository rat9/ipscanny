// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.Closeable;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Asks all devices at once to introduce themselves, over UPnP (TVs, routers, speakers, NAS) and
 * mDNS (Apple, Google, printers). That names the maker of devices whose hardware address does not.
 */
final class Announcements implements Closeable {
	interface Listener { void onNews(int ip); }

	private static final String[] SERVICES = {
		"_device-info._tcp.local", "_apple-mobdev2._tcp.local", "_companion-link._tcp.local", "_airplay._tcp.local",
		"_googlecast._tcp.local", "_ipp._tcp.local", "_amzn-wplay._tcp.local", "_http._tcp.local", "_workstation._tcp.local",
		"_smb._tcp.local", "_ssh._tcp.local", "_hap._tcp.local", "_spotify-connect._tcp.local", "_esphomelib._tcp.local",
		"_androidtvremote2._tcp.local", "_raop._tcp.local", "_sonos._tcp.local", "_matter._tcp.local", "_pdl-datastream._tcp.local",
	};
	private static final String[][] KINDS = {
		{"_apple-mobdev2", "apple"}, {"_companion-link", "apple"}, {"_androidtvremote2", "android"}, {"_workstation", "linux"},
		{"_ipp", "printer"}, {"_pdl-datastream", "printer"}, {"_googlecast", "media"}, {"_amzn-wplay", "media"}, {"_sonos", "media"},
		{"_spotify-connect", "media"}, {"_airplay", "media"}, {"_raop", "media"}, {"_hap", "smart home"}, {"_matter", "smart home"}, {"_esphomelib", "smart home"},
	};
	private static final String SEARCH = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n";
	private static final int[] ASK_AT_MS = {0, 1000, 3000};
	private static final Pattern APPLE_MODEL = Pattern.compile("(MacBook|iMac|Macmini|MacPro|Mac|iPhone|iPad|AppleTV|AudioAccessory)[A-Za-z]*\\d+,\\d+");
	private static final Pattern LOCATION = Pattern.compile("(?im)^location:\\s*(http://\\S+)");
	private static final Pattern SERVER = Pattern.compile("(?im)^server:[ \\t]*([^\\r\\n]{1,200})");
	/** Programs that speak UPnP; they say nothing about who made the computer they run on. */
	private static final String[] SOFTWARE = {"plex", "kodi", "xbmc", "microsoft", "emby", "jellyfin", "universal media", "serviio", "justin maggard"};

	private final Lan lan;
	private final MulticastSocket socket;
	private final ExecutorService workers;
	private final Listener listener;
	private final Map<Integer, String> makers = new ConcurrentHashMap<>(), hostNames = new ConcurrentHashMap<>(), friendlyNames = new ConcurrentHashMap<>();
	private final Map<Integer, Set<String>> kinds = new ConcurrentHashMap<>(), texts = new ConcurrentHashMap<>();
	private final Set<String> described = ConcurrentHashMap.newKeySet();
	private volatile boolean closed;

	Announcements(Lan lan, Listener listener) throws IOException {
		this.lan = lan;
		// separate, because devices may still introduce themselves when all other work is already handed out
		workers = java.util.concurrent.Executors.newFixedThreadPool(16, r -> {
			Thread t = new Thread(r, "lan-descriptions");
			t.setDaemon(true);
			return t;
		});
		this.listener = listener;
		socket = new MulticastSocket();
		if (lan.nic != null) socket.setNetworkInterface(lan.nic);
		socket.setTimeToLive(2);
		Thread thread = new Thread(this::run, "lan-announcements");
		thread.setDaemon(true);
		thread.start();
	}

	/** @return the maker as the device itself states it, or null */
	String maker(int ip) {
		return makers.get(ip);
	}

	/** @return which of "apple", "android", "linux", "printer", "media" and "smart home" the announced services belong to */
	Set<String> kinds(int ip) {
		return kinds.getOrDefault(ip, java.util.Collections.emptySet());
	}

	/** @return how the device describes itself over UPnP, one text per line; may be empty */
	String texts(int ip) {
		return String.join("\n", texts.getOrDefault(ip, java.util.Collections.emptySet()));
	}

	/** @return the network name as the device itself states it, or null */
	String hostName(int ip) {
		return hostNames.get(ip);
	}

	/** @return a name meant for people, such as "Living Room TV", or null */
	String friendlyName(int ip) {
		return friendlyNames.get(ip);
	}

	@Override public void close() {
		closed = true;
		socket.close();
		workers.shutdownNow();
	}

	private void run() {
		long start = System.nanoTime();
		int asked = 0;
		DatagramPacket packet = new DatagramPacket(new byte[9000], 9000);
		while (!closed) {
			try {
				if (asked < ASK_AT_MS.length && (System.nanoTime() - start) / 1_000_000L >= ASK_AT_MS[asked]) {
					asked++;
					ask();
				}
				socket.setSoTimeout(200);
				packet.setLength(9000);
				socket.receive(packet);
				if (packet.getAddress() instanceof Inet4Address) handle(packet);
			}
			catch (SocketTimeoutException e) {
				// time to look at the clock again
			}
			catch (IOException e) {
				if (closed) return;
				try { Thread.sleep(100); } catch (InterruptedException i) { return; }
			}
			catch (RuntimeException e) {
				// a malformed packet, or the scan is shutting down
			}
		}
	}

	private void ask() throws IOException {
		byte[] search = SEARCH.getBytes(StandardCharsets.US_ASCII);
		socket.send(new DatagramPacket(search, search.length, InetAddress.getByName("239.255.255.250"), 1900));
		for (String service : SERVICES) {
			byte[] query = Names.dnsQuery(0, service, false);
			socket.send(new DatagramPacket(query, query.length, InetAddress.getByName("224.0.0.251"), 5353));
		}
	}

	private void handle(DatagramPacket packet) {
		int ip = Lan.toInt(packet.getAddress());
		if (((ip ^ lan.self) & Lan.mask(lan.scanPrefix)) != 0) return;
		byte[] data = java.util.Arrays.copyOf(packet.getData(), packet.getLength());
		if (packet.getPort() == 5353) {
			learn(makers, ip, makerFromMdns(data));
			for (String kind : kindsFromMdns(data)) add(kinds, ip, kind);
			learn(hostNames, ip, hostNameFromMdns(data, ip));
			for (Names.Record r : Names.records(data)) learn(friendlyNames, ip, r.type == 16 ? r.text("fn") : null);
			return;
		}
		String reply = new String(data, StandardCharsets.UTF_8);
		Matcher server = SERVER.matcher(reply);
		if (server.find()) add(texts, ip, server.group(1));
		Matcher m = LOCATION.matcher(reply);
		if (!m.find()) return;
		String location = m.group(1);
		if (described.size() < 500 && described.add(location)) {
			workers.execute(() -> {
				try {
					URL url = new URL(location);
					// a device may only describe itself, so that it cannot send us elsewhere
					if (!url.getHost().equals(Lan.format(ip))) return;
					String xml = Makers.get(url, Defaults.NAME_TIMEOUT_MS);
					learn(makers, ip, makerFromUpnp(xml));
					for (String tag : new String[] {"deviceType", "modelName", "modelDescription"}) {
						String text = Makers.between(xml, "<" + tag + ">", "</" + tag + ">");
						if (text != null) add(texts, ip, Makers.shorten(unescape(text)));
					}
					String name = Makers.between(xml, "<friendlyName>", "</friendlyName>");
					if (name != null) learn(friendlyNames, ip, Makers.shorten(unescape(name)));
				}
				catch (IOException ignored) { /* no description, no maker */ }
			});
		}
	}

	private void learn(Map<Integer, String> what, int ip, String value) {
		if (value != null && !value.isEmpty() && what.putIfAbsent(ip, value) == null) listener.onNews(ip);
	}

	private void add(Map<Integer, Set<String>> what, int ip, String value) {
		Set<String> set = what.computeIfAbsent(ip, k -> ConcurrentHashMap.newKeySet());
		if (set.size() < 20 && set.add(value)) listener.onNews(ip);
	}

	private static String unescape(String xml) {
		return xml.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
	}

	/** The name that the answer gives to the sender's address; only then it is surely about the sender. */
	static String hostNameFromMdns(byte[] packet, int ip) {
		for (Names.Record r : Names.records(packet)) if (r.type == 1 && r.address == ip && !r.name.isEmpty()) return r.name;
		return null;
	}

	static String makerFromUpnp(String xml) {
		String maker = Makers.between(xml, "<manufacturer>", "</manufacturer>");
		if (maker == null) return null;
		maker = Makers.shorten(unescape(maker));
		String lower = maker.toLowerCase(Locale.ROOT);
		for (String s : SOFTWARE) if (lower.contains(s)) return null;
		return maker;
	}

	static Set<String> kindsFromMdns(byte[] packet) {
		Set<String> kinds = new java.util.TreeSet<>();
		for (Names.Record r : Names.records(packet)) {
			String name = r.name.toLowerCase(Locale.ROOT), model = r.text("model");
			if (model != null && APPLE_MODEL.matcher(model).matches()) kinds.add("apple");
			for (String[] k : KINDS) if (name.endsWith(k[0] + "._tcp.local")) kinds.add(k[1]);
		}
		return kinds;
	}

	static String makerFromMdns(byte[] packet) {
		String apple = null;
		for (Names.Record r : Names.records(packet)) {
			String name = r.name.toLowerCase(Locale.ROOT);
			if (name.endsWith("_apple-mobdev2._tcp.local") || name.endsWith("_companion-link._tcp.local")) apple = "Apple";
			if (name.endsWith("_amzn-wplay._tcp.local")) return "Amazon";
			if (r.type != 16) continue;
			String manufacturer = r.text("manufacturer"), model = r.text("model"), printer = r.text("usb_MFG"), cast = r.text("md");
			if (manufacturer != null) return Makers.shorten(manufacturer);
			// other systems pretend to be a Mac here, but not with a real model number
			if (model != null && APPLE_MODEL.matcher(model).matches()) apple = "Apple";
			if (name.endsWith("_ipp._tcp.local")) {
				if (printer != null) return Makers.shorten(printer);
				String type = r.text("ty");
				if (type != null && type.indexOf(' ') > 0) return Makers.shorten(type.substring(0, type.indexOf(' ')));
			}
			if (cast != null && name.endsWith("_googlecast._tcp.local") && cast.matches("(Chromecast|Google|Nest).*")) return "Google";
		}
		return apple;
	}
}
