// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import lanscan.Defaults;
import lanscan.Discovery;
import lanscan.Host;
import lanscan.KernelArpDiscovery;
import lanscan.Lan;
import lanscan.Scan;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;

public final class Main {
	static final String NAME = "LAN Scanner";
	static final boolean WINDOWS = System.getProperty("os.name").startsWith("Windows");

	public static void main(String[] args) throws Exception {
		if (args.length > 0 && args[0].equals("--text")) {
			System.exit(scanToText());
		}
		SwingUtilities.invokeLater(() -> {
			try {
				String look = UIManager.getSystemLookAndFeelClassName();
				// outside GNOME, Java's "system" look on Linux is a very dated one
				if (look.equals(UIManager.getCrossPlatformLookAndFeelClassName())) look = "javax.swing.plaf.nimbus.NimbusLookAndFeel";
				UIManager.setLookAndFeel(look);
			}
			catch (Exception ignored) { /* the standard look works too */ }
			new Window().setVisible(true);
		});
	}

	static Scan scan(Lan lan, Scan.Listener listener) {
		return new Scan(lan, discovery(), listener).self(SystemInfo.hostName(), null).dnsServers(SystemInfo.dnsServers());
	}

	private static Discovery discovery() {
		return WINDOWS ? new WindowsDiscovery() : new KernelArpDiscovery(Defaults.THREADS, new IpCommandNeighbours());
	}

	/** Scans the main network and prints the result, for use without a desktop. */
	private static int scanToText() throws Exception {
		List<Lan> lans = Lan.list();
		if (lans.isEmpty()) {
			System.err.println("No local network found.");
			return 1;
		}
		Lan lan = lans.get(0);
		System.err.println("Scanning " + lan);
		Map<Long, Host> hosts = new TreeMap<>();
		CountDownLatch end = new CountDownLatch(1);
		Exception[] failure = new Exception[1];
		long start = System.nanoTime();
		scan(lan, new Scan.Listener() {
			@Override public void onHost(Host host) {
				synchronized (hosts) { hosts.put(host.ip & 0xFFFFFFFFL, host); }
			}
			@Override public void onProgress(int done, int total) { }
			@Override public void onEnd(boolean stopped, Exception error) {
				failure[0] = error;
				end.countDown();
			}
		}).start();
		end.await();
		synchronized (hosts) { System.out.print(Csv.write(hosts.values())); }
		System.err.printf("%d devices in %.1f s%n", hosts.size(), (System.nanoTime() - start) / 1e9);
		if (failure[0] == null) return 0;
		System.err.println("Scan failed: " + failure[0]);
		return 1;
	}
}
