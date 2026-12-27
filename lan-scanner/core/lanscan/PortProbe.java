// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.IOException;
import java.net.ConnectException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

/** Tries several TCP ports of one device, and one UDP port, at the same time. */
public final class PortProbe {
	public final List<Integer> open = new ArrayList<>();
	/** True if any port answered, even with "connection refused": that still proves there is a device. */
	public boolean tcp;
	/** True if the device reported that the UDP port is closed, or replied on it. */
	public boolean udp;

	/** A port that is almost never in use, so a device normally answers "closed". The original uses the same one. */
	private static final int UDP_PORT = 33435;
	private static final int UDP_GRACE_MS = 200;

	public boolean answered() {
		return tcp || udp;
	}

	/** @param stopAtFirstAnswer return as soon as the device has proved it exists */
	public static PortProbe run(int ip, int[] ports, int timeoutMs, boolean stopAtFirstAnswer) throws IOException {
		PortProbe result = new PortProbe();
		TreeSet<Integer> open = new TreeSet<>();
		List<SocketChannel> channels = new ArrayList<>();
		try (Selector selector = Selector.open(); DatagramSocket udp = new DatagramSocket()) {
			askUdp(udp, ip);
			int pending = 0;
			for (int port : ports) {
				SocketChannel channel = SocketChannel.open();
				channels.add(channel);
				channel.configureBlocking(false);
				try {
					if (channel.connect(new InetSocketAddress(Lan.toAddress(ip), port))) {
						result.tcp = true;
						open.add(port);
					}
					else {
						channel.register(selector, SelectionKey.OP_CONNECT, port);
						pending++;
					}
				}
				catch (IOException e) {
					if (isRefused(e)) result.tcp = true;
				}
			}
			long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
			while (pending > 0 && !Thread.currentThread().isInterrupted() && !(stopAtFirstAnswer && result.tcp)) {
				long left = (deadline - System.nanoTime()) / 1_000_000L;
				if (left <= 0) break;
				selector.select(left);
				for (SelectionKey key : selector.selectedKeys()) {
					if (!key.isValid()) continue;
					try {
						if (!((SocketChannel) key.channel()).finishConnect()) continue;
						result.tcp = true;
						open.add((Integer) key.attachment());
					}
					catch (IOException e) {
						if (isRefused(e)) result.tcp = true;
					}
					key.cancel();
					pending--;
				}
				selector.selectedKeys().clear();
			}
			result.udp = udpAnswered(udp);
		}
		finally {
			for (SocketChannel channel : channels) {
				try { channel.close(); } catch (IOException ignored) { }
			}
		}
		result.open.addAll(open);
		return result;
	}

	private static void askUdp(DatagramSocket socket, int ip) {
		try {
			socket.connect(Lan.toAddress(ip), UDP_PORT);
			socket.send(new DatagramPacket(new byte[8], 8));
		}
		// Java wraps "network unreachable" in an unchecked exception here
		catch (IOException | java.io.UncheckedIOException ignored) { /* then there is no answer either */ }
	}

	/** The answer has usually arrived while the TCP ports were tried, so this hardly waits. */
	private static boolean udpAnswered(DatagramSocket socket) {
		try {
			socket.setSoTimeout(UDP_GRACE_MS);
			socket.receive(new DatagramPacket(new byte[64], 64));
			return true;
		}
		catch (PortUnreachableException e) {
			return true;
		}
		catch (IOException e) {
			return false;
		}
	}

	/** "Unreachable" and "timed out" are also ConnectExceptions on some systems, but they prove nothing. */
	private static boolean isRefused(IOException e) {
		String message = String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
		return e instanceof ConnectException && (message.contains("refused") || message.contains("reset"));
	}
}
