// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

/** Tries several TCP ports of one device at the same time. */
public final class TcpProbe {
	public final List<Integer> open = new ArrayList<>();
	/** True if anything answered, even with "connection refused": that still proves there is a device. */
	public boolean answered;

	/** @param stopAtFirstAnswer return as soon as the device has proved it exists */
	public static TcpProbe run(int ip, int[] ports, int timeoutMs, boolean stopAtFirstAnswer) throws IOException {
		TcpProbe result = new TcpProbe();
		TreeSet<Integer> open = new TreeSet<>();
		List<SocketChannel> channels = new ArrayList<>();
		try (Selector selector = Selector.open()) {
			int pending = 0;
			for (int port : ports) {
				SocketChannel channel = SocketChannel.open();
				channels.add(channel);
				channel.configureBlocking(false);
				try {
					if (channel.connect(new InetSocketAddress(Lan.toAddress(ip), port))) {
						result.answered = true;
						open.add(port);
					}
					else {
						channel.register(selector, SelectionKey.OP_CONNECT, port);
						pending++;
					}
				}
				catch (IOException e) {
					if (isRefused(e)) result.answered = true;
				}
			}
			long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
			while (pending > 0 && !Thread.currentThread().isInterrupted() && !(stopAtFirstAnswer && result.answered)) {
				long left = (deadline - System.nanoTime()) / 1_000_000L;
				if (left <= 0) break;
				selector.select(left);
				for (SelectionKey key : selector.selectedKeys()) {
					if (!key.isValid()) continue;
					try {
						if (!((SocketChannel) key.channel()).finishConnect()) continue;
						result.answered = true;
						open.add((Integer) key.attachment());
					}
					catch (IOException e) {
						if (isRefused(e)) result.answered = true;
					}
					key.cancel();
					pending--;
				}
				selector.selectedKeys().clear();
			}
		}
		finally {
			for (SocketChannel channel : channels) {
				try { channel.close(); } catch (IOException ignored) { }
			}
		}
		result.open.addAll(open);
		return result;
	}

	/** "Unreachable" and "timed out" are also ConnectExceptions on some systems, but they prove nothing. */
	private static boolean isRefused(IOException e) {
		String message = String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
		return e instanceof ConnectException && (message.contains("refused") || message.contains("reset"));
	}
}
