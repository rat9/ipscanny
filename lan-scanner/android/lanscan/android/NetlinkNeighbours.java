// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.android;

import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructTimeval;

import lanscan.KernelArpDiscovery.Neighbour;
import lanscan.KernelArpDiscovery.NeighbourTable;
import lanscan.Lan;

import java.io.FileDescriptor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;

/**
 * Reads the neighbour table from the kernel. The "ip" command cannot do it for apps since Android 11, because it
 * binds its socket. Asking without that is allowed for apps that target SDK 31 or lower.
 */
final class NetlinkNeighbours implements NeighbourTable {
	private static final int AF_NETLINK = 16, NETLINK_ROUTE = 0;
	private static final int NLMSG_ERROR = 2, NLMSG_DONE = 3, RTM_NEWNEIGH = 28, RTM_GETNEIGH = 30;
	private static final int REQUEST_DUMP = 0x301;
	private static final int NDA_DST = 1, NDA_LLADDR = 2;
	private static final int REACHABLE = 2, FAILED = 32;

	@Override public Map<Integer, Neighbour> read(Lan lan) {
		FileDescriptor socket = null;
		try {
			socket = Os.socket(AF_NETLINK, OsConstants.SOCK_DGRAM, NETLINK_ROUTE);
			Os.setsockoptTimeval(socket, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis(2000));
			ByteBuffer request = ByteBuffer.allocate(28).order(ByteOrder.nativeOrder());
			request.putInt(28).putShort((short) RTM_GETNEIGH).putShort((short) REQUEST_DUMP).putInt(1).putInt(0);
			request.put((byte) OsConstants.AF_INET);
			Os.write(socket, request.array(), 0, 28);

			Map<Integer, Neighbour> result = new HashMap<>();
			byte[] data = new byte[65536];
			while (true) {
				int length = Os.read(socket, data, 0, data.length);
				if (length <= 0) return null;
				if (parse(ByteBuffer.wrap(data, 0, length).order(ByteOrder.nativeOrder()), length, lan.nic.getIndex(), result)) return result;
			}
		}
		catch (ErrnoException | IOException | RuntimeException e) {
			return null;
		}
		finally {
			if (socket != null) try { Os.close(socket); } catch (ErrnoException ignored) { }
		}
	}

	/** @return true when the kernel says that this was the last part */
	private static boolean parse(ByteBuffer b, int length, int adapter, Map<Integer, Neighbour> result) throws IOException {
		for (int at = 0; at + 16 <= length; ) {
			int size = b.getInt(at), type = b.getShort(at + 4);
			if (type == NLMSG_DONE) return true;
			if (type == NLMSG_ERROR || size < 16) throw new IOException("The kernel refused");
			if (type == RTM_NEWNEIGH && b.getInt(at + 20) == adapter) {
				Neighbour n = new Neighbour();
				int state = b.getShort(at + 24), ip = 0;
				n.state = (state & REACHABLE) != 0 ? "REACHABLE" : (state & FAILED) != 0 ? "FAILED" : "OTHER";
				for (int a = at + 28; a + 4 <= at + size; ) {
					int attributeSize = b.getShort(a) & 0xFFFF, attribute = b.getShort(a + 2);
					if (attributeSize < 4) break;
					byte[] value = new byte[attributeSize - 4];
					for (int i = 0; i < value.length; i++) value[i] = b.get(a + 4 + i);
					if (attribute == NDA_DST && value.length == 4) ip = ByteBuffer.wrap(value).getInt();
					if (attribute == NDA_LLADDR) n.mac = Lan.formatMac(value);
					a += (attributeSize + 3) & ~3;
				}
				if (ip != 0) result.put(ip, n);
			}
			at += (size + 3) & ~3;
		}
		return false;
	}
}
