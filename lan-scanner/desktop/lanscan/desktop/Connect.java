// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Finds the program that connects to a device. The commands get only the numeric address and the user name that was typed
 * in, never a name that a device chose. Each method returns null if no suitable program is installed.
 */
final class Connect {
	private static final String[][] TERMINALS = {{"x-terminal-emulator", "-e"}, {"gnome-terminal", "--"}, {"ptyxis", "--"}, {"kgx", "--"},
		{"konsole", "-e"}, {"xfce4-terminal", "-x"}, {"mate-terminal", "-x"}, {"kitty"}, {"alacritty", "-e"}, {"foot"}, {"xterm", "-e"}};

	private Connect() {}

	/** On Windows the command line passes through cmd.exe, so only characters that mean nothing to it are allowed. */
	static boolean isUserName(String user) {
		return user.matches("[\\p{L}\\p{N}_][\\p{L}\\p{N}_.@\\\\-]*");
	}

	static List<String> ssh(String address, String user) {
		if (!isUserName(user)) throw new IllegalArgumentException(user);
		if (Main.WINDOWS) {
			String ssh = system32("OpenSSH\\ssh.exe");
			if (!new File(ssh).isFile()) ssh = find("ssh.exe") == null ? null : "ssh.exe";
			// this program has no console, so "start" opens one; "/k" keeps an error message readable
			return ssh == null ? null : List.of("cmd.exe", "/c", "start", "\"SSH " + address + "\"", "cmd.exe", "/k", ssh, "-l", user, address);
		}
		if (find("ssh") == null) return null;
		for (String[] terminal : TERMINALS) {
			if (find(terminal[0]) == null) continue;
			List<String> command = new ArrayList<>(List.of(terminal));
			command.addAll(List.of("sh", "-c", "ssh \"$@\" || { echo 'Press Enter to close.'; read -r line; }", "ssh", "-l", user, address));
			return command;
		}
		return null;
	}

	static List<String> remoteDesktop(String address) {
		if (Main.WINDOWS) return List.of(system32("mstsc.exe"), "/v:" + address);
		if (find("remmina") != null) return List.of("remmina", "-c", "rdp://" + address);
		if (find("krdc") != null) return List.of("krdc", "rdp://" + address);
		return null;
	}

	private static String system32(String file) {
		String windows = System.getenv("SystemRoot");
		return (windows == null ? "C:\\Windows" : windows) + "\\System32\\" + file;
	}

	private static File find(String program) {
		String path = System.getenv("PATH");
		if (path == null) return null;
		for (String dir : path.split(File.pathSeparator)) {
			File file = new File(dir, program);
			if (!dir.isEmpty() && file.isFile() && file.canExecute()) return file;
		}
		return null;
	}
}
