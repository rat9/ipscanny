// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Uses the system "ping" of Linux and Android, because Java cannot send a real ping without root. */
public final class PingCommand {
	private static final Pattern TIME = Pattern.compile("time[=<]([0-9.]+)");

	private PingCommand() {}

	/** @return round trip in ms, or -1 if there was no reply */
	public static int ping(int ip) throws InterruptedException {
		Process process = null;
		try {
			process = new ProcessBuilder("ping", "-n", "-c", "1", "-W", "1", Lan.format(ip)).redirectErrorStream(true).start();
			process.getOutputStream().close();
			int result = -1;
			try (BufferedReader in = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
				String line;
				while ((line = in.readLine()) != null) {
					Matcher m = TIME.matcher(line);
					if (line.contains("bytes from") && m.find()) result = (int) Math.floor(Double.parseDouble(m.group(1)));
				}
			}
			process.waitFor();
			return result;
		}
		catch (java.io.IOException e) {
			return -1;
		}
		finally {
			if (process != null) process.destroy();
		}
	}
}
