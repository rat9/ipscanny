// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Uses the system "ping" of Linux and Android, because Java cannot send a real ping without root. */
public final class PingCommand {
	private static final Pattern TIME = Pattern.compile("time[=<]([0-9.]+)"), TTL = Pattern.compile("ttl=([0-9]+)");

	private PingCommand() {}

	public static Ping ping(int ip) throws InterruptedException {
		return Ping.best(() -> once(ip));
	}

	private static Ping once(int ip) throws InterruptedException {
		Process process = null;
		try {
			ProcessBuilder command = new ProcessBuilder("ping", "-n", "-c", "1", "-W", "1", Lan.format(ip)).redirectErrorStream(true);
			command.environment().put("LC_ALL", "C"); // its answer is translated otherwise
			command.environment().remove("LANGUAGE");
			process = command.start();
			process.getOutputStream().close();
			Ping result = Ping.NONE;
			try (BufferedReader in = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
				String line;
				while ((line = in.readLine()) != null) {
					Matcher time = TIME.matcher(line), ttl = TTL.matcher(line);
					if (line.contains("bytes from") && time.find())
						result = new Ping((int) Math.floor(Double.parseDouble(time.group(1))), ttl.find() ? Integer.parseInt(ttl.group(1)) : -1);
				}
			}
			process.waitFor();
			return result;
		}
		catch (java.io.IOException e) {
			return Ping.NONE;
		}
		finally {
			if (process != null) process.destroy();
		}
	}
}
