// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import lanscan.Defaults;
import lanscan.Host;
import lanscan.KernelArpDiscovery;
import lanscan.Lan;
import lanscan.Scan;

import java.net.Inet4Address;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.List;

/** The whole app: press Scan, read the list, tap a device to open or copy it. */
public final class MainActivity extends Activity {
	private final List<Host> hosts = new ArrayList<>();
	private final HostAdapter adapter = new HostAdapter();
	private Button button;
	private ProgressBar progress;
	private TextView status;
	private Scan scan;
	private Network network;
	private String sshUser = "";
	private long startedAt;

	@Override protected void onCreate(Bundle state) {
		super.onCreate(state);
		if (getActionBar() != null) {
			getActionBar().setDisplayShowHomeEnabled(true);
			int logo = getResources().getIdentifier("logo", "drawable", getPackageName());
			getActionBar().setIcon(new android.graphics.drawable.InsetDrawable(getDrawable(logo), 0, 0, dp(10), 0));
		}
		LinearLayout root = new LinearLayout(this);
		root.setOrientation(LinearLayout.VERTICAL);

		LinearLayout top = new LinearLayout(this);
		top.setGravity(Gravity.CENTER_VERTICAL);
		top.setPadding(dp(16), dp(8), dp(12), dp(8));
		status = new TextView(this);
		status.setTextSize(15);
		status.setText("Press Scan to list the devices on your Wi-Fi.");
		top.addView(status, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
		button = new Button(this);
		button.setText("Scan");
		button.setOnClickListener(v -> { if (scan == null) startScan(); else stopScan(); });
		top.addView(button);
		root.addView(top);

		progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
		progress.setVisibility(View.INVISIBLE);
		root.addView(progress, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(6)));

		ListView list = new ListView(this);
		list.setAdapter(adapter);
		list.setOnItemClickListener((parent, view, position, id) -> showActions(hosts.get(position)));
		list.setOnItemLongClickListener((parent, view, position, id) -> {
			showActions(hosts.get(position));
			return true;
		});
		root.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
		setContentView(root);
	}

	@Override protected void onDestroy() {
		if (scan != null) stopScan();
		super.onDestroy();
	}

	private void startScan() {
		Lan lan = findLan();
		if (lan == null) {
			status.setText("No local network found. Connect to Wi-Fi first.");
			return;
		}
		hosts.clear();
		adapter.notifyDataSetChanged();
		button.setText("Stop");
		progress.setProgress(0);
		progress.setVisibility(View.VISIBLE);
		getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
		// otherwise a phone whose Wi-Fi has no internet would look for the devices over mobile data
		if (network != null) connectivity().bindProcessToNetwork(network);
		startedAt = System.nanoTime();

		Scan[] current = new Scan[1];
		Scan.Listener listener = new Scan.Listener() {
			private void later(Runnable r) {
				runOnUiThread(() -> { if (scan == current[0]) r.run(); });
			}
			@Override public void onHost(Host host) {
				later(() -> { put(host); showCount(lan, false); });
			}
			@Override public void onProgress(int done, int total) {
				later(() -> { progress.setMax(total); progress.setProgress(done); showCount(lan, false); });
			}
			@Override public void onEnd(boolean stopped, Exception error) {
				later(() -> {
					finishScan();
					if (error != null) status.setText("The scan failed: " + error.getMessage());
					else showCount(lan, true);
				});
			}
		};
		current[0] = new Scan(lan, new KernelArpDiscovery(Defaults.PHONE_THREADS, new NetlinkNeighbours()), listener).self(android.os.Build.MODEL, android.os.Build.MANUFACTURER);
		LinkProperties properties = network == null ? null : connectivity().getLinkProperties(network);
		if (properties != null) current[0].dnsServers(properties.getDnsServers());
		scan = current[0];
		scan.start();
	}

	private void stopScan() {
		scan.stop();
		finishScan();
		status.setText("Stopped. " + devices() + " so far.");
	}

	private void finishScan() {
		scan = null;
		button.setText("Scan");
		progress.setVisibility(View.INVISIBLE);
		getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
		connectivity().bindProcessToNetwork(null);
	}

	private String devices() {
		int doubtful = 0;
		for (Host h : hosts) if (h.doubt != null) doubtful++;
		int n = hosts.size() - doubtful;
		return n + (n == 1 ? " device" : " devices") + (doubtful == 0 ? "" : " and " + doubtful + " doubtful");
	}

	private void showCount(Lan lan, boolean done) {
		String text = done ? devices() + " found in " + Math.max(1, Math.round((System.nanoTime() - startedAt) / 1e9)) + " s."
			: "Scanning " + lan.range() + "\u2026 " + devices() + " found.";
		if (lan.isCut()) text += " This network is very large, so only " + lan.range() + " is scanned.";
		status.setText(text);
	}

	private void put(Host host) {
		int at = 0;
		while (at < hosts.size() && Integer.compareUnsigned(hosts.get(at).ip, host.ip) < 0) at++;
		if (at < hosts.size() && hosts.get(at).ip == host.ip) hosts.set(at, host);
		else hosts.add(at, host);
		adapter.notifyDataSetChanged();
	}

	private ConnectivityManager connectivity() {
		return getSystemService(ConnectivityManager.class);
	}

	/** @return the Wi-Fi or cable network, or this phone's own hotspot; never mobile data or a VPN */
	private Lan findLan() {
		network = null;
		try {
			for (Network n : connectivity().getAllNetworks()) {
				NetworkCapabilities c = connectivity().getNetworkCapabilities(n);
				LinkProperties p = connectivity().getLinkProperties(n);
				if (c == null || p == null || p.getInterfaceName() == null || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
				if (!c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) continue;
				for (LinkAddress a : p.getLinkAddresses()) {
					if (!(a.getAddress() instanceof Inet4Address)) continue;
					int ip = Lan.toInt(a.getAddress()), prefix = a.getPrefixLength();
					if (!Lan.isPrivate(ip) || prefix < 1 || prefix > 30) continue;
					network = n;
					return new Lan(NetworkInterface.getByName(p.getInterfaceName()), "Wi-Fi", ip, prefix);
				}
			}
			for (Lan lan : Lan.list())
				if (lan.nic.getName().matches("(wlan|swlan|ap|softap|eth|rndis|usb)[_a-z0-9]*")) return lan;
		}
		catch (Exception ignored) {
			// reported as "no network"
		}
		return null;
	}

	private void showActions(Host host) {
		List<String> labels = new ArrayList<>();
		List<Runnable> actions = new ArrayList<>();
		if (host.webUrl() != null) {
			labels.add("Open web page");
			actions.add(() -> open(host.webUrl(), "No browser found"));
		}
		if (host.ports.contains(22)) {
			labels.add("Connect with SSH\u2026");
			actions.add(() -> openSsh(host.address()));
		}
		if (host.ports.contains(3389)) {
			labels.add("Connect with Remote Desktop");
			actions.add(() -> open("rdp://full%20address=s:" + host.address() + ":3389", "Install Microsoft's remote desktop app first"));
		}
		labels.add("Copy IP address");
		actions.add(() -> copy(host.address()));
		if (host.name != null) {
			labels.add("Copy name");
			actions.add(() -> copy(host.name));
		}
		TextView title = new TextView(this); // the standard one cuts off after two lines
		title.setTextAppearance(android.R.style.TextAppearance_DeviceDefault_Medium);
		title.setPadding(dp(24), dp(20), dp(24), dp(8));
		title.setText((host.name == null ? host.address() : host.name) + "\n" + host.pingText() + "\n" + (host.doubt == null ? host.system.text() : host.doubt));
		new AlertDialog.Builder(this).setCustomTitle(title)
			.setItems(labels.toArray(new String[0]), (dialog, which) -> actions.get(which).run()).show();
	}

	private void openSsh(String address) {
		EditText user = new EditText(this);
		user.setSingleLine();
		user.setHint("User name");
		user.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD); // no autocorrect
		user.setText(sshUser);
		new AlertDialog.Builder(this).setTitle("SSH to " + address).setView(user).setNegativeButton(android.R.string.cancel, null)
			.setPositiveButton("Connect", (dialog, which) -> {
				sshUser = user.getText().toString().trim();
				open("ssh://" + (sshUser.isEmpty() ? "" : Uri.encode(sshUser) + "@") + address + ":22", "Install an SSH app first, such as ConnectBot");
			}).show();
	}

	private void open(String url, String missing) {
		try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); }
		catch (ActivityNotFoundException e) { Toast.makeText(this, missing, Toast.LENGTH_LONG).show(); }
	}

	private void copy(String text) {
		getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("LAN Scanner", text));
		if (android.os.Build.VERSION.SDK_INT < 33) Toast.makeText(this, "Copied " + text, Toast.LENGTH_SHORT).show();
	}

	private int dp(int value) {
		return Math.round(value * getResources().getDisplayMetrics().density);
	}

	private final class HostAdapter extends BaseAdapter {
		@Override public int getCount() { return hosts.size(); }
		@Override public Object getItem(int position) { return hosts.get(position); }
		@Override public long getItemId(int position) { return hosts.get(position).ip; }

		@Override public View getView(int position, View old, ViewGroup parent) {
			LinearLayout row = (LinearLayout) old;
			if (row == null) {
				row = new LinearLayout(MainActivity.this);
				row.setGravity(Gravity.CENTER_VERTICAL);
				row.setPadding(dp(16), dp(10), dp(16), dp(10));
				LinearLayout texts = new LinearLayout(MainActivity.this);
				texts.setOrientation(LinearLayout.VERTICAL);
				TextView title = new TextView(MainActivity.this), detail = new TextView(MainActivity.this);
				title.setTextAppearance(android.R.style.TextAppearance_DeviceDefault_Medium);
				title.setTypeface(Typeface.DEFAULT_BOLD);
				title.setTextSize(16);
				detail.setTextAppearance(android.R.style.TextAppearance_DeviceDefault_Small);
				detail.setTextSize(14);
				GradientDrawable dot = new GradientDrawable();
				dot.setShape(GradientDrawable.OVAL);
				dot.setSize(dp(12), dp(12));
				title.setCompoundDrawablesRelativeWithIntrinsicBounds(dot, null, null, null);
				title.setCompoundDrawablePadding(dp(10));
				detail.setPadding(dp(22), 0, 0, 0);
				texts.addView(title);
				texts.addView(detail);
				row.addView(texts, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
				LinearLayout.LayoutParams logo = new LinearLayout.LayoutParams(dp(24), dp(24));
				logo.setMarginStart(dp(12));
				row.addView(new LogoView(MainActivity.this), logo);
			}
			Host h = hosts.get(position);
			List<String> details = new ArrayList<>();
			if (h.name != null) details.add(h.address());
			if (h.self) details.add("This device");
			if (h.doubt != null) details.add("Maybe not a real device");
			details.add(h.maker);
			if (!h.ports.isEmpty()) details.add(h.services());
			if (h.mac != null) details.add(h.mac);
			LinearLayout texts = (LinearLayout) row.getChildAt(0);
			TextView title = (TextView) texts.getChildAt(0);
			title.setText(h.name == null ? h.address() : h.name);
			((GradientDrawable) title.getCompoundDrawablesRelative()[0]).setColor(0xFF000000 | h.ping.speed().rgb);
			title.setContentDescription(title.getText() + ", " + h.pingText());
			row.setAlpha(h.doubt == null ? 1 : 0.6f);
			TextView detail = (TextView) texts.getChildAt(1);
			LogoView logo = (LogoView) row.getChildAt(1);
			logo.show(h.system.type, title.getCurrentTextColor());
			logo.setContentDescription(h.system.text());
			detail.setText(String.join("  \u00b7  ", details));
			detail.setVisibility(details.isEmpty() ? View.GONE : View.VISIBLE);
			return row;
		}
	}
}
