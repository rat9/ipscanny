// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.desktop;

import lanscan.Host;
import lanscan.Lan;
import lanscan.Scan;
import lanscan.SystemType;

import javax.swing.*;
import javax.swing.event.PopupMenuEvent;
import javax.swing.event.PopupMenuListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.geom.Path2D;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/** The whole program: pick a network, press Scan, read the list. */
final class Window extends JFrame {
	private static final String[] COLUMNS = {"IP address", "Maker", "Name", "Services", "System", "Hardware address"};
	private static final int[] WIDTHS = {125, 205, 200, 160, 60, 140};

	private final JComboBox<Lan> networks = new JComboBox<>();
	private final JButton scanButton = new JButton("Scan");
	private final JButton saveButton = new JButton("Save list\u2026");
	private final JProgressBar progress = new JProgressBar();
	private final JLabel status = new JLabel(" ");
	private final Model model = new Model();
	private final JTable table = new JTable(model) {
		@Override public JToolTip createToolTip() {
			JToolTip tip = super.createToolTip();
			tip.putClientProperty("html.disable", Boolean.TRUE); // names come from other devices
			return tip;
		}
		/** Selects the row under the mouse; the keyboard's menu key keeps the selected one. */
		@Override public Point getPopupLocation(MouseEvent e) {
			if (e == null) {
				Rectangle cell = getCellRect(getSelectedRow(), 0, true);
				return getSelectedRow() < 0 ? null : new Point(cell.x + 20, cell.y + cell.height);
			}
			int row = rowAtPoint(e.getPoint());
			if (row < 0) clearSelection();
			else if (!isRowSelected(row)) setRowSelectionInterval(row, row);
			return e.getPoint();
		}
	};

	private Scan scan;
	private long startedAt;
	private String sshUser = System.getProperty("user.name", "");

	Window() {
		super(Main.NAME);
		setDefaultCloseOperation(EXIT_ON_CLOSE);
		setIconImages(List.of(icon(16), icon(32), icon(48), icon(256)));

		JPanel top = new JPanel(new BorderLayout(8, 0));
		top.setBorder(BorderFactory.createEmptyBorder(10, 10, 8, 10));
		JLabel label = new JLabel("Network:");
		label.setLabelFor(networks);
		label.setDisplayedMnemonic('N');
		JPanel corner = new JPanel(new BorderLayout(10, 0));
		if (Window.class.getResource("/logo/24.png") != null)
			corner.add(new JLabel(new ImageIcon(new java.awt.image.BaseMultiResolutionImage(icon(24), icon(48)))), BorderLayout.WEST);
		corner.add(label, BorderLayout.CENTER);
		top.add(corner, BorderLayout.WEST);
		top.add(networks, BorderLayout.CENTER);
		JPanel buttons = new JPanel(new GridLayout(1, 2, 8, 0));
		buttons.add(scanButton);
		buttons.add(saveButton);
		top.add(buttons, BorderLayout.EAST);

		table.setFillsViewportHeight(true);
		table.setShowGrid(false);
		table.setIntercellSpacing(new Dimension(0, 0));
		table.setRowHeight(table.getFontMetrics(table.getFont()).getHeight() + 8);
		table.getTableHeader().setReorderingAllowed(false);
		TableRowSorter<Model> sorter = new TableRowSorter<>(model);
		sorter.setComparator(0, Comparator.comparing((Host h) -> h.ip & 0xFFFFFFFFL));
		sorter.setComparator(4, Comparator.comparing((Host h) -> h.system.type));
		for (int i : new int[] {1, 2, 3, 5}) {
			int column = i;
			// devices without a value go last instead of first
			sorter.setComparator(i, Comparator.comparing((Host h) -> {
				String text = Model.text(h, column);
				return text.isEmpty() ? "\uFFFF" : text;
			}, String.CASE_INSENSITIVE_ORDER));
		}
		sorter.setSortsOnUpdates(true);
		sorter.toggleSortOrder(0);
		table.setRowSorter(sorter);
		for (int i = 0; i < COLUMNS.length; i++) {
			table.getColumnModel().getColumn(i).setPreferredWidth(WIDTHS[i]);
			table.getColumnModel().getColumn(i).setCellRenderer(new CellRenderer(i));
		}
		addTableActions();

		JPanel bottom = new JPanel(new BorderLayout(10, 0));
		bottom.setBorder(BorderFactory.createEmptyBorder(6, 10, 8, 10));
		bottom.add(status, BorderLayout.CENTER);
		progress.setVisible(false);
		bottom.add(progress, BorderLayout.EAST);

		JScrollPane scroll = new JScrollPane(table);
		scroll.setBorder(BorderFactory.createMatteBorder(1, 0, 1, 0, Dark.LINE));
		add(top, BorderLayout.NORTH);
		add(scroll, BorderLayout.CENTER);
		add(bottom, BorderLayout.SOUTH);

		scanButton.addActionListener(e -> { if (scan == null) startScan(); else stopScan(); });
		saveButton.addActionListener(e -> save());
		saveButton.setEnabled(false);
		getRootPane().setDefaultButton(scanButton);
		networks.addPopupMenuListener(new PopupMenuListener() {
			@Override public void popupMenuWillBecomeVisible(PopupMenuEvent e) { refreshNetworks(); }
			@Override public void popupMenuWillBecomeInvisible(PopupMenuEvent e) { }
			@Override public void popupMenuCanceled(PopupMenuEvent e) { }
		});
		// the network may have changed while another window was in front, e.g. after joining a Wi-Fi
		addWindowListener(new WindowAdapter() {
			@Override public void windowActivated(WindowEvent e) { if (scan == null) refreshNetworks(); }
		});

		setSize(940, 560);
		setMinimumSize(new Dimension(560, 300));
		setLocationRelativeTo(null);
		refreshNetworks();
		if (networks.getItemCount() > 0) status.setText("Press Scan to list the devices on your network.");
		scanButton.requestFocusInWindow();
	}

	private void refreshNetworks() {
		List<Lan> found;
		try { found = Lan.list(); }
		catch (IOException e) { found = List.of(); }
		List<Lan> shown = new ArrayList<>();
		for (int i = 0; i < networks.getItemCount(); i++) shown.add(networks.getItemAt(i));
		if (!found.equals(shown)) {
			Object selected = networks.getSelectedItem();
			networks.setModel(new DefaultComboBoxModel<>(found.toArray(new Lan[0])));
			if (found.contains(selected)) networks.setSelectedItem(selected);
		}
		if (scan != null) return;
		scanButton.setEnabled(!found.isEmpty());
		if (found.isEmpty()) status.setText("No local network found. Connect to Wi-Fi or plug in a cable.");
		else if (shown.isEmpty() && model.hosts.isEmpty()) status.setText("Press Scan to list the devices on your network.");
	}

	private void startScan() {
		refreshNetworks();
		Lan lan = (Lan) networks.getSelectedItem();
		if (lan == null) return;
		model.clear();
		saveButton.setEnabled(false);
		networks.setEnabled(false);
		scanButton.setText("Stop");
		progress.setValue(0);
		progress.setVisible(true);
		startedAt = System.nanoTime();
		Scan[] current = new Scan[1];
		Scan.Listener listener = new Scan.Listener() {
			// a stopped scan can still deliver a few events; "current" keeps them out of the next one
			private void later(Runnable r) {
				SwingUtilities.invokeLater(() -> { if (scan == current[0]) r.run(); });
			}
			@Override public void onHost(Host host) {
				later(() -> { model.put(host); showCount(lan, false); });
			}
			@Override public void onProgress(int done, int total) {
				later(() -> { progress.setMaximum(total); progress.setValue(done); showCount(lan, false); });
			}
			@Override public void onEnd(boolean stopped, Exception error) {
				later(() -> {
					finish();
					if (error != null) status.setText("The scan failed: " + error.getMessage());
					else showCount(lan, true);
				});
			}
		};
		try {
			current[0] = Main.scan(lan, listener);
			scan = current[0];
			scan.start();
		}
		catch (Throwable e) { // also a missing system library
			finish();
			status.setText("The scan could not start: " + e.getMessage());
		}
	}

	private void stopScan() {
		scan.stop();
		finish();
		status.setText("Stopped. " + devices() + " so far.");
	}

	private void finish() {
		scan = null;
		scanButton.setText("Scan");
		networks.setEnabled(true);
		progress.setVisible(false);
		saveButton.setEnabled(!model.hosts.isEmpty());
	}

	private String devices() {
		int doubtful = 0;
		for (Host h : model.hosts) if (h.doubt != null) doubtful++;
		int n = model.hosts.size() - doubtful;
		return n + (n == 1 ? " device" : " devices") + (doubtful == 0 ? "" : " and " + doubtful + " doubtful");
	}

	private void showCount(Lan lan, boolean done) {
		String text = done ? devices() + " found in " + Math.max(1, Math.round((System.nanoTime() - startedAt) / 1e9)) + " s."
			: progress.getValue() >= progress.getMaximum() ? devices() + " found. Looking up details\u2026"
			: "Scanning " + lan.range() + "\u2026 " + devices() + " found.";
		if (lan.isCut()) text += " This network is very large, so only " + lan.range() + " is scanned.";
		status.setText(text);
	}

	private void addTableActions() {
		JPopupMenu menu = new JPopupMenu();
		JMenuItem open = menu.add("Open web page");
		JMenuItem ssh = menu.add("Connect with SSH\u2026");
		JMenuItem remoteDesktop = menu.add("Connect with Remote Desktop");
		JMenuItem files = menu.add("Open shared folders");
		JPopupMenu.Separator separator = new JPopupMenu.Separator();
		menu.add(separator);
		JMenuItem copyIp = menu.add("Copy IP address");
		JMenuItem copyRow = menu.add("Copy row");
		open.addActionListener(e -> openWeb());
		ssh.addActionListener(e -> openSsh());
		remoteDesktop.addActionListener(e -> openRemoteDesktop());
		files.addActionListener(e -> openFiles());
		copyIp.addActionListener(e -> copy(false));
		copyRow.addActionListener(e -> copy(true));
		table.setComponentPopupMenu(menu);
		menu.addPopupMenuListener(new PopupMenuListener() {
			@Override public void popupMenuWillBecomeVisible(PopupMenuEvent e) {
				List<Host> hosts = selected();
				// only what this device offers
				Host host = hosts.size() == 1 ? hosts.get(0) : null;
				open.setVisible(host != null && host.webUrl() != null);
				ssh.setVisible(host != null && host.ports.contains(22));
				remoteDesktop.setVisible(host != null && host.ports.contains(3389));
				files.setVisible(host != null && host.ports.contains(445));
				separator.setVisible(open.isVisible() || ssh.isVisible() || remoteDesktop.isVisible() || files.isVisible());
				copyIp.setEnabled(!hosts.isEmpty());
				copyRow.setEnabled(!hosts.isEmpty());
			}
			@Override public void popupMenuWillBecomeInvisible(PopupMenuEvent e) { }
			@Override public void popupMenuCanceled(PopupMenuEvent e) { }
		});
		table.addMouseListener(new MouseAdapter() {
			@Override public void mouseClicked(MouseEvent e) {
				if (e.getClickCount() == 2 && SwingUtilities.isLeftMouseButton(e) && table.rowAtPoint(e.getPoint()) >= 0) openWeb();
			}
		});
		// Enter would otherwise only move to the next row
		table.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(KeyStroke.getKeyStroke("ENTER"), "open");
		table.getActionMap().put("open", new AbstractAction() {
			@Override public void actionPerformed(java.awt.event.ActionEvent e) { openWeb(); }
		});
		table.getActionMap().put("copy", new AbstractAction() {
			@Override public void actionPerformed(java.awt.event.ActionEvent e) { copy(true); }
		});
	}

	private List<Host> selected() {
		List<Host> result = new ArrayList<>();
		for (int row : table.getSelectedRows()) result.add(model.hosts.get(table.convertRowIndexToModel(row)));
		return result;
	}

	private void openWeb() {
		List<Host> hosts = selected();
		if (hosts.size() != 1) return;
		String url = hosts.get(0).webUrl();
		if (url == null) status.setText(hosts.get(0).address() + " has no web page.");
		else launch(url);
	}

	private void openSsh() {
		String address = selected().get(0).address(), user = sshUser;
		do {
			user = (String) JOptionPane.showInputDialog(this, "User name on " + address + ":", "Connect with SSH", JOptionPane.PLAIN_MESSAGE, null, null, user);
			if (user == null) return;
			user = user.trim();
		} while (!Connect.isUserName(user));
		sshUser = user;
		start(Connect.ssh(address, user), Main.WINDOWS ? "Windows' OpenSSH client is not installed. Add it under Settings, Optional features."
			: "No SSH client or terminal program found.");
	}

	private void openRemoteDesktop() {
		start(Connect.remoteDesktop(selected().get(0).address()), "Install Remmina or KRDC to connect with Remote Desktop.");
	}

	private void start(List<String> command, String missing) {
		if (command == null) JOptionPane.showMessageDialog(this, missing, Main.NAME, JOptionPane.INFORMATION_MESSAGE);
		else run(command.toArray(new String[0]));
	}

	private void openFiles() {
		String address = selected().get(0).address();
		if (Main.WINDOWS) run("explorer.exe", "\\\\" + address);
		else run("xdg-open", "smb://" + address + "/");
	}

	private void launch(String url) {
		try {
			if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE))
				Desktop.getDesktop().browse(URI.create(url));
			else run("xdg-open", url);
		}
		catch (IOException e) {
			status.setText("Could not open " + url);
		}
	}

	private void run(String... command) {
		ProcessBuilder process = new ProcessBuilder(command);
		// otherwise a talkative program stops as soon as nobody reads what it says
		if (!Main.WINDOWS) process.redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD);
		try { process.start(); }
		catch (IOException e) { status.setText("Could not start " + command[0]); }
	}

	private void copy(boolean wholeRow) {
		StringBuilder s = new StringBuilder();
		for (Host h : selected()) {
			if (s.length() > 0) s.append('\n');
			if (!wholeRow) { s.append(h.address()); continue; }
			for (int i = 0; i < COLUMNS.length; i++) s.append(i == 0 ? "" : "\t").append(Csv.harmless(i == 4 ? h.system.type.label : Model.text(h, i)));
		}
		if (s.length() > 0) getToolkit().getSystemClipboard().setContents(new StringSelection(s.toString()), null);
	}

	private void save() {
		JFileChooser chooser = new JFileChooser();
		chooser.setSelectedFile(new File("devices.csv"));
		if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
		File file = chooser.getSelectedFile();
		if (!file.getName().contains(".")) file = new File(file.getPath() + ".csv");
		if (file.exists() && JOptionPane.showConfirmDialog(this, file.getName() + " already exists. Replace it?",
				Main.NAME, JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
		List<Host> rows = new ArrayList<>();
		for (int i = 0; i < table.getRowCount(); i++) rows.add(model.hosts.get(table.convertRowIndexToModel(i)));
		try {
			// the mark at the start makes Excel read accented letters correctly
			Files.write(file.toPath(), ("\uFEFF" + Csv.write(rows)).getBytes(StandardCharsets.UTF_8));
			status.setText("Saved " + file.getName());
		}
		catch (IOException e) {
			JOptionPane.showMessageDialog(this, "Could not save the list: " + e.getMessage(), Main.NAME, JOptionPane.ERROR_MESSAGE);
		}
	}

	/** The logo, or a drawn icon when the app was built without one. */
	static Image icon(int size) {
		java.net.URL logo = Window.class.getResource("/logo/" + size + ".png");
		if (logo != null) {
			try { return javax.imageio.ImageIO.read(logo); }
			catch (java.io.IOException e) { /* then the drawn one */ }
		}
		java.awt.image.BufferedImage image = new java.awt.image.BufferedImage(size, size, java.awt.image.BufferedImage.TYPE_INT_ARGB);
		Graphics2D g = image.createGraphics();
		g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
		g.scale(size / 48.0, size / 48.0);
		g.setColor(new Color(0x1565C0));
		g.fillRoundRect(1, 1, 46, 46, 14, 14);
		g.setColor(Color.WHITE);
		g.setStroke(new BasicStroke(3));
		g.drawLine(24, 24, 12, 34);
		g.drawLine(24, 24, 36, 34);
		g.drawLine(24, 24, 24, 12);
		for (int[] p : new int[][] {{24, 24, 7}, {12, 35, 5}, {36, 35, 5}, {24, 12, 5}})
			g.fillOval(p[0] - p[2], p[1] - p[2], 2 * p[2], 2 * p[2]);
		g.dispose();
		return image;
	}

	/** The icon in front of each device; its colour tells how fast it answered the ping. */
	private static final class Dot implements Icon {
		private final Color color;

		Dot(int rgb) {
			color = new Color(rgb);
		}

		@Override public int getIconWidth() { return 14; }
		@Override public int getIconHeight() { return 12; }
		@Override public void paintIcon(Component c, Graphics graphics, int x, int y) {
			Graphics2D g = (Graphics2D) graphics.create();
			g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
			g.setColor(color);
			g.fillOval(x, y, 12, 12);
			g.dispose();
		}
	}

	/** Drawn in the colour of the text, so that it does not compete with the ping colours. */
	private static final class Logo implements Icon {
		private static final int SIZE = 16;
		private final SystemType type;

		Logo(SystemType type) {
			this.type = type;
		}

		@Override public int getIconWidth() { return SIZE; }
		@Override public int getIconHeight() { return SIZE; }
		@Override public void paintIcon(Component c, Graphics graphics, int x, int y) {
			Path2D path = new Path2D.Float(Path2D.WIND_EVEN_ODD);
			type.draw(new SystemType.Outline() {
				@Override public void move(float x, float y) { path.moveTo(x, y); }
				@Override public void line(float x, float y) { path.lineTo(x, y); }
				@Override public void curve(float x1, float y1, float x2, float y2, float x, float y) { path.curveTo(x1, y1, x2, y2, x, y); }
				@Override public void close() { path.closePath(); }
			});
			Graphics2D g = (Graphics2D) graphics.create();
			g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
			g.setColor(Dark.TEXT);
			if (type == SystemType.UNKNOWN) g.setComposite(AlphaComposite.SrcOver.derive(0.6f));
			g.translate(x, y);
			g.scale(SIZE / 24.0, SIZE / 24.0);
			g.fill(path);
			g.dispose();
		}
	}

	private static final class CellRenderer extends DefaultTableCellRenderer {
		private final int column;

		CellRenderer(int column) {
			this.column = column;
			if (column == 4) setHorizontalAlignment(CENTER);
			putClientProperty("html.disable", Boolean.TRUE); // names come from other devices
		}

		@Override public Component getTableCellRendererComponent(JTable t, Object value, boolean selected, boolean focus, int row, int col) {
			super.getTableCellRendererComponent(t, Model.text((Host) value, column), selected, false, row, col);
			setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 8));
			setForeground(((Host) value).doubt == null ? Dark.TEXT : Dark.FAINT); // Nimbus would pick a dark one for a selected row
			if (column == 4) setIcon(new Logo(((Host) value).system.type));
			if (column == 0) setIcon(new Dot(((Host) value).ping.speed().rgb));
			String text = getText();
			// long texts are cut off in the column, so show them in full
			setToolTipText(column == 0 ? ((Host) value).pingText() : column == 4 ? ((Host) value).system.text() : text.isEmpty() ? null : text);
			if (((Host) value).doubt != null) setToolTipText(((Host) value).doubt);
			return this;
		}
	}

	private static final class Model extends AbstractTableModel {
		final List<Host> hosts = new ArrayList<>();

		static String text(Host h, int column) {
			switch (column) {
				case 0: return h.address();
				case 2: if (h.doubt != null) return h.name == null ? "Maybe not a real device" : h.name + "  (maybe not real)";
					return Objects.toString(h.name, "") + (h.self ? h.name == null ? "This device" : "  (this device)" : "");
				case 1: return h.maker;
				case 3: return h.services();
				case 4: return ""; // a logo instead
				default: return Objects.toString(h.mac, "");
			}
		}

		void clear() {
			hosts.clear();
			fireTableDataChanged();
		}

		void put(Host host) {
			for (int i = 0; i < hosts.size(); i++) {
				if (hosts.get(i).ip != host.ip) continue;
				hosts.set(i, host);
				fireTableRowsUpdated(i, i);
				return;
			}
			hosts.add(host);
			fireTableRowsInserted(hosts.size() - 1, hosts.size() - 1);
		}

		@Override public int getRowCount() { return hosts.size(); }
		@Override public int getColumnCount() { return COLUMNS.length; }
		@Override public String getColumnName(int column) { return COLUMNS[column]; }
		@Override public Class<?> getColumnClass(int column) { return Host.class; }
		@Override public Object getValueAt(int row, int column) { return hosts.get(row); }
	}
}
