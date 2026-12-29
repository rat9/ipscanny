# LAN Scanner

A simple scanner for the network you are connected to. It is a cut-down relative of
[Angry IP Scanner](https://angryip.org) for Windows, Linux and Android.

Press **Scan**. That is all: there is no settings screen.

[Download the latest version](https://github.com/rat9/ipscanny/releases/latest)

- **Windows:** open `LAN-Scanner-...-windows-setup.exe`. It installs for you only, needs no administrator rights and then
  starts. Windows may warn about an unknown publisher, because the file is not signed: choose **More info**, then
  **Run anyway**. Or without installing: extract the whole zip, then start `LAN Scanner.exe`.
- **Linux:** unpack the tar.gz, then start `lan-scanner`. `lan-scanner --text` prints the list without a window.
- **Android 8 or later:** open the APK file and allow the installation.

Double-click a device to open its web page. Right-click it (on Android: tap or hold it) for more: SSH, Remote Desktop,
web page and shared folders, each only if that port is open. They start the programs that are already installed: on
Windows the built-in SSH client and Remote Desktop; on Linux `ssh` in a terminal and Remmina or KRDC; on Android an app
that opens `ssh://` or `rdp://` links.

## What it does without asking

| Angry IP Scanner setting | LAN Scanner |
|---|---|
| IP range, random and file feeders | The private network this device is on. Public addresses cannot be scanned. |
| Very large ranges | At most a /22 (1022 addresses) around this device |
| Which range | The network of the primary card, the one that leads to the internet. Others can be picked from the list. |
| Pinging method | All that fit a local network, together: ARP, ICMP ping, TCP and UDP. |
| Ping count and timeout | ARP: up to the system. Others: 1 second; a slow ping is repeated |
| Scan dead hosts | Always on: their ports are checked too. Only devices that answer something are listed. |
| Threads and delay | 256 on computers, 100 on phones, no delay |
| Ports | Always checked: 21 FTP, 22 SSH, 23 Telnet, 80/443/8080/8443 web, 445 file sharing, 554 camera, 3389 Remote Desktop, 5900 VNC, 9100 printer. 1 second timeout |
| Name lookup | Local DNS (also when its reverse entry is incomplete), mDNS, LLMNR, NetBIOS and UPnP, all at the same time; the first in that order wins |
| Dead hosts, columns, fetchers, openers, plugins | Gone |

These values are in `core/lanscan/Defaults.java` and the `Discovery` classes.

The app is always dark, on every system.

## The colored icon

It shows how fast the device answered a ping: green under 20 ms, yellow 20 to 100 ms, red over 100 ms,
gray if it was found another way but does not answer pings. A slow ping is repeated and the fastest of 3 counts.
Point at the address to see the time (on Android: tap the device).

## Doubtful rows

Some routers answer for addresses that nobody uses, so an address can seem taken without a device behind it. A row is
faint and marked "maybe not a real device" if it shares its hardware address with another row and the address itself
answers nothing: no ping, no port (not even "closed"), no name question and no announcement. It is not hidden,
because a sleeping device behind a Wi-Fi extender can look the same. Doubtful rows are counted separately.

## The logo

It shows the system that a device probably runs: Windows, Apple, Android or Linux. Where the kind of device says more,
it shows that instead: network equipment, printer, camera, TV or speaker, smart home device, or phone.
It is worked out from open ports, what the device announces, what its SSH and web servers say when greeted, the maker,
the name and the ping reply (TTL). Point at the logo to see the reason (on Android: tap the device). It is a guess: many
devices have Linux inside, so the penguin is also what remains when nothing more precise is known. A gray question mark
means there was no clue at all. The Windows, Apple, Android and Linux logos are from [Simple Icons](https://simpleicons.org)
(CC0) and are trademarks of their owners.

## Who made it?

The maker is looked up in this order:

1. The built-in list of all public IEEE registrations, including those of small makers. No internet needed.
2. What the device says about itself over UPnP or mDNS.
3. For registrations newer than the list: [maclookup.app](https://maclookup.app). Only the first half of the
   hardware address is sent, which identifies the maker and not the device.
4. A guess, marked "(likely)", from the device's name or from a port that only iPhones and iPads have open.

Phones and laptops often use a random hardware address. If such a device also says nothing about itself,
nobody can tell its maker, and the list shows "Hidden (random address)".

`tools/update-makers.py` refreshes the built-in list.

## Limits

- On Android, hardware addresses are only visible because the app targets Android 12. Do not raise
  `targetSdkVersion`: from 32 on, Android hides them and most makers with them. Google Play does not accept such an app.
- On Linux and Android, a device that left less than about half a minute ago can still be listed.
- IPv4 only.

## Code

- `core` scan engine, shared by all systems
- `desktop` window for Windows and Linux, plus how each of them finds devices
- `android` the app
- `build.sh` builds the packages and says what it needs
- `tests/fake-lan.sh` makes a pretend network on Linux to test against

Licensed under GPLv2, like Angry IP Scanner. If you give the program to others, offer them this source code too.
