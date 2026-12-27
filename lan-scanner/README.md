# LAN Scanner

A simple scanner for the network you are connected to. It is a cut-down relative of
[Angry IP Scanner](https://angryip.org) for Windows, Linux and Android.

Press **Scan**. That is all: there is no settings screen.

- **Windows:** extract the whole zip, then start `LAN Scanner.exe`.
- **Linux:** unpack the tar.gz, then start `lan-scanner`. `lan-scanner --text` prints the list without a window.
- **Android 8 or later:** open the APK file and allow the installation.

Double-click a device (on Android: tap it) to open its web page. Right-click for more.

## What it does without asking

| Angry IP Scanner setting | LAN Scanner |
|---|---|
| IP range, random and file feeders | The private network this device is on. Public addresses cannot be scanned. |
| Very large ranges | At most a /22 (1022 addresses) around this device |
| Pinging method | Windows and Linux: ARP. Android: ping and common ports |
| Ping count and timeout | ARP: up to the system. Android: 2 rounds of 1 second |
| Threads and delay | 256 on computers, 100 on phones, no delay |
| Ports | 22, 80, 443, 445, 3389, 8080, 9100, 1 second timeout |
| Name lookup | DNS, mDNS and NetBIOS at the same time, first in that order wins |
| Dead hosts, columns, fetchers, openers, plugins | Gone |

These values are in `core/lanscan/Defaults.java` and the `Discovery` classes.

## Limits

- Android hides hardware addresses from apps, so the maker is only shown for devices that tell it themselves over NetBIOS.
- On Android, a device that ignores pings and drops all connections stays invisible.
- On Linux, a device that left less than about half a minute ago can still be listed.
- IPv4 only.

## Code

- `core` scan engine, shared by all systems
- `desktop` window for Windows and Linux, plus how each of them finds devices
- `android` the app
- `build.sh` builds the packages and says what it needs
- `tests/fake-lan.sh` makes a pretend network on Linux to test against

Licensed under GPLv2, like Angry IP Scanner. If you give the program to others, offer them this source code too.
