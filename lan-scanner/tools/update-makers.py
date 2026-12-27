#!/usr/bin/env python3
"""Rebuilds core-res/makers.txt, the list of who makes which network adapters.

Source: Wireshark's list (GPL-2.0-or-later), which combines all public IEEE registries, including the small
MA-M and MA-S blocks that the original mac-vendors.txt lacks. Usage: update-makers.py [manuf-data.c]
"""
import pathlib, re, sys, urllib.request

URL = "https://gitlab.com/wireshark/wireshark/-/raw/master/epan/manuf-data.c"
text = open(sys.argv[1], encoding="utf-8").read() if len(sys.argv) > 1 else urllib.request.urlopen(URL).read().decode()
digits, makers = 0, {}
for line in text.splitlines():
    table = re.match(r"static const manuf_oui(\d+)_t", line)
    if table:
        digits = int(table.group(1)) // 4
    entry = re.match(r'\s*\{ \{ ([^}]*) \}, "(?:[^"\\]|\\.)*",\s*"((?:[^"\\]|\\.)*)" \}', line)
    if digits and entry:
        prefix = "".join(b.strip()[2:] for b in entry.group(1).split(","))[:digits].upper()
        name = re.sub(r'\\(.)', r"\1", entry.group(2)).strip()
        if name.lower() == "private":
            name = "Not public (registered privately)"
        # these are placeholders, not makers
        if name and not name.startswith(("IEEE Registration Authority", "Officially Xerox")):
            makers[prefix] = name
if len(makers) < 50000:
    sys.exit(f"Only {len(makers)} makers found; the source format has probably changed")
out = pathlib.Path(__file__).parent.parent / "core-res" / "makers.txt"
out.write_text("".join(f"{p}\t{n}\n" for p, n in sorted(makers.items())), encoding="utf-8")
print(len(makers), "makers")
