"""Answers NetBIOS (with argument "netbios") or reverse mDNS ("mdns") questions like a real device would."""
import socket, struct, sys
kind = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", 137 if kind == "netbios" else 5353))
while True:
    q, a = s.recvfrom(2048)
    if kind == "netbios":
        names = b"WORKGROUP".ljust(15) + b"\0\x84\0" + b"OFFICE-NAS".ljust(15) + b"\0\x04\0"
        s.sendto(q[:2] + b"\x84\0\0\0\0\1\0\0\0\0" + q[12:46] + b"\0\x21\0\1\0\0\0\0" + struct.pack(">H", 65) + b"\2" + names
                 + bytes.fromhex("001132aabbcc") + bytes(40), a)
    else:
        name = b"\x0bKitchen-Pad\x05local\0"
        s.sendto(q[:2] + b"\x84\0\0\1\0\1\0\0\0\0" + q[12:] + b"\xc0\x0c\0\x0c\0\1\0\0\0\x78" + struct.pack(">H", len(name)) + name, a)
