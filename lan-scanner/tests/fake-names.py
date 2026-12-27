"""Pretends to be a device: "netbios", "mdns", "llmnr" and "dns" answer name questions, "upnp" and "apple" introduce
themselves to multicast questions, "port N" only accepts connections."""
import http.server, socket, struct, sys, threading
kind = sys.argv[1]

def udp(port, group=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", port))
    if group:
        index = socket.if_nametoindex("eth0")
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4si", socket.inet_aton(group), bytes(4), index))
    return s

if kind == "port":
    s = socket.create_server(("", int(sys.argv[2])))
    while True:
        s.accept()[0].close()

if kind == "upnp":
    ip = socket.gethostbyname("0.0.0.0")
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); probe.connect(("192.168.77.50", 9)); ip = probe.getsockname()[0]
    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers()
            self.wfile.write(b"<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType><friendlyName>Living Room TV</friendlyName><manufacturer>LG Electronics &amp; Co</manufacturer></device></root>")
    threading.Thread(target=http.server.HTTPServer(("", 49152), Page).serve_forever, daemon=True).start()
    s = udp(1900, "239.255.255.250")
    while True:
        q, a = s.recvfrom(2048)
        if q.startswith(b"M-SEARCH"):
            s.sendto(f"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://{ip}:49152/d.xml\r\n\r\n".encode(), a)

ports = {"netbios": 137, "dns": 53, "llmnr": 5355}
s = udp(ports.get(kind, 5353), {"apple": "224.0.0.251", "llmnr": "224.0.0.252"}.get(kind))
def label(name): return b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"
while True:
    q, a = s.recvfrom(2048)
    if kind == "netbios":
        names = b"WORKGROUP".ljust(15) + b"\0\x84\0" + b"OFFICE-NAS".ljust(15) + b"\0\x04\0"
        s.sendto(q[:2] + b"\x84\0\0\0\0\1\0\0\0\0" + q[12:46] + b"\0\x21\0\1\0\0\0\0" + struct.pack(">H", 65) + b"\2" + names
                 + bytes.fromhex("001132aabbcc") + bytes(40), a)
    elif kind in ("mdns", "llmnr", "dns"):
        # the "dns" device is a router that knows one device and has no matching forward entry
        if kind == "dns" and b"\x0262\x0277" not in q:
            s.sendto(q[:2] + b"\x81\x83" + q[4:], a)  # no such name
            continue
        name = label({"mdns": b"Kitchen-Pad.local", "llmnr": b"JENS-PC", "dns": b"front-door-cam.lan"}[kind])
        s.sendto(q[:2] + b"\x84\0\0\1\0\1\0\0\0\0" + q[12:] + b"\xc0\x0c\0\x0c\0\1\0\0\0\x78" + struct.pack(">H", len(name)) + name, a)
    elif b"_device-info" in q:
        text = b"\x14model=MacBookPro18,1"
        s.sendto(q[:2] + b"\x84\0\0\1\0\1\0\0\0\0" + q[12:] + b"\xc0\x0c\0\x10\0\1\0\0\0\x78" + struct.pack(">H", len(text)) + text, a)
