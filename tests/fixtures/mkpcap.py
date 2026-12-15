"""Writes the synthetic capture behind tcpdump-v.txt (made-up MACs, documentation addresses): LLDP, CDP, RSTP, a
DHCP Discover, ARP, an unknown ethertype, 802.3 XID, SSDP NOTIFY, mDNS, PPPoE PADI / PADO, 802.1Q, an IPv6 RA.
Regenerate: python3 -I mkpcap.py /tmp/x.pcap && tcpdump -nn -e -l -v -r /tmp/x.pcap > tcpdump-v.txt"""
import struct, sys

def mac(s): return bytes(int(x, 16) for x in s.split(":"))
def ip4(s): return bytes(int(x) for x in s.split("."))
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
def eth(dst, src, etype, payload): return mac(dst) + mac(src) + struct.pack("!H", etype) + payload
def eth8023(dst, src, payload): return mac(dst) + mac(src) + struct.pack("!H", len(payload)) + payload
def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, ip4(src), ip4(dst))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload
def udp(sp, dp, payload): return struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload

def lldp():
    def tlv(t, v): return struct.pack("!H", (t << 9) | len(v)) + v
    p = tlv(1, b"\x04" + mac("02:00:00:00:10:01")) + tlv(2, b"\x05" + b"ge-0/0/1") + tlv(3, b"\x00\x78") \
        + tlv(5, b"edge-sw-01") + tlv(4, b"uplink to customer") + tlv(0, b"")
    return eth("01:80:c2:00:00:0e", "02:00:00:00:10:01", 0x88cc, p)

def cdp():
    def tlv(t, v): return struct.pack("!HH", t, 4 + len(v)) + v
    body = tlv(1, b"switch-cdp") + tlv(3, b"GigabitEthernet0/1") + tlv(6, b"cisco WS-C2960")
    hdr = struct.pack("!BBH", 2, 180, 0)
    c = hdr + body
    c = c[:2] + struct.pack("!H", csum(c)) + c[4:]
    llc = b"\xaa\xaa\x03" + b"\x00\x00\x0c" + struct.pack("!H", 0x2000)
    return eth8023("01:00:0c:cc:cc:cc", "02:00:00:00:11:01", llc + c)

def stp():
    root = struct.pack("!H", 0x8000) + mac("02:00:00:00:12:00")
    br = struct.pack("!H", 0x8000) + mac("02:00:00:00:12:01")
    bpdu = struct.pack("!HBBB", 0, 2, 2, 0x3c) + root + struct.pack("!I", 4) + br + struct.pack("!HHHHHB", 0x8001, 256, 20 * 256, 2 * 256, 15 * 256, 0)
    return eth8023("01:80:c2:00:00:00", "02:00:00:00:12:01", b"\x42\x42\x03" + bpdu)

def dhcp(src_mac, hostname, vclass):
    chaddr = mac(src_mac) + b"\0" * 10
    b = struct.pack("!BBBBIHH4s4s4s4s", 1, 1, 6, 0, 0x1234, 0, 0x8000, b"\0"*4, b"\0"*4, b"\0"*4, b"\0"*4) + chaddr + b"\0" * 192
    opts = b"\x63\x82\x53\x63" + b"\x35\x01\x01" + bytes([12, len(hostname)]) + hostname + bytes([60, len(vclass)]) + vclass + b"\x37\x03\x01\x03\x06" + b"\xff"
    return eth("ff:ff:ff:ff:ff:ff", src_mac, 0x0800, ipv4("0.0.0.0", "255.255.255.255", 17, udp(68, 67, b + opts)))

def arp(src_mac, sip, tip, op=1, dst="ff:ff:ff:ff:ff:ff", tmac="00:00:00:00:00:00"):
    p = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac(src_mac) + ip4(sip) + mac(tmac) + ip4(tip)
    return eth(dst, src_mac, 0x0806, p + b"\0" * 18)

def unknown(src_mac):
    return eth("ff:ff:ff:ff:ff:ff", src_mac, 0xfffa, b"\x01\x02\x03\x04" + b"\0" * 42)

def xid(src_mac):
    return eth8023("ff:ff:ff:ff:ff:ff", src_mac, b"\x00\x01\xaf\x81\x01\x00" + b"\0" * 40)

def ssdp():
    msg = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\n"
           b"LOCATION: http://192.0.2.20:5000/rootDesc.xml\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n"
           b"SERVER: Linux/4.4 UPnP/1.0 demo/1.0\r\nUSN: uuid:00000000-0000-0000-0000-000000000001::upnp:rootdevice\r\n\r\n")
    return eth("01:00:5e:7f:ff:fa", "02:00:00:00:13:01", 0x0800, ipv4("192.0.2.20", "239.255.255.250", 17, udp(1900, 1900, msg)))

def dnsname(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".") if p) + b"\0"

def mdns():
    hdr = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 0)
    a1 = dnsname("_http._tcp.local") + struct.pack("!HHIH", 12, 1, 120, len(dnsname("printer-0001._http._tcp.local"))) + dnsname("printer-0001._http._tcp.local")
    a2 = dnsname("printer-0001.local") + struct.pack("!HHIH", 1, 0x8001, 120, 4) + ip4("192.0.2.30")
    return eth("01:00:5e:00:00:fb", "02:00:00:00:14:01", 0x0800, ipv4("192.0.2.30", "224.0.0.251", 17, udp(5353, 5353, hdr + a1 + a2)))

frames = [lldp(), cdp(), stp(), dhcp("02:00:00:00:20:01", b"device-0001", b"udhcp 1.23.2"),
          arp("02:00:00:00:30:01", "192.0.2.10", "192.0.2.10"), arp("02:00:00:00:30:02", "192.0.2.11", "192.0.2.1"),
          unknown("02:00:00:00:40:01"), unknown("02:00:00:00:40:01"), unknown("02:00:00:00:40:01"),
          xid("02:00:00:00:50:01"), ssdp(), mdns()]
t = 1700000000

def pppoe(src, dst, code, tags):
    body = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in tags)
    return eth(dst, src, 0x8863, struct.pack("!BBHH", 0x11, code, 0, len(body)) + body)

def vlan_arp(src_mac, vid, sip, tip):
    inner = arp(src_mac, sip, tip)
    return inner[:12] + struct.pack("!HH", 0x8100, vid) + inner[12:]

def ra():
    src6 = bytes.fromhex("fe800000000000000000000000000001")
    dst6 = bytes.fromhex("ff020000000000000000000000000001")
    icmp = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
    ph = src6 + dst6 + struct.pack("!I3xB", len(icmp), 58)
    c = csum(ph + icmp)
    icmp = icmp[:2] + struct.pack("!H", c) + icmp[4:]
    v6 = struct.pack("!IHBB", 0x60000000, len(icmp), 58, 255) + src6 + dst6 + icmp
    return eth("33:33:00:00:00:01", "02:00:00:00:70:01", 0x86dd, v6)

frames2 = [pppoe("02:00:00:00:60:01", "ff:ff:ff:ff:ff:ff", 0x09, [(0x0101, b""), (0x0103, b"\x00\x01")]),
           pppoe("00:30:88:00:00:01", "02:00:00:00:60:01", 0x07, [(0x0101, b""), (0x0102, b"bras-demo"), (0x0104, b"\x12\x34")]),
           vlan_arp("02:00:00:00:30:03", 10, "198.51.100.2", "198.51.100.1"), ra()]
out = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
for i, f in enumerate(frames + frames2):
    out += struct.pack("<IIII", t + i, 0, len(f), len(f)) + f
open(sys.argv[1], "wb").write(out)
