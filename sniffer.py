#!/usr/bin/env python3
"""
Basic Network Sniffer for Windows 10
====================================
Captures live IPv4/IPv6 traffic and dissects each packet:
    - Ethernet / ARP / IPv4 / IPv6 layers
    - Source & destination IP addresses
    - TCP / UDP / ICMP with ports, flags, sequence numbers
    - DNS queries and responses
    - Raw payload as hex + ASCII

SETUP
    1. Install Python 3.8+ from python.org  (tick "Add Python to PATH")
    2. pip install -r requirements.txt
    3. Install Npcap from https://npcap.com
         -> tick "Install Npcap in WinPcap API-compatible Mode"
    4. Open PowerShell AS ADMINISTRATOR:
           python sniffer.py --list-interfaces
           python sniffer.py -i "Wi-Fi" -c 50

EXAMPLES
    python sniffer.py --list-interfaces
    python sniffer.py -i "Wi-Fi" -c 50
    python sniffer.py -i "Ethernet" -f "tcp port 443" -w capture.pcap
    python sniffer.py -f "udp or icmp" --timeout 30 --no-payload

Only capture traffic on networks you own or have written permission to test.
Unauthorised interception is illegal.
"""

import argparse
import os
import sys
import traceback
from datetime import datetime

# --------------------------------------------------------------------------
# Colour support (Windows 10 console)
# --------------------------------------------------------------------------
USE_COLOR = True
_CODES = {
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "magenta": "\033[35m", "cyan": "\033[36m",
    "bold": "\033[1m", "reset": "\033[0m",
}


def _setup_colour() -> bool:
    try:
        from colorama import init as _cinit
        _cinit()
        return True
    except Exception:
        pass
    if os.name != "nt":
        return True
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x0004)
            return True
    except Exception:
        pass
    return False


def c(text, colour):
    if USE_COLOR and colour in _CODES:
        return f"{_CODES[colour]}{text}{_CODES['reset']}"
    return str(text)


# --------------------------------------------------------------------------
# Scapy import (lazy)
# --------------------------------------------------------------------------
def _import_scapy():
    try:
        import scapy
        from scapy.all import (
            sniff, IP, IPv6, TCP, UDP, ICMP, ARP, Ether, Raw, DNS, conf,
        )
        try:
            from scapy.utils import PcapWriter
        except Exception:
            PcapWriter = None
        return dict(
            version=getattr(scapy, "__version__", "?"),
            sniff=sniff, IP=IP, IPv6=IPv6, TCP=TCP, UDP=UDP,
            ICMP=ICMP, ARP=ARP, Ether=Ether, Raw=Raw, DNS=DNS,
            conf=conf, PcapWriter=PcapWriter,
        )
    except ImportError as e:
        sys.exit(f"[!] Scapy import failed: {e}\n"
                 f"    Run:  python -m pip install scapy colorama")


# --------------------------------------------------------------------------
# Interface listing — works on Scapy 2.5 and 2.6
# --------------------------------------------------------------------------
def _list_ifaces():
    rows = []
    try:
        from scapy.interfaces import get_working_ifaces
        for i in get_working_ifaces():
            rows.append(dict(
                name=getattr(i, "name", "") or "",
                desc=getattr(i, "description", "") or "",
                ip=getattr(i, "ip", "") or "",
                mac=getattr(i, "mac", "") or "",
            ))
        if rows:
            return rows
    except Exception:
        pass
    try:
        from scapy.all import get_if_list
        for n in get_if_list():
            rows.append(dict(name=str(n), desc="", ip="", mac=""))
    except Exception:
        pass
    return rows


def print_interfaces():
    rows = _list_ifaces()
    print(c("\nAvailable interfaces:\n", "bold"))
    if not rows:
        print(c("  (none detected — is Npcap installed?)\n", "red"))
        return
    for idx, r in enumerate(rows):
        print(f"  {c(f'[{idx}]', 'cyan')} name        : {r['name']}")
        if r["desc"]:
            print(f"      description : {r['desc']}")
        if r["ip"]:
            print(f"      ip          : {r['ip']}")
        if r["mac"]:
            print(f"      mac         : {r['mac']}")
        print()
    print(c("Pass the 'description' with -i, e.g.  -i \"Wi-Fi\"\n", "yellow"))


# --------------------------------------------------------------------------
# Hexdump
# --------------------------------------------------------------------------
def hexdump(data, width=16, limit=96):
    truncated = len(data) > limit
    data = data[:limit]
    out = []
    for off in range(0, len(data), width):
        ch = data[off:off + width]
        hx = " ".join(f"{b:02x}" for b in ch).ljust(width * 3 - 1)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in ch)
        out.append(f"        {off:04x}  {hx}  |{asc}|")
    if truncated:
        out.append(f"        ... (payload truncated at {limit} bytes)")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Packet dissection
# --------------------------------------------------------------------------
def dissect(pkt, S):
    Ether = S["Ether"]; IP = S["IP"]; IPv6 = S["IPv6"]
    TCP = S["TCP"]; UDP = S["UDP"]; ICMP = S["ICMP"]
    ARP = S["ARP"]; Raw = S["Raw"]; DNS = S["DNS"]

    lines, payload = [], b""
    src = dst = "?"
    proto = "OTHER"

    if pkt.haslayer(Ether):
        e = pkt[Ether]
        src, dst = e.src, e.dst
        lines.append(f"  {c('Ethernet','cyan')} : {src} -> {dst}  type=0x{e.type:04x}")

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        proto, src, dst = "ARP", a.psrc, a.pdst
        if a.op == 1:
            lines.append(f"  {c('ARP','yellow')}      : who-has {a.pdst} tell {a.psrc} ({a.hwsrc})")
        else:
            lines.append(f"  {c('ARP','yellow')}      : {a.psrc} is-at {a.hwsrc}")
        return _summary(pkt, proto, src, dst), lines, proto, src, dst, b""

    if pkt.haslayer(IP):
        ip = pkt[IP]
        proto, src, dst = "IPv4", ip.src, ip.dst
        lines.append(f"  {c('IPv4','green')}     : {src} -> {dst}  ttl={ip.ttl} len={ip.len} id={ip.id}")
    elif pkt.haslayer(IPv6):
        i6 = pkt[IPv6]
        proto, src, dst = "IPv6", i6.src, i6.dst
        lines.append(f"  {c('IPv6','green')}     : {src} -> {dst}  hlim={i6.hlim}")

    if pkt.haslayer(TCP):
        t = pkt[TCP]; proto = "TCP"
        lines.append(f"  {c('TCP','yellow')}      : {t.sport} -> {t.dport}  "
                     f"flags={t.flags} seq={t.seq} ack={t.ack} win={t.window}")
    elif pkt.haslayer(UDP):
        u = pkt[UDP]; proto = "UDP"
        lines.append(f"  {c('UDP','yellow')}      : {u.sport} -> {u.dport}  len={u.len}")
    elif pkt.haslayer(ICMP):
        ic = pkt[ICMP]; proto = "ICMP"
        lines.append(f"  {c('ICMP','yellow')}     : type={ic.type} code={ic.code}")

    if pkt.haslayer(DNS) and pkt[DNS].qd is not None:
        dns = pkt[DNS]
        try:
            q = dns.qd.qname.decode(errors="replace").rstrip(".")
        except Exception:
            q = "<unparsed>"
        lines.append(f"  {c('DNS','magenta')}      : {'response' if dns.qr else 'query'} {q}")

    if pkt.haslayer(Raw):
        payload = bytes(pkt[Raw].load)

    return _summary(pkt, proto, src, dst), lines, proto, src, dst, payload


def _summary(pkt, proto, src, dst):
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    return f"{c('['+ts+']','blue')} {c(proto.ljust(5),'bold')} {src} -> {dst}  ({len(pkt)} B)"


# --------------------------------------------------------------------------
# Sniffer engine
# --------------------------------------------------------------------------
class PacketSniffer:
    def __init__(self, S, writer=None, show_payload=True, limit=96):
        self.S = S; self.writer = writer
        self.show_payload = show_payload; self.limit = limit
        self.total = 0; self.by_proto = {}; self.talkers = {}
        self.started = datetime.now()

    def __call__(self, pkt):
        if self.writer is not None:
            try:
                self.writer.write(pkt)
            except Exception:
                pass
        summary, lines, proto, src, dst, payload = dissect(pkt, self.S)
        self.total += 1
        self.by_proto[proto] = self.by_proto.get(proto, 0) + 1
        self.talkers[(src, dst)] = self.talkers.get((src, dst), 0) + 1
        print(summary)
        for line in lines:
            print(line)
        if self.show_payload and payload:
            print(f"  {c('Payload','magenta')}    : {len(payload)} bytes")
            print(hexdump(payload, limit=self.limit))
        print("-" * 78)

    def report(self):
        dur = max((datetime.now() - self.started).total_seconds(), 0.001)
        print("\n" + "=" * 78)
        print(c(" CAPTURE SUMMARY ", "bold"))
        print("=" * 78)
        print(f"  Packets captured : {self.total}")
        print(f"  Duration         : {dur:.1f} s  ({self.total/dur:.1f} pkt/s)")
        print("  Protocol mix     :")
        for proto, n in sorted(self.by_proto.items(), key=lambda kv: -kv[1]):
            pct = n / max(self.total, 1) * 100
            print(f"    {proto:<6} {n:>6}  {pct:5.1f}%  {'#'*int(pct/2)}")
        print("  Top conversations:")
        for (s, d), n in sorted(self.talkers.items(), key=lambda kv: -kv[1])[:7]:
            print(f"    {s} -> {d}   ({n} packets)")
        print("=" * 78)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main():
    global USE_COLOR

    ap = argparse.ArgumentParser(
        description="Basic Network Sniffer (Windows 10)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='Examples:\n'
               '  python sniffer.py --list-interfaces\n'
               '  python sniffer.py -i "Wi-Fi" -c 50\n'
               '  python sniffer.py -i "Ethernet" -f "tcp port 443" -w out.pcap\n')
    ap.add_argument("-i", "--iface", default=None,
                    help='interface description, e.g. "Wi-Fi" or "Ethernet"')
    ap.add_argument("-c", "--count", type=int, default=0)
    ap.add_argument("-f", "--filter", default=None,
                    help='BPF filter, e.g. "tcp port 443"')
    ap.add_argument("-t", "--timeout", type=int, default=None)
    ap.add_argument("-w", "--pcap", default=None)
    ap.add_argument("--list-interfaces", action="store_true")
    ap.add_argument("--no-payload", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    USE_COLOR = (not args.no_color) and _setup_colour()
    S = _import_scapy()

    if args.list_interfaces:
        print_interfaces()
        return

    writer = None
    if args.pcap:
        if S["PcapWriter"] is None:
            print(c("[!] PcapWriter unavailable in this Scapy build — pcap disabled.", "yellow"))
        else:
            try:
                writer = S["PcapWriter"](args.pcap, append=True, sync=True)
            except TypeError:
                writer = S["PcapWriter"](args.pcap, append=True)

    print(c("=" * 78, "cyan"))
    print(c("  Basic Network Sniffer (Windows 10)", "bold"))
    print(f"  Scapy     : {S['version']}")
    print(f"  Interface : {args.iface or 'auto (first adapter with traffic)'}")
    print(f"  Filter    : {args.filter or 'none (all traffic)'}")
    print(f"  Count     : {args.count or 'unlimited'}")
    print(f"  PCAP out  : {args.pcap or 'disabled'}")
    print(c("  Press Ctrl+C to stop.", "yellow"))
    print(c("=" * 78, "cyan") + "\n")

    sniffer = PacketSniffer(S, writer=writer, show_payload=not args.no_payload)

    try:
        S["sniff"](
            iface=args.iface,
            filter=args.filter,
            prn=sniffer,
            count=args.count,
            timeout=args.timeout,
            store=False,
        )
    except PermissionError:
        sys.exit("[!] Permission denied. Run PowerShell as Administrator.")
    except OSError as e:
        msg = str(e).lower()
        if "adapter" in msg or "opening" in msg or "device" in msg:
            sys.exit(f"[!] Capture error: {e}\n"
                     f"  -> Npcap probably missing or not in WinPcap-compatible mode.\n"
                     f"     Re-run the Npcap installer, tick 'WinPcap API-compatible Mode', reboot.")
        sys.exit(f"[!] Interface/filter error: {e}\n"
                 f"    Try --list-interfaces, and drop -f to test.")
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
    except Exception:
        print(c("\n[!] Unexpected error — full traceback below:\n", "red"))
        traceback.print_exc()
        sys.exit(1)
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass
        sniffer.report()


if __name__ == "__main__":
    main()