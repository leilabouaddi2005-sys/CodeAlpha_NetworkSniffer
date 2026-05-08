#!/usr/bin/env python3
"""
CodeAlpha Internship - Task 1: Network Sniffer
Author: Ton nom
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from colorama import Fore, Style, init
from datetime import datetime
import argparse
import sys

init(autoreset=True)

# ─── Compteur de packets ───
packet_count = 0

def print_banner():
    print(Fore.CYAN + """
╔══════════════════════════════════════════╗
║       CodeAlpha - Network Sniffer        ║
║         Task 1 - Cybersecurity           ║
╚══════════════════════════════════════════╝
    """ + Style.RESET_ALL)

def process_packet(packet):
    global packet_count
    packet_count += 1
    timestamp = datetime.now().strftime("%H:%M:%S")

    # ─── IPv4 Packets ───
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        # TCP
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags
            print(Fore.GREEN + f"[{timestamp}] [TCP] #{packet_count}")
            print(f"  SRC: {src_ip}:{src_port}  →  DST: {dst_ip}:{dst_port}")
            print(f"  Flags: {flags}")

        # UDP
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(Fore.YELLOW + f"[{timestamp}] [UDP] #{packet_count}")
            print(f"  SRC: {src_ip}:{src_port}  →  DST: {dst_ip}:{dst_port}")

        # ICMP (ping)
        elif ICMP in packet:
            print(Fore.MAGENTA + f"[{timestamp}] [ICMP] #{packet_count}")
            print(f"  SRC: {src_ip}  →  DST: {dst_ip}")
            print(f"  Type: {packet[ICMP].type}")

        # Other protocols
        else:
            print(Fore.WHITE + f"[{timestamp}] [PROTO:{protocol}] #{packet_count}")
            print(f"  SRC: {src_ip}  →  DST: {dst_ip}")

        # Payload (si existe)
        if Raw in packet:
            payload = packet[Raw].load
            try:
                decoded = payload.decode('utf-8', errors='ignore')[:80]
                if decoded.strip():
                    print(Fore.RED + f"  Payload: {decoded}")
            except:
                pass

        print(Fore.WHITE + "  " + "─" * 50)

def main():
    print_banner()

    parser = argparse.ArgumentParser(description="CodeAlpha Network Sniffer")
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface (ex: eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Nombre de packets à capturer (0 = infini)")
    parser.add_argument("-f", "--filter", default=None,
                        help="BPF Filter (ex: 'tcp', 'udp', 'icmp')")
    args = parser.parse_args()

    print(Fore.CYAN + f"[*] Interface: {args.interface or 'Auto-detect'}")
    print(Fore.CYAN + f"[*] Count: {args.count or 'Unlimited'}")
    print(Fore.CYAN + f"[*] Filter: {args.filter or 'None'}")
    print(Fore.CYAN + "[*] Starting capture... (Ctrl+C to stop)\n")

    try:
        sniff(
            iface=args.interface,
            prn=process_packet,
            count=args.count,
            filter=args.filter,
            store=False
        )
    except KeyboardInterrupt:
        print(Fore.CYAN + f"\n[*] Capture stopped. Total packets: {packet_count}")
    except PermissionError:
        print(Fore.RED + "[!] Run with sudo: sudo python3 sniffer.py")
        sys.exit(1)

if __name__ == "__main__":
    main()
