#!/usr/bin/env python3
"""
CodeAlpha Internship - Task 1: Network Sniffer
Advanced Cybersecurity Edition
Author: Leila
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from colorama import Fore, Style, init
from datetime import datetime
from collections import defaultdict
import argparse
import json
import sys
import os

init(autoreset=True)

# ─── Global Stats ───
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0, "ALERTS": 0}
packet_count = 0
log_data = []

# ─── Threat Detection ───
syn_tracker = defaultdict(int)
port_scan_tracker = defaultdict(set)

SUSPICIOUS_PORTS = {
    4444: "Metasploit shell",
    1337: "Hacker port",
    31337: "Back Orifice",
    6666: "IRC botnet",
    9001: "Tor relay",
    8080: "Proxy/C2",
    23: "Telnet (unencrypted)",
    21: "FTP (unencrypted)",
}

SYN_THRESHOLD = 20
PORTSCAN_THRESHOLD = 10

def print_banner():
    print(Fore.RED + """
╔══════════════════════════════════════════════════╗
║     CodeAlpha - Advanced Network Sniffer         ║
║       Cybersecurity Internship — Task 1          ║
║          Threat Detection Edition 🔐             ║
╚══════════════════════════════════════════════════╝
""")

def alert(msg):
    stats["ALERTS"] += 1
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(Fore.RED + f"[{timestamp}] 🚨 ALERT: {msg}")

def warn(msg):
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(Fore.YELLOW + f"[{timestamp}] ⚠️  WARN: {msg}")

def print_stats():
    print(Fore.CYAN + f"""
╔══════════════════════════════════════════════════╗
║                  CAPTURE STATS                   ║
║  TCP: {stats['TCP']:<6} UDP: {stats['UDP']:<6} ICMP: {stats['ICMP']:<6} OTHER: {stats['OTHER']:<4}║
║  🚨 Total Alerts: {stats['ALERTS']:<30}║
╚══════════════════════════════════════════════════╝""")

def save_log():
    filename = f"capture_{datetime.now().strftime('%Y-%m-%d_%H-%M')}.json"
    with open(filename, "w") as f:
        json.dump(log_data, f, indent=2)
    print(Fore.GREEN + f"[💾] Log saved → {filename}")

def detect_threats(packet, src_ip, dst_ip):
    """Threat detection engine"""

    if TCP in packet:
        dst_port = packet[TCP].dport
        flags = str(packet[TCP].flags)

        # ── SYN Flood Detection ──
        if "S" in flags and "A" not in flags:
            syn_tracker[src_ip] += 1
            if syn_tracker[src_ip] == SYN_THRESHOLD:
                alert(f"SYN Flood suspected from {src_ip} ({syn_tracker[src_ip]} SYNs!)")

        # ── Port Scan Detection ──
        port_scan_tracker[src_ip].add(dst_port)
        if len(port_scan_tracker[src_ip]) == PORTSCAN_THRESHOLD:
            alert(f"Port Scan detected from {src_ip} ({len(port_scan_tracker[src_ip])} ports scanned!)")

        # ── Suspicious Ports ──
        if dst_port in SUSPICIOUS_PORTS:
            warn(f"Suspicious port {dst_port} ({SUSPICIOUS_PORTS[dst_port]}) contacted from {src_ip}")

def process_packet(packet):
    global packet_count
    packet_count += 1
    timestamp = datetime.now().strftime("%H:%M:%S")

    log_entry = {"time": timestamp, "packet": packet_count}

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        log_entry.update({"src": src_ip, "dst": dst_ip})

        # ── TCP ──
        if TCP in packet:
            stats["TCP"] += 1
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags
            log_entry.update({"proto": "TCP", "sport": src_port, "dport": dst_port})
            print(Fore.GREEN + f"[{timestamp}] [TCP] #{packet_count}")
            print(f"  {src_ip}:{src_port}  →  {dst_ip}:{dst_port}  | Flags: {flags}")
            detect_threats(packet, src_ip, dst_ip)

        # ── UDP ──
        elif UDP in packet:
            stats["UDP"] += 1
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            log_entry.update({"proto": "UDP", "sport": src_port, "dport": dst_port})
            print(Fore.YELLOW + f"[{timestamp}] [UDP] #{packet_count}")
            print(f"  {src_ip}:{src_port}  →  {dst_ip}:{dst_port}")

        # ── ICMP ──
        elif ICMP in packet:
            stats["ICMP"] += 1
            icmp_type = "Echo Request" if packet[ICMP].type == 8 else "Echo Reply"
            log_entry.update({"proto": "ICMP", "type": icmp_type})
            print(Fore.MAGENTA + f"[{timestamp}] [ICMP] #{packet_count}")
            print(f"  {src_ip}  →  {dst_ip}  | {icmp_type}")

        else:
            stats["OTHER"] += 1

        # ── Payload ──
        if Raw in packet:
            try:
                payload = packet[Raw].load.decode("utf-8", errors="ignore")[:80].strip()
                if payload:
                    log_entry["payload"] = payload
                    print(Fore.RED + f"  📦 Payload: {payload}")
            except:
                pass

        print(Fore.WHITE + "  " + "─" * 52)
        log_data.append(log_entry)

def main():
    print_banner()

    parser = argparse.ArgumentParser(description="CodeAlpha Advanced Network Sniffer")
    parser.add_argument("-i", "--interface", default=None, help="Network interface")
    parser.add_argument("-c", "--count", type=int, default=0, help="Packet count (0=unlimited)")
    parser.add_argument("-f", "--filter", default=None, help="BPF filter")
    parser.add_argument("--save", action="store_true", help="Save log to JSON")
    args = parser.parse_args()

    print(Fore.CYAN + f"[*] Interface : {args.interface or 'Auto-detect'}")
    print(Fore.CYAN + f"[*] Count     : {args.count or 'Unlimited'}")
    print(Fore.CYAN + f"[*] Filter    : {args.filter or 'None'}")
    print(Fore.CYAN + f"[*] Log save  : {'Yes' if args.save else 'No'}")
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
        pass
    except PermissionError:
        print(Fore.RED + "[!] Run with sudo!")
        sys.exit(1)
    finally:
        print_stats()
        if args.save:
            save_log()

if __name__ == "__main__":
    main()
