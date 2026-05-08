# CodeAlpha - Network Sniffer
## Task 1 - Cybersecurity Internship

### Description
Python network packet sniffer using Scapy. Captures and analyzes TCP, UDP, ICMP packets in real-time.

### Features
- Real-time packet capture
- TCP / UDP / ICMP protocol detection
- Source & destination IPs and ports
- Payload display
- BPF filter support

### Demo
Captured ICMP packets during live ping to Google (216.58.205.110)

### Usage
```bash
sudo python3 sniffer.py -f "icmp" -c 10
sudo python3 sniffer.py -f "tcp port 80"
sudo python3 sniffer.py -i eth0 -c 50
```

### Requirements
pip install scapy colorama
