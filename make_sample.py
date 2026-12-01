"""
make_sample.py - builds a practice capture file with known threats hidden in it.

Run:  python make_sample.py
Makes: samples/practice.pcap

What's inside (so you can check PacketScout's answers):
  - Normal web browsing from 10.0.0.5
  - Normal DNS lookups from 10.0.0.5
  - A port scan: 10.0.0.66 probes 200 ports on 10.0.0.1
  - An SSH brute-force attempt: 10.0.0.77 hits port 22 on 10.0.0.1 60 times
  - Suspicious DNS: 10.0.0.8 looks up long random-looking domain names
"""

import os
import random

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, wrpcap

random.seed(7)  # same "random" capture every time, so results are repeatable
packets = []


def tcp(src, dst, dport, flags):
    return Ether() / IP(src=src, dst=dst) / TCP(sport=random.randint(49152, 65535), dport=dport, flags=flags)


def dns_query(src, name):
    return Ether() / IP(src=src, dst="8.8.8.8") / UDP(sport=random.randint(49152, 65535), dport=53) / DNS(rd=1, qd=DNSQR(qname=name))


# 1. Normal web browsing (HTTPS on port 443)
for _ in range(40):
    server = random.choice(["142.250.80.46", "151.101.1.140", "104.16.132.229"])
    packets.append(tcp("10.0.0.5", server, 443, "PA"))

# 2. Normal DNS lookups
for site in ["google.com", "howard.edu", "github.com", "wikipedia.org", "mta.info"]:
    packets.append(dns_query("10.0.0.5", site))

# 3. Port scan: one SYN to each of 200 ports
for port in range(1, 201):
    packets.append(tcp("10.0.0.66", "10.0.0.1", port, "S"))

# 4. SSH brute force: many connection attempts to port 22
for _ in range(60):
    packets.append(tcp("10.0.0.77", "10.0.0.1", 22, "S"))

# 5. Suspicious DNS: long random names, like malware "calling home"
chars = "abcdefghijklmnopqrstuvwxyz0123456789"
for _ in range(6):
    junk = "".join(random.choice(chars) for _ in range(32))
    packets.append(dns_query("10.0.0.8", junk + ".xyz"))

# Mix them up and give them realistic timestamps (a few milliseconds apart)
random.shuffle(packets)
start = 1_780_000_000.0
for i, p in enumerate(packets):
    p.time = start + i * 0.005

os.makedirs("samples", exist_ok=True)
wrpcap("samples/practice.pcap", packets)
print(f"Saved {len(packets)} packets to samples/practice.pcap")
