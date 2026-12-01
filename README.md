# PacketScout

An AI security agent that reads a network capture (.pcap) and writes a plain-English threat report.

Network captures hold thousands of packets, far more than one person can read. PacketScout runs detection tools on the traffic, and NVIDIA Nemotron decides which tools to run, reads the results, and explains what it found and what to do about it.

## What it detects

| Tool | What it looks for |
|---|---|
| `traffic_summary` | Packet count, protocols, top talkers, busiest ports |
| `detect_port_scans` | One host sending SYN packets to 20+ ports on another host |
| `detect_brute_force` | 30+ connection attempts to a login service (SSH, RDP, Telnet, FTP, SMB) |
| `detect_suspicious_dns` | Long or random-looking domain names, a common sign of malware |

## How it works

1. `tools.py` loads the capture with Scapy and turns each packet into a simple record.
2. `agent.py` gives Nemotron the list of tools. Nemotron picks a tool, PacketScout runs it, and the result goes back to Nemotron. This repeats until it has enough evidence.
3. Nemotron writes the report: summary, findings with severity, recommended actions, and normal activity.
4. With `--no-ai`, the same tools produce a rule-based report with no API key needed.

## Setup (macOS)

```
cd packetscout
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # then paste your NVIDIA API key into .env
```

Get a free API key at build.nvidia.com.

## Run

```
python make_sample.py                          # builds samples/practice.pcap with known threats
python agent.py samples/practice.pcap --no-ai  # rule-based report
python agent.py samples/practice.pcap          # Nemotron agent report
```

Reports are saved in `reports/`. Any .pcap from Wireshark works too.

## Tech

Python, Scapy, NVIDIA Nemotron (OpenAI-compatible API with tool calling), Wireshark.

## Ideas for later

Live capture instead of files, more detections (data exfiltration, beaconing), automatic firewall rule suggestions.
