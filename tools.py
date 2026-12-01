"""
tools.py - PacketScout's detection tools.

Each tool takes a list of packet records (plain dictionaries) and returns a
dictionary of findings. The AI agent decides which tools to run, and the
same tools also work on their own without AI.

A packet record looks like:
  {"src": "10.0.0.66", "dst": "10.0.0.1", "proto": "tcp", "dport": 22,
   "flags": "S", "dns_query": None, "time": 1780000000.0}
"""

import math
from collections import Counter, defaultdict


# ---------------------------------------------------------------------------
# Loading a capture file
# ---------------------------------------------------------------------------

def load_packets(path):
    """Read a .pcap file with Scapy and turn each packet into a simple dictionary."""
    from scapy.all import DNS, DNSQR, IP, TCP, UDP, rdpcap  # imported here so the rest works without Scapy

    records = []
    for p in rdpcap(path):
        if IP not in p:
            continue  # skip non-IP traffic (like ARP)
        record = {
            "src": p[IP].src,
            "dst": p[IP].dst,
            "proto": "other",
            "dport": None,
            "flags": "",
            "dns_query": None,
            "time": float(p.time),
        }
        if TCP in p:
            record["proto"] = "tcp"
            record["dport"] = int(p[TCP].dport)
            record["flags"] = str(p[TCP].flags)
        elif UDP in p:
            record["proto"] = "udp"
            record["dport"] = int(p[UDP].dport)
        # qr == 0 means it's a question (query), not an answer
        if DNSQR in p and DNS in p and p[DNS].qr == 0:
            record["dns_query"] = p[DNSQR].qname.decode(errors="ignore").rstrip(".")
        records.append(record)
    return records


# ---------------------------------------------------------------------------
# Tool 1: traffic summary
# ---------------------------------------------------------------------------

def traffic_summary(records, top_n=5):
    """Big-picture view: how many packets, who talks the most, which ports are busiest."""
    talkers = Counter(r["src"] for r in records)
    ports = Counter(r["dport"] for r in records if r["dport"] is not None)
    protocols = Counter(r["proto"] for r in records)
    times = [r["time"] for r in records]
    duration = round(max(times) - min(times), 2) if times else 0

    return {
        "total_packets": len(records),
        "duration_seconds": duration,
        "protocols": dict(protocols),
        "top_talkers": [{"ip": ip, "packets": n} for ip, n in talkers.most_common(top_n)],
        "top_destination_ports": [{"port": port, "packets": n} for port, n in ports.most_common(top_n)],
    }


# ---------------------------------------------------------------------------
# Tool 2: port scan detection
# ---------------------------------------------------------------------------

def detect_port_scans(records, min_ports=20):
    """
    A port scan is one machine "knocking" (sending SYN packets) on many
    different ports of another machine to see which ones are open.
    We flag any source that sent SYNs to at least `min_ports` different ports
    on the same target.
    """
    ports_tried = defaultdict(set)  # (src, dst) -> set of ports
    for r in records:
        if r["proto"] == "tcp" and r["flags"] == "S":
            ports_tried[(r["src"], r["dst"])].add(r["dport"])

    findings = []
    for (src, dst), ports in ports_tried.items():
        if len(ports) >= min_ports:
            sorted_ports = sorted(ports)
            findings.append({
                "scanner": src,
                "target": dst,
                "ports_probed": len(ports),
                "port_range": f"{sorted_ports[0]}-{sorted_ports[-1]}",
                "severity_hint": "high" if len(ports) >= 100 else "medium",
            })
    return {"port_scans_found": len(findings), "findings": findings, "rule": f"SYNs to {min_ports}+ distinct ports on one host"}


# ---------------------------------------------------------------------------
# Tool 3: suspicious DNS detection
# ---------------------------------------------------------------------------

def _entropy(text):
    """Shannon entropy: how 'random' a string looks. Real words score low; random junk scores high."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in counts.values())


def detect_suspicious_dns(records, long_label=25, high_entropy=3.5):
    """
    Malware often 'calls home' using long, random-looking domain names
    (for example, ones made by a domain generation algorithm) or hides data
    inside DNS lookups. We flag names with a very long or very random-looking part.
    """
    findings = []
    seen = set()
    for r in records:
        name = r.get("dns_query")
        if not name or name in seen:
            continue
        seen.add(name)
        longest = max(name.split("."), key=len)
        score = round(_entropy(longest), 2)
        reasons = []
        if len(longest) >= long_label:
            reasons.append(f"very long label ({len(longest)} characters)")
        if len(longest) >= 12 and score >= high_entropy:
            reasons.append(f"random-looking (entropy {score})")
        if reasons:
            findings.append({"source": r["src"], "domain": name, "reasons": reasons})

    lookups_per_host = Counter(r["src"] for r in records if r.get("dns_query"))
    return {
        "suspicious_domains_found": len(findings),
        "findings": findings,
        "dns_lookups_per_host": dict(lookups_per_host),
    }


# ---------------------------------------------------------------------------
# Tool 4: brute-force login detection
# ---------------------------------------------------------------------------

LOGIN_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP (Remote Desktop)", 21: "FTP", 445: "SMB"}


def detect_brute_force(records, min_attempts=30):
    """
    A brute-force attack is many repeated connection attempts to a login
    service (like SSH on port 22) from one machine, usually guessing passwords.
    """
    attempts = Counter()
    for r in records:
        if r["proto"] == "tcp" and r["flags"] == "S" and r["dport"] in LOGIN_PORTS:
            attempts[(r["src"], r["dst"], r["dport"])] += 1

    findings = [
        {"attacker": src, "target": dst, "service": LOGIN_PORTS[port], "port": port, "attempts": n}
        for (src, dst, port), n in attempts.items()
        if n >= min_attempts
    ]
    return {"brute_force_found": len(findings), "findings": findings, "rule": f"{min_attempts}+ connection attempts to a login port"}


# ---------------------------------------------------------------------------
# Tool registry: what the AI agent is allowed to call
# ---------------------------------------------------------------------------

TOOLS = {
    "traffic_summary": traffic_summary,
    "detect_port_scans": detect_port_scans,
    "detect_suspicious_dns": detect_suspicious_dns,
    "detect_brute_force": detect_brute_force,
}

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "traffic_summary",
            "description": "Overview of the capture: packet count, duration, protocols, top talkers, and busiest destination ports. Good first step.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "detect_port_scans",
            "description": "Find hosts sending TCP SYN packets to many different ports on one target (port scanning).",
            "parameters": {
                "type": "object",
                "properties": {"min_ports": {"type": "integer", "description": "Distinct ports needed to flag a scan. Default 20."}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "detect_suspicious_dns",
            "description": "Find DNS lookups for long or random-looking domain names, a sign of malware or data being smuggled out.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "detect_brute_force",
            "description": "Find many repeated connection attempts to login services like SSH, RDP, Telnet, FTP, or SMB.",
            "parameters": {
                "type": "object",
                "properties": {"min_attempts": {"type": "integer", "description": "Attempts needed to flag. Default 30."}},
            },
        },
    },
]


def run_tool(name, records, arguments=None):
    """Run a tool by name. Used by the agent when the AI asks for a tool."""
    if name not in TOOLS:
        return {"error": f"Unknown tool: {name}"}
    arguments = arguments or {}
    try:
        return TOOLS[name](records, **arguments)
    except TypeError:
        return TOOLS[name](records)  # ignore arguments the tool doesn't accept
