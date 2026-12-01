"""
agent.py - PacketScout: an AI agent that investigates a network capture.

How it works:
  1. Load the .pcap file into simple packet records.
  2. Give NVIDIA Nemotron a list of detection tools (from tools.py).
  3. Nemotron decides which tools to run, one step at a time.
  4. We run each tool it asks for and send back the results.
  5. When it has enough evidence, it writes a plain-English threat report.

Run:
  python agent.py samples/practice.pcap          # AI mode (needs NVIDIA_API_KEY in .env)
  python agent.py samples/practice.pcap --no-ai  # rule-based report, no API key needed
"""

import argparse
import json
import os
import re
from datetime import datetime

from tools import TOOL_SCHEMAS, TOOLS, load_packets, run_tool

NVIDIA_BASE_URL = "https://integrate.api.nvidia.com/v1"
DEFAULT_MODEL = "nvidia/llama-3.3-nemotron-super-49b-v1"  # change in .env if build.nvidia.com lists a newer one
MAX_STEPS = 8  # safety limit so the agent can't loop forever

SYSTEM_PROMPT = """detailed thinking off
You are PacketScout, a network security analyst. You investigate a packet capture by calling tools.
Start with traffic_summary, then run the detection tools that make sense. Base every claim on tool results only.
When you are done, write a threat report in Markdown with these sections:
## Summary (2-3 sentences a manager could understand)
## Findings (one entry per finding: what happened, which IPs, evidence numbers, severity Low/Medium/High)
## Recommended Actions (specific next steps for each finding)
## Normal Activity (what looked fine)
Be concise and do not invent IPs, ports, or numbers."""


def clean(text):
    """Remove any <think>...</think> reasoning some models include."""
    return re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()


# ---------------------------------------------------------------------------
# AI mode
# ---------------------------------------------------------------------------

def run_ai_agent(records, pcap_name):
    from dotenv import load_dotenv
    from openai import OpenAI

    load_dotenv(override=True)
    api_key = os.getenv("NVIDIA_API_KEY")
    if not api_key:
        raise RuntimeError("No NVIDIA_API_KEY found. Add it to your .env file, or run with --no-ai.")
    model = os.getenv("NEMOTRON_MODEL", DEFAULT_MODEL)
    client = OpenAI(base_url=NVIDIA_BASE_URL, api_key=api_key)

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Investigate the capture file '{pcap_name}' ({len(records)} IP packets). Use the tools, then write the report."},
    ]
    tools_used = []

    for step in range(1, MAX_STEPS + 1):
        response = client.chat.completions.create(
            model=model, messages=messages, tools=TOOL_SCHEMAS, tool_choice="auto", temperature=0.2, max_tokens=4000,
        )
        msg = response.choices[0].message

        # The model wants to run tools
        if msg.tool_calls:
            messages.append({
                "role": "assistant",
                "content": msg.content or "",
                "tool_calls": [
                    {"id": tc.id, "type": "function", "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                    for tc in msg.tool_calls
                ],
            })
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                print(f"  [step {step}] Nemotron chose tool: {tc.function.name} {args if args else ''}")
                result = run_tool(tc.function.name, records, args)
                tools_used.append(tc.function.name)
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": json.dumps(result)})
            continue

        # The model answered without calling any tools on the first step:
        # run every tool ourselves and hand it the evidence.
        if not tools_used:
            print("  [fallback] Model skipped tool calling, running all tools and sending results.")
            evidence = {name: fn(records) for name, fn in TOOLS.items()}
            tools_used = list(TOOLS)
            messages.append({"role": "assistant", "content": msg.content or ""})
            messages.append({"role": "user", "content": "Here are the tool results:\n" + json.dumps(evidence) + "\nNow write the report."})
            continue

        return clean(msg.content), tools_used

    return "The agent reached its step limit before finishing. Try again or use --no-ai.", tools_used


# ---------------------------------------------------------------------------
# No-AI mode: a rule-based report from the same tools
# ---------------------------------------------------------------------------

def rule_based_report(records):
    summary = TOOLS["traffic_summary"](records)
    scans = TOOLS["detect_port_scans"](records)
    dns = TOOLS["detect_suspicious_dns"](records)
    brute = TOOLS["detect_brute_force"](records)

    by_host = {}
    for f in dns["findings"]:
        by_host.setdefault(f["source"], []).append(f["domain"])

    lines = ["## Summary"]
    total = scans["port_scans_found"] + len(by_host) + brute["brute_force_found"]
    lines.append(f"Analyzed {summary['total_packets']} packets over {summary['duration_seconds']} seconds. Found {total} suspicious finding(s).")

    lines.append("\n## Findings")
    for f in scans["findings"]:
        lines.append(f"- Port scan (severity {f['severity_hint'].title()}): {f['scanner']} probed {f['ports_probed']} ports ({f['port_range']}) on {f['target']}.")
    for f in brute["findings"]:
        lines.append(f"- Brute force (severity High): {f['attacker']} made {f['attempts']} {f['service']} connection attempts to {f['target']}.")
    for host, domains in by_host.items():
        examples = ", ".join(domains[:2])
        lines.append(f"- Suspicious DNS (severity Medium): {host} looked up {len(domains)} long, random-looking domain(s), for example {examples}.")
    if total == 0:
        lines.append("- Nothing suspicious found by the current rules.")

    lines.append("\n## Recommended Actions")
    if scans["findings"]:
        lines.append("- Find out who owns the scanning host and block it at the firewall if the scan wasn't authorized.")
    if brute["findings"]:
        lines.append("- Check the target's login logs for successful logins, and require SSH keys or lock accounts after failed attempts.")
    if dns["findings"]:
        lines.append("- Check the host making suspicious lookups for malware, and block those domains at the DNS resolver.")

    flagged = {f["scanner"] for f in scans["findings"]} | {f["attacker"] for f in brute["findings"]} | set(by_host)
    lines.append("\n## Normal Activity")
    normal = [t for t in summary["top_talkers"] if t["ip"] not in flagged]
    for t in normal:
        lines.append(f"- {t['ip']} sent {t['packets']} packets with no suspicious patterns.")
    if not normal:
        lines.append("- Every top talker was involved in a finding above.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="PacketScout: AI threat report from a packet capture")
    parser.add_argument("pcap", help="path to a .pcap or .pcapng file")
    parser.add_argument("--no-ai", action="store_true", help="skip the AI and print a rule-based report")
    args = parser.parse_args()

    print(f"PacketScout is reading {args.pcap} ...")
    records = load_packets(args.pcap)
    print(f"Loaded {len(records)} IP packets.\n")

    mode = "rule-based"
    tools_used = list(TOOLS)
    if args.no_ai:
        report = rule_based_report(records)
    else:
        print("Nemotron is investigating:")
        try:
            report, tools_used = run_ai_agent(records, os.path.basename(args.pcap))
            mode = "Nemotron agent"
        except Exception as error:  # no key, no internet, API error...
            print(f"\nAI step failed ({error}). Falling back to the rule-based report.\n")
            report = rule_based_report(records)

    header = (
        f"# PacketScout Threat Report\n\n"
        f"File: {args.pcap}  |  Generated: {datetime.now():%Y-%m-%d %H:%M}  |  Mode: {mode}  |  Tools: {', '.join(dict.fromkeys(tools_used))}\n\n"
    )
    full_report = header + report

    os.makedirs("reports", exist_ok=True)
    out_path = os.path.join("reports", os.path.splitext(os.path.basename(args.pcap))[0] + "_report.md")
    with open(out_path, "w") as f:
        f.write(full_report)

    print("\n" + full_report)
    print(f"\nSaved to {out_path}")


if __name__ == "__main__":
    main()
