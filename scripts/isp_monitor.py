#!/usr/bin/env python3

import subprocess
import datetime
import os
import re
import ipaddress
import shlex

BASE_NAS = "/mnt/nas_isp"

ISPS = {
    "172.19.13.122": "Airtel",
    "172.19.13.123": "TATA"
}

URLS = [
    "secure.logmeinrescue-enterprise.com",
    "go.proctoru.com"
]

DNS_SERVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
MAX_HOPS = 30
PING_COUNT = 4


def run(cmd, timeout=120):
    try:
        p = subprocess.run(
            shlex.split(cmd),
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return p.stdout
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def resolve_all_ips(domain, src_ip):
    ips = set()
    for dns in DNS_SERVERS:
        out = run(f"dig -b {src_ip} @{dns} {domain} +short", 10)
        for line in out.splitlines():
            try:
                ipaddress.ip_address(line.strip())
                ips.add(line.strip())
            except:
                pass
    return sorted(ips)


def traceroute_icmp(ip, src_ip):
    out = run(f"traceroute -I -m {MAX_HOPS} -q 3 -s {src_ip} {ip}", 180)
    lines = []
    reached = False

    for l in out.splitlines():
        m = re.match(r'\s*(\d+)\s+(.*)', l)
        if not m:
            continue

        hop = m.group(1)
        rest = m.group(2)

        times = re.findall(r'(\*|[\d\.]+\s*ms)', rest)
        host = re.sub(r'(\*|[\d\.]+\s*ms)', '', rest).strip()
        host = re.sub(r'\s+', ' ', host)

        while len(times) < 3:
            times.append("*")

        line = f"{hop:>3} {times[0]:>8} {times[1]:>8} {times[2]:>8}  {host or 'Request timed out.'}"
        lines.append(line)

        if ip in rest:
            reached = True
            break

    lines.append("Trace complete." if reached else "Trace complete. (destination not reached)")
    return "\n".join(lines)


def ping_stats(ip, src_ip):
    out = run(f"ping -I {src_ip} -c {PING_COUNT} {ip}", 30)
    loss = re.search(r'(\d+)% packet loss', out)
    avg = re.search(r'=\s*[\d\.]+/([\d\.]+)/', out)
    return loss.group(1) if loss else "N/A", avg.group(1) if avg else "N/A"


def main():
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")

    for src_ip, isp in ISPS.items():
        folder = os.path.join(BASE_NAS, isp)
        os.makedirs(folder, exist_ok=True)

        path = os.path.join(folder, f"{isp}-{src_ip}-{ts}.txt")

        with open(path, "w") as f:
            f.write(f"{isp} ISP Network Diagnostic ({src_ip})\n")
            f.write("=" * 65 + "\n\n")

            for url in URLS:
                f.write(f"URL: {url}\n")
                ips = resolve_all_ips(url, src_ip)

                if not ips:
                    f.write("  DNS lookup failed\n\n")
                    continue

                f.write("  Resolved IPs:\n")
                for ip in ips:
                    f.write(f"    {ip}\n")

                f.write("\n")

                for ip in ips:
                    f.write(f"  Tracing route to {ip} over a maximum of {MAX_HOPS} hops\n\n")
                    tr = traceroute_icmp(ip, src_ip)
                    for line in tr.splitlines():
                        f.write("    " + line + "\n")

                    loss, avg = ping_stats(ip, src_ip)
                    f.write(f"\n  Ping statistics for {ip}:\n")
                    f.write(f"    Packet Loss = {loss}%\n")
                    f.write(f"    Average RTT = {avg} ms\n\n")

                f.write("-" * 60 + "\n\n")

        print("Saved:", path)


if __name__ == "__main__":
    main()
