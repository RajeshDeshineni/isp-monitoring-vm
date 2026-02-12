#!/usr/bin/env python3

import os, re, csv, datetime

BASE = "/mnt/nas_isp"
ISPS = {
    "Airtel": "172.19.13.122",
    "TATA": "172.19.13.123"
}

PING_RE = re.compile(r"Packet Loss\s*=\s*(\d+)%.*Avg\s*=\s*([\d\.]+)")
IP_RE = re.compile(r"Resolved IP:\s*([\d\.]+)")
URL_RE = re.compile(r"URL:\s*(\S+)")
HOP_RE = re.compile(r"^\s*(\d+)\s", re.M)

today = datetime.date.today().isoformat()

for isp, src_ip in ISPS.items():
    isp_dir = os.path.join(BASE, isp)
    summary_dir = os.path.join(isp_dir, "summary")
    os.makedirs(summary_dir, exist_ok=True)

    csv_path = os.path.join(summary_dir, f"{isp}-{today}.csv")

    new_file = not os.path.exists(csv_path)

    with open(csv_path, "a", newline="") as csvfile:
        writer = csv.writer(csvfile)

        if new_file:
            writer.writerow([
                "Timestamp", "ISP", "Source IP", "URL",
                "Resolved IP", "Avg Ping (ms)",
                "Packet Loss (%)", "Traceroute Hop Count"
            ])

        for fname in os.listdir(isp_dir):
            if not fname.endswith(".txt"):
                continue

            path = os.path.join(isp_dir, fname)
            ts = fname.split("-")[-1].replace(".txt", "")

            with open(path) as f:
                content = f.read()

            urls = URL_RE.findall(content)
            ips = IP_RE.findall(content)
            pings = PING_RE.findall(content)
            hops = HOP_RE.findall(content)

            hop_count = max(map(int, hops)) if hops else "N/A"

            for i in range(min(len(urls), len(ips), len(pings))):
                loss, avg = pings[i]
                writer.writerow([
                    ts, isp, src_ip, urls[i], ips[i],
                    avg, loss, hop_count
                ])

    print(f"Summary updated: {csv_path}")
