#!/usr/bin/env python3

import sqlite3
import re
from datetime import datetime
from pathlib import Path

LOG_DIR = Path("/mnt/nas_powershell/Logs")
DB_PATH = Path("/opt/isp_monitor/data/isp_metrics.db")

FILENAME_TS_REGEX = re.compile(r'(\d{8})-(\d{6})')

def extract_timestamp(filename):
    m = FILENAME_TS_REGEX.search(filename)
    if not m:
        return None
    return datetime.strptime(
        m.group(1) + m.group(2),
        "%Y%m%d%H%M%S"
    ).isoformat()

def parse_log(file_path):
    isp = None
    source_ip = None
    url = None
    ping_avg = None
    loss = None
    hops = None

    with open(file_path, "r", errors="ignore") as f:
        lines = f.readlines()

    for line in lines:
        if "ISP :" in line:
            isp = line.split(":",1)[1].strip()
        elif "Source IP :" in line:
            source_ip = line.split(":",1)[1].strip()
        elif "Domain :" in line:
            url = line.split(":",1)[1].strip()
        elif "Average =" in line:
            ping_avg = float(re.findall(r"[\d.]+", line)[0])
        elif "Packet Loss =" in line:
            loss = float(re.findall(r"[\d.]+", line)[0])
        elif "Trace complete" in line:
            hops = sum(1 for l in lines if re.match(r"\s*\d+\s", l))

    return isp, source_ip, url, ping_avg, loss, hops

def main():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    for log_file in LOG_DIR.glob("*.txt"):
        ts = extract_timestamp(log_file.name)
        if not ts:
            continue

        data = parse_log(log_file)
        if not all(data[:3]):
            continue

        cur.execute("""
            INSERT INTO isp_metrics
            (timestamp, isp, source_ip, url, ping_avg_ms, packet_loss_pct, hop_count)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (ts, *data))

    conn.commit()
    conn.close()

if __name__ == "__main__":
    main()
