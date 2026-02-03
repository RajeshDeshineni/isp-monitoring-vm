import subprocess
import sqlite3
import datetime
import re

DB_PATH = "/opt/isp_monitor/data/isp_metrics.db"
URL = "8.8.8.8"   # target (Google DNS)
PING_COUNT = 5

def get_ping_stats():
    cmd = ["ping", "-c", str(PING_COUNT), URL]
    output = subprocess.check_output(cmd, text=True)

    loss = re.search(r'(\d+)% packet loss', output)
    avg = re.search(r'=\s[\d\.]+/([\d\.]+)/', output)

    packet_loss = float(loss.group(1)) if loss else None
    ping_avg = float(avg.group(1)) if avg else None

    return ping_avg, packet_loss

def get_source_ip():
    cmd = ["ip", "route", "get", URL]
    output = subprocess.check_output(cmd, text=True)
    match = re.search(r'src (\S+)', output)
    return match.group(1) if match else "unknown"

def get_hop_count():
    cmd = ["traceroute", "-n", "-m", "30", URL]
    output = subprocess.check_output(cmd, text=True)
    hops = len(output.strip().split("\n")) - 1
    return hops

def get_isp(source_ip):
    cmd = ["whois", source_ip]
    try:
        output = subprocess.check_output(cmd, text=True)
        for line in output.splitlines():
            if "OrgName" in line or "org-name" in line.lower():
                return line.split(":")[-1].strip()
    except:
        pass
    return "Unknown ISP"

def insert_data(ts, isp, src_ip, ping, loss, hops):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO isp_metrics
        (timestamp, isp, source_ip, url, ping_avg_ms, packet_loss_pct, hop_count)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (ts, isp, src_ip, URL, ping, loss, hops))

    conn.commit()
    conn.close()

if __name__ == "__main__":
    timestamp = datetime.datetime.utcnow().isoformat()
    ping_avg, packet_loss = get_ping_stats()
    source_ip = get_source_ip()
    hop_count = get_hop_count()
    isp = get_isp(source_ip)

    insert_data(timestamp, isp, source_ip, ping_avg, packet_loss, hop_count)

    print("Metrics collected successfully")
