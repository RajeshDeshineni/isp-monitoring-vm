#!/usr/bin/env python3

import os
import subprocess
import socket
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---------------- CONFIG ----------------
LOG_DIR = "/mnt/nas_logs"
DOMAINS = ["go.proctoru.com", "secure.logmeinrescue-enterprise.com"]
PING_COUNT = 15
MAX_PARALLEL_IPS = 4

ISP_CONFIG = {
    "AIRTEL": {"interface": "ens18", "source_ip": "172.19.13.122"},
    "TATA": {"interface": "ens19", "source_ip": "172.19.13.123"}
}

def run_cmd(cmd, timeout=120):
    try:
        return subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=timeout, text=True)
    except Exception as e:
        return f"Error/Timeout: {str(e)}\n"

def resolve_domain(domain):
    try:
        return list(set(socket.gethostbyname_ex(domain)[2]))
    except: return []

def test_single_ip(ip, iface):
    """Mimics manual testing using TCP and increased timeouts."""
    output = f"=============================================\nTesting IP : {ip}\n=============================================\n\n"
    
    # Ping: Standard ICMP, but slower to avoid rate-limiting
    output += "Ping Results\n--------------------\n"
    ping_cmd = ["ping", "-I", iface, "-c", str(PING_COUNT), "-n", "-W", "2", "-i", "0.5", ip]
    output += run_cmd(ping_cmd)
    
    # Traceroute: TCP Port 80 for maximum firewall penetration
    output += "\nTraceroute Results\n--------------------\n"
    # -T: TCP SYN, -p 80: Web Port, -w 5: High Latency Allowance
    trace_cmd = ["traceroute", "-i", iface, "-T", "-p", "80", "-n", "-w", "5", "-q", "1", ip]
    output += run_cmd(trace_cmd)
    return output + "\n\n"

def run_isp(isp, cfg):
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    final_file = Path(LOG_DIR) / f"ISP-Diag-{isp}-{ts}.txt"
    tmp_file = str(final_file) + ".tmp"

    with open(tmp_file, "w") as f:
        f.write(f"ISP: {isp} | Interface: {cfg['interface']} | Time: {datetime.now()}\n\n")
        all_ips = {domain: resolve_domain(domain) for domain in DOMAINS}
        
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL_IPS) as ip_exec:
            for domain, ips in all_ips.items():
                f.write(f"Domain : {domain}\nResolved: {', '.join(ips)}\n")
                futures = {ip_exec.submit(test_single_ip, ip, cfg['interface']): ip for ip in ips}
                for fut in as_completed(futures):
                    f.write(fut.result())
                    
    os.rename(tmp_file, final_file)
    print(f"[OK] {isp} log created.")

def main():
    Path(LOG_DIR).mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=2) as isp_exec:
        for isp, cfg in ISP_CONFIG.items():
            isp_exec.submit(run_isp, isp, cfg)

if __name__ == "__main__":
    main()
