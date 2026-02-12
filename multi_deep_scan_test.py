#!/usr/bin/env python3
import subprocess, os, re, concurrent.futures
from datetime import datetime

# --------------------------------------------------
# Config
# --------------------------------------------------
TARGET_IPS = ["54.212.210.230", "34.210.149.93", "52.39.60.6", "158.120.16.58"]
TEST_OUTPUT_PATH = "/opt/isp_monitor/multi_ip_table_report2.txt"

def run_single_scan(ip):
    """Uses -t (standard trace) instead of -d for much faster results."""
    print(f"  [RUNNING] Starting scan for {ip}...")
    try:
        # -t is faster than -d but still gives ASN
        cmd = f"./asn -t {ip} | sed 's/\\x1B\\[[0-9;]*[mK]//g'"
        # Increased timeout to 300s just in case, though -t should finish in < 60s
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
        return ip, parse_asn_output(result.stdout)
    except Exception as e:
        print(f"  [ERROR] Scan failed for {ip}: {e}")
        return ip, {}

def parse_asn_output(raw_text):
    """Parses the faster -t output format."""
    hops = {}
    for line in raw_text.splitlines():
        # Match lines like: 3  125.23.100.177 [AS9498] 4.2 ms
        match = re.search(r"^\s*(\d+)\s+([\d\.]+)\s+\[?(AS\d+)?\]?\s+([\d\.]+)\s*ms", line)
        if match:
            h_num = int(match.group(1))
            hops[h_num] = {
                "rtt": f"{match.group(4)}ms",
                "asn": match.group(3) if match.group(3) else "N/A"
            }
    return hops

def generate_report():
    print(f"[ACTION] Starting Parallel Fast Scan for {len(TARGET_IPS)} targets...")
    start_time = datetime.now()
    
    all_results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(TARGET_IPS)) as executor:
        future_to_ip = {executor.submit(run_single_scan, ip): ip for ip in TARGET_IPS}
        for future in concurrent.futures.as_completed(future_to_ip):
            ip, data = future.result()
            all_results[ip] = data

    timestamp = datetime.now().strftime("%b %d, %Y - %I:%M %p IST")
    header = f"{'Hop':<4} | {'ASN':<10} | " + " | ".join([f"{ip:<15}" for ip in TARGET_IPS])
    report = [
        "ISP MULTI-IP PATH COMPARISON REPORT",
        "=" * len(header),
        f"REPORT TIME : {timestamp}",
        f"TOTAL TIME  : {datetime.now() - start_time}",
        "=" * len(header),
        header,
        "-" * len(header)
    ]
    
    for h in range(1, 20):
        # Determine ASN for the row
        row_asn = "N/A"
        for ip in TARGET_IPS:
            if h in all_results[ip] and all_results[ip][h]['asn'] != "N/A":
                row_asn = all_results[ip][h]['asn']
                break
        
        row = [f"{h:<4}", f"{row_asn:<10}"]
        for ip in TARGET_IPS:
            rtt = all_results[ip].get(h, {}).get("rtt", "*")
            row.append(f"{rtt:<15}")
        report.append(" | ".join(row))

    with open(TEST_OUTPUT_PATH, "w") as f:
        f.write("\n".join(report) + "\n\nNote: * indicates timeout or packet loss.\n")
    
    print(f"\n[SUCCESS] Report generated in {(datetime.now() - start_time).seconds} seconds.")

if __name__ == "__main__":
    generate_report()
