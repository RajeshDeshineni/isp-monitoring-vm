#!/usr/bin/env python3
import subprocess
import os
import re
from datetime import datetime

# --------------------------------------------------
# Config
# --------------------------------------------------
TARGET_IPS = ["54.212.210.230", "34.210.149.93", "52.39.60.6", "158.120.16.58"]
TEST_OUTPUT_PATH = "/opt/isp_monitor/sequential_geo_report.txt"

def clean_and_parse_asn(ip):
    """Runs ASN tool and reformats output into a clean table including GEO data."""
    print(f"[ACTION] Collecting data and Geo-location for {ip}...")
    try:
        # Run detailed trace and strip terminal color codes
        cmd = f"./asn -d {ip} | sed 's/\\x1B\\[[0-9;]*[mK]//g' | grep -vE 'RNK|ABU|ROA|REP|NET|ORG'"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=180)
        raw_text = result.stdout
        
        # Remove cursor control artifacts
        clean_text = raw_text.replace('(B', '').replace('?', '')
        
        # Table Header
        table_header = f"\nTARGET IP: {ip}\n"
        table_header += f"{'Hop':<4} | {'RTT':<10} | {'ASN':<10} | {'Location (City, Country)':<35}\n"
        table_header += "-" * 75 + "\n"
        
        # Extract individual Hop sections
        sections = re.split(r"HOP:\s*\d+\.|╔═\[\s*\d+\.", clean_text)
        hops = []
        
        for i, section in enumerate(sections[1:], 1):
            rtt = re.search(r"RTT\s*([\d\.]+)\s*ms", section)
            asn = re.search(r"ASN\s*\[?(AS\d+)?", section)
            geo = re.search(r"GEO\s*(.*)", section)
            
            rtt_val = f"{rtt.group(1)}ms" if rtt else "*"
            asn_val = asn.group(1) if (asn and asn.group(1)) else "N/A"
            location = geo.group(1).strip() if geo else "Unknown Location"
            
            hops.append(f"{i:<4} | {rtt_val:<10} | {asn_val:<10} | {location[:35]}")
            
        return table_header + "\n".join(hops) + "\n" + "="*75 + "\n"
    except Exception as e:
        return f"\nERROR scanning {ip}: {e}\n"

def generate_geo_report():
    timestamp = datetime.now().strftime("%b %d, %Y - %I:%M %p IST")
    
    with open(TEST_OUTPUT_PATH, "w") as f:
        f.write(f"ISP CONSOLIDATED GEOGRAPHICAL PATH REPORT\n")
        f.write(f"REPORT TIME : {timestamp}\n")
        f.write("="*75 + "\n")
        
        for ip in TARGET_IPS:
            table_data = clean_and_parse_asn(ip)
            f.write(table_data)
            
    print(f"\n[SUCCESS] Report with Geo data created: {TEST_OUTPUT_PATH}")

if __name__ == "__main__":
    if not os.path.exists("./asn"):
        print("[ERROR] 'asn' tool missing in /opt/isp_monitor/")
    else:
        generate_geo_report()
