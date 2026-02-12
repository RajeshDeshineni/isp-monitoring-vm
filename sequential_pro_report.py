#!/usr/bin/env python3
import subprocess
import os
import re
from datetime import datetime

# --------------------------------------------------
# Config
# --------------------------------------------------
TARGET_IPS = ["54.212.210.230", "34.210.149.93", "52.39.60.6", "158.120.16.58"]
TEST_OUTPUT_PATH = "/opt/isp_monitor/sequential_pro_report.txt"

def clean_and_parse_asn(ip):
    """Runs ASN tool and reformats output into a clean table with IP and Company Info."""
    print(f"[ACTION] Collecting detailed path and owner data for {ip}...")
    try:
        # Run detailed trace and strip terminal color codes
        cmd = f"./asn -d {ip} | sed 's/\\x1B\\[[0-9;]*[mK]//g' | grep -vE 'RNK|ABU|ROA|REP|NET|ORG'"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=180)
        raw_text = result.stdout
        
        # Remove cursor control artifacts
        clean_text = raw_text.replace('(B', '').replace('?', '')
        
        # Table Header with IP and Company/Location
        table_header = f"\nTARGET IP: {ip}\n"
        table_header += f"{'Hop':<3} | {'IP Address':<15} | {'RTT':<8} | {'ASN & Company':<30} | {'Location':<25}\n"
        table_header += "-" * 95 + "\n"
        
        # Extract individual Hop sections
        sections = re.split(r"HOP:\s*\d+\.|╔═\[\s*\d+\.", clean_text)
        hops = []
        
        for i, section in enumerate(sections[1:], 1):
            # Regex to extract the IP inside the hop header if available, otherwise in the section
            ip_addr = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", section)
            rtt = re.search(r"RTT\s*([\d\.]+)\s*ms", section)
            asn = re.search(r"ASN\s*(.*)", section)
            geo = re.search(r"GEO\s*(.*)", section)
            
            ip_val = ip_addr.group(1) if ip_addr else "???"
            rtt_val = f"{rtt.group(1)}ms" if rtt else "*"
            # Clean up the ASN string to show both [AS####] and the Name
            asn_info = asn.group(1).strip() if asn else "N/A"
            location = geo.group(1).strip() if geo else "Unknown"
            
            hops.append(f"{i:<3} | {ip_val:<15} | {rtt_val:<8} | {asn_info[:30]:<30} | {location[:25]}")
            
        return table_header + "\n".join(hops) + "\n" + "="*95 + "\n"
    except Exception as e:
        return f"\nERROR scanning {ip}: {e}\n"

def generate_pro_report():
    timestamp = datetime.now().strftime("%b %d, %Y - %I:%M %p IST")
    
    with open(TEST_OUTPUT_PATH, "w") as f:
        f.write(f"ISP NETWORK EVIDENCE: DETAILED PATH & OWNER REPORT\n")
        f.write(f"REPORT TIME : {timestamp}\n")
        f.write("="*95 + "\n")
        
        for ip in TARGET_IPS:
            table_data = clean_and_parse_asn(ip)
            f.write(table_data)
            
    print(f"\n[SUCCESS] Professional report created: {TEST_OUTPUT_PATH}")

if __name__ == "__main__":
    if not os.path.exists("./asn"):
        print("[ERROR] 'asn' tool missing in /opt/isp_monitor/")
    else:
        generate_pro_report()
