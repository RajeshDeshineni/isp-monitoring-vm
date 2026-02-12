#!/usr/bin/env python3
import subprocess
import os
import re
from datetime import datetime

# --------------------------------------------------
# Config for Test
# --------------------------------------------------
TARGET_IP = "34.210.149.93"
TEST_OUTPUT_PATH = "/opt/isp_monitor/deep_scan_pro_report.txt"

def clean_text(text):
    """
    Removes ANSI escape codes, cursor control characters, 
    and replaces box-drawing characters with standard text.
    """
    # 1. Remove ANSI escape sequences (colors, cursor movement, etc.) 
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-9;]*[0-?]*[ -/]*[@-~])')
    text = ansi_escape.sub('', text)
    
    # 2. Remove specific control codes found in 'asn' output 
    text = text.replace('(B', '').replace('?', '')
    
    # 3. Clean up the box characters to make them standard text
    text = text.replace('╔═[', 'HOP:').replace(']════', ' ').replace('═', '')
    text = text.replace('├', '  |').replace('└', '  |').replace('┌', '  |')
    text = text.replace('║', '|').replace('╗', '').replace('╝', '')
    
    # 4. Remove empty or redundant lines
    lines = [line for line in text.splitlines() if line.strip()]
    return "\n".join(lines)

def run_pro_deep_scan(target_ip):
    """
    Runs the ./asn tool and filters for readability.
    Removes: RNK, ABU, ROA, REP, NET, ORG
    """
    print(f"[ACTION] Running Professional Deep Scan for {target_ip}...")
    try:
        # Run tool and filter out unwanted technical metadata
        cmd = f"./asn -d {target_ip} | grep -vE 'RNK|ABU|ROA|REP|NET|ORG'"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=150)
        
        # Clean the captured output
        return clean_text(result.stdout)
    except Exception as e:
        return f"Deep Scan Failed: {e}"

def generate_pro_report():
    """Generates the final formatted text file for ISP sharing."""
    timestamp = datetime.now().strftime("%b %d, %Y - %I:%M %p IST")
    clean_data = run_pro_deep_scan(TARGET_IP)
    
    report_header = (
        f"NETWORK INCIDENT EVIDENCE REPORT\n"
        f"{'='*70}\n"
        f"REPORT TIME : {timestamp}\n"
        f"DESTINATION : {TARGET_IP}\n"
        f"SITE/ZONE   : HYDW / ZONE-1\n"
        f"{'='*70}\n\n"
        f"DETAILED PATH ANALYSIS:\n"
        f"{'-'*70}\n"
    )

    try:
        with open(TEST_OUTPUT_PATH, "w") as f:
            f.write(report_header)
            f.write(clean_data)
            f.write(f"\n\n{'='*70}\n")
            f.write("END OF REPORT\n")
        print(f"\n[SUCCESS] Professional report generated: {TEST_OUTPUT_PATH}")
    except Exception as e:
        print(f"[ERROR] Failed to write report: {e}")

if __name__ == "__main__":
    if not os.path.exists("./asn"):
        print("[ERROR] 'asn' tool missing in /opt/isp_monitor/")
    else:
        generate_pro_report()
