#!/usr/bin/env python3
import subprocess, os, re, glob, sys
from datetime import datetime

# --- Config ---
LOG_PATH = "/mnt/nas_logs"
ASN_TOOL_PATH = "/opt/isp_monitor/asn"
EXPORT_PATH = "/mnt/IT-Team/NetworkTool/ASN/HYDW/Zone1"
LOCK_FILE = "/tmp/generate_evidence.lock"
LATENCY_THRESHOLD = 300.0

def run_asn_lookup(ip):
    """Performs deep diagnostic for ASN and Company."""
    try:
        cmd = f"{ASN_TOOL_PATH} -d {ip} | sed 's/\\x1B\\[[0-9;]*[mK]//g' | grep -vE 'RNK|ABU|ROA|REP|NET|ORG'"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=240)
        return result.stdout.replace('(B', '').replace('?', '')
    except Exception:
        return None

def process_logs():
    # --- SAFETY LOCK: Prevents overlapping cron jobs ---
    if os.path.exists(LOCK_FILE):
        print("[SKIP] Another scan is currently in progress. Exiting.")
        sys.exit(0)
    
    # Create the lock
    with open(LOCK_FILE, "w") as f:
        f.write(str(os.getpid()))

    try:
        for isp in ["AIRTEL", "TATA"]:
            pattern = os.path.join(LOG_PATH, f"ISP-Diag-{isp}-*.txt")
            files = sorted(glob.glob(pattern))
            if not files: continue
            
            latest_file = files[-1]
            print(f"[INFO] Checking {isp} log: {os.path.basename(latest_file)}")
            
            with open(latest_file, "r", errors="ignore") as f:
                content = f.read()
                
            blocks = re.split(r"(?=Testing IP\s*:)", content)
            failing_ips = []
            
            for block in blocks:
                ip_match = re.search(r"Testing IP\s*:\s*(\d+\.\d+\.\d+\.\d+)", block)
                loss_match = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", block)
                lat_match = re.search(r"rtt\s+min/avg/max/mdev\s+=\s+\d+\.\d+/(\d+\.\d+)/", block)
                
                if ip_match and (loss_match or lat_match):
                    ip = ip_match.group(1)
                    loss = int(round(float(loss_match.group(1)))) if loss_match else 0
                    lat = float(lat_match.group(1)) if lat_match else 0.0
                    
                    if lat >= LATENCY_THRESHOLD or loss > 0:
                        failing_ips.append({'ip': ip, 'loss': loss, 'lat': lat})

            if failing_ips:
                generate_report(isp, failing_ips, latest_file)
    finally:
        # ALWAYS remove the lock when done
        if os.path.exists(LOCK_FILE):
            os.remove(LOCK_FILE)

def generate_report(isp, targets, source_log):
    """Consolidates ASN data into professional evidence."""
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M")
    filename = f"{isp}_ASN_EVIDENCE_{timestamp}.txt"
    full_path = os.path.join(EXPORT_PATH, filename)
    
    report = f"ISP DETAILED PATH EVIDENCE : {isp}\n"
    report += f"Source Log   : {os.path.basename(source_log)}\n"
    report += f"Generated At : {datetime.now().strftime('%b %d, %Y - %I:%M %p IST')}\n"
    report += "="*95 + "\n"

    for t in targets:
        asn_data = run_asn_lookup(t['ip'])
        report += f"\nTARGET IP: {t['ip']} | LOSS: {t['loss']}% | LATENCY: {t['lat']}ms\n"
        report += "-"*95 + "\n"
        if asn_data:
            report += f"{'Hop':<3} | {'IP Address':<15} | {'RTT':<8} | {'ASN & Company':<30} | {'Location':<25}\n"
            report += "-" * 95 + "\n"
            sections = re.split(r"HOP:\s*\d+\.|╔═\[\s*\d+\.", asn_data)
            for i, section in enumerate(sections[1:], 1):
                ip_addr = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", section)
                rtt = re.search(r"RTT\s*([\d\.]+)\s*ms", section)
                asn = re.search(r"ASN\s*(.*)", section)
                geo = re.search(r"GEO\s*(.*)", section)
                
                report += f"{i:<3} | {ip_addr.group(1) if ip_addr else '???' :<15} | "
                report += f"{rtt.group(1)+'ms' if rtt else '*' :<8} | "
                report += f"{asn.group(1).strip()[:30] if asn else 'N/A' :<30} | "
                report += f"{geo.group(1).strip()[:25] if geo else 'Unknown' :<25}\n"
        report += "="*95 + "\n"

    with open(full_path, "w") as f:
        f.write(report)
    print(f"[SUCCESS] Evidence saved: {filename}")

if __name__ == "__main__":
    process_logs()
