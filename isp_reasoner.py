#!/usr/bin/env python3
import glob, os, re, requests, json
from datetime import datetime
from phase1_engine import process_record
from path_enrichment import enrich_traceroute
from teams_alert import send_teams_alert

# --------------------------------------------------
# Config
# --------------------------------------------------
LOG_PATH = "/mnt/nas_logs"
# Path to monitor ISP-specific logs
ISP_PATTERNS = {"AIRTEL": "ISP-Diag-AIRTEL-*.txt", "TATA": "ISP-Diag-TATA-*.txt"}
SITE, ZONE = "HYDW", "ZONE-1"
NTFY_TOPIC = "examity_network_alerts"
LATENCY_THRESHOLD = 300 # Requirement: Trigger above 300ms

# --------------------------------------------------
# Notification Helpers
# --------------------------------------------------
def send_ntfy_mobile(alert):
    """Sends a minimalist mobile alert to ntfy.sh with urgent priority."""
    try:
        metrics = alert['metrics']
        # Explicitly state the issue for quick mobile assessment
        issue_type = "LATENCY BREACH" if metrics['latency_ms'] >= LATENCY_THRESHOLD else "PACKET LOSS"
        msg = f"{alert['isp']} {issue_type} | {metrics['latency_ms']}ms | {metrics['packet_loss_pct']}% Loss"
        
        requests.post(f"https://ntfy.sh/{NTFY_TOPIC}", 
                      data=msg, 
                      headers={
                          "Title": f"CRITICAL: {alert['isp']}",
                          "Priority": "5",
                          "Tags": "warning,rotating_light"
                      }, timeout=5)
    except Exception as e:
        print(f"[ERROR] ntfy notification failed: {e}")

# --------------------------------------------------
# Processing Helpers
# --------------------------------------------------
def get_latest_file(pattern):
    """Identifies the most recent log file for the ISP."""
    files = glob.glob(os.path.join(LOG_PATH, pattern))
    if not files: return None
    files.sort()
    return files[-1]

def analyze_isp(isp, filepath):
    """Parses diagnostic logs to extract performance metrics and path data."""
    with open(filepath, "r", errors="ignore") as f: 
        text = f.read()
    
    blocks = re.split(r"(?=Testing IP\s*:|Domain\s*:)", text)
    results = []
    current_domain = "Unknown"
    
    for block in blocks:
        domain_match = re.search(r"Domain\s*:\s*(\S+)", block)
        if domain_match: 
            current_domain = domain_match.group(1)
        
        if "ping statistics" not in block.lower(): 
            continue
            
        ip_match = re.search(r"Testing IP\s*:\s*(\d+\.\d+\.\d+\.\d+)", block)
        if not ip_match: 
            continue
        
        loss_match = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", block)
        lat_match = re.search(r"rtt\s+min/avg/max/mdev\s+=\s+\d+\.\d+/(\d+\.\d+)/", block)
        loss = int(round(float(loss_match.group(1)))) if loss_match else 0
        lat = float(lat_match.group(1)) if lat_match else 0.0

        # Capture traceroute for Teams table visualization
        lines = []
        cap = False
        for line in block.splitlines():
            if "traceroute to" in line.lower(): 
                cap = True
                continue
            if cap:
                if not line.strip() or line.startswith("===") or "Domain :" in line: 
                    break
                lines.append(line)
        
        path = enrich_traceroute(lines) if lines else []
        results.append({
            "isp": isp, 
            "domain": current_domain, 
            "testing_ip": ip_match.group(1), 
            "packet_loss_pct": loss, 
            "avg_latency_ms": lat, 
            "dns_logged": True, 
            "ping_logged": True, 
            "traceroute_logged": len(lines) > 0,
            "path_enrichment": path
        })
    return results

# --------------------------------------------------
# Main Loop
# --------------------------------------------------
def main():
    """Main execution loop for fast incident alerting."""
    os.makedirs("/opt/isp_monitor/state", exist_ok=True)
    for isp, pattern in ISP_PATTERNS.items():
        latest = get_latest_file(pattern)
        if latest:
            print(f"[INFO] Processing {isp}: {os.path.basename(latest)}")
            records = analyze_isp(isp, latest)
            
            for r in records:
                # Engine manages persistence (alert on 2nd consecutive failure)
                alert = process_record(r, SITE, ZONE)
                if alert: 
                    # 1. Instant Team Notification
                    send_teams_alert(alert)
                    # 2. Instant Mobile Notification
                    send_ntfy_mobile(alert)
                    print(f"  [ALERT] Sent for {r['testing_ip']}")
                else: 
                    print(f"  - {r['testing_ip']}: {r['avg_latency_ms']}ms (No Alert)")
        else:
            print(f"No logs found for {isp}")

if __name__ == "__main__": 
    main()
