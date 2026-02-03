import json, os
from datetime import datetime, timezone, timedelta

STATE_FILE = "/opt/isp_monitor/state/phase1_state.json"

def process_record(record, site, zone):
    """
    Evaluates ISP performance metrics and manages persistence state.
    Returns an alert dictionary if a threshold is breached for 2+ runs.
    """
    # 1. Mandatory Data Check
    if not all([record.get('dns_logged'), record.get('ping_logged'), record.get('traceroute_logged')]):
        return None
    
    # 2. Load Existing State
    state = {}
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r") as f:
            try:
                state = json.load(f)
            except Exception:
                state = {}
    
    # 3. Time Generation (IST: UTC + 5:30)
    ist_offset = timedelta(hours=5, minutes=30)
    now_ist = datetime.now(timezone.utc) + ist_offset
    now_str = now_ist.isoformat()

    # 4. Fingerprinting Logic
    target_ip = record.get('testing_ip', 'unknown')
    domain = record.get('domain', 'unknown')
    
    if "logmeinrescue" in domain.lower():
        fp = f"{site}|{zone}|{record['isp']}|{domain}"
    else:
        fp = f"{site}|{zone}|{record['isp']}|{domain}|{target_ip}"
    
    # 5. Retrieve Previous State
    prev = state.get(fp, {
        "status": "INACTIVE", 
        "consecutive_runs": 0,
        "last_updated": None
    })
    
    # 6. Metric Evaluation
    loss = record.get('packet_loss_pct', 0)
    lat = record.get('avg_latency_ms', 0)
    
    # Severity Thresholds
    if lat > 300 or loss >= 10:
        severity = "CRITICAL"
    elif 290 <= lat <= 300 or loss >= 5:
        severity = "WARNING"
    else:
        severity = None
    
    # 7. Status & Counter Management
    if not severity:
        prev.update({"consecutive_runs": 0, "status": "INACTIVE", "last_updated": now_str})
        state[fp] = prev
        with open(STATE_FILE, "w") as f:
            json.dump(state, f, indent=2)
        return None

    prev["consecutive_runs"] += 1
    prev["last_updated"] = now_str
    state[fp] = prev
    
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)

    # 8. Persistence Gate: Only alert on the 2nd consecutive failure
    if prev["consecutive_runs"] < 2:
        return None

    # 9. ZONE-1 NOISE FILTER: Track warnings but DO NOT alert Teams/Mobile
    if zone == "ZONE-1" and severity == "WARNING":
        return None

    # 10. Build Final Alert Payload
    return {
        "site": site,
        "zone": zone,
        "isp": record["isp"],
        "domain": domain,
        "testing_ip": target_ip,
        "severity": severity,
        "persistence_runs": prev["consecutive_runs"],
        "metrics": {
            "packet_loss_pct": loss, 
            "latency_ms": lat
        },
        "asn_path": record.get("path_enrichment", []),
        "interpretation": f"SLA Breach: Persistence count is {prev['consecutive_runs']} runs.",
        "timestamp": now_str
    }
