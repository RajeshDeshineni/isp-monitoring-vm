import requests, json
from datetime import datetime

TEAMS_WEBHOOK_URL = "https://getyardstick.webhook.office.com/webhookb2/4d63d8cf-86a7-4d65-9f86-6141c160b4d5@b4f407c4-ec13-40d9-9271-ea0eaf7fac6e/IncomingWebhook/de9534f31d794cbb983da009fe1719ae/1e365108-4bb4-44a0-a05f-7f389d20d2b2/V2urSTwgwVSjb0AAbDj3-cbdD6bxkZ7EY0_INGn12xVkE1"

def send_teams_alert(alert):
    # Parse the IST timestamp from the engine
    raw_ts = alert.get('timestamp', '')
    try:
        dt_obj = datetime.fromisoformat(raw_ts)
        # Format: Jan 13, 2026 - 08:30 PM IST
        display_time = dt_obj.strftime("%b %d, %Y - %I:%M:%S %p IST")
    except:
        display_time = "Unknown Time"

    # Build Path Table
    table_header = "\n\n| Hop | IP Address | ASN | Organization |\n| :--- | :--- | :--- | :--- |\n"
    table_rows = "".join([
        f"| {i+1} | {h.get('ip','??')} | {h.get('asn','N/A')} | {h.get('org','Unknown')} |\n"
        for i, h in enumerate(alert.get("asn_path", []))
    ])

    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": "FF0000" if alert['severity'] == "CRITICAL" else "FFFF00",
        "summary": f"ISP Alert: {alert['isp']}",
        "sections": [{
            "activityTitle": f"🚨 {alert['severity']} Alert: {alert['isp']}",
            "activitySubtitle": f"Site: {alert['site']} | Zone: {alert['zone']}",
            "facts": [
                {"name": "Detected At (IST):", "value": display_time},
                {"name": "Target Domain:", "value": f"{alert['domain']} ({alert.get('testing_ip')})"},
                {"name": "Packet Loss:", "value": f"{alert['metrics']['packet_loss_pct']}%"},
                {"name": "Avg Latency:", "value": f"{alert['metrics']['latency_ms']}ms"},
                {"name": "Consecutive Count:", "value": f"{alert.get('persistence_runs')} runs"}
            ],
            "text": f"### Path Analysis{table_header}{table_rows}\n\n**Reasoning:** {alert.get('interpretation')}",
            "markdown": True
        }]
    }
    
    try:
        requests.post(TEAMS_WEBHOOK_URL, data=json.dumps(payload), headers={'Content-Type': 'application/json'}, timeout=10)
    except Exception as e:
        print(f"[ERROR] Failed to send alert: {e}")
