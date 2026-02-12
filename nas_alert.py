import re
import json
import urllib.request
from pathlib import Path

# ---------------- CONFIG ----------------
LOG_DIR = "/mnt/nas_logs"

PACKET_LOSS_THRESHOLD = 3     # %
LATENCY_THRESHOLD = 100       # ms

TEAMS_WEBHOOK_URL = (
    "https://getyardstick.webhook.office.com/webhookb2/"
    "4d63d8cf-86a7-4d65-9f86-6141c160b4d5@b4f407c4-ec13-40d9-9271-ea0eaf7fac6e/"
    "IncomingWebhook/de9534f31d794cbb983da009fe1719ae/"
    "1e365108-4bb4-44a0-a05f-7f389d20d2b2/"
    "V2urSTwgwVSjb0AAbDj3-cbdD6bxkZ7EY0_INGn12xVkE1"
)
# ----------------------------------------

PING_BLOCK_RE = re.compile(
    r'--- (?P<ip>[\d\.]+) ping statistics ---.*?'
    r'(?P<tx>\d+) packets transmitted, (?P<rx>\d+) received, (?P<loss>\d+)% packet loss.*?'
    r'rtt min/avg/max/mdev = [\d\.]+/(?P<avg>[\d\.]+)/',
    re.S
)

def get_latest_log():
    files = sorted(Path(LOG_DIR).glob("ISP-Diag-*.txt"))
    return files[-1] if files else None

def send_teams_alert(logfile, ip, loss, avg):
    payload = {
        "text": (
            "🚨 **ISP Network Alert** 🚨\n\n"
            f"**Log File:** {logfile}\n"
            f"**Target IP:** {ip}\n"
            f"**Packet Loss:** {loss}%\n"
            f"**Avg Latency:** {avg:.2f} ms\n\n"
            "_Thresholds: Loss > 3% | Latency > 300 ms_"
        )
    }

    data = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(
        TEAMS_WEBHOOK_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(req) as response:
        print("Teams response code:", response.status)

def scan_log(file_path):
    content = file_path.read_text(errors="ignore")

    for match in PING_BLOCK_RE.finditer(content):
        ip = match.group("ip")
        loss = int(match.group("loss"))
        avg = float(match.group("avg"))

        if loss > PACKET_LOSS_THRESHOLD or avg > LATENCY_THRESHOLD:
            send_teams_alert(file_path.name, ip, loss, avg)
            print(f"Alert sent to Teams for {ip}")

if __name__ == "__main__":
    latest_log = get_latest_log()

    if not latest_log:
        print("No ISP-Diag log files found")
    else:
        scan_log(latest_log)
