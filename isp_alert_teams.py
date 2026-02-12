import re
import json
import urllib.request
from pathlib import Path

# ---------------- CONFIG ----------------
LOG_DIR = "/mnt/nas_logs"

PACKET_LOSS_THRESHOLD = 3      # %
LATENCY_THRESHOLD = 300        # ms

TEAMS_WEBHOOK_URL = (
    "https://getyardstick.webhook.office.com/webhookb2/"
    "4d63d8cf-86a7-4d65-9f86-6141c160b4d5@b4f407c4-ec13-40d9-9271-ea0eaf7fac6e/"
    "IncomingWebhook/de9534f31d794cbb983da009fe1719ae/"
    "1e365108-4bb4-44a0-a05f-7f389d20d2b2/"
    "V2urSTwgwVSjb0AAbDj3-cbdD6bxkZ7EY0_INGn12xVkE1"
)
# ----------------------------------------

PING_BLOCK_RE = re.compile(
    r'--- (?P<ip>[\d\.]+) ping statistics ---\s*'
    r'(?P<tx>\d+) packets transmitted, (?P<rx>\d+) received, '
    r'(?P<loss>\d+)% packet loss.*?\n'
    r'rtt min/avg/max/mdev = [\d\.]+/(?P<avg>[\d\.]+)/',
    re.S
)

def send_teams_alert(isp, domain, logfile, ip, loss, avg):
    payload = {
        "text": (
            "🚨 ISP Network Alert 🚨\n\n"
            f"ISP: {isp}\n"
            f"Domain: {domain}\n"
            f"IP: {ip}\n"
            f"Log File: {logfile}\n"
            f"Packet Loss: {loss}%\n"
            f"Average Latency (PING): {avg} ms\n\n"
            "Thresholds:\n"
            "• Packet Loss > 3%\n"
            "• Latency > 300 ms"
        )
    }

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        TEAMS_WEBHOOK_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    urllib.request.urlopen(req)

def process_log(logfile):
    isp = "AIRTEL" if "AIRTEL" in logfile.name else "TATA"
    content = logfile.read_text(errors="ignore")

    current_domain = None

    # Track current domain from log
    for line in content.splitlines():
        if line.startswith("Domain"):
            current_domain = line.split(":", 1)[1].strip()

    # Parse ONLY ping statistics blocks
    for match in PING_BLOCK_RE.finditer(content):
        ip = match.group("ip")
        loss = int(match.group("loss"))
        avg = float(match.group("avg"))

        if loss > PACKET_LOSS_THRESHOLD or avg > LATENCY_THRESHOLD:
            send_teams_alert(
                isp=isp,
                domain=current_domain,
                logfile=logfile.name,
                ip=ip,
                loss=loss,
                avg=avg
            )
            print(
                f"[ALERT] {isp} | {current_domain} | {ip} | "
                f"loss={loss}% avg={avg}ms (PING ONLY)"
            )

def latest_logs():
    logs = []
    for isp in ("AIRTEL", "TATA"):
        files = sorted(Path(LOG_DIR).glob(f"ISP-Diag-{isp}-*.txt"))
        if files:
            logs.append(files[-1])
    return logs

if __name__ == "__main__":
    for log in latest_logs():
        process_log(log)
