import subprocess
from datetime import datetime
from pathlib import Path

# ================= CONFIG =================
NAS_LOG_DIR = "/mnt/nas_logs"

DNS_SERVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"]
URLS = [
    "secure.logmeinrescue-enterprise.com",
    "go.proctoru.com"
]

ISPS = {
    "AIRTEL": "172.19.13.122",
    "TATA": "172.19.13.123"
}
# ==========================================

def run(cmd):
    return subprocess.getoutput(cmd)

def write(f, text=""):
    f.write(text + "\n")

def isp_diag(isp, src_ip):
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    filename = f"ISP-Diag-{isp}-{ts}.txt"
    path = Path(NAS_LOG_DIR) / filename

    with open(path, "w") as f:
        write(f, "==== ISP Connectivity Diagnostic (HYDE-style) ====")
        write(f, f"ISP  : {isp}")
        write(f, f"SRC  : {src_ip}")
        write(f, f"Time : {ts}")
        write(f, "=" * 50)

        for url in URLS:
            write(f)
            write(f, f"Domain : {url}")
            write(f, "-" * 45)

            resolved_ips = set()

            for dns in DNS_SERVERS:
                write(f, f"Resolving via DNS: {dns}")
                out = run(f"nslookup {url} {dns}")
                for line in out.splitlines():
                    if "Address:" in line and "." in line:
                        ip = line.split()[-1]
                        resolved_ips.add(ip)
                        write(f, f"  Found IP: {ip}")

            write(f)
            write(f, "Unique IPs:")
            for ip in sorted(resolved_ips):
                write(f, f"  {ip}")

            for ip in sorted(resolved_ips):
                write(f)
                write(f, "=" * 42)
                write(f, f"Testing IP: {ip}")
                write(f, "=" * 42)

                write(f)
                write(f, "Traceroute (ICMP) – Max 30 hops")
                write(f, "-" * 42)
                tr = run(f"traceroute -I -n -s {src_ip} {ip}")
                write(f, tr)

                write(f)
                write(f, "Ping Results (20 packets)")
                write(f, "-" * 42)
                ping = run(f"ping -I {src_ip} -c 20 {ip}")
                write(f, ping)

        write(f)
        write(f, "All tests completed.")
        write(f, f"Log saved to: {path}")

    print(f"[OK] {isp} log created → {path}")

if __name__ == "__main__":
    for isp, ip in ISPS.items():
        isp_diag(isp, ip)
