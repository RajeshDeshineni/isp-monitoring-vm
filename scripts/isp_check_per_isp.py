#!/usr/bin/env python3
"""
Per-ISP monitor: saves concise Windows-like reports to
 /mnt/nas_isp/airtel/
 /mnt/nas_isp/tata/

Behavior:
 - For each source IP (one per ISP) it resolves the URL (using dig from several DNS servers),
 - picks the first resolved IP (simpler / cleaner),
 - runs ping (summary: packet loss %, avg RTT),
 - runs traceroute (stops when destination seen; max 30 hops), formatted Windows-style,
 - writes short human-friendly text file,
 - deletes files older than 10 days in the ISP folder.
"""
import subprocess, shlex, datetime, os, re, ipaddress, sys

# CONFIG - edit if needed
BASE_NAS = "/mnt/nas_isp"
SOURCES = {
    "172.19.13.122": "Airtel",
    "172.19.13.123": "Tata"
}
URLS = ["secure.logmeinrescue.com", "go.proctoru.com", "google.com"]
DNS_SERVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"]

# timeouts & limits
DIG_TIMEOUT = 10
PING_COUNT = 4
PING_TIMEOUT = 25
TR_MAXHOPS = 30
TR_PROBES = 3
TR_TIMEOUT = 90
CLEANUP_DAYS = 10

def run_cmd(cmd, timeout=None):
    try:
        p = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired as e:
        return 124, f"TIMEOUT after {e.timeout}s"
    except Exception as e:
        return 1, f"ERROR: {e}"

def now_ts():
    return datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")

def first_resolved_ip(domain, src_ip):
    """Query DNS servers and return the first IPv4/IPv6 resolved IP (or None)."""
    for dns in DNS_SERVERS:
        rc, out = run_cmd(f"dig -b {src_ip} @{dns} {domain} +short", timeout=DIG_TIMEOUT)
        if rc == 124 or not out:
            continue
        for line in out.splitlines():
            token = line.strip().split()[0]
            try:
                ipaddress.ip_address(token)
                return token
            except:
                continue
    return None

def parse_ping_summary(raw):
    """Return (packet_loss_percent_str, avg_ms_str)."""
    if not raw:
        return ("N/A","N/A")
    m = re.search(r'(\d+)% packet loss', raw)
    loss = m.group(1) if m else "N/A"
    m2 = re.search(r'=\s*[\d\.]+/([\d\.]+)/[\d\.]+/[\d\.]+\s*ms', raw)
    avg = m2.group(1) if m2 else "N/A"
    return (loss, avg)

def format_traceroute_windows(dest_ip, src_ip):
    """Run traceroute, produce Windows-like formatted text, stop when dest_ip seen."""
    cmd = f"traceroute -m {TR_MAXHOPS} -q {TR_PROBES} -s {src_ip} {dest_ip}"
    rc, out = run_cmd(cmd, timeout=TR_TIMEOUT)
    if rc == 124:
        return "Traceroute: TIMEOUT\n", False, 0
    if rc != 0 and not out.strip():
        return "Traceroute: ERROR or no output\n", False, 0

    lines = []
    reached = False
    hop_count = 0
    for ln in out.splitlines():
        ln = ln.rstrip()
        m = re.match(r'^\s*(\d+)\s+(.*)$', ln)
        if not m:
            continue
        hopno = int(m.group(1))
        rest = m.group(2)
        # gather probe tokens (either '*' or 'NN ms')
        probe_tokens = re.findall(r'(\*|[\d\.]+\s*ms)', rest)
        # build host by removing probe tokens
        cleaned = rest
        for t in probe_tokens:
            cleaned = cleaned.replace(t, ' ')
        host = re.sub(r'\s+', ' ', cleaned).strip() or "Request timed out."
        # normalize to TR_PROBES columns
        norm = []
        for pt in probe_tokens[:TR_PROBES]:
            pt = pt.strip()
            if pt == '*':
                norm.append("  *   ")
            else:
                norm.append(f"{pt:>7}")
        while len(norm) < TR_PROBES:
            norm.append("  *   ")
        line = f"{hopno:>3} {norm[0]} {norm[1]} {norm[2]}  {host}"
        lines.append(line)
        hop_count += 1
        if dest_ip in ln or dest_ip in host:
            reached = True
            break

    footer = "Trace complete." if reached else "Trace complete. (destination not reached)"
    lines.append(footer)
    return ("\n".join(lines) + "\n"), reached, hop_count

def ensure_folder(isp_name):
    folder = os.path.join(BASE_NAS, isp_name.lower())
    os.makedirs(folder, exist_ok=True)
    return folder

def cleanup_old(isp_folder):
    cutoff = datetime.datetime.now() - datetime.timedelta(days=CLEANUP_DAYS)
    for fn in os.listdir(isp_folder):
        full = os.path.join(isp_folder, fn)
        if not os.path.isfile(full):
            continue
        # only delete files starting with ISP name to be conservative
        # user has two folders so this is safe
        try:
            mtime = datetime.datetime.fromtimestamp(os.path.getmtime(full))
            if mtime < cutoff:
                os.remove(full)
        except Exception:
            pass

def build_report(isp_name, src_ip):
    lines = []
    header_ts = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%SZ")
    lines.append(f"{isp_name} ({src_ip})  -- {header_ts}")
    lines.append("="*60)
    for domain in URLS:
        lines.append(f"URL: {domain}")
        ip = first_resolved_ip(domain, src_ip)
        if not ip:
            lines.append("  Resolved IP: (none)")
            lines.append("  Ping: skipped")
            lines.append("  Traceroute: skipped")
            lines.append("-"*40)
            continue
        lines.append(f"  Resolved IP: {ip}")
        # ping
        rc, ping_out = run_cmd(f"ping -I {src_ip} -c {PING_COUNT} {ip}", timeout=PING_TIMEOUT)
        loss, avg = parse_ping_summary(ping_out)
        lines.append(f"  Ping: packet_loss%={loss}, avg_ms={avg}")
        # traceroute
        tr_text, reached, hops = format_traceroute_windows(ip, src_ip)
        lines.append("  Traceroute:")
        for tln in tr_text.splitlines():
            lines.append("    " + tln)
        lines.append("-"*40)
    return "\n".join(lines)

def main():
    # quick sanity
    if not os.path.isdir(BASE_NAS):
        print("ERROR: NAS base not found:", BASE_NAS, file=sys.stderr)
        sys.exit(2)
    for src, isp in SOURCES.items():
        folder = ensure_folder(isp)
        report = build_report(isp, src)
        filename = f"{isp}-{src}-{now_ts()}.txt"
        outpath = os.path.join(folder, filename)
        with open(outpath, "w") as fh:
            fh.write(report)
        # cleanup older files in that folder
        cleanup_old(folder)
        print("Saved:", outpath)

if __name__ == "__main__":
    main()
