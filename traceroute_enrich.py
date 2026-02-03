import re
import geoip2.database

reader = geoip2.database.Reader('/opt/asn/GeoLite2-ASN.mmdb')

def enrich_traceroute(traceroute_lines):
    path = []

    for line in traceroute_lines:
        m = re.search(r'^\s*(\d+)\s+.*?\((\d+\.\d+\.\d+\.\d+)\)', line)
        if not m:
            continue

        hop = int(m.group(1))
        ip = m.group(2)

        try:
            r = reader.asn(ip)
            asn = f"AS{r.autonomous_system_number}"
            org = r.autonomous_system_organization
        except Exception:
            asn = None
            org = None

        path.append({
            "hop": hop,
            "ip": ip,
            "asn": asn,
            "org": org
        })

    return path


if __name__ == "__main__":
    sample = [
        " 1  _gateway (172.19.13.1)  0.378 ms",
        " 3  125.23.100.177 (125.23.100.177)  3.424 ms",
        "10  lax-b5-link.ip.twelve99.net (62.115.142.167)  247.386 ms",
        "16  ec2-34-208-110-218.us-west-2.compute.amazonaws.com (34.208.110.218)"
    ]

    path = enrich_traceroute(sample)
    for p in path:
        print(p)
