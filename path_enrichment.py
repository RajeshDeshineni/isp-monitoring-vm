import re
import geoip2.database

# Initialize the MaxMind Reader
# Ensure the path below matches the actual location on your Ubuntu server
reader = geoip2.database.Reader('/opt/asn/GeoLite2-ASN.mmdb')

def enrich_traceroute(traceroute_lines):
    path = []

    for line in traceroute_lines:
        # UPDATED REGEX: Matches the hop number followed by a raw IP address
        # ^\s*(\d+)   -> Matches the start of the line, spaces, and the hop number
        # \s+         -> Matches one or more spaces
        # (\d{1,3}(?:\.\d{1,3}){3}) -> Matches a standard IPv4 address (e.g., 1.2.3.4)
        m = re.search(r'^\s*(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})', line)
        
        if not m:
            continue

        hop = int(m.group(1))
        ip = m.group(2)

        try:
            # Query the ASN database for the identified IP
            r = reader.asn(ip)
            asn = f"AS{r.autonomous_system_number}"
            org = r.autonomous_system_organization
        except Exception:
            # Fallback if the IP is private or not in the database
            asn = None
            org = None

        path.append({
            "hop": hop,
            "ip": ip,
            "asn": asn,
            "org": org
        })

    return path
