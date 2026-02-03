import re

def extract_hops(traceroute_lines):
    hops = []

    for line in traceroute_lines:
        m = re.search(r'^\s*(\d+)\s+.*?\((\d+\.\d+\.\d+\.\d+)\)', line)
        if not m:
            continue

        hop = int(m.group(1))
        ip = m.group(2)

        hops.append({
            "hop": hop,
            "ip": ip
        })

    return hops


if __name__ == "__main__":
    sample = [
        " 1  _gateway (172.19.13.1)  0.378 ms  0.361 ms  0.359 ms",
        " 2  172.18.10.1 (172.18.10.1)  0.262 ms  0.431 ms  0.368 ms",
        " 5  * * *",
        "10  lax-b5-link.ip.twelve99.net (62.115.142.167)  247.386 ms",
        "16  ec2-34-208-110-218.us-west-2.compute.amazonaws.com (34.208.110.218)"
    ]

    hops = extract_hops(sample)
    for h in hops:
        print(h)
