cat << 'EOF' > setup_isp_monitor.sh
#!/bin/bash
echo "--- ISP Monitoring Suite: Universal Setup ---"
sudo apt update && sudo apt install -y mtr whois jq nmap ipcalc grepcidr ncat aha git python3-pip
sudo mkdir -p /opt/isp_monitor/state /opt/isp_monitor/ack /opt/asn
sudo mkdir -p /mnt/nas_logs
sudo wget https://raw.githubusercontent.com/nitefood/asn/master/asn -O /usr/local/bin/asn
sudo chmod +x /usr/local/bin/asn
pip3 install requests geoip2
echo "--- Setup Complete ---"
EOF
