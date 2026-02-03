### Cron Configuration (sudo crontab -e)
# Runs every 5 minutes to match diagnostic log generation
*/5 * * * * /usr/bin/python3 /opt/isp_monitor/isp_reasoner.py >> /tmp/isp_reasoner.log 2>&1
*/5 * * * * /usr/bin/python3 /opt/isp_monitor/generate_evidence.py >> /tmp/evidence_cron.log 2>&1
