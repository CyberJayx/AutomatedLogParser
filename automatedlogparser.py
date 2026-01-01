import re
from collections import Counter

# Mock log data - In a real scenario, you'd open a .log or .txt file
log_data = """
Jan 01 10:00:01 server sshd[123]: Failed password for root from 192.168.1.50 port 22
Jan 01 10:00:05 server sshd[123]: Failed password for root from 192.168.1.50 port 22
Jan 01 10:01:10 server sshd[124]: Accepted password for admin from 10.0.0.5 port 22
Jan 01 10:02:15 server sshd[125]: Failed password for invaliduser from 172.16.0.2 port 22
"""

def parse_logs(data):
    # Regex to find IP addresses in "Failed password" lines
    failed_attempts = re.findall(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)", data)
    
    counts = Counter(failed_attempts)
    print("--- SOC ALERT REPORT: FAILED LOGIN ATTEMPTS ---")
    for ip, count in counts.items():
        status = "CRITICAL" if count > 1 else "LOW"
        print(f"IP: {ip} | Attempts: {count} | Risk Level: {status}")

if __name__ == "__main__":
    parse_logs(log_data)
