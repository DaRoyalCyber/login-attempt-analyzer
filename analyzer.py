import time
import os
from datetime import datetime

LOG_FILE = "sample_logs/login.log"
REPORT_FILE = "security_report.txt"

if not os.path.exists(LOG_FILE):
    print("ERROR: login.log not found")
    exit()

print("Login Attempt Analyzer")

ip_counts = {}
username_counts = {}

with open(LOG_FILE, "r") as file:
    logs = file.readlines()

last_position = len(logs)

for log in logs:
    if "FAILED LOGIN" in log:
        parts = log.split()

        username = parts[-2].replace("username=", "")
        ip = parts[-1].replace("ip=", "")

        ip_counts[ip] = ip_counts.get(ip, 0) + 1
        username_counts[username] = username_counts.get(username, 0) + 1

print("\nFailed Login Attempts:")

for log in logs:
    if "FAILED LOGIN" in log:
        print(log.strip())

print("\nIP Attempt Summary:")

for ip, count in ip_counts.items():
    print(f"{ip}: {count} failed attempts")

    if count >= 3:
        print(f"WARNING: Suspicious IP detected: {ip}")

print("\nSecurity Level:")

for ip, count in ip_counts.items():

    if count >= 10:
        level = "CRITICAL"
    elif count >= 5:
        level = "HIGH"
    elif count >= 3:
        level = "MEDIUM"
    else:
        level = "LOW"

    print(f"{ip}: {level}")

print("\nRisk Score:")

for ip, count in ip_counts.items():

    risk_score = min(count * 10, 100)

    if count >= 5:
        risk_score += 10

    risk_score = min(risk_score, 100)

    print(f"{ip}: {risk_score}/100")

print("\nUsername Analysis:")

for username, count in username_counts.items():
    print(f"{username}: {count} failed attempts")

print("\nUsername Risk:")

for username, count in username_counts.items():

    if count >= 10:
        username_risk = "CRITICAL"
    elif count >= 5:
        username_risk = "HIGH"
    elif count >= 3:
        username_risk = "MEDIUM"
    else:
        username_risk = "LOW"

    print(f"{username}: {username_risk}")

with open(REPORT_FILE, "w") as report:

    report.write(f"Report Generated: {datetime.now()}\n\n")

    report.write("IP Attempt Summary:\n")

    for ip, count in ip_counts.items():

        report.write(f"{ip}: {count} failed attempts\n")

        if count >= 3:
            report.write(f"WARNING: Suspicious IP detected: {ip}\n")

    report.write("\nSecurity Level:\n")

    for ip, count in ip_counts.items():

        if count >= 10:
            level = "CRITICAL"
        elif count >= 5:
            level = "HIGH"
        elif count >= 3:
            level = "MEDIUM"
        else:
            level = "LOW"

        report.write(f"{ip}: {level}\n")

    report.write("\nRisk Score:\n")

    for ip, count in ip_counts.items():

        risk_score = min(count * 10, 100)

        if count >= 5:
            risk_score += 10

        risk_score = min(risk_score, 100)

        report.write(f"{ip}: {risk_score}/100\n")

    report.write("\nUsername Analysis:\n")

    for username, count in username_counts.items():
        report.write(f"{username}: {count} failed attempts\n")

    report.write("\nUsername Risk:\n")

    for username, count in username_counts.items():

        if count >= 10:
            username_risk = "CRITICAL"
        elif count >= 5:
            username_risk = "HIGH"
        elif count >= 3:
            username_risk = "MEDIUM"
        else:
            username_risk = "LOW"

        report.write(f"{username}: {username_risk}\n")

print("\nMonitoring login.log for new attempts...")

while True:

    with open(LOG_FILE, "r") as file:
        logs = file.readlines()

    if len(logs) > last_position:

        new_logs = logs[last_position:]

        for log in new_logs:

            if "FAILED LOGIN" in log:

                print(f"\nNEW FAILED LOGIN: {log.strip()}")

                parts = log.split()

                username = parts[-2].replace("username=", "")
                ip = parts[-1].replace("ip=", "")

                ip_counts[ip] = ip_counts.get(ip, 0) + 1
                username_counts[username] = username_counts.get(username, 0) + 1

                ip_count = ip_counts[ip]
                username_count = username_counts[username]

                if ip_count >= 10:
                    level = "CRITICAL"
                elif ip_count >= 5:
                    level = "HIGH"
                elif ip_count >= 3:
                    level = "MEDIUM"
                else:
                    level = "LOW"

                risk_score = min(ip_count * 10, 100)

                if ip_count >= 5:
                    risk_score += 10

                risk_score = min(risk_score, 100)

                if username_count >= 10:
                    username_risk = "CRITICAL"
                elif username_count >= 5:
                    username_risk = "HIGH"
                elif username_count >= 3:
                    username_risk = "MEDIUM"
                else:
                    username_risk = "LOW"

                print(f"IP Security Level: {ip} -> {level}")
                print(f"IP Risk Score: {ip} -> {risk_score}/100")
                print(f"Username Count: {username} -> {username_count}")
                print(f"Username Risk: {username} -> {username_risk}")

                with open(REPORT_FILE, "a") as report:

                    report.write(f"\nNEW FAILED LOGIN: {log.strip()}\n")
                    report.write(f"IP Security Level: {ip} -> {level}\n")
                    report.write(f"IP Risk Score: {ip} -> {risk_score}/100\n")
                    report.write(
                        f"Username Count: {username} -> {username_count}\n"
                    )
                    report.write(
                        f"Username Risk: {username} -> {username_risk}\n"
                    )

        last_position = len(logs)

    time.sleep(2)
    print("\nMonitoring login log for new entries...")