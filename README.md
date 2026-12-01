Login Attempt Analyzer

A Python-based cybersecurity tool that analyzes login logs and detects suspicious login activity.

Features

* Detects failed login attempts
* Counts failed attempts by IP address
* Identifies repeated suspicious IP addresses
* Assigns a security level:
    * LOW
    * MEDIUM
    * HIGH
* Generates a security report

Project Structure

login-attempt-analyzer/
├── analyzer.py
├── sample_logs/
│   └── login.log
└── security_report.txt

Technologies

* Python
* Log Analysis
* Cybersecurity

How It Works

The tool reads login log entries, analyzes failed login attempts, counts activity from each IP address, and reports suspicious behavior.

Example

10.10.10.5: 4 failed attempts
WARNING: Suspicious IP detected: 10.10.10.5
Security Level:
10.10.10.5: MEDIUM
192.168.1.50: LOW

Usage

Run the analyzer with:

python analyzer.py

The tool analyzes the log file and generates security_report.txt.

Disclaimer

This project is intended for defensive cybersecurity analysis and educational purposes. Only analyze logs that you are authorized to access.
