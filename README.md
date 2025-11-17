# LSAIDS - Linux Security Audit & Intrusion Detection Suite

Security auditing and monitoring tool for Linux systems with STIG, NIST, and CIS compliance checking.

## Features

- System configuration scanning (SSH, firewall, users, permissions)
- Real-time process and network monitoring
- Suspicious activity detection
- Compliance checking (STIG, NIST 800-53, CIS)
- Multiple report formats (JSON, HTML, text)

## Requirements

- Linux (Ubuntu/Debian/RHEL/CentOS)
- Python 3.7+
- Root access for full functionality

## Installation

# Clone repository
git clone https://github.com/KyleWhatever/lsaids.git
cd lsaids

# Install dependencies
pip3 install psutil colorama tabulate

# For system-wide install
sudo pip3 install psutil colorama tabulate

Usage
Basic Commands



# Full security audit
sudo python3 src/lsaids.py audit

# Quick scan (essential checks only)
sudo python3 src/lsaids.py scan

# Real-time monitoring (60 seconds default)
sudo python3 src/lsaids.py monitor

# Monitor for custom duration
sudo python3 src/lsaids.py monitor -d 300  # 5 minutes

# Compliance checking
sudo python3 src/lsaids.py compliance -c stig

Report Formats



# Generate HTML report (default)
sudo python3 src/lsaids.py audit -f html

# Generate JSON report
sudo python3 src/lsaids.py audit -f json

# Generate text report
sudo python3 src/lsaids.py audit -f text

What It Checks
Security Configuration

    SSH settings (root login, password auth)
    Firewall status (UFW/iptables)
    User accounts (UID 0, empty passwords)
    File permissions on critical system files
    Kernel security parameters (ASLR, SYN cookies)
    Sudo configuration

Suspicious Activity

    Known hacking tools (nmap, metasploit, etc.)
    Hidden processes (names starting with .)
    Suspicious network connections
    Unusual ports (backdoors, trojans)
    Failed login attempts
    System resource usage

Compliance Frameworks

    STIG: Security Technical Implementation Guides
    NIST 800-53: Security and Privacy Controls
    CIS: Center for Internet Security Benchmarks

Output

Reports are saved to the reports/ directory:

text

reports/
├── lsaids_report_20240101_120000.html
├── lsaids_report_20240101_120000.json
└── lsaids_report_20240101_120000.txt

Monitoring alerts are saved to logs/:

text

logs/
├── alerts_20240101_120000.json
└── lsaids.log

Examples
Running a Full Audit



sudo python3 src/lsaids.py audit

This runs all security checks and generates a comprehensive HTML report.
Quick Security Check



python3 src/lsaids.py scan

Fast scan checking only critical items (SSH, firewall, users, sudo).
Real-time Threat Monitoring



sudo python3 src/lsaids.py monitor -d 3600

Monitors system for 1 hour, alerting on suspicious activity.
Check Specific Compliance



sudo python3 src/lsaids.py compliance -c nist

Runs only NIST 800-53 compliance checks.
Customization
Adding Suspicious Processes

Edit monitor.py and add to the suspicious_processes list:

python

self.suspicious_processes = [
    'nc', 'netcat', 'nmap',
    'your_process_here'  # Add custom process
]

Adding Suspicious Ports

Edit monitor.py and add to the suspicious_ports list:

python

self.suspicious_ports = [
    23,    # Telnet
    4444,  # Metasploit
    12345  # Add custom port
]

Adding Critical Files to Monitor

Edit scanner.py and add to the critical_files list:

python

self.critical_files = [
    '/etc/passwd',
    '/etc/shadow',
    '/path/to/your/file'  # Add custom file
]

Troubleshooting
Permission Denied

Run with sudo for full functionality:



sudo python3 src/lsaids.py audit

Module Not Found

Install missing modules:



pip3 install psutil colorama tabulate
# Or for root
sudo pip3 install psutil colorama tabulate

psutil Not Found When Using sudo

This happens because sudo uses root's Python environment:



# Install for root user
sudo pip3 install psutil

# Or preserve user environment
sudo -E python3 src/lsaids.py audit

Firewall Check Timeout

The firewall check may hang on some systems. This is fixed by adding timeouts to subprocess calls.
Project Structure

text

lsaids/
├── src/
│   ├── lsaids.py       # Main CLI interface
│   ├── scanner.py      # Configuration checking
│   ├── monitor.py      # Real-time monitoring
│   ├── reporter.py     # Report generation
│   └── utils.py        # Helper functions
├── reports/            # Generated reports
├── logs/              # Logs and alerts
└── README.md

Security Considerations

    Always run on trusted systems only
    Review source code before running with root privileges
    Store reports securely (may contain sensitive system info)
    Don't share reports publicly
    Regularly update compliance references

Common Use Cases
Daily Security Check



# Quick morning scan
python3 src/lsaids.py scan

Weekly Audit



# Full audit with HTML report
sudo python3 src/lsaids.py audit -f html

Incident Response



# Real-time monitoring during incident
sudo python3 src/lsaids.py monitor -d 7200  # 2 hours

Compliance Audit



# Generate compliance report for auditors
sudo python3 src/lsaids.py compliance -c all -f html

Contributing

Feel free to submit issues and enhancement requests.
License

MIT License
Disclaimer

This tool is for authorized security testing only. Users are responsible for compliance with all applicable laws and regulations.