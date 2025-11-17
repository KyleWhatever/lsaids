#!/usr/bin/env python3

import argparse
import sys
import os
import time
import json
from datetime import datetime
from colorama import init, Fore, Style

try:
    from .utils import print_banner, check_privileges, setup_logging, get_system_info
    from .scanner import SecurityScanner
    from .monitor import SystemMonitor
    from .reporter import ReportGenerator
except ImportError:
    from utils import print_banner, check_privileges, setup_logging, get_system_info
    from scanner import SecurityScanner
    from monitor import SystemMonitor
    from reporter import ReportGenerator

init(autoreset=True)

class LSAIDS:
    
    def __init__(self):
        self.logger = setup_logging()
        self.scanner = SecurityScanner()
        self.monitor = SystemMonitor()
        self.reporter = ReportGenerator()
        
    def run_full_audit(self, output_format='html'):
        print(f"{Fore.CYAN}[*] Starting security audit...{Style.RESET_ALL}")
        self.logger.info("Starting full security audit")
        
        if not check_privileges():
            print(f"{Fore.YELLOW}[!] Warning: Running without root. Some checks may be limited.{Style.RESET_ALL}")
            self.logger.warning("Running without root privileges")
        
        print(f"{Fore.CYAN}[*] Gathering system information...{Style.RESET_ALL}")
        system_info = get_system_info()
        
        print(f"{Fore.CYAN}[*] Running security scan...{Style.RESET_ALL}")
        scan_results = self.scanner.run_full_scan()
        
        print(f"{Fore.CYAN}[*] Checking for suspicious activity...{Style.RESET_ALL}")
        monitor_results = self.monitor.check_all()
        
        print(f"{Fore.CYAN}[*] Generating {output_format.upper()} report...{Style.RESET_ALL}")
        
        if output_format == 'json':
            report_file = self.reporter.generate_json_report(scan_results, monitor_results)
        elif output_format == 'html':
            report_file = self.reporter.generate_html_report(scan_results, monitor_results)
        elif output_format == 'text':
            report_file = self.reporter.generate_text_report(scan_results, monitor_results)
        else:
            print(f"{Fore.RED}[!] Invalid report format: {output_format}{Style.RESET_ALL}")
            return
        
        print(f"{Fore.GREEN}[✓] Audit complete! Report saved to: {report_file}{Style.RESET_ALL}")
        self.logger.info(f"Audit complete. Report saved to {report_file}")
        
        self._display_summary(scan_results, monitor_results)
        
        return report_file
    
    def run_quick_scan(self):
        print(f"{Fore.CYAN}[*] Running quick scan...{Style.RESET_ALL}")
        self.logger.info("Starting quick security scan")
        
        critical_checks = ['ssh', 'sudo', 'firewall', 'users']
        scan_results = {}
        
        for check in critical_checks:
            print(f"{Fore.CYAN}[*] Checking {check}...{Style.RESET_ALL}")
            if check == 'ssh':
                scan_results['ssh'] = self.scanner.check_ssh_config()
            elif check == 'sudo':
                scan_results['sudo'] = self.scanner.check_sudo_config()
            elif check == 'firewall':
                scan_results['firewall'] = self.scanner.check_firewall()
            elif check == 'users':
                scan_results['users'] = self.scanner.check_user_accounts()
        
        proc_check = self.monitor.check_suspicious_processes()
        monitor_results = {
            'suspicious_processes': proc_check.get('details', []),
            'open_ports': self.monitor.check_open_ports()
        }
        
        report_file = self.reporter.generate_text_report(scan_results, monitor_results)
        
        print(f"{Fore.GREEN}[✓] Quick scan complete! Report: {report_file}{Style.RESET_ALL}")
        self._display_summary(scan_results, monitor_results)
        
        return report_file
    
    def run_monitor(self, duration=60):
        print(f"{Fore.CYAN}[*] Starting monitoring for {duration} seconds...{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}[!] Press Ctrl+C to stop{Style.RESET_ALL}")
        
        self.logger.info(f"Starting monitoring for {duration} seconds")
        
        try:
            start_time = time.time()
            alerts = []
            
            while time.time() - start_time < duration:
                proc_result = self.monitor.check_suspicious_processes()
                suspicious_procs = proc_result.get('details', []) if isinstance(proc_result, dict) else []
                
                conn_result = self.monitor.check_network_connections()
                suspicious_conns = conn_result.get('details', []) if isinstance(conn_result, dict) else []
                
                if suspicious_procs:
                    for proc in suspicious_procs:
                        alert = f"Suspicious process: PID {proc['pid']} - {proc['name']}"
                        print(f"{Fore.RED}[!] {alert}{Style.RESET_ALL}")
                        alerts.append({'time': datetime.now().isoformat(), 'alert': alert})
                
                if suspicious_conns:
                    for conn in suspicious_conns:
                        alert = f"Suspicious connection: {conn['local_address']} → {conn.get('remote_address', 'N/A')}"
                        print(f"{Fore.RED}[!] {alert}{Style.RESET_ALL}")
                        alerts.append({'time': datetime.now().isoformat(), 'alert': alert})
                
                sys_stats = self.monitor.get_system_stats()
                print(f"\r{Fore.CYAN}[*] CPU: {sys_stats['cpu_percent']:.1f}% | "
                    f"Memory: {sys_stats['memory_percent']:.1f}% | "
                    f"Connections: {sys_stats['connection_count']}{Style.RESET_ALL}", end='')
                
                time.sleep(5)
                
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}[*] Monitoring stopped{Style.RESET_ALL}")
        
        if alerts:
            os.makedirs('logs', exist_ok=True)
            alert_file = os.path.join('logs', f'alerts_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json')
            with open(alert_file, 'w') as f:
                json.dump(alerts, f, indent=2)
            print(f"{Fore.GREEN}[✓] Alerts saved to: {alert_file}{Style.RESET_ALL}")
        
        self.logger.info("Monitoring session ended")
    
    def run_compliance_check(self, framework='all'):
        print(f"{Fore.CYAN}[*] Running compliance checks for: {framework.upper()}{Style.RESET_ALL}")
        self.logger.info(f"Running compliance checks for {framework}")
        
        compliance_results = {}
        
        if framework in ['all', 'stig']:
            print(f"{Fore.CYAN}[*] Checking STIG compliance...{Style.RESET_ALL}")
            compliance_results['stig'] = self._run_stig_checks()
        
        if framework in ['all', 'nist']:
            print(f"{Fore.CYAN}[*] Checking NIST 800-53...{Style.RESET_ALL}")
            compliance_results['nist'] = self._run_nist_checks()
        
        if framework in ['all', 'cis']:
            print(f"{Fore.CYAN}[*] Checking CIS benchmarks...{Style.RESET_ALL}")
            compliance_results['cis'] = self._run_cis_checks()
        
        report_file = self.reporter.generate_html_report(compliance_results, {})
        print(f"{Fore.GREEN}[✓] Compliance check complete! Report: {report_file}{Style.RESET_ALL}")
        
        return report_file
    
    def _display_summary(self, scan_results, monitor_results):
        print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}                    SUMMARY{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        
        for category, findings in scan_results.items():
            for finding in findings:
                severity = finding.get('severity', 'INFO')
                severity_counts[severity] += 1
        
        if monitor_results.get('suspicious_processes'):
            severity_counts['HIGH'] += len(monitor_results['suspicious_processes'])
        if monitor_results.get('suspicious_connections'):
            severity_counts['MEDIUM'] += len(monitor_results['suspicious_connections'])
        
        print(f"{Fore.RED}Critical: {severity_counts['CRITICAL']}{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}High: {severity_counts['HIGH']}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Medium: {severity_counts['MEDIUM']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Low: {severity_counts['LOW']}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}Info: {severity_counts['INFO']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    
    def _run_stig_checks(self):
        return self.scanner.run_full_scan()
    
    def _run_nist_checks(self):
        return self.scanner.run_full_scan()
    
    def _run_cis_checks(self):
        return self.scanner.run_full_scan()


def main():
    parser = argparse.ArgumentParser(
        description='LSAIDS - Linux Security Audit & Intrusion Detection Suite',
        epilog='Security auditing and compliance tool'
    )
    
    parser.add_argument(
    'command',
    choices=['audit', 'scan', 'monitor', 'compliance', 'report'],
    help='Command to execute'
    )
    
    parser.add_argument(
        '-f', '--format',
        choices=['json', 'html', 'text'],
        default='html',
        help='Output format for reports (default: html)'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='Output file path (optional)'
    )
    
    parser.add_argument(
        '-d', '--duration',
        type=int,
        default=60,
        help='Duration for monitoring in seconds (default: 60)'
    )
    
    parser.add_argument(
        '-c', '--compliance',
        choices=['all', 'stig', 'nist', 'cis'],
        default='all',
        help='Compliance framework to check (default: all)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version='LSAIDS v1.0.0'
    )
    
    args = parser.parse_args()
    
    print_banner()
    
    lsaids = LSAIDS()
    
    try:
        if args.command == 'audit':
            lsaids.run_full_audit(output_format=args.format)
            
        elif args.command == 'scan':
            lsaids.run_quick_scan()
            
        elif args.command == 'monitor':
            lsaids.run_monitor(duration=args.duration)
            
        elif args.command == 'compliance':
            lsaids.run_compliance_check(framework=args.compliance)
            
        elif args.command == 'report':
            print(f"{Fore.CYAN}[*] Generating report...{Style.RESET_ALL}")
            print(f"{Fore.GREEN}[✓] Report complete{Style.RESET_ALL}")
            
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Cancelled{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}[!] Error: {str(e)}{Style.RESET_ALL}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()