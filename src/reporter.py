#!/usr/bin/env python3

import json
import os
from datetime import datetime
from typing import Dict, List, Any

try:
    from tabulate import tabulate
except ImportError:
    print("Warning: tabulate not installed")
    tabulate = None

class ReportGenerator:
    
    def __init__(self, report_dir="reports"):
        self.report_dir = report_dir
        os.makedirs(report_dir, exist_ok=True)
    
    def generate_json_report(self, scan_results: Dict, monitor_results: Dict, 
                           output_file: str = None) -> str:
        timestamp = datetime.now().isoformat()
        
        if not output_file:
            output_file = os.path.join(
                self.report_dir, 
                f"lsaids_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            )
        
        report = {
            "timestamp": timestamp,
            "report_type": "Security Audit",
            "scan_results": scan_results,
            "monitor_results": monitor_results,
            "summary": self._generate_summary(scan_results, monitor_results)
        }
        
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        return output_file
    
    def generate_html_report(self, scan_results: Dict, monitor_results: Dict,
                           output_file: str = None) -> str:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if not output_file:
            output_file = os.path.join(
                self.report_dir,
                f"lsaids_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
            )
        
        summary = self._generate_summary(scan_results, monitor_results)
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report</title>
    <style>
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            background: #1a1a1a;
            color: #e0e0e0;
            margin: 0;
            padding: 20px;
        }}
        .header {{
            background: linear-gradient(135deg, #2c3e50, #34495e);
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.3);
        }}
        h1 {{
            color: #ffffff;
            margin: 10px 0;
            font-size: 2.5em;
        }}
        .timestamp {{
            color: #95a5a6;
            font-size: 1.1em;
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 30px 0;
        }}
        .summary-card {{
            background: #2c3e50;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
            box-shadow: 0 2px 4px rgba(0,0,0,0.2);
        }}
        .summary-card h3 {{
            margin: 0 0 10px 0;
            color: #3498db;
        }}
        .summary-value {{
            font-size: 2em;
            font-weight: bold;
        }}
        .critical {{ color: #e74c3c; }}
        .high {{ color: #e67e22; }}
        .medium {{ color: #f39c12; }}
        .low {{ color: #95a5a6; }}
        .info {{ color: #3498db; }}
        .section {{
            background: #2c3e50;
            padding: 25px;
            border-radius: 10px;
            margin: 20px 0;
            box-shadow: 0 2px 4px rgba(0,0,0,0.2);
        }}
        h2 {{
            color: #3498db;
            border-bottom: 2px solid #34495e;
            padding-bottom: 10px;
            margin-bottom: 20px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th {{
            background: #34495e;
            color: #3498db;
            padding: 12px;
            text-align: left;
            font-weight: 600;
        }}
        td {{
            padding: 10px 12px;
            border-bottom: 1px solid #34495e;
        }}
        tr:hover {{
            background: rgba(52, 152, 219, 0.1);
        }}
        .compliance-ref {{
            background: #2980b9;
            color: white;
            padding: 2px 8px;
            border-radius: 3px;
            font-size: 0.9em;
            display: inline-block;
            margin: 2px;
        }}
        .footer {{
            text-align: center;
            margin-top: 50px;
            padding: 20px;
            border-top: 1px solid #34495e;
            color: #7f8c8d;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Security Audit Report</h1>
        <div class="timestamp">Generated: {timestamp}</div>
    </div>
    
    <div class="summary-grid">
        <div class="summary-card">
            <h3>Total Issues</h3>
            <div class="summary-value">{summary['total_issues']}</div>
        </div>
        <div class="summary-card">
            <h3>Critical</h3>
            <div class="summary-value critical">{summary['critical_count']}</div>
        </div>
        <div class="summary-card">
            <h3>High</h3>
            <div class="summary-value high">{summary['high_count']}</div>
        </div>
        <div class="summary-card">
            <h3>Medium</h3>
            <div class="summary-value medium">{summary['medium_count']}</div>
        </div>
    </div>
    
    <div class="section">
        <h2>Security Scan Results</h2>
        {self._generate_html_scan_table(scan_results)}
    </div>
    
    <div class="section">
        <h2>System Monitoring Results</h2>
        {self._generate_html_monitor_table(monitor_results)}
    </div>
    
    <div class="section">
        <h2>Compliance References</h2>
        <p>Checked against:</p>
        <ul>
            <li><span class="compliance-ref">STIG</span></li>
            <li><span class="compliance-ref">NIST 800-53</span></li>
            <li><span class="compliance-ref">CIS</span></li>
        </ul>
    </div>
    
    <div class="footer">
        <p>Generated by LSAIDS</p>
    </div>
</body>
</html>
"""
        
        with open(output_file, 'w') as f:
            f.write(html_content)
        
        return output_file
    
    def generate_text_report(self, scan_results: Dict, monitor_results: Dict,
                           output_file: str = None) -> str:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if not output_file:
            output_file = os.path.join(
                self.report_dir,
                f"lsaids_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            )
        
        summary = self._generate_summary(scan_results, monitor_results)
        
        report_lines = [
            "=" * 80,
            "SECURITY AUDIT REPORT",
            "=" * 80,
            f"Generated: {timestamp}",
            "=" * 80,
            "",
            "SUMMARY",
            "-" * 40,
            f"Total Issues: {summary['total_issues']}",
            f"Critical: {summary['critical_count']}",
            f"High: {summary['high_count']}",
            f"Medium: {summary['medium_count']}",
            f"Low: {summary['low_count']}",
            f"Info: {summary['info_count']}",
            "",
            "=" * 80,
            "FINDINGS",
            "=" * 80,
            "",
            "SCAN RESULTS",
            "-" * 40
        ]
        
        for category, findings in scan_results.items():
            if findings:
                report_lines.append(f"\n[{category.upper()}]")
                for finding in findings:
                    severity = finding.get('severity', 'INFO')
                    report_lines.append(f"  [{severity}] {finding.get('finding', 'N/A')}")
                    if 'recommendation' in finding:
                        report_lines.append(f"    → {finding['recommendation']}")
                    if 'reference' in finding:
                        report_lines.append(f"    Ref: {finding['reference']}")
        
        report_lines.extend([
            "",
            "-" * 40,
            "MONITORING RESULTS",
            "-" * 40
        ])
        
        if 'suspicious_processes' in monitor_results:
            report_lines.append("\nSuspicious Processes:")
            for proc in monitor_results['suspicious_processes']:
                report_lines.append(f"  - PID {proc['pid']}: {proc['name']} ({proc.get('username', 'unknown')})")
        
        if 'open_ports' in monitor_results:
            report_lines.append("\nOpen Ports:")
            for port in monitor_results['open_ports']:
                report_lines.append(f"  - {port.get('type', 'TCP')} {port['port']}: {port.get('status', 'OPEN')}")
        
        if 'suspicious_connections' in monitor_results:
            report_lines.append("\nSuspicious Connections:")
            for conn in monitor_results['suspicious_connections']:
                report_lines.append(f"  - {conn.get('local_address', 'N/A')} → {conn.get('remote_address', 'N/A')}")
        
        report_lines.extend([
            "",
            "=" * 80,
            "END REPORT",
            "=" * 80
        ])
        
        with open(output_file, 'w') as f:
            f.write('\n'.join(report_lines))
        
        return output_file
    
    def _generate_summary(self, scan_results: Dict, monitor_results: Dict) -> Dict:
        severity_counts = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0,
            'INFO': 0
        }
        
        total_issues = 0
        
        for category, findings in scan_results.items():
            if isinstance(findings, list):
                for finding in findings:
                    severity = finding.get('severity', 'INFO')
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                    if severity != 'INFO':
                        total_issues += 1
        
        if monitor_results.get('suspicious_processes'):
            total_issues += len(monitor_results['suspicious_processes'])
            severity_counts['HIGH'] += len(monitor_results['suspicious_processes'])
        
        if monitor_results.get('suspicious_connections'):
            total_issues += len(monitor_results['suspicious_connections'])
            severity_counts['MEDIUM'] += len(monitor_results['suspicious_connections'])
        
        return {
            'total_issues': total_issues,
            'critical_count': severity_counts['CRITICAL'],
            'high_count': severity_counts['HIGH'],
            'medium_count': severity_counts['MEDIUM'],
            'low_count': severity_counts['LOW'],
            'info_count': severity_counts['INFO']
        }
    
    def _generate_html_scan_table(self, scan_results: Dict) -> str:
        if not scan_results:
            return "<p>No issues found.</p>"
        
        table_rows = []
        for category, findings in scan_results.items():
            if isinstance(findings, list):
                for finding in findings:
                    severity = finding.get('severity', 'INFO')
                    severity_class = severity.lower()
                    reference = finding.get('reference', '')
                    if reference:
                        reference = f'<span class="compliance-ref">{reference}</span>'
                    
                    table_rows.append(f"""
                    <tr>
                        <td>{category}</td>
                        <td class="{severity_class}">{severity}</td>
                        <td>{finding.get('finding', 'N/A')}</td>
                        <td>{finding.get('recommendation', 'N/A')}</td>
                        <td>{reference}</td>
                    </tr>
                    """)
        
        if not table_rows:
            return "<p>No issues found.</p>"
        
        return f"""
        <table>
            <thead>
                <tr>
                    <th>Category</th>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Recommendation</th>
                    <th>Reference</th>
                </tr>
            </thead>
            <tbody>
                {''.join(table_rows)}
            </tbody>
        </table>
        """
    
    def _generate_html_monitor_table(self, monitor_results: Dict) -> str:
        if not monitor_results:
            return "<p>No issues detected.</p>"
        
        html_sections = []
        
        if monitor_results.get('suspicious_processes'):
            proc_rows = []
            for proc in monitor_results['suspicious_processes']:
                proc_rows.append(f"""
                <tr>
                    <td>{proc.get('pid', 'N/A')}</td>
                    <td>{proc.get('name', 'N/A')}</td>
                    <td>{proc.get('username', 'N/A')}</td>
                    <td>{str(proc.get('cmdline', 'N/A'))[:100]}</td>
                </tr>
                """)
            
            html_sections.append(f"""
            <h3>Suspicious Processes</h3>
            <table>
                <thead>
                    <tr>
                        <th>PID</th>
                        <th>Process</th>
                        <th>User</th>
                        <th>Command</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(proc_rows)}
                </tbody>
            </table>
            """)
        
        if monitor_results.get('open_ports'):
            port_rows = []
            for port in monitor_results['open_ports']:
                port_rows.append(f"""
                <tr>
                    <td>{port.get('port', 'N/A')}</td>
                    <td>{port.get('type', 'N/A')}</td>
                    <td>{port.get('status', 'N/A')}</td>
                    <td>{port.get('address', 'N/A')}</td>
                    <td>{port.get('process', 'Unknown')}</td>
                </tr>
                """)
            
            html_sections.append(f"""
            <h3>Open Ports</h3>
            <table>
                <thead>
                    <tr>
                        <th>Port</th>
                        <th>Protocol</th>
                        <th>Status</th>
                        <th>Address</th>
                        <th>Process</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(port_rows)}
                </tbody>
            </table>
            """)
        
        if monitor_results.get('suspicious_connections'):
            conn_rows = []
            for conn in monitor_results['suspicious_connections']:
                                conn_rows.append(f"""
                <tr>
                    <td>{conn.get('local_address', 'N/A')}</td>
                    <td>{conn.get('remote_address', 'N/A')}</td>
                    <td>{conn.get('status', 'N/A')}</td>
                    <td>{conn.get('reason', 'N/A')}</td>
                </tr>
                """)
            
            html_sections.append(f"""
            <h3>Suspicious Connections</h3>
            <table>
                <thead>
                    <tr>
                        <th>Local</th>
                        <th>Remote</th>
                        <th>Status</th>
                        <th>Reason</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(conn_rows)}
                </tbody>
            </table>
            """)
        
        if monitor_results.get('system_resources'):
            resources = monitor_results['system_resources']
            html_sections.append(f"""
            <h3>System Resources</h3>
            <table>
                <thead>
                    <tr>
                        <th>Resource</th>
                        <th>Usage</th>
                        <th>Status</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>CPU</td>
                        <td>{resources.get('cpu', {}).get('usage_percent', 0)}%</td>
                        <td>{resources.get('cpu', {}).get('status', 'N/A')}</td>
                        <td>{resources.get('cpu', {}).get('cores', 'N/A')} cores</td>
                    </tr>
                    <tr>
                        <td>Memory</td>
                        <td>{resources.get('memory', {}).get('percent', 0)}%</td>
                        <td>{resources.get('memory', {}).get('status', 'N/A')}</td>
                        <td>{resources.get('memory', {}).get('used', 'N/A')} / {resources.get('memory', {}).get('total', 'N/A')}</td>
                    </tr>
                    <tr>
                        <td>Disk</td>
                        <td>{resources.get('disk', {}).get('percent', 0)}%</td>
                        <td>{resources.get('disk', {}).get('status', 'N/A')}</td>
                        <td>{resources.get('disk', {}).get('used', 'N/A')} / {resources.get('disk', {}).get('total', 'N/A')}</td>
                    </tr>
                </tbody>
            </table>
            """)
        
        return '\n'.join(html_sections)