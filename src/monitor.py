#!/usr/bin/env python3

import os
import subprocess
import json
import time
from datetime import datetime, timedelta
from colorama import Fore, Style

try:
    import psutil
except ImportError:
    print(f"{Fore.RED}[!] psutil not installed. Run: pip3 install psutil{Style.RESET_ALL}")
    psutil = None

try:
    from .utils import log_action, format_bytes
except ImportError:
    from utils import log_action, format_bytes

class SystemMonitor:
    
    def __init__(self):
        self.suspicious_processes = [
            'nc', 'netcat', 'nmap', 'tcpdump', 'wireshark',
            'hydra', 'john', 'aircrack-ng', 'sqlmap', 'metasploit',
            'msfconsole', 'nikto', 'burpsuite', 'masscan'
        ]
        
        self.suspicious_ports = [
            23,    # Telnet
            135,   # Windows RPC
            139,   # NetBIOS
            445,   # SMB
            3389,  # RDP
            4444,  # Metasploit
            5900,  # VNC
            6666,  # Common backdoor
            31337  # Classic backdoor
        ]
    
    def check_all(self):
        results = {}
        
        proc_check = self.check_suspicious_processes()
        results['suspicious_processes'] = proc_check.get('details', [])
        results['processes_scanned'] = proc_check.get('processes_scanned', 0)
        results['suspicious_process_count'] = proc_check.get('suspicious_found', 0)
        
        conn_check = self.check_network_connections()
        results['suspicious_connections'] = conn_check.get('details', [])
        results['connections_checked'] = conn_check.get('connections_checked', 0)
        results['suspicious_connection_count'] = conn_check.get('suspicious_found', 0)
        
        results['open_ports'] = self.check_open_ports()
        
        failed_logins = self.check_failed_logins()
        results['failed_logins'] = failed_logins
        if failed_logins > 0:
            results['failed_login_details'] = {
                'count': failed_logins,
                'severity': 'HIGH' if failed_logins > 10 else 'MEDIUM',
                'recommendation': 'Check auth logs for brute force attempts'
            }
        
        results['system_resources'] = self.check_system_resources()
        
        return results
    
    def check_suspicious_connections(self):
        result = self.check_network_connections()
        if isinstance(result, dict):
            return result.get('details', [])
        return []
    
    def get_system_stats(self):
        if not psutil:
            return {
                'cpu_percent': 0,
                'memory_percent': 0,
                'disk_percent': 0,
                'connection_count': 0,
                'process_count': 0,
                'boot_time': datetime.now()
            }
            
        try:
            stats = {
                'cpu_percent': psutil.cpu_percent(interval=1),
                'memory_percent': psutil.virtual_memory().percent,
                'disk_percent': psutil.disk_usage('/').percent,
                'connection_count': len(psutil.net_connections()),
                'process_count': len(psutil.pids()),
                'boot_time': datetime.fromtimestamp(psutil.boot_time())
            }
            return stats
        except Exception as e:
            log_action(f"Error getting system stats: {e}", "ERROR")
            return {
                'cpu_percent': 0,
                'memory_percent': 0,
                'disk_percent': 0,
                'connection_count': 0,
                'process_count': 0,
                'boot_time': datetime.now()
            }
    
    def check_suspicious_processes(self):
        log_action("Checking for suspicious processes")
        found_suspicious = []
        
        if not psutil:
            return {
                'processes_scanned': 0,
                'suspicious_found': 0,
                'details': []
            }
        
        try:
            process_count = 0
            for proc in psutil.process_iter():
                try:
                    process_count += 1
                    try:
                        pinfo = proc.as_dict(attrs=['pid', 'name', 'username', 'cmdline'])
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                    
                    process_name = str(pinfo.get('name', '')).lower()
                    pid = pinfo.get('pid', 0)
                    username = pinfo.get('username', 'unknown')
                    cmdline = pinfo.get('cmdline', [])
                    
                    for suspicious in self.suspicious_processes:
                        if suspicious in process_name:
                            found_suspicious.append({
                                'severity': 'HIGH',
                                'pid': pid,
                                'name': pinfo.get('name', 'unknown'),
                                'username': username,
                                'suspicious_match': suspicious,
                                'cmdline': ' '.join(cmdline) if isinstance(cmdline, list) else str(cmdline)
                            })
                    
                    if process_name.startswith('.'):
                        found_suspicious.append({
                            'severity': 'MEDIUM',
                            'pid': pid,
                            'name': pinfo.get('name', 'unknown'),
                            'username': username,
                            'reason': 'Hidden process name'
                        })
                        
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                except Exception:
                    continue
                    
        except Exception as e:
            log_action(f"Error checking processes: {e}", "ERROR")
            process_count = 0
        
        return {
            'processes_scanned': process_count,
            'suspicious_found': len(found_suspicious),
            'details': found_suspicious
        }
    
    def check_network_connections(self):
        log_action("Checking network connections")
        suspicious_connections = []
        
        if not psutil:
            return {
                'connections_checked': 0,
                'suspicious_found': 0,
                'details': []
            }
        
        try:
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if hasattr(conn.laddr, 'port') and conn.laddr.port in self.suspicious_ports:
                    suspicious_connections.append({
                        'severity': 'HIGH',
                        'type': 'LISTENING',
                        'local_address': f"{conn.laddr.ip}:{conn.laddr.port}",
                        'remote_address': '',
                        'status': conn.status,
                        'reason': f'Port {conn.laddr.port}'
                    })
                
                if conn.raddr and hasattr(conn.raddr, 'port') and conn.raddr.port in self.suspicious_ports:
                    suspicious_connections.append({
                        'severity': 'HIGH',
                        'type': 'OUTBOUND',
                        'local_address': f"{conn.laddr.ip}:{conn.laddr.port}",
                        'remote_address': f"{conn.raddr.ip}:{conn.raddr.port}",
                        'status': conn.status,
                        'reason': f'Connected to port {conn.raddr.port}'
                    })
                
                if hasattr(conn.laddr, 'ip') and conn.laddr.ip == '0.0.0.0' and conn.status == 'LISTEN':
                    suspicious_connections.append({
                        'severity': 'MEDIUM',
                        'type': 'LISTENING',
                        'local_address': f"{conn.laddr.ip}:{conn.laddr.port}",
                        'remote_address': '',
                        'status': conn.status,
                        'reason': 'Listening on all interfaces'
                    })
                    
        except Exception as e:
            log_action(f"Error checking connections: {e}", "ERROR")
        
        return {
            'connections_checked': len(connections) if 'connections' in locals() else 0,
            'suspicious_found': len(suspicious_connections),
            'details': suspicious_connections
        }
    
    def check_open_ports(self):
        open_ports = []
        
        if not psutil:
            return open_ports
        
        try:
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if conn.status == 'LISTEN':
                    port_info = {
                        'port': conn.laddr.port if hasattr(conn.laddr, 'port') else 'N/A',
                        'type': 'TCP',
                        'address': conn.laddr.ip if hasattr(conn.laddr, 'ip') else 'N/A',
                        'status': 'LISTEN',
                        'pid': conn.pid if conn.pid else 'N/A'
                    }
                    
                    if conn.pid:
                        try:
                            proc = psutil.Process(conn.pid)
                            port_info['process'] = proc.name()
                        except:
                            port_info['process'] = 'Unknown'
                    else:
                        port_info['process'] = 'Unknown'
                    
                    open_ports.append(port_info)
                    
        except Exception as e:
            log_action(f"Error checking ports: {e}", "ERROR")
        
        return open_ports
    
    def check_failed_logins(self):
        failed_attempts = 0
        
        try:
            auth_logs = ['/var/log/auth.log', '/var/log/secure']
            
            for auth_log in auth_logs:
                if os.path.exists(auth_log):
                    result = subprocess.run(
                        ['tail', '-n', '1000', auth_log],
                        capture_output=True,
                        text=True
                    )
                    
                    if result.returncode == 0:
                        for line in result.stdout.split('\n'):
                            if 'authentication failure' in line.lower() or 'failed password' in line.lower():
                                failed_attempts += 1
                    break
                        
        except Exception as e:
            log_action(f"Error checking logins: {e}", "ERROR")
        
        return failed_attempts
    
    def check_system_resources(self):
        if not psutil:
            return {}
            
        try:
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            
            resources = {
                'cpu': {
                    'usage_percent': cpu_percent,
                    'cores': psutil.cpu_count(),
                    'status': 'HIGH' if cpu_percent > 80 else 'NORMAL'
                },
                'memory': {
                    'total': format_bytes(memory.total),
                    'used': format_bytes(memory.used),
                    'available': format_bytes(memory.available),
                    'percent': memory.percent,
                    'status': 'HIGH' if memory.percent > 80 else 'NORMAL'
                },
                'disk': {
                    'total': format_bytes(disk.total),
                    'used': format_bytes(disk.used),
                    'free': format_bytes(disk.free),
                    'percent': disk.percent,
                    'status': 'HIGH' if disk.percent > 80 else 'NORMAL'
                }
            }
            
            return resources
            
        except Exception as e:
            log_action(f"Error checking resources: {e}", "ERROR")
            return {}