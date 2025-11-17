#!/usr/bin/env python3

import os
import pwd
import stat
import subprocess
from datetime import datetime
from colorama import Fore, Style

try:
    from .utils import log_action, calculate_file_hash
except ImportError:
    from utils import log_action, calculate_file_hash

class SecurityScanner:
    
    def __init__(self):
        self.critical_files = [
            '/etc/passwd',
            '/etc/shadow',
            '/etc/sudoers',
            '/etc/ssh/sshd_config',
            '/etc/crontab',
            '/etc/hosts',
            '/etc/fstab'
        ]
    
    def run_full_scan(self):
        results = {}
        
        ssh_results = self.check_ssh_config()
        if ssh_results:
            results['ssh'] = ssh_results
        else:
            results['ssh'] = [{'severity': 'INFO', 'finding': 'SSH config OK', 'recommendation': 'No action needed'}]
        
        sudo_results = self.check_sudo_config()
        if sudo_results:
            results['sudo'] = sudo_results
        else:
            results['sudo'] = [{'severity': 'INFO', 'finding': 'Sudo config OK', 'recommendation': 'No action needed'}]
        
        firewall_results = self.check_firewall()
        if firewall_results:
            results['firewall'] = firewall_results
        else:
            results['firewall'] = [{'severity': 'INFO', 'finding': 'Firewall active', 'recommendation': 'No action needed'}]
        
        user_results = self.check_user_accounts()
        if user_results:
            results['users'] = user_results
        else:
            results['users'] = [{'severity': 'INFO', 'finding': 'User accounts OK', 'recommendation': 'No action needed'}]
        
        perm_results = self.check_critical_permissions()
        if perm_results and perm_results.get('details'):
            results['permissions'] = perm_results['details']
        else:
            results['permissions'] = [{'severity': 'INFO', 'finding': f"Checked {len(self.critical_files)} files - permissions OK", 'recommendation': 'No action needed'}]
        
        kernel_results = self.check_kernel_params()
        if kernel_results:
            results['kernel'] = kernel_results
        else:
            results['kernel'] = [{'severity': 'INFO', 'finding': 'Kernel parameters OK', 'recommendation': 'No action needed'}]
        
        return results
    
    def check_ssh_config(self):
        findings = []
        config_file = '/etc/ssh/sshd_config'
        
        if not os.path.exists(config_file):
            findings.append({
                'severity': 'CRITICAL',
                'finding': 'SSH config file not found',
                'recommendation': 'Check SSH installation',
                'reference': 'STIG V-204592'
            })
            return findings
        
        try:
            with open(config_file, 'r') as f:
                content = f.read()
                lines = content.split('\n')
                
                config = {}
                for line in lines:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        parts = line.split(None, 1)
                        if len(parts) == 2:
                            config[parts[0].lower()] = parts[1]
                
                permit_root = config.get('permitrootlogin', 'prohibit-password').lower()
                if permit_root in ['yes', 'without-password']:
                    findings.append({
                        'severity': 'CRITICAL',
                        'finding': f'Root SSH login enabled ({permit_root})',
                        'recommendation': 'Set PermitRootLogin to no',
                        'reference': 'STIG V-204592'
                    })
                
                password_auth = config.get('passwordauthentication', 'yes').lower()
                if password_auth == 'yes':
                    findings.append({
                        'severity': 'MEDIUM',
                        'finding': 'Password authentication enabled',
                        'recommendation': 'Use SSH keys instead',
                        'reference': 'NIST 800-53 IA-2'
                    })
                    
        except PermissionError:
            findings.append({
                'severity': 'INFO',
                'finding': 'Need root to read SSH config',
                'recommendation': 'Run with sudo'
            })
        except Exception as e:
            log_action(f"Error checking SSH: {e}", "ERROR")
        
        return findings
    
    def check_sudo_config(self):
        findings = []
        sudoers_file = '/etc/sudoers'
        
        if os.path.exists(sudoers_file):
            try:
                stat_info = os.stat(sudoers_file)
                mode = oct(stat_info.st_mode)[-3:]
                if mode != '440':
                    findings.append({
                        'severity': 'HIGH',
                        'finding': f'Wrong sudoers permissions: {mode}',
                        'recommendation': 'chmod 440 /etc/sudoers',
                        'reference': 'CIS 5.6'
                    })
            except Exception as e:
                log_action(f"Error checking sudo: {e}", "ERROR")
        
        return findings
    
    def check_firewall(self):
        findings = []
        
        try:
            result = subprocess.run(['ufw', 'status'], capture_output=True, text=True, timeout=5)
            if 'inactive' in result.stdout.lower():
                findings.append({
                    'severity': 'HIGH',
                    'finding': 'UFW firewall is off',
                    'recommendation': 'sudo ufw enable',
                    'reference': 'STIG V-204628'
                })
            elif 'active' in result.stdout.lower():
                findings.append({
                    'severity': 'INFO',
                    'finding': 'UFW is active',
                    'recommendation': 'Review rules regularly'
                })
        except FileNotFoundError:
            try:
                result = subprocess.run(['sudo', 'iptables', '-L', '-n'], capture_output=True, text=True, timeout=5)
                if 'ACCEPT     all' in result.stdout and result.stdout.count('\n') < 10:
                    findings.append({
                        'severity': 'HIGH',
                        'finding': 'No iptables rules configured',
                        'recommendation': 'Add firewall rules',
                        'reference': 'NIST 800-53 SC-7'
                    })
                else:
                    findings.append({
                        'severity': 'INFO',
                        'finding': 'iptables has rules',
                        'recommendation': 'Review rules regularly'
                    })
            except:
                findings.append({
                    'severity': 'MEDIUM',
                    'finding': 'Cannot check firewall status',
                    'recommendation': 'Check firewall manually'
                })
        except Exception as e:
            log_action(f"Error checking firewall: {e}", "ERROR")
        
        return findings
    
    def check_user_accounts(self):
        findings = []
        
        try:
            with open('/etc/passwd', 'r') as f:
                for line in f:
                    fields = line.strip().split(':')
                    if len(fields) >= 3:
                        username, uid = fields[0], fields[2]
                        if uid == '0' and username != 'root':
                            findings.append({
                                'severity': 'CRITICAL',
                                'finding': f'User {username} has UID 0',
                                'recommendation': 'Change UID or remove user',
                                'reference': 'STIG V-204422'
                            })
                        
                        if len(fields) >= 2 and fields[1] == '':
                            findings.append({
                                'severity': 'CRITICAL',
                                'finding': f'User {username} has no password',
                                'recommendation': 'Set password or lock account',
                                'reference': 'CIS 6.2.1'
                            })
        except Exception as e:
            log_action(f"Error checking users: {e}", "ERROR")
        
        return findings
    
    def check_kernel_params(self):
        findings = []
        
        try:
            with open('/proc/sys/kernel/randomize_va_space', 'r') as f:
                if f.read().strip() != '2':
                    findings.append({
                        'severity': 'MEDIUM',
                        'finding': 'ASLR not fully enabled',
                        'recommendation': 'sysctl -w kernel.randomize_va_space=2',
                        'reference': 'NIST 800-53 SI-16'
                    })
        except:
            pass
        
        try:
            with open('/proc/sys/net/ipv4/tcp_syncookies', 'r') as f:
                if f.read().strip() != '1':
                    findings.append({
                        'severity': 'MEDIUM',
                        'finding': 'SYN cookies disabled',
                        'recommendation': 'sysctl -w net.ipv4.tcp_syncookies=1',
                        'reference': 'CIS 3.2.8'
                    })
        except:
            pass
        
        return findings
    
    def check_critical_permissions(self):
        issues = []
        
        for filepath in self.critical_files:
            if os.path.exists(filepath):
                try:
                    stat_info = os.stat(filepath)
                    mode = oct(stat_info.st_mode)[-3:]
                    
                    if stat_info.st_mode & stat.S_IWOTH:
                        issues.append({
                            'severity': 'CRITICAL',
                            'finding': f'{filepath} is world-writable',
                            'recommendation': f'chmod o-w {filepath}',
                            'reference': 'CIS 6.1.2'
                        })
                    
                    if filepath in ['/etc/shadow', '/etc/sudoers']:
                        if stat_info.st_mode & stat.S_IROTH:
                            issues.append({
                                'severity': 'CRITICAL',
                                'finding': f'{filepath} is world-readable',
                                'recommendation': f'chmod o-r {filepath}',
                                'reference': 'STIG V-204474'
                            })
                except Exception as e:
                    log_action(f"Error checking {filepath}: {e}", "ERROR")
        
        return {
            'files_checked': len(self.critical_files),
            'issues_found': len(issues),
            'details': issues
        }