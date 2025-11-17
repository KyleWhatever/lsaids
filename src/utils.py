#!/usr/bin/env python3

import os
import sys
import hashlib
import platform
import logging
import subprocess
from datetime import datetime
from colorama import Fore, Style, init

init(autoreset=True)

def print_banner():
    banner = f"""{Fore.CYAN}
╔═══════════════════════════════════════════════════════╗
║                    LSAIDS v1.0.0                      ║
║     Linux Security Audit & Intrusion Detection        ║
╚═══════════════════════════════════════════════════════╝
{Style.RESET_ALL}"""
    print(banner)

def check_privileges():
    return os.geteuid() == 0

def setup_logging(log_file=None):
    if log_file is None:
        log_dir = "logs"
        os.makedirs(log_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = os.path.join(log_dir, f"lsaids_{timestamp}.log")
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler()
        ]
    )
    
    logger = logging.getLogger('LSAIDS')
    logger.info(f"Logging initialized - Log file: {log_file}")
    return logger

def log_action(message, level="INFO"):
    logger = logging.getLogger('LSAIDS')
    
    if level == "ERROR":
        logger.error(message)
    elif level == "WARNING":
        logger.warning(message)
    elif level == "DEBUG":
        logger.debug(message)
    else:
        logger.info(message)
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if level == "ERROR":
        print(f"{Fore.RED}[{timestamp}] ERROR: {message}{Style.RESET_ALL}")
    elif level == "WARNING":
        print(f"{Fore.YELLOW}[{timestamp}] WARNING: {message}{Style.RESET_ALL}")
    elif level == "DEBUG":
        print(f"{Fore.CYAN}[{timestamp}] DEBUG: {message}{Style.RESET_ALL}")

def calculate_file_hash(filepath, algorithm='sha256'):
    if not os.path.exists(filepath):
        return None
    
    hash_algo = hashlib.new(algorithm)
    
    try:
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_algo.update(chunk)
        return hash_algo.hexdigest()
    except (IOError, OSError) as e:
        logging.error(f"Error hashing file {filepath}: {e}")
        return None

def get_system_info():
    info = {
        'hostname': platform.node(),
        'platform': platform.platform(),
        'architecture': platform.machine(),
        'processor': platform.processor(),
        'python_version': platform.python_version(),
        'kernel': platform.release(),
        'distribution': get_linux_distribution()
    }
    return info

def get_linux_distribution():
    try:
        if os.path.exists('/etc/os-release'):
            dist_info = {}
            with open('/etc/os-release', 'r') as f:
                for line in f:
                    if '=' in line:
                        key, value = line.strip().split('=', 1)
                        dist_info[key] = value.strip('"')
            
            return {
                'name': dist_info.get('NAME', 'Unknown'),
                'version': dist_info.get('VERSION', 'Unknown'),
                'id': dist_info.get('ID', 'Unknown')
            }
        else:
            return {
                'name': 'Unknown Linux',
                'version': 'Unknown',
                'id': 'linux'
            }
    except Exception as e:
        logging.error(f"Error getting distribution info: {e}")
        return {
            'name': 'Unknown',
            'version': 'Unknown',
            'id': 'unknown'
        }

def format_bytes(bytes_value):
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_value < 1024.0:
            return f"{bytes_value:.2f} {unit}"
        bytes_value /= 1024.0
    return f"{bytes_value:.2f} PB"

def run_command(command):
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30
        )
        return {
            'success': result.returncode == 0,
            'stdout': result.stdout,
            'stderr': result.stderr,
            'returncode': result.returncode
        }
    except subprocess.TimeoutExpired:
        return {
            'success': False,
            'stdout': '',
            'stderr': 'Command timed out',
            'returncode': -1
        }
    except Exception as e:
        return {
            'success': False,
            'stdout': '',
            'stderr': str(e),
            'returncode': -1
        }

def check_file_permissions(filepath):
    try:
        stat_info = os.stat(filepath)
        permissions = oct(stat_info.st_mode)[-3:]
        return permissions
    except OSError as e:
        logging.error(f"Error checking permissions for {filepath}: {e}")
        return None

def is_service_running(service_name):
    result = run_command(f"systemctl is-active {service_name}")
    return result['stdout'].strip() == 'active'

def get_open_ports():
    result = run_command("ss -tuln")
    if not result['success']:
        result = run_command("netstat -tuln")
    
    if result['success']:
        return parse_port_output(result['stdout'])
    else:
        return []

def parse_port_output(output):
    ports = []
    lines = output.strip().split('\n')[1:]
    
    for line in lines:
        parts = line.split()
        if len(parts) >= 5:
            addr = parts[4] if 'ss' in line else parts[3]
            if ':' in addr:
                port = addr.split(':')[-1]
                protocol = parts[0].upper()
                ports.append({
                    'port': port,
                    'protocol': protocol,
                    'address': addr
                })
    
    return ports

def create_backup(filepath):
    if not os.path.exists(filepath):
        return None
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = f"{filepath}.backup_{timestamp}"
    
    try:
        import shutil
        shutil.copy2(filepath, backup_path)
        logging.info(f"Created backup: {backup_path}")
        return backup_path
    except Exception as e:
        logging.error(f"Error creating backup for {filepath}: {e}")
        return None

def safe_read_file(filepath, default=""):
    try:
        with open(filepath, 'r') as f:
            return f.read()
    except Exception as e:
        logging.error(f"Error reading file {filepath}: {e}")
        return default

def ensure_directory(directory):
    try:
        os.makedirs(directory, exist_ok=True)
        return True
    except Exception as e:
        logging.error(f"Error creating directory {directory}: {e}")
        return False

def get_user_list():
    users = []
    try:
        with open('/etc/passwd', 'r') as f:
            for line in f:
                parts = line.strip().split(':')
                if len(parts) >= 7:
                    users.append({
                        'username': parts[0],
                        'uid': parts[2],
                        'gid': parts[3],
                        'home': parts[5],
                        'shell': parts[6]
                    })
    except Exception as e:
        logging.error(f"Error reading user list: {e}")
    
    return users

def is_valid_ip(ip_address):
    import re
    pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    if pattern.match(ip_address):
        parts = ip_address.split('.')
        return all(0 <= int(part) <= 255 for part in parts)
    return False

def color_severity(severity):
    colors = {
        'CRITICAL': Fore.RED,
        'HIGH': Fore.MAGENTA,
        'MEDIUM': Fore.YELLOW,
        'LOW': Fore.CYAN,
        'INFO': Fore.GREEN
    }
    color = colors.get(severity, Fore.WHITE)
    return f"{color}{severity}{Style.RESET_ALL}"

def print_success(message):
    print(f"{Fore.GREEN}[✓] {message}{Style.RESET_ALL}")

def print_error(message):
    print(f"{Fore.RED}[✗] {message}{Style.RESET_ALL}")

def print_warning(message):
    print(f"{Fore.YELLOW}[!] {message}{Style.RESET_ALL}")

def print_info(message):
    print(f"{Fore.CYAN}[*] {message}{Style.RESET_ALL}")