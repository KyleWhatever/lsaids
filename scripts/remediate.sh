#!/bin/bash

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Logging
LOG_FILE="/var/log/lsaids/remediation.log"
mkdir -p $(dirname $LOG_FILE)

log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1" >> $LOG_FILE
}

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}Must run as root${NC}"
    exit 1
fi

echo -e "${CYAN}LSAIDS Remediation Script${NC}\n"

harden_ssh() {
    echo -e "${CYAN}Hardening SSH...${NC}"
    log "Starting SSH hardening"
    
    SSHD_CONFIG="/etc/ssh/sshd_config"
    
    cp $SSHD_CONFIG ${SSHD_CONFIG}.bak.$(date +%Y%m%d)
    
    sed -i 's/#PermitRootLogin.*/PermitRootLogin no/' $SSHD_CONFIG
    sed -i 's/#PasswordAuthentication.*/PasswordAuthentication no/' $SSHD_CONFIG
    sed -i 's/#PermitEmptyPasswords.*/PermitEmptyPasswords no/' $SSHD_CONFIG
    sed -i 's/#MaxAuthTries.*/MaxAuthTries 3/' $SSHD_CONFIG
    sed -i 's/#ClientAliveInterval.*/ClientAliveInterval 300/' $SSHD_CONFIG
    sed -i 's/#ClientAliveCountMax.*/ClientAliveCountMax 2/' $SSHD_CONFIG
    
    systemctl restart sshd
    
    echo -e "${GREEN}SSH hardened${NC}"
    log "SSH hardening complete"
}

setup_firewall() {
    echo -e "${CYAN}Setting up firewall...${NC}"
    log "Starting firewall setup"
    
    if command -v ufw &> /dev/null; then
        ufw --force enable
        ufw default deny incoming
        ufw default allow outgoing
        ufw limit 22/tcp
        ufw allow 80/tcp
        ufw allow 443/tcp
        
        echo -e "${GREEN}UFW configured${NC}"
        log "UFW configured"
        
    elif command -v iptables &> /dev/null; then
        iptables -P INPUT DROP
        iptables -P FORWARD DROP
        iptables -P OUTPUT ACCEPT
        iptables -A INPUT -i lo -j ACCEPT
        iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
        iptables -A INPUT -p tcp --dport 22 -m state --state NEW -j ACCEPT
        
        if [ -d /etc/iptables ]; then
            iptables-save > /etc/iptables/rules.v4
        fi
        
        echo -e "${GREEN}iptables configured${NC}"
        log "iptables configured"
    else
        echo -e "${YELLOW}No firewall found${NC}"
        log "No firewall found"
    fi
}

fix_permissions() {
    echo -e "${CYAN}Fixing file permissions...${NC}"
    log "Starting permission fixes"
    
    declare -A permissions=(
        ["/etc/passwd"]="644"
        ["/etc/shadow"]="640"
        ["/etc/group"]="644"
        ["/etc/gshadow"]="640"
        ["/etc/sudoers"]="440"
        ["/etc/ssh/sshd_config"]="600"
        ["/etc/crontab"]="644"
    )
    
    for file in "${!permissions[@]}"; do
        if [ -e "$file" ]; then
            chmod ${permissions[$file]} $file
            echo "Fixed: $file"
            log "Fixed permissions for $file to ${permissions[$file]}"
        fi
    done
    
    echo -e "${GREEN}Permissions fixed${NC}"
}

harden_kernel() {
    echo -e "${CYAN}Applying kernel settings...${NC}"
    log "Starting kernel hardening"
    
    cat > /etc/sysctl.d/99-hardening.conf << EOF
# Network
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.tcp_syncookies = 1

# Security
kernel.randomize_va_space = 2
fs.suid_dumpable = 0
kernel.dmesg_restrict = 1
EOF
    
    sysctl -p /etc/sysctl.d/99-hardening.conf > /dev/null 2>&1
    
    echo -e "${GREEN}Kernel settings applied${NC}"
    log "Kernel hardening applied"
}

disable_services() {
    echo -e "${CYAN}Disabling unnecessary services...${NC}"
    log "Disabling services"
    
    services=("bluetooth" "cups" "avahi-daemon")
    
    for service in "${services[@]}"; do
        if systemctl list-unit-files | grep -q "^$service"; then
            systemctl stop $service 2>/dev/null || true
            systemctl disable $service 2>/dev/null || true
            echo "Disabled: $service"
            log "Disabled service: $service"
        fi
    done
    
    echo -e "${GREEN}Services disabled${NC}"
}

main_menu() {
    echo -e "\n${CYAN}Options:${NC}"
    echo "1. Apply all fixes"
    echo "2. SSH hardening"
    echo "3. Firewall setup"
    echo "4. Fix permissions"
    echo "5. Kernel hardening"
    echo "6. Disable services"
    echo "0. Exit"
    
    read -p "Choice: " choice
    
    case $choice in
        1)
            harden_ssh
            setup_firewall
            fix_permissions
            harden_kernel
            disable_services
            ;;
        2) harden_ssh ;;
        3) setup_firewall ;;
        4) fix_permissions ;;
        5) harden_kernel ;;
        6) disable_services ;;
        0) exit 0 ;;
        *)
            echo -e "${RED}Invalid option${NC}"
            main_menu
            ;;
    esac
    
    echo -e "\n${GREEN}Complete!${NC}"
    echo "Check log: $LOG_FILE"
}

main_menu