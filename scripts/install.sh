#!/bin/bash

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}LSAIDS Installation${NC}\n"

check_root() {
    if [[ $EUID -eq 0 ]]; then
        echo -e "${YELLOW}Running as root${NC}"
    else
        echo -e "${YELLOW}Not root. Some features may need sudo${NC}"
    fi
}

check_python() {
    echo -e "${CYAN}Checking Python...${NC}"
    
    if command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
        echo -e "${GREEN}Python $PYTHON_VERSION found${NC}"
        
        if python3 -c 'import sys; exit(0 if sys.version_info >= (3,7) else 1)'; then
            echo -e "${GREEN}Python version OK${NC}"
        else
            echo -e "${RED}Need Python 3.7+${NC}"
            exit 1
        fi
    else
        echo -e "${RED}Python3 not installed${NC}"
        exit 1
    fi
}

install_dependencies() {
    echo -e "${CYAN}Installing dependencies...${NC}"
    
    if command -v apt-get &> /dev/null; then
        sudo apt-get update
        sudo apt-get install -y python3-pip python3-venv git
    elif command -v yum &> /dev/null; then
        sudo yum install -y python3-pip python3-virtualenv git
    elif command -v dnf &> /dev/null; then
        sudo dnf install -y python3-pip python3-virtualenv git
    else
        echo -e "${YELLOW}Cannot detect package manager${NC}"
    fi
    
    echo -e "${GREEN}Dependencies installed${NC}"
}

setup_venv() {
    echo -e "${CYAN}Setting up venv...${NC}"
    
    if [ ! -d "venv" ]; then
        python3 -m venv venv
        echo -e "${GREEN}venv created${NC}"
    else
        echo -e "${YELLOW}venv already exists${NC}"
    fi
    
    source venv/bin/activate
    pip install --upgrade pip -q
}

install_python_packages() {
    echo -e "${CYAN}Installing Python packages...${NC}"
    
    if [ -f "requirements.txt" ]; then
        pip install -r requirements.txt
    else
        pip install psutil colorama tabulate
    fi
    
    echo -e "${GREEN}Packages installed${NC}"
}

create_directories() {
    echo -e "${CYAN}Creating directories...${NC}"
    
    mkdir -p logs reports
    echo -e "${GREEN}Directories created${NC}"
}

main() {
    echo -e "${CYAN}Installing LSAIDS...${NC}\n"
    
    check_root
    check_python
    install_dependencies
    setup_venv
    install_python_packages
    create_directories
    
    echo -e "\n${GREEN}Installation complete!${NC}\n"
    
    echo "Usage:"
    echo "  source venv/bin/activate"
    echo "  python3 src/lsaids.py audit"
    echo "  python3 src/lsaids.py scan"
    echo "  python3 src/lsaids.py monitor"
    echo ""
    echo -e "${YELLOW}Use sudo for full functionality${NC}"
}

main