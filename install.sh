#!/bin/bash
# TSPU-Lab Auto Installer

echo "=========================================="
echo "  TSPU-Lab Auto Installer v1.0"
echo "=========================================="

apt update && apt upgrade -y
apt install -y wireguard iptables python3-pip libnetfilter-queue-dev screen curl wget

pip3 install NetfilterQueue scapy

echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
sysctl -p

# ВНИМАНИЕ: Замените YOUR_USERNAME и REPO_NAME на свои данные после загрузки на GitHub!
BASE_URL="https://raw.githubusercontent.com/faicetest-commits/tspl-lab/main"

wget $BASE_URL/tspu_dpi.py -O /root/tspu_dpi.py
wget $BASE_URL/tspu-toggle.sh -O /root/tspu-toggle.sh

chmod +x /root/tspu_dpi.py /root/tspu-toggle.sh

touch /var/log/tspu_dpi.log
chmod 666 /var/log/tspu_dpi.log

echo "=========================================="
echo "  Установка завершена!"
echo "  Настройте WireGuard и запустите:"
echo "  ./tspu-toggle.sh on"
echo "=========================================="