#!/bin/bash
# TSPU Toggle Script v3.1 - Включение/выключение системы фильтрации

LOGFILE="/var/log/tspu_toggle.log"
DPI_SCRIPT="/root/tspu_dpi.py"

# Правила iptables (ОБЕ в очередь 1!)
TCP_RULE="iptables -I FORWARD -i wg0 -p tcp --dport 443 -j NFQUEUE --queue-num 1"
UDP_RULE="iptables -I FORWARD -i wg0 -p udp --dport 443 -j NFQUEUE --queue-num 1"
TCP_DEL="iptables -D FORWARD -i wg0 -p tcp --dport 443 -j NFQUEUE --queue-num 1"
UDP_DEL="iptables -D FORWARD -i wg0 -p udp --dport 443 -j NFQUEUE --queue-num 1"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a $LOGFILE
}

check_status() {
    if iptables -L FORWARD -n -v 2>/dev/null | grep -q "NFQUEUE.*wg0.*num 1"; then
        return 0
    else
        return 1
    fi
}

start_tspu() {
    log "[*] ВКЛЮЧЕНИЕ ТСПУ (TCP + QUIC)..."
    
    $TCP_DEL 2>/dev/null
    $UDP_DEL 2>/dev/null
    sleep 0.5
    
    $TCP_RULE
    log "[+] TCP rule added (queue 1)"
    
    $UDP_RULE
    log "[+] UDP rule added (queue 1)"
    
    pkill -f "tspu_dpi.py" 2>/dev/null
    sleep 1
    
    nohup python3 $DPI_SCRIPT > /var/log/tspu_dpi.log 2>&1 &
    sleep 2
    
    if pgrep -f "tspu_dpi.py" > /dev/null; then
        log "[+] DPI скрипт запущен (PID: $(pgrep -f tspu_dpi.py))"
        log "[✓] ТСПУ ВКЛЮЧЕН (TCP + QUIC)"
    else
        log "[!] ОШИБКА: скрипт не запустился!"
        $TCP_DEL 2>/dev/null
        $UDP_DEL 2>/dev/null
    fi
}

stop_tspu() {
    log "[*] ВЫКЛЮЧЕНИЕ ТСПУ..."
    
    if pgrep -f "tspu_dpi.py" > /dev/null; then
        pkill -f "tspu_dpi.py"
        sleep 1
        log "[+] DPI скрипт остановлен"
    fi
    
    local tcp_count=$(iptables -L FORWARD -n -v 2>/dev/null | grep -c "tcp.*wg0.*NFQUEUE.*num 1" || echo 0)
    local udp_count=$(iptables -L FORWARD -n -v 2>/dev/null | grep -c "udp.*wg0.*NFQUEUE.*num 1" || echo 0)
    
    while [ $tcp_count -gt 0 ]; do
        $TCP_DEL 2>/dev/null
        tcp_count=$((tcp_count - 1))
    done
    log "[+] TCP rules removed"
    
    while [ $udp_count -gt 0 ]; do
        $UDP_DEL 2>/dev/null
        udp_count=$((udp_count - 1))
    done
    log "[+] UDP rules removed"
    
    sleep 1
    if iptables -L FORWARD -n -v 2>/dev/null | grep -q "NFQUEUE.*wg0"; then
        iptables -F FORWARD 2>/dev/null
        log "[+] Все правила FORWARD очищены"
    fi
    
    log "[✓] ТСПУ ВЫКЛЮЧЕН"
}

show_status() {
    echo "========================================"
    echo "       СТАТУС ТСПУ"
    echo "========================================"
    
    if check_status; then
        echo "Статус: 🟢 ВКЛЮЧЕН"
        local tcp_rules=$(iptables -L FORWARD -n -v 2>/dev/null | grep -c "tcp.*wg0.*NFQUEUE.*num 1" || echo 0)
        local udp_rules=$(iptables -L FORWARD -n -v 2>/dev/null | grep -c "udp.*wg0.*NFQUEUE.*num 1" || echo 0)
        echo "iptables правила: TCP=$tcp_rules, UDP=$udp_rules (queue 1)"
        
        if pgrep -f "tspu_dpi.py" > /dev/null; then
            echo "DPI скрипт: работает (PID: $(pgrep -f tspu_dpi.py))"
        else
            echo "DPI скрипт: 🟡 не работает (ошибка)"
        fi
    else
        echo "Статус: 🔴 ВЫКЛЮЧЕН"
        echo "iptables правила: отсутствуют"
        echo "DPI скрипт: не запущен"
    fi
    
    echo ""
    echo "Последние 5 строк лога DPI:"
    tail -5 /var/log/tspu_dpi.log 2>/dev/null || echo "(лог пуст)"
    echo "========================================"
}

case "$1" in
    on|start|вкл) start_tspu ;;
    off|stop|выкл) stop_tspu ;;
    status|статус) show_status ;;
    restart|перезапуск) stop_tspu; sleep 2; start_tspu ;;
    *)
        echo "Использование: $0 {on|off|status|restart}"
        exit 1
        ;;
esac