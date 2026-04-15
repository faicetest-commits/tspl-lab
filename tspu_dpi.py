#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TSPU-DPI v3.1: Лабораторная система фильтрации трафика по SNI
Поддержка TCP (TLS) и UDP (QUIC/HTTP3) - ОДНА ОЧЕРЕДЬ
"""

from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, UDP, Raw, send
from datetime import datetime
import fnmatch
import sys

# ============================================================================
# НАСТРОЙКИ "УМНОГО" DPI
# ============================================================================

BLOCKED_DOMAINS_RAW = ['vk.com']
BLOCKED_PATTERNS = []

def expand_smart_rules(domain):
    """Генерирует расширенные правила для домена"""
    rules = set()
    domain_lower = domain.lower().strip()
    rules.add(domain_lower)
    
    if '.' in domain_lower:
        parts = domain_lower.split('.')
        if len(parts) >= 2:
            base = '.'.join(parts[-2:])
            rules.add(f'*.{base}')
    
    if '.' in domain_lower:
        name = domain_lower.split('.')[0]
        for tld in ['ru', 'net', 'org', 'io']:
            rules.add(f'{name}.{tld}')
            rules.add(f'*.{name}.{tld}')
    
    keyword = domain_lower.split('.')[0]
    if len(keyword) >= 3:
        rules.add(f'*{keyword}*')
    
    safe_rules = {r for r in rules if len(r) >= 4 and r.count('*') <= 2}
    return list(safe_rules)

for domain in BLOCKED_DOMAINS_RAW:
    BLOCKED_PATTERNS.extend(expand_smart_rules(domain))

# ============================================================================
# ЛОГИРОВАНИЕ
# ============================================================================

LOG_FILE = '/var/log/tspu_dpi.log'

def log(message):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    line = f"[{timestamp}] {message}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, 'a') as f:
            f.write(line + '\n')
    except:
        pass

# ============================================================================
# ПРОВЕРКА БЛОКИРОВКИ
# ============================================================================

def is_blocked(sni):
    sni_lower = sni.lower().strip()
    for pattern in BLOCKED_PATTERNS:
        if fnmatch.fnmatch(sni_lower, pattern):
            return True, pattern
    return False, None

# ============================================================================
# ПАРСИНГ SNI ИЗ TLS (TCP)
# ============================================================================

def extract_sni_tls(payload):
    try:
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        
        offset = 5
        if len(payload) < offset + 1 or payload[offset] != 0x01:
            return None
        offset += 4
        
        if len(payload) < offset + 2 + 32 + 1:
            return None
        offset += 2 + 32
        session_id_len = payload[offset]
        offset += 1 + session_id_len
        
        if len(payload) < offset + 2:
            return None
        cipher_len = int.from_bytes(payload[offset:offset+2], 'big')
        offset += 2 + cipher_len
        
        if len(payload) < offset + 1:
            return None
        comp_len = payload[offset]
        offset += 1 + comp_len
        
        if len(payload) < offset + 2:
            return None
        ext_total_len = int.from_bytes(payload[offset:offset+2], 'big')
        offset += 2
        ext_end = offset + ext_total_len
        
        while offset < ext_end - 4:
            ext_type = int.from_bytes(payload[offset:offset+2], 'big')
            ext_len = int.from_bytes(payload[offset+2:offset+4], 'big')
            
            if ext_type == 0x0000 and ext_len >= 5:
                name_offset = offset + 4 + 2 + 1
                if name_offset + 2 > len(payload):
                    return None
                name_len = int.from_bytes(payload[name_offset:name_offset+2], 'big')
                sni_start = name_offset + 2
                if sni_start + name_len > len(payload):
                    return None
                sni = payload[sni_start:sni_start+name_len].decode('ascii', errors='ignore')
                return sni.lower()
            
            offset += 4 + ext_len
        return None
    except Exception as e:
        log(f"[ERROR] TLS SNI parse: {e}")
        return None

# ============================================================================
# ПАРСИНГ SNI ИЗ QUIC (UDP)
# ============================================================================

def extract_sni_quic(payload):
    try:
        if len(payload) < 20:
            return None
        
        tls_start = payload.find(b'\x16\x03\x01')
        if tls_start == -1:
            tls_start = payload.find(b'\x16\x03\x03')
        if tls_start == -1:
            return None
        
        tls_payload = payload[tls_start:]
        return extract_sni_tls(tls_payload)
        
    except Exception as e:
        log(f"[ERROR] QUIC SNI parse: {e}")
        return None

# ============================================================================
# ОТПРАВКА БЛОКИРУЮЩИХ ПАКЕТОВ
# ============================================================================

def send_tcp_rst(packet):
    ip = packet[IP]
    tcp = packet[TCP]
    
    for seq_offset in [0, 1, 2]:
        rst = IP(src=ip.dst, dst=ip.src) / TCP(
            sport=tcp.dport,
            dport=tcp.sport,
            flags='R',
            seq=tcp.ack + seq_offset
        )
        send(rst, verbose=False, iface="wg0")
    
    log(f"[RST-SENT] TCP x3 to {ip.src}:{tcp.sport}")

def send_quic_close(packet):
    ip = packet[IP]
    udp = packet[UDP]
    
    close_frame = bytes([0x1c, 0x00, 0x00, 0x00])
    quic_payload = bytes([0x40]) + close_frame
    
    response = IP(src=ip.dst, dst=ip.src) / UDP(
        sport=udp.dport,
        dport=udp.sport
    ) / Raw(load=quic_payload)
    
    send(response, verbose=False, iface="wg0")
    log(f"[CLOSE-SENT] QUIC to {ip.src}:{udp.sport}")

# ============================================================================
# ОБРАБОТКА ПАКЕТОВ (ОБЪЕДИНЁННАЯ)
# ============================================================================

def process(pkt):
    packet = pkt.get_payload()
    pkt_ip = IP(packet)
    
    if not pkt_ip.haslayer(Raw):
        pkt.accept()
        return
    
    payload = pkt_ip[Raw].load
    sni = None
    protocol = "UNKNOWN"
    
    if pkt_ip.haslayer(TCP):
        sni = extract_sni_tls(payload)
        protocol = "TCP"
    elif pkt_ip.haslayer(UDP):
        sni = extract_sni_quic(payload)
        protocol = "QUIC"
    
    if not sni:
        pkt.accept()
        return
    
    log(f"[{protocol}-SNI] {sni} from {pkt_ip.src}")
    
    blocked, matched = is_blocked(sni)
    if blocked:
        log(f"[BLOCK-{protocol}] {sni} → Sending reset (matched: {matched})")
        if protocol == "TCP":
            send_tcp_rst(pkt_ip)
        elif protocol == "QUIC":
            send_quic_close(pkt_ip)
        pkt.drop()
        log(f"[DROP-{protocol}] Packet dropped")
    else:
        log(f"[ALLOW-{protocol}] {sni}")
        pkt.accept()

# ============================================================================
# ЗАПУСК (ОДНА ОЧЕРЕДЬ)
# ============================================================================

def main():
    log("=" * 70)
    log("[*] TSPU-DPI v3.1 STARTED")
    log(f"[*] Monitoring interface: wg0")
    log(f"[*] Queue number: 1 (TCP + UDP)")
    log(f"[*] Raw blocked domains: {BLOCKED_DOMAINS_RAW}")
    log(f"[*] Expanded patterns ({len(BLOCKED_PATTERNS)}): {BLOCKED_PATTERNS}")
    log("[*] Protocols: TLS/TCP + QUIC/UDP")
    log("=" * 70)
    
    nfq = NetfilterQueue()
    nfq.bind(1, process)
    
    try:
        log("[*] Entering main loop... Press Ctrl+C to stop")
        nfq.run()
    except KeyboardInterrupt:
        log("[*] Stopping...")
        nfq.unbind()
        sys.exit(0)
    except Exception as e:
        log(f"[FATAL] {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()